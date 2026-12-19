//! v0.15 客户端 CLI 与自动轮换端到端测试（真实子进程 + 内嵌 Enrollment/控制服务端）。

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use intrax_control::audit::AuditLog;
use intrax_control::client_auth::{self, EnrollClientInput};
use intrax_control::enrollment::{
  EnrollmentService, NewEnrollmentToken, certificate_needs_renewal, check_enrollment_token,
  write_credential_files,
};
use intrax_control::server::{Server, ServerCore};
use intrax_core::ServerConfig;
use intrax_core::config::{AuthConfig, AuthMode, EnrollmentConfig};
use intrax_io::cert::{
  gencert_files, generate_client_key_and_csr, inspect_certificate, issue_client_cert_from_csr,
  server_tls_config_from_pem,
};
use intrax_io::tcp::TcpAcceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
static NEXT_PORT: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
  let dir = std::env::temp_dir().join(format!(
    "intrax-v015-client-{tag}-{}-{}",
    std::process::id(),
    NEXT_TMP.fetch_add(1, Ordering::Relaxed)
  ));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  dir
}

fn alloc_port() -> u16 {
  let seed = 44_000u64 + ((std::process::id() as u64 * 29) % 16_000);
  for _ in 0..2000 {
    let n = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    let port = (seed + n) as u16;
    if port < 1024 {
      continue;
    }
    let Ok(tcp) = std::net::TcpListener::bind(("127.0.0.1", port)) else {
      continue;
    };
    if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
      drop(tcp);
      return port;
    }
  }
  let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
  sock.local_addr().unwrap().port()
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_secs()
}

fn toml_path(p: &Path) -> String {
  intrax_control::config_file::toml_path_value(p)
}

struct Env {
  dir: PathBuf,
  ca_cert: PathBuf,
  ca_key: PathBuf,
  registry_path: PathBuf,
  token_file: PathBuf,
  audit: AuditLog,
  svc: Arc<EnrollmentService>,
  enroll_port: u16,
  ctrl_addr: std::net::SocketAddr,
  core: ServerCore,
  enroll_task: tokio::task::AbortHandle,
  server_task: tokio::task::AbortHandle,
}

impl Drop for Env {
  fn drop(&mut self) {
    self.enroll_task.abort();
    self.server_task.abort();
    let _ = std::fs::remove_dir_all(&self.dir);
  }
}

async fn start_env(tag: &str) -> Env {
  let dir = temp_dir(tag);
  let certs = dir.join("certs");
  gencert_files(&certs).unwrap();
  let ca_cert = certs.join("ca.crt");
  let ca_key = certs.join("ca.key");
  let server_cert = certs.join("server.crt");
  let server_key = certs.join("server.key");
  let registry_path = dir.join("clients.json");
  let token_file = dir.join("enrollment.json");
  let audit = AuditLog::open(dir.join("audit.jsonl"), None).unwrap();
  let server_tls = server_tls_config_from_pem(&ca_cert, &server_cert, &server_key).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let server_cfg = ServerConfig {
    bind: "127.0.0.1".into(),
    token: "legacy".into(),
    auth: AuthConfig {
      mode: AuthMode::Registry,
      registry_file: Some(registry_path.to_string_lossy().into_owned()),
    },
    dashboard_port: None,
    ..ServerConfig::default()
  };
  let server = Server::try_new(server_cfg)
    .unwrap()
    .with_audit(audit.clone());
  let core = server.core_handle();
  let server_handle = tokio::spawn(async move {
    let _ = server.run(Box::new(c_acc), Box::new(d_acc)).await;
  });
  let registry = core.auth_registry_handle().expect("registry handle");
  let enroll_port = alloc_port();
  let cfg = EnrollmentConfig {
    enabled: true,
    bind: Some("127.0.0.1".into()),
    port: Some(enroll_port),
    token_file: Some(token_file.to_string_lossy().into_owned()),
    ca_key_path: Some(ca_key.to_string_lossy().into_owned()),
    cert_validity_days: 30,
    token_default_ttl_secs: 1800,
    max_tokens: 20,
    max_connections: 8,
    handshake_timeout_secs: 5,
  };
  let svc = Arc::new(
    EnrollmentService::new(
      &cfg,
      "127.0.0.1",
      &ca_cert.to_string_lossy(),
      &server_cert.to_string_lossy(),
      &server_key.to_string_lossy(),
      registry,
      Some(audit.clone()),
    )
    .unwrap(),
  );
  let (_tx, rx) = tokio::sync::watch::channel(false);
  let enroll_task = svc.bind_listener(rx).await.unwrap().abort_handle();
  Env {
    dir,
    ca_cert,
    ca_key,
    registry_path,
    token_file,
    audit,
    svc,
    enroll_port,
    ctrl_addr,
    core,
    enroll_task,
    server_task: server_handle.abort_handle(),
  }
}

fn client_bin() -> &'static str {
  env!("CARGO_BIN_EXE_intrax-client")
}

async fn run_client(args: Vec<String>) -> Output {
  tokio::task::spawn_blocking(move || {
    Command::new(client_bin())
      .args(args)
      .output()
      .expect("run intrax-client")
  })
  .await
  .unwrap()
}

struct ChildGuard(Child);

impl ChildGuard {
  fn spawn(config_path: &Path) -> Self {
    let child = Command::new(client_bin())
      .arg(config_path)
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .spawn()
      .expect("spawn intrax-client daemon");
    Self(child)
  }
  #[cfg(unix)]
  fn pid(&self) -> u32 {
    self.0.id()
  }
  fn is_running(&mut self) -> bool {
    self.0.try_wait().unwrap().is_none()
  }
}

impl Drop for ChildGuard {
  fn drop(&mut self) {
    let _ = self.0.kill();
    let _ = self.0.wait();
  }
}

async fn wait_until<F, Fut>(timeout: Duration, mut cond: F) -> bool
where
  F: FnMut() -> Fut,
  Fut: std::future::Future<Output = bool>,
{
  let start = tokio::time::Instant::now();
  while start.elapsed() < timeout {
    if cond().await {
      return true;
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
  }
  false
}

fn seed_short_lived_client(
  env: &Env,
  client_id: &str,
  validity_secs: u64,
) -> (PathBuf, PathBuf, String, i64) {
  let now = now_unix();
  let ca_pem = std::fs::read_to_string(&env.ca_cert).unwrap();
  let ca_key_pem = std::fs::read_to_string(&env.ca_key).unwrap();
  let (key_pem, csr_pem) = generate_client_key_and_csr(client_id).unwrap();
  let issued = issue_client_cert_from_csr(
    &ca_pem,
    &ca_key_pem,
    client_id,
    &csr_pem,
    now.saturating_sub(60),
    now + validity_secs,
  )
  .unwrap();
  let token = client_auth::generate_client_token().unwrap();
  client_auth::enroll_client(
    &env.registry_path,
    EnrollClientInput {
      client_id: client_id.to_string(),
      fingerprint_sha256: issued.fingerprint_sha256.clone(),
      token: token.clone(),
      cert_not_after: Some(issued.not_after),
      expires_at: None,
      allow_tunnels: None,
      replace_existing: false,
    },
    now,
  )
  .unwrap();
  env.core.auth_registry_handle().unwrap().reload().unwrap();
  let cred_dir = env.dir.join(format!("{client_id}-creds"));
  let files = write_credential_files(&cred_dir, &issued.cert_pem, &key_pem, &token, false).unwrap();
  (
    files.cert_path,
    files.key_path,
    token,
    issued.not_after as i64,
  )
}

#[allow(clippy::too_many_arguments)]
fn write_client_config(
  path: &Path,
  env: &Env,
  client_id: &str,
  token: &str,
  cert_path: &Path,
  key_path: &Path,
  rotation_enabled: bool,
  rotation_port: u16,
  server_name: &str,
  dashboard_port: Option<u16>,
) {
  let dashboard = dashboard_port
    .map(|port| format!("dashboard_bind = \"127.0.0.1\"\ndashboard_port = {port}\n"))
    .unwrap_or_default();
  let text = format!(
    "client_id = \"{client_id}\"\nserver_addr = \"127.0.0.1\"\nserver_port = {}\ntoken = \"{token}\"\nca_cert_path = \"{}\"\nclient_cert_path = \"{}\"\nclient_key_path = \"{}\"\n{dashboard}tunnels = []\n\n[rotation]\nenabled = {rotation_enabled}\nport = {rotation_port}\nserver_name = \"{server_name}\"\nrenew_before_days = 14\ncheck_interval_secs = 60\n",
    env.ctrl_addr.port(),
    toml_path(&env.ca_cert),
    toml_path(cert_path),
    toml_path(key_path),
  );
  std::fs::write(path, text).unwrap();
}

async fn dashboard_system_json(port: u16) -> String {
  let Ok(Ok(mut stream)) = tokio::time::timeout(
    Duration::from_secs(2),
    TcpStream::connect(("127.0.0.1", port)),
  )
  .await
  else {
    return String::new();
  };
  let req =
    format!("GET /api/v1/system HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
  if stream.write_all(req.as_bytes()).await.is_err() {
    return String::new();
  }
  let mut buf = String::new();
  let _ = stream.read_to_string(&mut buf).await;
  buf
}

#[allow(clippy::too_many_arguments)]
fn write_multi_server_config(
  path: &Path,
  env: &Env,
  client_id: &str,
  correct_token: &str,
  wrong_token: &str,
  cert_path: &Path,
  key_path: &Path,
  dashboard_port: Option<u16>,
) {
  let dashboard = dashboard_port
    .map(|port| format!("dashboard_bind = \"127.0.0.1\"\ndashboard_port = {port}\n"))
    .unwrap_or_default();
  let text = format!(
    "client_id = \"{client_id}\"\ntoken = \"{correct_token}\"\nca_cert_path = \"{}\"\nclient_cert_path = \"{}\"\nclient_key_path = \"{}\"\ntransport = \"tcp\"\ntunnels = []\n{dashboard}\n[[servers]]\nname = \"primary\"\naddr = \"127.0.0.1\"\nport = {}\npriority = 1\ntransport = \"tcp\"\ntoken = \"{wrong_token}\"\n\n[[servers]]\nname = \"backup\"\naddr = \"127.0.0.1\"\nport = {}\npriority = 2\ntransport = \"tcp\"\ntoken = \"{correct_token}\"\n\n[rotation]\nenabled = true\nport = {}\nserver_name = \"localhost\"\nrenew_before_days = 14\ncheck_interval_secs = 60\n",
    toml_path(&env.ca_cert),
    toml_path(cert_path),
    toml_path(key_path),
    env.ctrl_addr.port(),
    env.ctrl_addr.port(),
    env.enroll_port,
  );
  std::fs::write(path, text).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_rotation_and_renew_cli_fall_back_to_backup_server() {
  let env = start_env("multi-server").await;
  let (cert_path, key_path, token, initial_not_after) =
    seed_short_lived_client(&env, "multi-edge", 86_400);
  let cfg_path = env.dir.join("multi.toml");
  let dash_port = alloc_port();
  write_multi_server_config(
    &cfg_path,
    &env,
    "multi-edge",
    &token,
    "wrong-primary-token",
    &cert_path,
    &key_path,
    Some(dash_port),
  );
  let _daemon = ChildGuard::spawn(&cfg_path);
  let rotated = wait_until(Duration::from_secs(15), || async {
    inspect_certificate("client", &cert_path)
      .not_after
      .is_some_and(|na| na > initial_not_after + 10 * 86_400)
  })
  .await;
  assert!(
    rotated,
    "auto rotation did not fall back from primary to backup server"
  );
  let status_ok = wait_until(Duration::from_secs(5), || async {
    let body = dashboard_system_json(dash_port).await;
    body.contains("\"rotation\"")
      && body.contains("\"last_success_at\":1")
      && body.contains("\"last_error\":null")
  })
  .await;
  assert!(
    status_ok,
    "rotation status did not record fallback success without error"
  );

  // 手动 renew CLI 同样按优先级回退到 backup 的 per-server token。
  let (cert2, key2, token2, initial2) = seed_short_lived_client(&env, "multi-cli", 86_400);
  let cfg2 = env.dir.join("multi-cli.toml");
  write_multi_server_config(
    &cfg2,
    &env,
    "multi-cli",
    &token2,
    "wrong-primary-token",
    &cert2,
    &key2,
    None,
  );
  let out = run_client(vec![
    "renew".into(),
    "--config".into(),
    cfg2.to_string_lossy().into_owned(),
  ])
  .await;
  assert!(
    out.status.success(),
    "manual renew fallback failed: stdout={} stderr={}",
    String::from_utf8_lossy(&out.stdout),
    String::from_utf8_lossy(&out.stderr)
  );
  let renewed = inspect_certificate("client", &cert2)
    .not_after
    .is_some_and(|na| na > initial2 + 10 * 86_400);
  assert!(renewed, "manual renew did not replace with 30-day cert");
  let rec = client_auth::list_clients(&env.registry_path)
    .unwrap()
    .into_iter()
    .find(|c| c.client_id == "multi-cli")
    .unwrap();
  assert!(rec.cert_not_after.unwrap() as i64 > initial2 + 10 * 86_400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_enroll_and_renew_cli_paths() {
  let env = start_env("cli").await;
  let now = now_unix();
  let (token, _) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "cli-edge".into(),
        ttl_secs: Some(600),
        max_uses: Some(1),
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      },
      "admin",
      now,
    )
    .unwrap();
  let out_dir = env.dir.join("enrolled creds");
  let cfg_path = env.dir.join("client.toml");
  let output = run_client(vec![
    "enroll".into(),
    "--server".into(),
    "127.0.0.1".into(),
    "--enrollment-port".into(),
    env.enroll_port.to_string(),
    "--ca-cert".into(),
    env.ca_cert.to_string_lossy().into_owned(),
    "--client-id".into(),
    "cli-edge".into(),
    "--token".into(),
    token.clone(),
    "--out-dir".into(),
    out_dir.to_string_lossy().into_owned(),
    "--server-name".into(),
    "localhost".into(),
    "--control-port".into(),
    env.ctrl_addr.port().to_string(),
    "--config-out".into(),
    cfg_path.to_string_lossy().into_owned(),
  ])
  .await;
  assert!(
    output.status.success(),
    "enroll failed: stdout={} stderr={}",
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr)
  );
  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(!stdout.contains(&token));
  assert!(!stdout.contains("PRIVATE KEY"));
  assert!(stdout.contains("next:"), "missing next-step hint: {stdout}");
  for name in ["client.crt", "client.key", "client.token"] {
    assert!(out_dir.join(name).exists(), "missing {name}");
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    for name in ["client.key", "client.token"] {
      assert_eq!(
        std::fs::metadata(out_dir.join(name))
          .unwrap()
          .permissions()
          .mode()
          & 0o777,
        0o600
      );
    }
    assert_eq!(
      std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
      0o600
    );
  }
  let text = std::fs::read_to_string(&cfg_path).unwrap();
  let (cfg, _) = intrax_control::config_file::parse_client_toml(&text).unwrap();
  assert_eq!(cfg.client_id.as_deref(), Some("cli-edge"));
  assert_eq!(cfg.server_port, env.ctrl_addr.port());
  assert!(cfg.rotation.enabled);
  assert_eq!(cfg.rotation.port, Some(env.enroll_port));
  assert_eq!(cfg.rotation.server_name.as_deref(), Some("localhost"));
  assert_eq!(cfg.ca_cert_path, env.ca_cert.to_string_lossy());
  // config validate --check-files 可用
  let validated = run_client(vec![
    "config".into(),
    "validate".into(),
    "--config".into(),
    cfg_path.to_string_lossy().into_owned(),
    "--check-files".into(),
  ])
  .await;
  assert!(
    validated.status.success(),
    "validate failed: {}",
    String::from_utf8_lossy(&validated.stderr)
  );
  assert!(!env.audit.query(Some("client.enroll"), None, 10).is_empty());

  // 错误主机名校验失败、不落盘、不消费令牌
  let bad_token = {
    let (t, _) = env
      .svc
      .create_token(
        &NewEnrollmentToken {
          client_id: "cli-bad".into(),
          ttl_secs: Some(600),
          max_uses: Some(1),
          allow_tunnels: None,
          replace_existing: false,
          client_expires_at: None,
        },
        "admin",
        now_unix(),
      )
      .unwrap();
    t
  };
  let bad_out = env.dir.join("bad-out");
  let bad = run_client(vec![
    "enroll".into(),
    "--server".into(),
    "127.0.0.1".into(),
    "--enrollment-port".into(),
    env.enroll_port.to_string(),
    "--ca-cert".into(),
    env.ca_cert.to_string_lossy().into_owned(),
    "--client-id".into(),
    "cli-bad".into(),
    "--token".into(),
    bad_token.clone(),
    "--out-dir".into(),
    bad_out.to_string_lossy().into_owned(),
    "--server-name".into(),
    "wrong.example.com".into(),
  ])
  .await;
  assert!(!bad.status.success());
  assert!(!bad_out.join("client.crt").exists());
  assert_eq!(
    check_enrollment_token(&env.token_file, &bad_token, "cli-bad", now_unix())
      .unwrap()
      .used_count,
    0
  );

  // 端口预检在联网/消费令牌前拒绝 --control-port 0
  let (port_token, _) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "cli-port".into(),
        ttl_secs: Some(600),
        max_uses: Some(1),
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      },
      "admin",
      now_unix(),
    )
    .unwrap();
  let bad_port = run_client(vec![
    "enroll".into(),
    "--server".into(),
    "127.0.0.1".into(),
    "--enrollment-port".into(),
    env.enroll_port.to_string(),
    "--ca-cert".into(),
    env.ca_cert.to_string_lossy().into_owned(),
    "--client-id".into(),
    "cli-port".into(),
    "--token".into(),
    port_token.clone(),
    "--out-dir".into(),
    env.dir.join("port-out").to_string_lossy().into_owned(),
    "--control-port".into(),
    "0".into(),
  ])
  .await;
  assert!(!bad_port.status.success());
  assert_eq!(
    check_enrollment_token(&env.token_file, &port_token, "cli-port", now_unix())
      .unwrap()
      .used_count,
    0
  );

  // 目标文件已存在：预先拒绝且不消费令牌
  let (token2, _) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "cli-edge2".into(),
        ttl_secs: Some(600),
        max_uses: Some(1),
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      },
      "admin",
      now_unix(),
    )
    .unwrap();
  let out2 = env.dir.join("out2");
  std::fs::create_dir_all(&out2).unwrap();
  std::fs::write(out2.join("client.key"), b"existing").unwrap();
  let refused = run_client(vec![
    "enroll".into(),
    "--server".into(),
    "127.0.0.1".into(),
    "--enrollment-port".into(),
    env.enroll_port.to_string(),
    "--ca-cert".into(),
    env.ca_cert.to_string_lossy().into_owned(),
    "--client-id".into(),
    "cli-edge2".into(),
    "--token".into(),
    token2.clone(),
    "--out-dir".into(),
    out2.to_string_lossy().into_owned(),
    "--server-name".into(),
    "localhost".into(),
  ])
  .await;
  assert!(!refused.status.success());
  assert_eq!(std::fs::read(out2.join("client.key")).unwrap(), b"existing");
  assert_eq!(
    check_enrollment_token(&env.token_file, &token2, "cli-edge2", now_unix())
      .unwrap()
      .used_count,
    0
  );
  std::fs::remove_file(out2.join("client.key")).unwrap();

  // 手工 renew CLI：证书/私钥替换且注册表指纹更新
  let cert_before = std::fs::read(out_dir.join("client.crt")).unwrap();
  let key_before = std::fs::read(out_dir.join("client.key")).unwrap();
  let fp_before = client_auth::list_clients(&env.registry_path).unwrap()[0]
    .fingerprint_sha256
    .clone()
    .unwrap();
  let renewed = run_client(vec![
    "renew".into(),
    "--config".into(),
    cfg_path.to_string_lossy().into_owned(),
  ])
  .await;
  assert!(
    renewed.status.success(),
    "renew failed: stdout={} stderr={}",
    String::from_utf8_lossy(&renewed.stdout),
    String::from_utf8_lossy(&renewed.stderr)
  );
  let renew_out = String::from_utf8_lossy(&renewed.stdout);
  assert!(!renew_out.contains("PRIVATE KEY"));
  let cert_after = std::fs::read(out_dir.join("client.crt")).unwrap();
  let key_after = std::fs::read(out_dir.join("client.key")).unwrap();
  assert_ne!(cert_after, cert_before);
  assert_ne!(key_after, key_before);
  let fp_after = client_auth::list_clients(&env.registry_path).unwrap()[0]
    .fingerprint_sha256
    .clone()
    .unwrap();
  assert_ne!(fp_after, fp_before);
  assert!(
    !env
      .audit
      .query(Some("client.cert_rotated"), None, 10)
      .is_empty()
  );

  // 无效 server_name 的 renew 失败且保留旧文件
  let bad_cfg = env.dir.join("bad-client.toml");
  let text_bad = text.replace(
    "server_name = \"localhost\"",
    "server_name = \"wrong.example.com\"",
  );
  std::fs::write(&bad_cfg, text_bad).unwrap();
  let fail_renew = run_client(vec![
    "renew".into(),
    "--config".into(),
    bad_cfg.to_string_lossy().into_owned(),
  ])
  .await;
  assert!(!fail_renew.status.success());
  assert_eq!(
    std::fs::read(out_dir.join("client.crt")).unwrap(),
    cert_after
  );
  assert_eq!(
    std::fs::read(out_dir.join("client.key")).unwrap(),
    key_after
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_automatic_rotation_replaces_files_updates_state_and_reconnects() {
  let env = start_env("rotate").await;
  let (cert_path, key_path, token, initial_not_after) =
    seed_short_lived_client(&env, "daemon-edge", 86_400);
  let cfg_path = env.dir.join("daemon.toml");
  let dash_port = alloc_port();
  write_client_config(
    &cfg_path,
    &env,
    "daemon-edge",
    &token,
    &cert_path,
    &key_path,
    true,
    env.enroll_port,
    "localhost",
    Some(dash_port),
  );
  let _daemon = ChildGuard::spawn(&cfg_path);
  let ok = wait_until(Duration::from_secs(15), || async {
    let info = inspect_certificate("client", &cert_path);
    info
      .not_after
      .is_some_and(|na| na > initial_not_after + 10 * 86_400)
  })
  .await;
  assert!(ok, "daemon did not rotate short-lived certificate");
  let new_info = inspect_certificate("client", &cert_path);
  let new_not_after = new_info.not_after.unwrap();
  assert!(!certificate_needs_renewal(new_not_after, now_unix(), 14));
  let rec = client_auth::list_clients(&env.registry_path).unwrap();
  assert_eq!(rec.len(), 1);
  assert!(rec[0].cert_not_after.unwrap() >= new_not_after as u64);
  assert!(
    !env
      .audit
      .query(Some("client.cert_rotated"), None, 10)
      .is_empty()
  );
  // 客户端以新证书重新接入控制面
  let connected = wait_until(Duration::from_secs(10), || async {
    !env.core.sessions().await.is_empty()
  })
  .await;
  assert!(connected, "client did not reconnect after rotation");
  let sys_ok = wait_until(Duration::from_secs(5), || async {
    let body = dashboard_system_json(dash_port).await;
    body.contains("\"rotation\"")
      && body.contains("\"enabled\":true")
      && body.contains(&format!("\"port\":{}", env.enroll_port))
      && body.contains("\"last_success_at\":1")
      && body.contains("\"last_cert_not_after\":")
  })
  .await;
  assert!(
    sys_ok,
    "rotation status missing or stale in client dashboard"
  );
  // 新证书剩余时间大于阈值，短时间再次检查不应再次轮换
  let after = std::fs::read(&cert_path).unwrap();
  tokio::time::sleep(Duration::from_millis(500)).await;
  assert_eq!(std::fs::read(&cert_path).unwrap(), after);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_rotation_failure_preserves_files_and_process_stays_alive() {
  let env = start_env("rotate-fail").await;
  let (cert_path, key_path, token, _initial_not_after) =
    seed_short_lived_client(&env, "daemon-fail", 86_400);
  let cert_before = std::fs::read(&cert_path).unwrap();
  let key_before = std::fs::read(&key_path).unwrap();
  let closed_port = alloc_port();
  let cfg_path = env.dir.join("fail.toml");
  let dash_port = alloc_port();
  write_client_config(
    &cfg_path,
    &env,
    "daemon-fail",
    &token,
    &cert_path,
    &key_path,
    true,
    closed_port,
    "localhost",
    Some(dash_port),
  );
  let mut daemon = ChildGuard::spawn(&cfg_path);
  let err_recorded = wait_until(Duration::from_secs(6), || async {
    let body = dashboard_system_json(dash_port).await;
    body.contains("\"rotation\"") && body.contains("\"last_error\":\"") && !body.contains(&token)
  })
  .await;
  assert!(
    err_recorded,
    "rotation failure status missing in client dashboard"
  );
  assert!(
    daemon.is_running(),
    "client should survive rotation failure"
  );
  assert_eq!(std::fs::read(&cert_path).unwrap(), cert_before);
  assert_eq!(std::fs::read(&key_path).unwrap(), key_before);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_sighup_enables_rotation_and_notifies_task() {
  let env = start_env("rotate-hup").await;
  let (cert_path, key_path, token, initial_not_after) =
    seed_short_lived_client(&env, "daemon-hup", 86_400);
  let cfg_path = env.dir.join("hup.toml");
  write_client_config(
    &cfg_path,
    &env,
    "daemon-hup",
    &token,
    &cert_path,
    &key_path,
    false,
    env.enroll_port,
    "localhost",
    None,
  );
  let daemon = ChildGuard::spawn(&cfg_path);
  // 等待初始控制连接建立，确认未开启 rotation 时不改文件
  let connected = wait_until(Duration::from_secs(5), || async {
    !env.core.sessions().await.is_empty()
  })
  .await;
  assert!(connected, "initial daemon session not connected");
  tokio::time::sleep(Duration::from_millis(300)).await;
  assert!(
    inspect_certificate("client", &cert_path)
      .not_after
      .is_some_and(|na| na <= initial_not_after + 10 * 86_400),
    "rotation unexpectedly ran while disabled"
  );
  // 修改配置启用 rotation 并发送 SIGHUP
  write_client_config(
    &cfg_path,
    &env,
    "daemon-hup",
    &token,
    &cert_path,
    &key_path,
    true,
    env.enroll_port,
    "localhost",
    None,
  );
  let status = Command::new("kill")
    .args(["-HUP", &daemon.pid().to_string()])
    .status()
    .unwrap();
  assert!(status.success());
  let ok = wait_until(Duration::from_secs(15), || async {
    inspect_certificate("client", &cert_path)
      .not_after
      .is_some_and(|na| na > initial_not_after + 10 * 86_400)
  })
  .await;
  assert!(ok, "SIGHUP-enabled rotation did not renew certificate");
  let reconnected = wait_until(Duration::from_secs(10), || async {
    !env.core.sessions().await.is_empty()
  })
  .await;
  assert!(
    reconnected,
    "client did not reconnect after SIGHUP rotation"
  );
}
