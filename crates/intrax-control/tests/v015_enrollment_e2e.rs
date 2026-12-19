//! v0.15 端到端测试：真实 TLS Enrollment 监听、一次性注册、控制/数据 mTLS 隧道、
//! 证书续期（旧证书拒绝/新证书可用）、替换已有客户端踢旧会话与错误分支/限速。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use intrax_control::audit::AuditLog;
use intrax_control::client::Client;
use intrax_control::client_auth;
use intrax_control::enrollment::{
  EnrollmentRequest, EnrollmentResponse, EnrollmentService, NewEnrollmentToken,
  create_enrollment_token, enroll_client_via_tls, exchange_enrollment_request,
  renew_client_via_tls, replace_certificate_files, revoke_enrollment_token, write_credential_files,
};
use intrax_control::server::Server;
use intrax_core::config::{AuthConfig, AuthMode, EnrollmentConfig};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config_from_pem, crypto_provider,
  enrollment_client_tls_config_from_pem, generate_client_key_and_csr, generate_test_certs,
  server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::RuntimeMetrics;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
static NEXT_PORT: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
  let dir = std::env::temp_dir().join(format!(
    "intrax-v015-{tag}-{}-{}",
    std::process::id(),
    NEXT_TMP.fetch_add(1, Ordering::Relaxed)
  ));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  dir
}

fn alloc_port() -> u16 {
  let seed = 24_000u64 + ((std::process::id() as u64 * 41) % 20_000);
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

fn pem_block(label: &str, der: &[u8]) -> String {
  let encoded = base64::engine::general_purpose::STANDARD.encode(der);
  let mut out = format!("-----BEGIN {label}-----\n");
  for chunk in encoded.as_bytes().chunks(64) {
    out.push_str(std::str::from_utf8(chunk).unwrap());
    out.push('\n');
  }
  out.push_str(&format!("-----END {label}-----\n"));
  out
}

struct Pki {
  ca_cert: PathBuf,
  ca_key: PathBuf,
  server_cert: PathBuf,
  server_key: PathBuf,
}

fn write_pki(dir: &Path, certs: &intrax_io::cert::TestCerts) -> Pki {
  let ca_cert = dir.join("ca.crt");
  let ca_key = dir.join("ca.key");
  let server_cert = dir.join("server.crt");
  let server_key = dir.join("server.key");
  std::fs::write(&ca_cert, pem_block("CERTIFICATE", certs.ca_der.as_ref())).unwrap();
  std::fs::write(&ca_key, pem_block("PRIVATE KEY", certs.ca_key.secret_der())).unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&ca_key, std::fs::Permissions::from_mode(0o600)).unwrap();
  }
  std::fs::write(
    &server_cert,
    pem_block("CERTIFICATE", certs.server_cert.as_ref()),
  )
  .unwrap();
  std::fs::write(
    &server_key,
    pem_block("PRIVATE KEY", certs.server_key.secret_der()),
  )
  .unwrap();
  Pki {
    ca_cert,
    ca_key,
    server_cert,
    server_key,
  }
}

type EchoLog = Arc<Mutex<Vec<Vec<u8>>>>;

async fn spawn_echo_backend() -> (u16, EchoLog) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let log: EchoLog = Arc::new(Mutex::new(Vec::new()));
  let log2 = log.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = listener.accept().await else {
        break;
      };
      let log = log2.clone();
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
          match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
              log.lock().unwrap().push(buf[..n].to_vec());
              if s.write_all(&buf[..n]).await.is_err() {
                break;
              }
            }
          }
        }
      });
    }
  });
  (port, log)
}

async fn echo_roundtrip(port: u16, payload: &[u8]) -> bool {
  let Ok(mut s) = tokio::time::timeout(
    Duration::from_secs(2),
    TcpStream::connect(("127.0.0.1", port)),
  )
  .await
  .unwrap_or(Err(std::io::Error::other("timeout"))) else {
    return false;
  };
  if s.write_all(payload).await.is_err() {
    return false;
  }
  let mut got = vec![0u8; payload.len()];
  matches!(
    tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut got)).await,
    Ok(Ok(_))
  ) && got == payload
}

fn tcp_tunnel(public_port: u16, local_port: u16) -> TunnelSpec {
  TunnelSpec {
    tunnel_type: TunnelType::Tcp,
    local_host: "127.0.0.1".into(),
    local_port,
    public_port: Some(public_port),
    domain: None,
    tls_terminate: false,
    group: None,
    extra: vec![],
  }
}

struct Env {
  dir: PathBuf,
  pki: Pki,
  registry_path: PathBuf,
  audit: AuditLog,
  svc: Arc<EnrollmentService>,
  enroll_port: u16,
  ctrl_addr: std::net::SocketAddr,
  runtime: Arc<RuntimeMetrics>,
  core: intrax_control::server::ServerCore,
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
  let certs = generate_test_certs();
  let pki = write_pki(&dir, &certs);
  let registry_path = dir.join("clients.json");
  let token_file = dir.join("enrollment.json");
  let audit_path = dir.join("audit.jsonl");
  let audit = AuditLog::open(&audit_path, None).unwrap();
  let runtime = Arc::new(RuntimeMetrics::new());
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let server_cfg = ServerConfig {
    bind: "127.0.0.1".into(),
    token: "legacy-token".into(),
    auth: AuthConfig {
      mode: AuthMode::Registry,
      registry_file: Some(registry_path.to_string_lossy().into_owned()),
    },
    dashboard_port: None,
    ..ServerConfig::default()
  };
  let server = Server::try_new(server_cfg)
    .unwrap()
    .with_runtime_metrics(runtime.clone())
    .with_audit(audit.clone());
  let core = server.core_handle();
  let server_handle = tokio::spawn(async move {
    let _ = server.run(Box::new(c_acc), Box::new(d_acc)).await;
  });
  let server_task = server_handle.abort_handle();
  let registry = core.auth_registry_handle().expect("registry handle");
  let enroll_port = alloc_port();
  let cfg = EnrollmentConfig {
    enabled: true,
    bind: Some("127.0.0.1".into()),
    port: Some(enroll_port),
    token_file: Some(token_file.to_string_lossy().into_owned()),
    ca_key_path: Some(pki.ca_key.to_string_lossy().into_owned()),
    cert_validity_days: 30,
    token_default_ttl_secs: 1800,
    max_tokens: 20,
    max_connections: 8,
    handshake_timeout_secs: 5,
  };
  let core_for_replace = core.clone();
  let handle = tokio::runtime::Handle::current();
  let svc = Arc::new(
    EnrollmentService::new(
      &cfg,
      "127.0.0.1",
      &pki.ca_cert.to_string_lossy(),
      &pki.server_cert.to_string_lossy(),
      &pki.server_key.to_string_lossy(),
      registry,
      Some(audit.clone()),
    )
    .unwrap()
    .with_on_replace(move |client_id| {
      let core = core_for_replace.clone();
      let cid = client_id.to_string();
      handle.spawn(async move {
        core.kick_client_sessions(&cid, "client re-enrolled").await;
      });
    }),
  );
  let (_tx, rx) = tokio::sync::watch::channel(false);
  let enroll_task = svc.bind_listener(rx).await.unwrap().abort_handle();
  Env {
    dir,
    pki,
    registry_path,
    audit,
    svc,
    enroll_port,
    ctrl_addr,
    runtime,
    core,
    enroll_task,
    server_task,
  }
}

fn client_config(
  client_id: &str,
  token: &str,
  cert_path: &Path,
  key_path: &Path,
  ca_path: &Path,
  public_port: u16,
  backend_port: u16,
) -> ClientConfig {
  ClientConfig {
    client_id: Some(client_id.into()),
    token: token.into(),
    client_cert_path: cert_path.to_string_lossy().into_owned(),
    client_key_path: key_path.to_string_lossy().into_owned(),
    ca_cert_path: ca_path.to_string_lossy().into_owned(),
    transport: Transport::Tcp,
    tunnels: vec![tcp_tunnel(public_port, backend_port)],
    ..Default::default()
  }
}

fn dialer_for(ctrl_addr: std::net::SocketAddr, ca: &Path, cert: &Path, key: &Path) -> TcpDialer {
  TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config_from_pem(ca, cert, key, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config_from_pem(ca, cert, key, ALPN_DATA).unwrap(),
  }
}

fn raw_client_config(ca: &Path, alpn: Option<&[u8]>) -> Arc<rustls::ClientConfig> {
  let mut roots = rustls::RootCertStore::empty();
  let pem = std::fs::read(ca).unwrap();
  for der in CertificateDer::pem_slice_iter(&pem) {
    roots.add(der.unwrap()).unwrap();
  }
  let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
  if let Some(alpn) = alpn {
    cfg.alpn_protocols = vec![alpn.to_vec()];
  }
  Arc::new(cfg)
}

async fn raw_request(
  port: u16,
  cfg: Arc<rustls::ClientConfig>,
  server_name: &str,
  req: &EnrollmentRequest,
) -> Result<EnrollmentResponse, String> {
  let tcp = TcpStream::connect(("127.0.0.1", port))
    .await
    .map_err(|e| e.to_string())?;
  let connector = TlsConnector::from(cfg);
  let name = ServerName::try_from(server_name.to_string()).map_err(|e| e.to_string())?;
  let mut tls = connector
    .connect(name, tcp)
    .await
    .map_err(|e| e.to_string())?;
  exchange_enrollment_request(&mut tls, req)
    .await
    .map_err(|e| e.to_string())
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_secs()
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

async fn wait_echo(port: u16, payload: &[u8], timeout: Duration) -> bool {
  wait_until(
    timeout,
    || async move { echo_roundtrip(port, payload).await },
  )
  .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_tls_control_tunnel_renew_and_old_cert_rejected() {
  let env = start_env("flow").await;
  let (backend_port, _log) = spawn_echo_backend().await;
  let public_port = alloc_port();
  let now = now_unix();

  let (token, view) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "edge-a".into(),
        ttl_secs: Some(600),
        max_uses: Some(1),
        allow_tunnels: Some(vec![
          intrax_control::client_auth::TunnelAclRule::parse(&format!("tcp:{public_port}")).unwrap(),
        ]),
        replace_existing: false,
        client_expires_at: None,
      },
      "admin",
      now,
    )
    .unwrap();
  assert_eq!(view.status, "active");

  // 错误主机名：TLS 校验失败且不消费令牌
  let wrong_name = enroll_client_via_tls(
    "127.0.0.1",
    env.enroll_port,
    Some("wrong.example.com"),
    &env.pki.ca_cert,
    "edge-a",
    &token,
  )
  .await;
  assert!(
    wrong_name.is_err(),
    "wrong server name must fail TLS verify"
  );
  assert_eq!(env.svc.list_tokens(now_unix()).unwrap()[0].used_count, 0);

  // 正常首次注册
  let enrolled = enroll_client_via_tls(
    "127.0.0.1",
    env.enroll_port,
    Some("localhost"),
    &env.pki.ca_cert,
    "edge-a",
    &token,
  )
  .await
  .unwrap();
  assert_eq!(enrolled.client_id, "edge-a");
  assert!(enrolled.not_after > now + 29 * 86_400);
  let creds = write_credential_files(
    &env.dir.join("client-creds"),
    &enrolled.cert_pem,
    &enrolled.key_pem,
    &enrolled.client_token,
    false,
  )
  .unwrap();
  // 令牌已消费，重放失败
  let (_key2, csr2) = generate_client_key_and_csr("edge-a").unwrap();
  let replay = raw_request(
    env.enroll_port,
    enrollment_client_tls_config_from_pem(&env.pki.ca_cert, None).unwrap(),
    "localhost",
    &EnrollmentRequest {
      version: 1,
      mode: "enroll".into(),
      client_id: "edge-a".into(),
      token: token.clone(),
      csr_pem: csr2,
    },
  )
  .await
  .unwrap();
  assert!(!replay.ok);
  assert_eq!(replay.error.unwrap().code, "token_invalid");

  // 用签发凭据连接现有控制面并转发 TCP 数据
  let cfg = client_config(
    "edge-a",
    &enrolled.client_token,
    &creds.cert_path,
    &creds.key_path,
    &env.pki.ca_cert,
    public_port,
    backend_port,
  );
  let dialer = dialer_for(
    env.ctrl_addr,
    &env.pki.ca_cert,
    &creds.cert_path,
    &creds.key_path,
  );
  let client_task = tokio::spawn(Client::new(cfg).run(Box::new(dialer)));
  assert!(
    wait_echo(public_port, b"enroll-flow", Duration::from_secs(5)).await,
    "tunnel via enrolled credentials did not work"
  );
  let recs = client_auth::list_clients(&env.registry_path).unwrap();
  assert_eq!(recs.len(), 1);
  let fp_old = recs[0].fingerprint_sha256.clone().unwrap();
  let old_not_after = recs[0].cert_not_after.unwrap();
  assert!(old_not_after > now + 29 * 86_400);
  assert_eq!(recs[0].allow_tunnels.len(), 1);
  assert!(
    !env.audit.query(Some("client.enroll"), None, 10).is_empty(),
    "missing client.enroll audit"
  );

  // 保存旧凭据副本后执行续期
  let old_cert = env.dir.join("old.crt");
  let old_key = env.dir.join("old.key");
  std::fs::copy(&creds.cert_path, &old_cert).unwrap();
  std::fs::copy(&creds.key_path, &old_key).unwrap();
  let renewal = renew_client_via_tls(
    "127.0.0.1",
    env.enroll_port,
    Some("localhost"),
    &env.pki.ca_cert,
    &creds.cert_path,
    &creds.key_path,
    "edge-a",
    &enrolled.client_token,
  )
  .await
  .unwrap();
  assert_eq!(renewal.client_id, "edge-a");
  assert!(renewal.not_after >= old_not_after);
  replace_certificate_files(
    &creds.cert_path,
    &creds.key_path,
    &renewal.cert_pem,
    &renewal.key_pem,
  )
  .unwrap();
  let recs2 = client_auth::list_clients(&env.registry_path).unwrap();
  let fp_new = recs2[0].fingerprint_sha256.clone().unwrap();
  assert_ne!(fp_new, fp_old);
  assert_eq!(recs2[0].token_hash, recs[0].token_hash);
  assert!(recs2[0].cert_not_after.unwrap() >= renewal.not_after);
  assert!(
    !env
      .audit
      .query(Some("client.cert_rotated"), None, 10)
      .is_empty(),
    "missing client.cert_rotated audit"
  );
  // 普通续期不踢活跃会话
  assert!(
    wait_echo(public_port, b"still-active", Duration::from_secs(3)).await,
    "active tunnel was interrupted by normal renewal"
  );

  // 旧证书 + 当前 token 续期必须被拒（指纹不匹配）
  let old_renew = renew_client_via_tls(
    "127.0.0.1",
    env.enroll_port,
    Some("localhost"),
    &env.pki.ca_cert,
    &old_cert,
    &old_key,
    "edge-a",
    &enrolled.client_token,
  )
  .await;
  assert!(
    old_renew.is_err(),
    "renewal with old certificate must be rejected"
  );

  // 旧证书的新控制连接被拒（握手失败指标增加），活跃旧会话保持
  let fails_before = env.runtime.snapshot().handshake_failures_total;
  let old_cfg = client_config(
    "edge-a",
    &enrolled.client_token,
    &old_cert,
    &old_key,
    &env.pki.ca_cert,
    public_port,
    backend_port,
  );
  let old_dialer = dialer_for(env.ctrl_addr, &env.pki.ca_cert, &old_cert, &old_key);
  let old_client_task = tokio::spawn(Client::new(old_cfg).run(Box::new(old_dialer)));
  assert!(
    wait_until(Duration::from_secs(5), || async {
      env.runtime.snapshot().handshake_failures_total > fails_before
    })
    .await,
    "old certificate should fail control authentication"
  );
  old_client_task.abort();
  assert!(wait_echo(public_port, b"old-session-alive", Duration::from_secs(2)).await);

  // 新凭据可建立新会话并转发
  client_task.abort();
  tokio::time::sleep(Duration::from_millis(200)).await;
  let new_cfg = client_config(
    "edge-a",
    &enrolled.client_token,
    &creds.cert_path,
    &creds.key_path,
    &env.pki.ca_cert,
    public_port,
    backend_port,
  );
  let new_dialer = dialer_for(
    env.ctrl_addr,
    &env.pki.ca_cert,
    &creds.cert_path,
    &creds.key_path,
  );
  let new_client_task = tokio::spawn(Client::new(new_cfg).run(Box::new(new_dialer)));
  assert!(
    wait_echo(public_port, b"new-cert-works", Duration::from_secs(5)).await,
    "new certificate did not establish a control session"
  );
  let stats = env.svc.stats();
  assert_eq!(stats.enroll_ok, 1);
  assert_eq!(stats.rotation_ok, 1);
  let prom = env.svc.render_prometheus(now_unix());
  assert!(prom.contains("intrax_enroll_total{result=\"ok\"} 1"));
  assert!(prom.contains("intrax_client_cert_rotations_total{result=\"ok\"} 1"));
  assert_eq!(env.svc.summary(now_unix()).clients_with_cert, 1);
  new_client_task.abort();
  let _ = env.core;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_error_branches_and_rate_limit() {
  let env = start_env("errors").await;
  let ca = &env.pki.ca_cert;
  let good_cfg = raw_client_config(ca, Some(b"intrax-enroll"));
  let (_, csr) = generate_client_key_and_csr("edge-e").unwrap();
  let req = EnrollmentRequest {
    version: 1,
    mode: "enroll".into(),
    client_id: "edge-e".into(),
    token: "enr_000000000000_secret".into(),
    csr_pem: csr.clone(),
  };
  let now = now_unix();
  let (token, _) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "edge-e".into(),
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

  // 版本/模式/无效 client_id
  for bad_req in [
    EnrollmentRequest {
      version: 2,
      ..req.clone()
    },
    EnrollmentRequest {
      mode: "other".into(),
      ..req.clone()
    },
    EnrollmentRequest {
      client_id: "bad id".into(),
      ..req.clone()
    },
  ] {
    let resp = raw_request(env.enroll_port, good_cfg.clone(), "localhost", &bad_req)
      .await
      .unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.error.unwrap().code, "invalid_request");
  }

  // 错误 secret / client_id 不匹配 / 未知 id
  for (id, tok) in [
    ("edge-e", "enr_000000000000_wrongsecret".to_string()),
    ("edge-other", token.clone()),
  ] {
    let resp = raw_request(
      env.enroll_port,
      good_cfg.clone(),
      "localhost",
      &EnrollmentRequest {
        client_id: id.into(),
        token: tok,
        ..req.clone()
      },
    )
    .await
    .unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.error.unwrap().code, "token_invalid");
  }
  let malformed_token = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      token: "not-a-token".into(),
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert_eq!(malformed_token.error.unwrap().code, "token_invalid");

  // 损坏 CSR
  let bad_csr = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      token: token.clone(),
      csr_pem: "not a csr".into(),
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert!(!bad_csr.ok);
  assert_eq!(bad_csr.error.unwrap().code, "csr_invalid");

  // 过期 / 撤销 / 已消费令牌
  let expired_path_token = {
    let (_, t) = create_enrollment_token(
      env.svc.token_file(),
      &NewEnrollmentToken {
        client_id: "edge-expired".into(),
        ttl_secs: Some(60),
        max_uses: None,
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      },
      1800,
      50,
      now.saturating_sub(120),
    )
    .unwrap();
    t
  };
  let expired_resp = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      client_id: "edge-expired".into(),
      token: expired_path_token,
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert_eq!(expired_resp.error.unwrap().code, "token_invalid");

  let (revoked_rec, revoked_token) = create_enrollment_token(
    env.svc.token_file(),
    &NewEnrollmentToken {
      client_id: "edge-revoked".into(),
      ttl_secs: Some(600),
      max_uses: None,
      allow_tunnels: None,
      replace_existing: false,
      client_expires_at: None,
    },
    1800,
    50,
    now,
  )
  .unwrap();
  revoke_enrollment_token(env.svc.token_file(), &revoked_rec.id, now).unwrap();
  let revoked_resp = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      client_id: "edge-revoked".into(),
      token: revoked_token,
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert_eq!(revoked_resp.error.unwrap().code, "token_invalid");

  // 有效令牌成功后再重放 => token_invalid
  let ok_resp = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      token: token.clone(),
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert!(ok_resp.ok, "ok_resp={ok_resp:?}");
  let replay = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      token: token.clone(),
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert_eq!(replay.error.unwrap().code, "token_invalid");

  // 已存在客户端且无 replace => client_exists；令牌未消费
  let (_, dup_token) = create_enrollment_token(
    env.svc.token_file(),
    &NewEnrollmentToken {
      client_id: "edge-e".into(),
      ttl_secs: Some(600),
      max_uses: Some(1),
      allow_tunnels: None,
      replace_existing: false,
      client_expires_at: None,
    },
    1800,
    100,
    now,
  )
  .unwrap();
  let dup_resp = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      token: dup_token.clone(),
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert!(!dup_resp.ok);
  assert_eq!(dup_resp.error.unwrap().code, "client_exists");
  assert_eq!(
    intrax_control::enrollment::check_enrollment_token(
      env.svc.token_file(),
      &dup_token,
      "edge-e",
      now + 1
    )
    .unwrap()
    .used_count,
    0
  );
  // replace_existing 令牌可替换已有客户端
  let (rep_token, _) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "edge-e".into(),
        ttl_secs: None,
        max_uses: Some(1),
        allow_tunnels: None,
        replace_existing: true,
        client_expires_at: None,
      },
      "admin",
      now,
    )
    .unwrap();
  let rep_resp = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      token: rep_token,
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert!(
    rep_resp.ok,
    "replace_existing token should replace existing client: {rep_resp:?}"
  );

  // 连续 10 次失败后触发来源 IP 限速
  for _ in 0..10 {
    let resp = raw_request(
      env.enroll_port,
      good_cfg.clone(),
      "localhost",
      &EnrollmentRequest {
        token: "enr_000000000000_wrong".into(),
        ..req.clone()
      },
    )
    .await
    .unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.error.unwrap().code, "token_invalid");
  }
  let limited = raw_request(
    env.enroll_port,
    good_cfg.clone(),
    "localhost",
    &EnrollmentRequest {
      client_id: "edge-other".into(),
      token,
      ..req.clone()
    },
  )
  .await
  .unwrap();
  assert!(!limited.ok);
  assert_eq!(limited.error.unwrap().code, "rate_limited");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_existing_enrollment_kicks_old_session() {
  let env = start_env("replace").await;
  let (backend_port, _) = spawn_echo_backend().await;
  let public_port = alloc_port();
  let now = now_unix();

  let (token, _) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "edge-r".into(),
        ttl_secs: Some(600),
        max_uses: Some(1),
        allow_tunnels: Some(vec![
          intrax_control::client_auth::TunnelAclRule::parse(&format!("tcp:{public_port}")).unwrap(),
        ]),
        replace_existing: false,
        client_expires_at: None,
      },
      "admin",
      now,
    )
    .unwrap();
  let first = enroll_client_via_tls(
    "127.0.0.1",
    env.enroll_port,
    Some("localhost"),
    &env.pki.ca_cert,
    "edge-r",
    &token,
  )
  .await
  .unwrap();
  let creds1 = write_credential_files(
    &env.dir.join("first"),
    &first.cert_pem,
    &first.key_pem,
    &first.client_token,
    false,
  )
  .unwrap();
  let cfg1 = client_config(
    "edge-r",
    &first.client_token,
    &creds1.cert_path,
    &creds1.key_path,
    &env.pki.ca_cert,
    public_port,
    backend_port,
  );
  let d1 = dialer_for(
    env.ctrl_addr,
    &env.pki.ca_cert,
    &creds1.cert_path,
    &creds1.key_path,
  );
  let task1 = tokio::spawn(Client::new(cfg1).run(Box::new(d1)));
  assert!(wait_echo(public_port, b"before-replace", Duration::from_secs(5)).await);
  let fp1 = client_auth::list_clients(&env.registry_path).unwrap()[0]
    .fingerprint_sha256
    .clone()
    .unwrap();

  // 服务层允许对已存在客户端创建 replace 令牌
  let (rep_token, _) = env
    .svc
    .create_token(
      &NewEnrollmentToken {
        client_id: "edge-r".into(),
        ttl_secs: Some(600),
        max_uses: Some(1),
        allow_tunnels: None,
        replace_existing: true,
        client_expires_at: None,
      },
      "admin",
      now,
    )
    .unwrap();
  let second = enroll_client_via_tls(
    "127.0.0.1",
    env.enroll_port,
    Some("localhost"),
    &env.pki.ca_cert,
    "edge-r",
    &rep_token,
  )
  .await
  .unwrap();
  assert_ne!(second.client_token, first.client_token);
  let recs = client_auth::list_clients(&env.registry_path).unwrap();
  assert_eq!(recs.len(), 1);
  assert_ne!(recs[0].fingerprint_sha256.clone().unwrap(), fp1);
  // 沿用旧 ACL
  assert_eq!(recs[0].allow_tunnels.len(), 1);
  // 旧会话被踢（sessions_online 归零或出现 session.kick 审计）
  assert!(
    wait_until(Duration::from_secs(5), || async {
      env.runtime.snapshot().sessions_online == 0
        || !env.audit.query(Some("session.kick"), None, 10).is_empty()
    })
    .await,
    "old session was not kicked after replace enrollment"
  );
  assert!(
    !env.audit.query(Some("session.kick"), None, 10).is_empty(),
    "missing session.kick audit"
  );
  task1.abort();

  // 旧凭据被替换后连接失败，新凭据可用
  let creds2 = write_credential_files(
    &env.dir.join("second"),
    &second.cert_pem,
    &second.key_pem,
    &second.client_token,
    false,
  )
  .unwrap();
  let cfg2 = client_config(
    "edge-r",
    &second.client_token,
    &creds2.cert_path,
    &creds2.key_path,
    &env.pki.ca_cert,
    public_port,
    backend_port,
  );
  let d2 = dialer_for(
    env.ctrl_addr,
    &env.pki.ca_cert,
    &creds2.cert_path,
    &creds2.key_path,
  );
  let task2 = tokio::spawn(Client::new(cfg2).run(Box::new(d2)));
  assert!(
    wait_echo(public_port, b"after-replace", Duration::from_secs(5)).await,
    "new credentials did not work after replace"
  );
  task2.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_connection_failures_counted_audited_and_rate_limited() {
  let env = start_env("connfail").await;
  let ca = &env.pki.ca_cert;
  let (_, csr) = generate_client_key_and_csr("edge-conn").unwrap();
  let req = EnrollmentRequest {
    version: 1,
    mode: "enroll".into(),
    client_id: "edge-conn".into(),
    token: "enr_000000000000_secret".into(),
    csr_pem: csr,
  };
  let base = env.svc.stats();
  let wrong_alpn = raw_client_config(ca, Some(b"intrax-ctl"));
  assert!(
    raw_request(env.enroll_port, wrong_alpn.clone(), "localhost", &req)
      .await
      .is_err()
  );
  let missing_alpn = raw_client_config(ca, None);
  assert!(
    raw_request(env.enroll_port, missing_alpn.clone(), "localhost", &req)
      .await
      .is_err()
  );
  // 损坏帧（长度 0）由服务端回复 invalid_request 并计入 denied。
  {
    let good = raw_client_config(ca, Some(b"intrax-enroll"));
    let tcp = TcpStream::connect(("127.0.0.1", env.enroll_port))
      .await
      .unwrap();
    let connector = TlsConnector::from(good);
    let name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(&[0, 0, 0, 0]).await.unwrap();
    let mut len = [0u8; 4];
    let read_res = tokio::time::timeout(Duration::from_secs(3), tls.read_exact(&mut len)).await;
    if read_res.is_ok() && read_res.unwrap().is_ok() {
      let n = u32::from_be_bytes(len) as usize;
      let mut buf = vec![0u8; n];
      let _ = tls.read_exact(&mut buf).await;
    }
  }
  // 非 TLS 字节导致 TLS 握手失败，计入 error。
  {
    let mut tcp = TcpStream::connect(("127.0.0.1", env.enroll_port))
      .await
      .unwrap();
    let _ = tcp.write_all(b"not a tls client hello").await;
    let _ = tcp.shutdown().await;
  }
  assert!(
    wait_until(Duration::from_secs(5), || async {
      let st = env.svc.stats();
      st.enroll_denied >= base.enroll_denied + 3 && st.enroll_error > base.enroll_error
    })
    .await,
    "connection failures not counted: base={base:?} now={:?}",
    env.svc.stats()
  );
  let audit = env.audit.query(Some("client.enroll"), None, 100);
  assert!(
    audit.iter().any(|e| {
      e.outcome == "denied" && e.detail.as_ref().is_some_and(|d| d["reason"] == "alpn")
    }),
    "missing alpn audit: {audit:?}"
  );
  assert!(
    audit.iter().any(|e| {
      e.outcome == "denied"
        && e
          .detail
          .as_ref()
          .is_some_and(|d| d["reason"] == "invalid_frame")
    }),
    "missing invalid_frame audit: {audit:?}"
  );
  assert!(
    audit.iter().any(|e| {
      e.outcome == "error"
        && e
          .detail
          .as_ref()
          .is_some_and(|d| d["reason"] == "tls_handshake")
    }),
    "missing tls_handshake audit: {audit:?}"
  );
  assert!(
    env
      .svc
      .render_prometheus(now_unix())
      .contains("intrax_enroll_tokens_active 0")
  );

  // 再发送 6 次失败（总计 10 次）触发来源 IP 封禁；下一次正常 TLS 请求返回 rate_limited。
  for _ in 0..6 {
    assert!(
      raw_request(env.enroll_port, wrong_alpn.clone(), "localhost", &req)
        .await
        .is_err()
    );
  }
  assert!(
    wait_until(Duration::from_secs(5), || async {
      env.svc.stats().enroll_denied >= base.enroll_denied + 9
    })
    .await,
    "expected 9 denied before rate limit"
  );
  let good = raw_client_config(ca, Some(b"intrax-enroll"));
  let limited = raw_request(env.enroll_port, good, "localhost", &req)
    .await
    .unwrap();
  assert!(!limited.ok);
  assert_eq!(limited.error.unwrap().code, "rate_limited");
}
