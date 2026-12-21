#![cfg(unix)]
//! v0.12 M3 DNS-01 全流程 e2e：进程内 mock ACME CA（RFC 8555 + 真实 ES256 JWS 校验）+
//! 测试 UDP DNS 应答器 + hook 写 zone 文件。
//!
//! 覆盖设计 §6.1 七个用例：通配符首次签发/审计/热替换、短有效期续期、present 失败保留旧证书并
//! cleanup 已 present 挑战、present 超时、TXT 不匹配、传播等待、JWS 验签失败可读错误。

#[path = "support/mod.rs"]
mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use instant_acme::{Account, AccountBuilder};
use intrax_control::acme::{
  AcmeChallengeStore, AcmeObservability, AcmeStatus, OutboundAcmeHttpClient,
  ensure_startup_certificate_with_factory, issue_certificate_with_factory,
  spawn_renewal_task_with_factory,
};
use intrax_control::alerts::AlertDispatcher;
use intrax_control::audit::AuditLog;
use intrax_control::server::ReloadableTerminator;
use intrax_core::config::{AcmeChallengeType, AcmeConfig, AlertsConfig, DnsProviderKind};
use support::mock_acme::MockAcme;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

static SEQ: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(tag: &str) -> PathBuf {
  let seq = SEQ.fetch_add(1, Ordering::Relaxed);
  let dir = std::env::temp_dir().join(format!(
    "intrax-v012-acme-{tag}-{}-{seq}",
    std::process::id()
  ));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  dir
}

#[derive(Clone, Copy)]
enum HookBehavior {
  Normal,
  WrongTxt,
  FailOn(&'static str),
  SlowPresent,
}

/// 生成 hook 脚本；返回 (hook 路径, 调用日志路径, zone 文件路径)。
fn write_hook(dir: &Path, behavior: HookBehavior) -> (PathBuf, PathBuf, PathBuf) {
  use std::os::unix::fs::PermissionsExt;
  let zone = dir.join("zone.txt");
  let calls = dir.join("hook-calls.log");
  let hook = dir.join("hook.sh");
  std::fs::write(&zone, "").unwrap();
  std::fs::write(&calls, "").unwrap();
  let fail_cond = match behavior {
    HookBehavior::FailOn(name) => {
      format!("if [ \"$1\" = present ] && [ \"$2\" = \"{name}\" ]; then exit 17; fi\n")
    }
    _ => String::new(),
  };
  let present_body = match behavior {
    HookBehavior::WrongTxt => format!(
      "printf '%s %s\\n' \"$2\" \"wrong-$3\" >> '{zone}'\n",
      zone = zone.display()
    ),
    HookBehavior::SlowPresent => "sleep 10\n".to_string(),
    _ => format!(
      "printf '%s %s\\n' \"$2\" \"$3\" >> '{zone}'\n",
      zone = zone.display()
    ),
  };
  let script = format!(
    "#!/bin/sh\n\
     printf '%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" >> '{calls}'\n\
     {fail_cond}\
     if [ \"$1\" = present ]; then\n\
     {present_body}\
     else\n\
       if [ -f '{zone}' ]; then\n\
         grep -v -F \"$2 $3\" '{zone}' > '{zone}.tmp' || true\n\
         mv '{zone}.tmp' '{zone}'\n\
       fi\n\
     fi\n\
     exit 0\n",
    calls = calls.display(),
    zone = zone.display()
  );
  std::fs::write(&hook, script).unwrap();
  std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
  (hook, calls, zone)
}

fn acme_cfg(dir: &Path, directory_url: &str, hook: &Path) -> AcmeConfig {
  AcmeConfig {
    enabled: true,
    domains: vec!["example.com".into()],
    email: Some("ops@example.com".into()),
    directory_url: directory_url.into(),
    storage_dir: dir.join("acme").to_string_lossy().into_owned(),
    renew_before_days: 30,
    check_interval_secs: 3600,
    timeout_secs: 20,
    challenge: AcmeChallengeType::Dns01,
    dns_hook: Some(hook.to_string_lossy().into_owned()),
    dns_provider: DnsProviderKind::Hook,
    dns_propagation_secs: 0,
    dns_hook_timeout_secs: 5,
    ..AcmeConfig::default()
  }
}

fn mock_client() -> OutboundAcmeHttpClient {
  OutboundAcmeHttpClient {
    timeout: Duration::from_secs(10),
  }
}

fn factory_for(client: OutboundAcmeHttpClient) -> impl FnMut() -> Result<AccountBuilder, String> {
  move || Ok::<_, String>(Account::builder_with_http(Box::new(client.clone())))
}

fn pem_first_der(pem: &str) -> Vec<u8> {
  let start_marker = "-----BEGIN CERTIFICATE-----";
  let end_marker = "-----END CERTIFICATE-----";
  let start = pem.find(start_marker).unwrap() + start_marker.len();
  let end = pem[start..].find(end_marker).unwrap() + start;
  let body: String = pem[start..end]
    .chars()
    .filter(|c| !c.is_whitespace())
    .collect();
  base64::engine::general_purpose::STANDARD
    .decode(body)
    .unwrap()
}

fn acceptor_from_files(cert: &Path, key: &Path) -> tokio_rustls::TlsAcceptor {
  let cfg = intrax_io::cert::server_tls_config_visitor_from_pem_with_h2(cert, key, true).unwrap();
  tokio_rustls::TlsAcceptor::from(cfg)
}

/// 以信任 mock CA 的 TLS 客户端访问 `terminator` 当前服务的终止证书，返回叶子 DER。
async fn tls_peer_leaf(
  terminator: &ReloadableTerminator,
  ca_pem: &str,
  host: &str,
) -> Result<Vec<u8>, String> {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let term = terminator.clone();
  let server = tokio::spawn(async move {
    let Ok((tcp, _)) = listener.accept().await else {
      return;
    };
    let acceptor = term.snapshot();
    if let Ok(mut tls) = acceptor.accept(tcp).await {
      let mut buf = [0u8; 16];
      let _ = tls.read(&mut buf).await;
    }
  });
  let mut roots = rustls::RootCertStore::empty();
  roots
    .add(rustls::pki_types::CertificateDer::from(pem_first_der(
      ca_pem,
    )))
    .map_err(|e| e.to_string())?;
  let cfg = rustls::ClientConfig::builder_with_provider(intrax_io::cert::crypto_provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
  let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
  let tcp = tokio::net::TcpStream::connect(addr)
    .await
    .map_err(|e| e.to_string())?;
  let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
  let tls = connector
    .connect(name, tcp)
    .await
    .map_err(|e| format!("tls handshake failed: {e}"))?;
  let leaf = tls
    .get_ref()
    .1
    .peer_certificates()
    .and_then(|certs| certs.first())
    .map(|cert| cert.as_ref().to_vec())
    .ok_or_else(|| "no peer certificate".to_string())?;
  drop(tls);
  let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
  Ok(leaf)
}

async fn start_webhook() -> (String, Arc<Mutex<Vec<String>>>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let captured = Arc::new(Mutex::new(Vec::new()));
  let cap = captured.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = listener.accept().await else {
        break;
      };
      let cap = cap.clone();
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
          match tokio::time::timeout(Duration::from_millis(500), s.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
              buf.extend_from_slice(&tmp[..n]);
              if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                let cl = head
                  .lines()
                  .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                      .then(|| v.trim().parse::<usize>().ok())
                      .flatten()
                  })
                  .unwrap_or(0);
                if buf.len() >= pos + 4 + cl {
                  cap
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[pos + 4..pos + 4 + cl]).into_owned());
                  let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                  break;
                }
              }
            }
            Ok(Err(_)) => break,
          }
        }
      });
    }
  });
  (format!("http://127.0.0.1:{port}/hook"), captured)
}

async fn wait_until<F: FnMut() -> bool>(mut cond: F, timeout_ms: u64) -> bool {
  let deadline = Instant::now() + Duration::from_millis(timeout_ms);
  loop {
    if cond() {
      return true;
    }
    if Instant::now() >= deadline {
      return false;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
  }
}

#[tokio::test]
async fn dns01_wildcard_initial_issuance_audit_and_hot_swap() {
  let dir = temp_dir("wildcard");
  let (hook, calls, zone) = write_hook(&dir, HookBehavior::Normal);
  let mock = MockAcme::start(zone.clone()).await;
  let mut cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  cfg.domains = vec!["example.com".into(), "*.example.com".into()];
  let store = AcmeChallengeStore::new();
  let status = AcmeStatus::new(&cfg);
  let audit = AuditLog::open(dir.join("audit.jsonl"), None).unwrap();
  let obs = AcmeObservability {
    audit: Some(audit.clone()),
    alerts: None,
    telemetry: None,
  };
  let client = mock_client();
  ensure_startup_certificate_with_factory(
    &cfg,
    "127.0.0.1",
    0,
    &store,
    &status,
    &obs,
    factory_for(client),
  )
  .await
  .unwrap();

  assert!(cfg.certificate_path().exists());
  assert!(cfg.key_path().exists());
  assert!(cfg.account_path().exists());
  let cert = intrax_io::cert::inspect_certificate("acme", &cfg.certificate_path());
  assert!(cert.error.is_none() && !cert.expired && cert.not_after.is_some());
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    for p in [cfg.account_path(), cfg.certificate_path(), cfg.key_path()] {
      let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
      assert_eq!(mode, 0o600, "{p:?}");
    }
  }
  let snap = status.snapshot();
  assert!(snap.enabled);
  assert_eq!(snap.challenge, "dns-01");
  assert_eq!(snap.dns_provider, "hook");
  assert_eq!(snap.renewals_success_total, 1);
  let prom = status.render_prometheus();
  assert!(
    prom.contains("intrax_acme_dns_operations_total{provider=\"hook\",result=\"ok\"} 4"),
    "{prom}"
  );
  let issued = audit.query(Some("acme.issued"), None, 10);
  assert_eq!(issued.len(), 1);
  assert_eq!(issued[0].outcome, "ok");
  // 通配符与根域都 present/cleanup 成功
  assert_eq!(audit.query(Some("acme.dns_present"), None, 10).len(), 2);
  assert_eq!(audit.query(Some("acme.dns_cleanup"), None, 10).len(), 2);
  let call_log = std::fs::read_to_string(&calls).unwrap();
  assert_eq!(
    call_log
      .lines()
      .filter(|l| l.starts_with("present|_acme-challenge.example.com|"))
      .count(),
    2,
    "{call_log}"
  );
  assert_eq!(
    call_log
      .lines()
      .filter(|l| l.starts_with("cleanup|_acme-challenge.example.com|"))
      .count(),
    2,
    "{call_log}"
  );
  assert!(mock.zone_path().exists());
  // 证书 SAN 已由 mock CA 在 finalize 核对 CSR；此处确认签发链路交互
  assert_eq!(mock.issued_count(), 1);
  assert_eq!(mock.last_order_status(), "valid");

  // HTTPS terminator 热替换：先放旧自签证书 acceptor，replace 为 ACME 签发证书；
  // 客户端只信任 mock CA 根，因此握手成功且叶子为 cert.pem 即证明 served 新证书。
  let old_dir = dir.join("old-certs");
  intrax_io::cert::gencert_files(&old_dir).unwrap();
  let term = ReloadableTerminator::new(acceptor_from_files(
    &old_dir.join("server.crt"),
    &old_dir.join("server.key"),
  ));
  term.replace(acceptor_from_files(
    &cfg.certificate_path(),
    &cfg.key_path(),
  ));
  let leaf = tls_peer_leaf(&term, mock.ca_cert_pem(), "example.com")
    .await
    .unwrap();
  let installed = std::fs::read_to_string(cfg.certificate_path()).unwrap();
  assert_eq!(leaf, pem_first_der(&installed));
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dns01_short_lived_certificate_is_renewed_and_hot_swapped() {
  let dir = temp_dir("renew");
  let (hook, _calls, zone) = write_hook(&dir, HookBehavior::Normal);
  let mock = MockAcme::start(zone.clone()).await;
  let mut cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  cfg.domains = vec!["example.com".into()];
  cfg.renew_before_days = 1;
  cfg.check_interval_secs = 60;
  let store = AcmeChallengeStore::new();
  let status = Arc::new(AcmeStatus::new(&cfg));
  let audit = AuditLog::open(dir.join("audit.jsonl"), None).unwrap();
  let obs = AcmeObservability {
    audit: Some(audit.clone()),
    alerts: None,
    telemetry: None,
  };

  // 首次签发短有效期证书（1h < renew_before_days=1 天），使续期条件立即满足
  mock.set_leaf_validity_secs(3600);
  let client = mock_client();
  ensure_startup_certificate_with_factory(
    &cfg,
    "127.0.0.1",
    0,
    &store,
    status.as_ref(),
    &obs,
    factory_for(client),
  )
  .await
  .unwrap();
  let first_pem = std::fs::read_to_string(cfg.certificate_path()).unwrap();
  assert_eq!(mock.issued_count(), 1);
  let info = intrax_io::cert::inspect_certificate("acme", &cfg.certificate_path());
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_secs() as i64;
  assert!(intrax_control::acme::cert_needs_renewal(
    &info,
    now,
    cfg.renew_before_days
  ));

  // 续期后的新证书恢复长有效期，避免续期任务持续触发
  mock.set_leaf_validity_secs(90 * 24 * 3600);
  let term = ReloadableTerminator::new(acceptor_from_files(
    &cfg.certificate_path(),
    &cfg.key_path(),
  ));
  let initial_leaf = tls_peer_leaf(&term, mock.ca_cert_pem(), "example.com")
    .await
    .unwrap();
  assert_eq!(initial_leaf, pem_first_der(&first_pem));

  let reloads = Arc::new(AtomicUsize::new(0));
  let reloads_cb = reloads.clone();
  let term_cb = term.clone();
  let cert_path = cfg.certificate_path();
  let key_path = cfg.key_path();
  let on_renewed: Arc<dyn Fn() -> Result<(), String> + Send + Sync> = Arc::new(move || {
    reloads_cb.fetch_add(1, Ordering::SeqCst);
    term_cb.replace(acceptor_from_files(&cert_path, &key_path));
    Ok(())
  });
  let (shutdown_tx, shutdown_rx) = watch::channel(false);
  let client2 = mock_client();
  let factory = move || Ok::<_, String>(Account::builder_with_http(Box::new(client2.clone())));
  let task = spawn_renewal_task_with_factory(
    cfg.clone(),
    store.clone(),
    status.clone(),
    obs.clone(),
    on_renewed,
    shutdown_rx,
    factory,
  );

  let renewed = wait_until(
    || mock.issued_count() == 2 && reloads.load(Ordering::SeqCst) == 1,
    10_000,
  )
  .await;
  assert!(
    renewed,
    "renewal did not complete: issued={} reloads={}",
    mock.issued_count(),
    reloads.load(Ordering::SeqCst)
  );
  let second_pem = std::fs::read_to_string(cfg.certificate_path()).unwrap();
  assert_ne!(first_pem, second_pem);
  let renewed_leaf = tls_peer_leaf(&term, mock.ca_cert_pem(), "example.com")
    .await
    .unwrap();
  assert_ne!(initial_leaf, renewed_leaf);
  assert_eq!(renewed_leaf, pem_first_der(&second_pem));
  assert_eq!(status.snapshot().renewals_success_total, 2);
  assert_eq!(audit.query(Some("acme.issued"), None, 10).len(), 1);
  assert_eq!(audit.query(Some("acme.renewed"), None, 10).len(), 1);
  // 新证书有效期 90 天，不再满足 renew_before_days=1，不会继续签发
  tokio::time::sleep(Duration::from_millis(300)).await;
  assert_eq!(mock.issued_count(), 2);
  let _ = shutdown_tx.send(true);
  let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dns01_present_failure_keeps_old_cert_cleans_first_and_alerts() {
  let dir = temp_dir("present-fail");
  let (hook, calls, zone) = write_hook(&dir, HookBehavior::FailOn("_acme-challenge.b.example.com"));
  let mock = MockAcme::start(zone.clone()).await;
  let mut cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  cfg.domains = vec!["a.example.com".into(), "b.example.com".into()];
  let store = AcmeChallengeStore::new();
  let status = Arc::new(AcmeStatus::new(&cfg));

  // 预置旧证书（有效）；续期失败后必须原样保留
  let old_dir = dir.join("old-certs");
  intrax_io::cert::gencert_files(&old_dir).unwrap();
  let storage = Path::new(&cfg.storage_dir);
  std::fs::create_dir_all(storage).unwrap();
  let old_cert = std::fs::read(old_dir.join("server.crt")).unwrap();
  let old_key = std::fs::read(old_dir.join("server.key")).unwrap();
  std::fs::write(cfg.certificate_path(), &old_cert).unwrap();
  std::fs::write(cfg.key_path(), &old_key).unwrap();

  let audit = AuditLog::open(dir.join("audit.jsonl"), None).unwrap();
  let (webhook_url, captured) = start_webhook().await;
  let dispatcher = AlertDispatcher::new(AlertsConfig {
    enabled: true,
    webhook_url: Some(webhook_url),
    ..AlertsConfig::default()
  });
  let obs = AcmeObservability {
    audit: Some(audit.clone()),
    alerts: Some(dispatcher),
    telemetry: None,
  };
  let (shutdown_tx, shutdown_rx) = watch::channel(false);
  let client = mock_client();
  let factory = move || Ok::<_, String>(Account::builder_with_http(Box::new(client.clone())));
  let task = spawn_renewal_task_with_factory(
    cfg.clone(),
    store.clone(),
    status.clone(),
    obs.clone(),
    Arc::new(|| Ok(())),
    shutdown_rx,
    factory,
  );
  status.request_renewal();

  let failed = wait_until(
    || {
      !audit.query(Some("acme.failed"), None, 10).is_empty()
        && captured
          .lock()
          .unwrap()
          .iter()
          .any(|body| body.contains("acme.failed"))
    },
    10_000,
  )
  .await;
  assert!(
    failed,
    "renewal failure not observed: audit={:?} webhook={:?}",
    audit.query(Some("acme.failed"), None, 10),
    captured.lock().unwrap()
  );
  assert_eq!(std::fs::read(cfg.certificate_path()).unwrap(), old_cert);
  assert_eq!(std::fs::read(cfg.key_path()).unwrap(), old_key);
  let snap = status.snapshot();
  assert_eq!(snap.renewals_failure_total, 1);
  assert!(
    snap
      .last_error
      .as_deref()
      .is_some_and(|e| e.contains("dns hook present exited with 17")),
    "{:?}",
    snap.last_error
  );
  let audit_text = format!("{:?}", audit.query(Some("acme.failed"), None, 10));
  assert!(audit_text.contains("b.example.com"), "{audit_text}");
  assert!(audit_text.contains("exited with 17"), "{audit_text}");
  let call_log = std::fs::read_to_string(&calls).unwrap();
  assert!(
    call_log.contains("present|_acme-challenge.a.example.com|"),
    "{call_log}"
  );
  assert!(
    call_log.contains("present|_acme-challenge.b.example.com|"),
    "{call_log}"
  );
  // 仅已成功 present 的 a 被 cleanup，失败的 b 不进入 cleanup 列表
  let cleanups: Vec<&str> = call_log
    .lines()
    .filter(|l| l.starts_with("cleanup|"))
    .collect();
  assert_eq!(cleanups.len(), 1, "{call_log}");
  assert!(
    cleanups[0].starts_with("cleanup|_acme-challenge.a.example.com|"),
    "{call_log}"
  );
  // 失败的 present 未把 TXT 写入或残留在 zone（b 未写入，a 已清理）
  let zone_text = std::fs::read_to_string(&zone).unwrap();
  assert!(
    !zone_text.contains("_acme-challenge.a.example.com"),
    "{zone_text}"
  );
  assert!(
    !zone_text.contains("_acme-challenge.b.example.com"),
    "{zone_text}"
  );
  let _ = shutdown_tx.send(true);
  let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dns01_present_timeout_kills_hook_and_reports_clear_error() {
  let dir = temp_dir("present-timeout");
  let (hook, calls, zone) = write_hook(&dir, HookBehavior::SlowPresent);
  let mock = MockAcme::start(zone.clone()).await;
  let mut cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  cfg.dns_hook_timeout_secs = 1;
  let store = AcmeChallengeStore::new();
  let started = Instant::now();
  let err = issue_certificate_with_factory(&cfg, &store, factory_for(mock_client()))
    .await
    .unwrap_err();
  let elapsed = started.elapsed();
  assert!(
    err.contains("dns hook present timed out after 1s"),
    "unexpected error: {err}"
  );
  assert!(
    elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(5),
    "hook timeout did not kill promptly: {elapsed:?}"
  );
  assert!(!cfg.certificate_path().exists());
  assert!(!cfg.key_path().exists());
  let call_log = std::fs::read_to_string(&calls).unwrap();
  assert!(
    call_log.contains("present|_acme-challenge.example.com|"),
    "{call_log}"
  );
  assert!(!call_log.contains("cleanup|"), "{call_log}");
  assert_eq!(mock.issued_count(), 0);
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dns01_txt_mismatch_marks_order_invalid_with_problem_type() {
  let dir = temp_dir("txt-mismatch");
  let (hook, calls, zone) = write_hook(&dir, HookBehavior::WrongTxt);
  let mock = MockAcme::start(zone.clone()).await;
  let cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  let store = AcmeChallengeStore::new();
  let err = issue_certificate_with_factory(&cfg, &store, factory_for(mock_client()))
    .await
    .unwrap_err();
  assert!(
    err.contains("urn:ietf:params:acme:error:unauthorized"),
    "problem type missing: {err}"
  );
  assert!(
    err.contains("DNS-01 TXT record mismatch for _acme-challenge.example.com"),
    "detail missing: {err}"
  );
  assert_eq!(mock.last_order_status(), "invalid");
  assert_eq!(mock.issued_count(), 0);
  assert!(!cfg.certificate_path().exists());
  assert!(!cfg.key_path().exists());
  let call_log = std::fs::read_to_string(&calls).unwrap();
  assert!(
    call_log.contains("present|_acme-challenge.example.com|"),
    "{call_log}"
  );
  assert!(
    call_log.contains("cleanup|_acme-challenge.example.com|"),
    "{call_log}"
  );
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dns01_waits_propagation_before_set_ready() {
  let dir = temp_dir("propagation");
  let (hook, _calls, zone) = write_hook(&dir, HookBehavior::Normal);
  let mock = MockAcme::start(zone.clone()).await;
  let mut cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  cfg.dns_propagation_secs = 1;
  let store = AcmeChallengeStore::new();
  let started = Instant::now();
  issue_certificate_with_factory(&cfg, &store, factory_for(mock_client()))
    .await
    .unwrap();
  let delays = mock.ready_delays_ms();
  assert_eq!(delays.len(), 1, "{delays:?}");
  assert!(
    delays[0] >= 1000,
    "set_ready arrived {}ms after order creation (<1000ms)",
    delays[0]
  );
  assert!(started.elapsed() >= Duration::from_secs(1));
  assert!(cfg.certificate_path().exists());
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dns01_bad_jws_signature_rejected_with_readable_client_error() {
  let dir = temp_dir("bad-jws");
  let (hook, calls, zone) = write_hook(&dir, HookBehavior::Normal);
  let mock = MockAcme::start(zone.clone()).await;
  let cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  let store = AcmeChallengeStore::new();
  // mock CA 对签名做真实 ES256 验签；篡改签名后必须拒绝
  mock.set_corrupt_signature(true);
  let err = issue_certificate_with_factory(&cfg, &store, factory_for(mock_client()))
    .await
    .unwrap_err();
  assert!(err.contains("ACME account create"), "{err}");
  assert!(
    err.contains("JWS signature verification failed"),
    "readable CA problem missing: {err}"
  );
  assert!(
    err.contains("urn:ietf:params:acme:error:unauthorized"),
    "problem type missing: {err}"
  );
  assert!(!cfg.account_path().exists());
  assert!(!cfg.certificate_path().exists());
  assert_eq!(std::fs::read_to_string(&calls).unwrap(), "");
  assert_eq!(mock.issued_count(), 0);
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn managed_san_expands_once_and_retries_only_reload() {
  use intrax_control::services::ServiceCatalog;
  use intrax_core::publication::ServicePublicationConfig;
  use serde_json::json;
  let dir = temp_dir("managed");
  let (hook, _, zone) = write_hook(&dir, HookBehavior::Normal);
  let mock = MockAcme::start(zone).await;
  let mut cfg = acme_cfg(&dir, &mock.directory_url(), &hook);
  cfg.check_interval_secs = 1;
  let catalog = Arc::new(ServiceCatalog::open(dir.join("services.json"), dir.clone()).unwrap());
  let policy: ServicePublicationConfig = serde_json::from_value(json!({
    "enabled":true, "external_zones":[{"domain":"example.com","addresses":["192.0.2.1"]}],
    "managed_records":[{"service_id":"web","client_id":"connector","host":"web.example.com",
      "ingress_zone":"example.com","apply":true,"certificate":"acme",
      "policy":{"provider":"alidns","zone":"example.com","ttl":600,"target":{"type":"A","value":"192.0.2.1"}}},
      {"service_id":"web","client_id":"connector","host":"new.example.com",
      "ingress_zone":"example.com","apply":true,"certificate":"acme","preprovision":true,
      "policy":{"provider":"alidns","zone":"example.com","ttl":600,"target":{"type":"A","value":"192.0.2.1"}}},
      {"service_id":"web","client_id":"connector","host":"unused.example.com",
      "ingress_zone":"example.com","apply":true,"certificate":"acme",
      "policy":{"provider":"alidns","zone":"example.com","ttl":600,"target":{"type":"A","value":"192.0.2.1"}}}]
  })).unwrap();
  catalog.publication.configure(policy.clone()).unwrap();
  let status = Arc::new(AcmeStatus::new(&cfg).with_services(catalog.clone(), &policy));
  let store = AcmeChallengeStore::new();
  let obs = AcmeObservability {
    audit: None,
    alerts: None,
    telemetry: None,
  };
  ensure_startup_certificate_with_factory(
    &cfg,
    "127.0.0.1",
    0,
    &store,
    &status,
    &obs,
    factory_for(mock_client()),
  )
  .await
  .unwrap();
  assert_eq!(status.snapshot().domains, cfg.domains);
  let service = serde_json::from_value(json!({"id":"web","name":"web","client_id":"connector","tunnel_type":"https","tls_terminate":true,
    "domain":"web.example.com","local_host":"127.0.0.1","local_port":8080,"publication":{"mode":"managed","zone":"example.com"}})).unwrap();
  catalog.create(service, &Default::default()).unwrap();
  assert_eq!(
    status.snapshot().domains,
    ["example.com", "web.example.com", "new.example.com"]
  );
  let mut moved = catalog.get("web").unwrap();
  moved.domain = Some("new.example.com".into());
  catalog.update("web", moved, &Default::default()).unwrap();
  assert_eq!(
    status.snapshot().domains,
    ["example.com", "new.example.com"]
  );
  let mut wildcard = cfg.clone();
  wildcard.domains.push("*.example.com".into());
  assert_eq!(
    AcmeStatus::new(&wildcard)
      .with_services(catalog.clone(), &policy)
      .snapshot()
      .domains,
    wildcard.domains
  );
  let reloads = Arc::new(AtomicUsize::new(0));
  let attempts = reloads.clone();
  let (tx, rx) = watch::channel(false);
  let task = spawn_renewal_task_with_factory(
    cfg.clone(),
    store,
    status.clone(),
    obs,
    Arc::new(move || {
      if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
        return Err("transient reload failure".into());
      }
      Ok(())
    }),
    rx,
    factory_for(mock_client()),
  );
  assert!(wait_until(|| reloads.load(Ordering::SeqCst) == 2, 10000).await);
  assert!(intrax_io::cert::certificate_has_dns_names(
    &cfg.certificate_path(),
    &status.snapshot().domains
  ));
  catalog.delete("web").unwrap();
  assert_eq!(status.snapshot().domains, cfg.domains);
  tokio::time::sleep(Duration::from_millis(1200)).await;
  assert_eq!(mock.issued_count(), 2);
  tx.send(true).unwrap();
  task.await.unwrap();
}
