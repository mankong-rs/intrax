//! v0.13.1：ACME DNS-01 `rfc2136` provider 与进程内 mock ACME CA 全流程端到端。
//!
//! - mock ACME CA（RFC 8555 + ES256 JWS 验签 + CSR SAN）与独立 mock UDP RFC2136/TSIG 服务器；
//! - mock RFC2136 更新共享 zone 文件，mock ACME 的 DNS TXT 查询读取同一文件完成验证；
//! - 覆盖通配符+根域首次签发、审计/指标、present 增删语义、cleanup、REFUSED 失败映射。

#[path = "support/mod.rs"]
mod support;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use instant_acme::{Account, AccountBuilder};
use intrax_control::acme::{
  AcmeChallengeStore, AcmeObservability, AcmeStatus, OutboundAcmeHttpClient,
  ensure_startup_certificate_with_factory,
};
use intrax_control::audit::AuditLog;
use intrax_core::config::{
  AcmeChallengeType, AcmeConfig, DnsProviderKind, Rfc2136Config, Rfc2136TsigAlgorithm,
};
use support::mock_acme::MockAcme;
use support::mock_rfc2136::MockRfc2136;

static SEQ: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(tag: &str) -> PathBuf {
  let seq = SEQ.fetch_add(1, Ordering::Relaxed);
  let dir = std::env::temp_dir().join(format!(
    "intrax-v0131-acme-rfc2136-{tag}-{}-{seq}",
    std::process::id()
  ));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  dir
}

fn mock_client() -> OutboundAcmeHttpClient {
  OutboundAcmeHttpClient {
    timeout: Duration::from_secs(10),
  }
}

fn factory_for(client: OutboundAcmeHttpClient) -> impl FnMut() -> Result<AccountBuilder, String> {
  move || Ok::<_, String>(Account::builder_with_http(Box::new(client.clone())))
}

fn acme_cfg(
  dir: &std::path::Path,
  directory_url: &str,
  zone: &str,
  mock_server: &str,
  secret_env: &str,
) -> AcmeConfig {
  AcmeConfig {
    enabled: true,
    domains: vec!["example.com".into(), "*.example.com".into()],
    email: Some("ops@example.com".into()),
    directory_url: directory_url.into(),
    storage_dir: dir.join("acme").to_string_lossy().into_owned(),
    renew_before_days: 30,
    check_interval_secs: 3600,
    timeout_secs: 20,
    challenge: AcmeChallengeType::Dns01,
    dns_hook: None,
    dns_provider: DnsProviderKind::Rfc2136,
    dns_timeout_secs: 5,
    dns_zone: Some(zone.into()),
    rfc2136: Some(Rfc2136Config {
      server: mock_server.into(),
      tsig_key_name: "acme-key".into(),
      tsig_algorithm: Rfc2136TsigAlgorithm::HmacSha256,
      tsig_secret_env: secret_env.into(),
      ttl: 60,
    }),
    dns_propagation_secs: 0,
    ..AcmeConfig::default()
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc2136_provider_full_issuance_and_refused_mapping() {
  let dir = temp_dir("issue");
  let zone_file = dir.join("zone.txt");
  let mock_acme = MockAcme::start(zone_file.clone()).await;
  let secret_bytes = b"intrax-rfc2136-e2e-secret-0123456789";
  let secret_b64 = base64::engine::general_purpose::STANDARD.encode(secret_bytes);
  let secret_env = format!(
    "INTRAX_TEST_RFC2136_SECRET_{}_{}",
    std::process::id(),
    SEQ.fetch_add(1, Ordering::Relaxed)
  );
  unsafe {
    std::env::set_var(&secret_env, &secret_b64);
  }
  let mock_dns = MockRfc2136::start(
    zone_file.clone(),
    "example.com",
    "acme-key",
    "hmac-sha256",
    &secret_b64,
  )
  .await;
  let cfg = acme_cfg(
    &dir,
    &mock_acme.directory_url(),
    "example.com",
    &mock_dns.addr.to_string(),
    &secret_env,
  );
  // 配置应通过校验（含 rfc2136 子表）
  assert!(cfg.validate().is_ok(), "{:?}", cfg.validate());
  let store = AcmeChallengeStore::new();
  let status = AcmeStatus::new(&cfg);
  let audit = AuditLog::open(dir.join("audit.jsonl"), None).unwrap();
  let obs = AcmeObservability {
    audit: Some(audit.clone()),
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

  assert!(cfg.certificate_path().exists());
  assert!(cfg.key_path().exists());
  assert!(cfg.account_path().exists());
  let cert = intrax_io::cert::inspect_certificate("acme", &cfg.certificate_path());
  assert!(cert.error.is_none() && !cert.expired && cert.not_after.is_some());
  assert_eq!(mock_acme.issued_count(), 1);
  assert_eq!(mock_acme.last_order_status(), "valid");
  let snap = status.snapshot();
  assert_eq!(snap.challenge, "dns-01");
  assert_eq!(snap.dns_provider, "rfc2136");
  assert_eq!(snap.renewals_success_total, 1);
  let prom = status.render_prometheus();
  assert!(
    prom.contains("intrax_acme_dns_operations_total{provider=\"rfc2136\",result=\"ok\"} 4"),
    "{prom}"
  );
  assert_eq!(audit.query(Some("acme.dns_present"), None, 10).len(), 2);
  assert_eq!(audit.query(Some("acme.dns_cleanup"), None, 10).len(), 2);
  assert_eq!(audit.query(Some("acme.issued"), None, 10).len(), 1);

  // 通配符与根域各一次 present（Delete 精确值 + Add）+ cleanup（Delete 精确值）。
  let events = mock_dns.update_events();
  assert_eq!(events.len(), 6, "{events:?}");
  assert!(
    events
      .iter()
      .all(|e| e.tsig_ok && e.name == "_acme-challenge.example.com")
  );
  assert_eq!(events.iter().filter(|e| e.action == "add").count(), 2);
  assert_eq!(
    events
      .iter()
      .filter(|e| e.action == "add" && e.ttl == 60)
      .count(),
    2
  );
  assert_eq!(events.iter().filter(|e| e.action == "delete").count(), 4);
  // cleanup 后共享 zone 文件为空（mock ACME 查询应答也已验证成功）
  assert_eq!(std::fs::read_to_string(&zone_file).unwrap_or_default(), "");

  // 注入 REFUSED：present 直接失败，不生成证书，错误包含 DNS RCODE。
  mock_dns.set_rcode(5);
  let fail_dir = temp_dir("refused");
  let fail_cfg = acme_cfg(
    &fail_dir,
    &mock_acme.directory_url(),
    "example.com",
    &mock_dns.addr.to_string(),
    &secret_env,
  );
  let fail_store = AcmeChallengeStore::new();
  let fail_status = AcmeStatus::new(&fail_cfg);
  let fail_audit = AuditLog::open(fail_dir.join("audit.jsonl"), None).unwrap();
  let fail_obs = AcmeObservability {
    audit: Some(fail_audit),
    alerts: None,
    telemetry: None,
  };
  let err = ensure_startup_certificate_with_factory(
    &fail_cfg,
    "127.0.0.1",
    0,
    &fail_store,
    &fail_status,
    &fail_obs,
    factory_for(mock_client()),
  )
  .await
  .unwrap_err();
  let msg = err.to_string();
  assert!(msg.contains("REFUSED"), "err={msg}");
  assert!(!fail_cfg.certificate_path().exists());
  assert!(
    std::fs::read_to_string(&zone_file)
      .unwrap_or_default()
      .is_empty()
  );
  unsafe {
    std::env::remove_var(&secret_env);
  }
  let _ = std::fs::remove_dir_all(&dir);
  let _ = std::fs::remove_dir_all(&fail_dir);
}
