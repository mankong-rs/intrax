//! ACME HTTP-01 自动证书：账号/证书持久化、HTTP-01 挑战响应、签发与续期调度、状态指标。

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use instant_acme::{
  Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType,
  ExternalAccountKey, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use intrax_core::config::{AcmeChallengeType, AcmeConfig};
use intrax_io::cert::{CertificateInfo, inspect_certificate, load_private_key};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::alerts::{Alert, AlertDispatcher};
use crate::audit::{AuditEvent, AuditLog};
use crate::telemetry::TelemetryHandle;

const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_CHALLENGE_TOKEN_LEN: usize = 256;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// v0.12：`instant_acme::HttpClient` 适配器（经统一 `outbound_http`，支持明文 HTTP mock CA 注入）。
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct OutboundAcmeHttpClient {
  pub timeout: Duration,
}

impl instant_acme::HttpClient for OutboundAcmeHttpClient {
  fn request(
    &self,
    req: http::Request<instant_acme::BodyWrapper<bytes::Bytes>>,
  ) -> std::pin::Pin<
    Box<
      dyn std::future::Future<Output = Result<instant_acme::BytesResponse, instant_acme::Error>>
        + Send,
    >,
  > {
    let timeout = self.timeout;
    Box::pin(async move {
      use http_body_util::BodyExt as _;
      let (parts, body) = req.into_parts();
      let collected = match body.collect().await {
        Ok(collected) => collected,
        Err(e) => match e {},
      };
      let body_bytes = collected.to_bytes();
      let method = parts.method.as_str();
      let url = parts.uri.to_string();
      let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
          v.to_str()
            .ok()
            .map(|v| (k.as_str().to_string(), v.to_string()))
        })
        .collect();
      let send_body: Option<&[u8]> = if method == "GET" || method == "HEAD" {
        None
      } else {
        Some(body_bytes.as_ref())
      };
      let resp =
        crate::outbound_http::request(method, &url, &headers, send_body, timeout, 1024 * 1024)
          .await
          .map_err(|e| instant_acme::Error::Other(Box::new(std::io::Error::other(e))))?;
      let mut builder = http::Response::builder().status(resp.status);
      for (k, v) in &resp.headers {
        builder = builder.header(k.as_str(), v.as_str());
      }
      let (resp_parts, _) = builder
        .body(())
        .map_err(instant_acme::Error::Http)?
        .into_parts();
      Ok(instant_acme::BytesResponse {
        parts: resp_parts,
        body: Box::new(bytes::Bytes::from(resp.body)),
      })
    })
  }
}

fn now_unix() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// HTTP-01 临时挑战表：仅在签发窗口内保存 `token -> key authorization`。
#[derive(Clone, Default)]
pub struct AcmeChallengeStore {
  tokens: Arc<RwLock<std::collections::HashMap<String, String>>>,
}

impl AcmeChallengeStore {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn insert(&self, token: impl Into<String>, key_authorization: impl Into<String>) {
    self
      .tokens
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .insert(token.into(), key_authorization.into());
  }

  pub fn remove(&self, token: &str) {
    self
      .tokens
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .remove(token);
  }

  pub fn clear(&self) {
    self
      .tokens
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .clear();
  }

  pub fn len(&self) -> usize {
    self.tokens.read().unwrap_or_else(|e| e.into_inner()).len()
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  fn lookup(&self, token: &str) -> Option<String> {
    self
      .tokens
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .get(token)
      .cloned()
  }

  /// 若请求头是 ACME HTTP-01 challenge 路径，返回完整 HTTP 响应（200/404/405）；
  /// 非 challenge 路径返回 `None`，由正常隧道 HTTP 路由继续处理。
  pub fn response_for_head(&self, head: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.split("\r\n").next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let rest = path.strip_prefix(ACME_CHALLENGE_PREFIX)?;
    if method != "GET" && method != "HEAD" {
      return Some(http_response(
        "405 Method Not Allowed",
        None,
        "",
        method == "HEAD",
      ));
    }
    let token = rest.split('?').next().unwrap_or(rest);
    let valid_token = !token.is_empty()
      && token.len() <= MAX_CHALLENGE_TOKEN_LEN
      && token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let key_auth = if valid_token {
      self.lookup(token)
    } else {
      None
    };
    Some(match key_auth {
      Some(body) => http_response("200 OK", Some("text/plain"), &body, method == "HEAD"),
      None => http_response("404 Not Found", None, "", method == "HEAD"),
    })
  }
}

fn http_response(status: &str, content_type: Option<&str>, body: &str, head_only: bool) -> Vec<u8> {
  let mut out = format!("HTTP/1.1 {status}\r\n");
  if let Some(ct) = content_type {
    out.push_str(&format!("Content-Type: {ct}\r\n"));
  }
  out.push_str(&format!(
    "Content-Length: {}\r\nConnection: close\r\n\r\n",
    body.len()
  ));
  if !head_only {
    out.push_str(body);
  }
  out.into_bytes()
}

/// 初始签发阶段临时 HTTP-01 challenge 监听器（仅响应 challenge 路径）。
pub async fn serve_challenge_listener(
  listener: TcpListener,
  store: AcmeChallengeStore,
  mut shutdown_rx: watch::Receiver<bool>,
) {
  loop {
    tokio::select! {
      changed = shutdown_rx.changed() => {
        if changed.is_err() || *shutdown_rx.borrow() {
          break;
        }
      }
      res = listener.accept() => {
        let (mut socket, _) = match res {
          Ok(v) => v,
          Err(_) => continue,
        };
        let store = store.clone();
        tokio::spawn(async move {
          let head = match tokio::time::timeout(
            Duration::from_secs(10),
            crate::http::read_head(&mut socket),
          )
          .await
          {
            Ok(Ok((head, _))) => head,
            _ => return,
          };
          let resp = store.response_for_head(&head).unwrap_or_else(|| {
            http_response("404 Not Found", None, "", false)
          });
          let _ = socket.write_all(&resp).await;
        });
      }
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AcmeStatusSnapshot {
  pub enabled: bool,
  pub domains: Vec<String>,
  pub directory_url: String,
  pub renew_before_days: u32,
  pub check_interval_secs: u64,
  pub timeout_secs: u64,
  pub eab_enabled: bool,
  pub challenge: String,
  pub dns_hook_configured: bool,
  /// v0.12：DNS-01 记录提供方（hook/cloudflare/alidns/dnspod）。
  pub dns_provider: String,
  pub last_attempt_at: Option<u64>,
  pub last_success_at: Option<u64>,
  pub last_error_at: Option<u64>,
  pub last_error: Option<String>,
  pub renewals_success_total: u64,
  pub renewals_failure_total: u64,
  pub next_check_at: Option<u64>,
}

/// ACME 运行态状态与 Prometheus 指标（线程安全、可被面板与后台任务共享）。
pub struct AcmeStatus {
  cfg: AcmeConfig,
  managed: Option<(
    Arc<crate::services::ServiceCatalog>,
    intrax_core::publication::ServicePublicationConfig,
  )>,
  last_attempt_at: AtomicU64,
  last_success_at: AtomicU64,
  last_error_at: AtomicU64,
  success_total: AtomicU64,
  failure_total: AtomicU64,
  next_check_at: AtomicU64,
  force_renew: AtomicBool,
  wake: tokio::sync::Notify,
  last_error: Mutex<Option<String>>,
  /// v0.12：(provider, result) -> DNS 记录操作次数。
  dns_ops: Mutex<std::collections::BTreeMap<(String, String), u64>>,
}

impl AcmeStatus {
  pub fn new(cfg: &AcmeConfig) -> Self {
    Self {
      cfg: cfg.clone(),
      managed: None,
      last_attempt_at: AtomicU64::new(0),
      last_success_at: AtomicU64::new(0),
      last_error_at: AtomicU64::new(0),
      success_total: AtomicU64::new(0),
      failure_total: AtomicU64::new(0),
      next_check_at: AtomicU64::new(0),
      force_renew: AtomicBool::new(false),
      wake: tokio::sync::Notify::new(),
      last_error: Mutex::new(None),
      dns_ops: Mutex::new(std::collections::BTreeMap::new()),
    }
  }

  pub fn with_services(
    mut self,
    catalog: Arc<crate::services::ServiceCatalog>,
    policy: &intrax_core::publication::ServicePublicationConfig,
  ) -> Self {
    if self.cfg.challenge == AcmeChallengeType::Dns01
      && policy.enabled
      && policy
        .managed_records
        .iter()
        .any(|g| g.apply && g.certificate == intrax_core::publication::CertificateMode::Acme)
    {
      self.managed = Some((catalog, policy.clone()));
    }
    self
  }

  fn desired(&self, base: &AcmeConfig) -> AcmeConfig {
    use crate::service_publication::{ServicePublication, validate_policy};
    let mut cfg = base.clone();
    if let Some((catalog, policy)) = &self.managed {
      for grant in &policy.managed_records {
        if !grant.apply || grant.certificate != intrax_core::publication::CertificateMode::Acme {
          continue;
        }
        let Some(service) = catalog.get(&grant.service_id) else {
          continue;
        };
        let current_host = service
          .domain
          .as_deref()
          .and_then(|domain| intrax_core::tunnel::parse_domain_route(domain).ok())
          .map(|route| route.host);
        if !matches!(&service.publication, Some(ServicePublication::Managed { zone }) if zone == &grant.ingress_zone)
          || (!grant.preprovision
            && current_host
              .as_deref()
              .is_none_or(|host| !host.eq_ignore_ascii_case(&grant.host)))
          || validate_policy(policy, &service).is_err()
        {
          continue;
        }
        if !cfg.domains.iter().any(|name| {
          name.eq_ignore_ascii_case(&grant.host)
            || name.strip_prefix("*.").is_some_and(|suffix| {
              grant
                .host
                .split_once('.')
                .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix))
            })
        }) {
          cfg.domains.push(grant.host.clone());
        }
      }
    }
    cfg
  }

  /// v0.12：记录一次 DNS provider 操作结果（`intrax_acme_dns_operations_total`）。
  pub fn record_dns_op(&self, provider: &str, result: &str) {
    let mut m = self.dns_ops.lock().unwrap_or_else(|e| e.into_inner());
    *m.entry((provider.to_string(), result.to_string()))
      .or_insert(0) += 1;
  }

  /// 请求后台续期任务立即执行一次签发（即使证书尚未到期）；未启用 ACME 返回 false。
  pub fn request_renewal(&self) -> bool {
    if !self.cfg.enabled {
      return false;
    }
    self.force_renew.store(true, Ordering::Release);
    self.wake.notify_one();
    true
  }

  fn take_forced_renewal(&self) -> bool {
    self.force_renew.swap(false, Ordering::AcqRel)
  }

  pub fn record_attempt(&self) {
    self.last_attempt_at.store(now_unix(), Ordering::Relaxed);
  }

  pub fn record_success(&self) {
    self.last_success_at.store(now_unix(), Ordering::Relaxed);
    self.success_total.fetch_add(1, Ordering::Relaxed);
    *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
  }

  pub fn record_failure(&self, error: &str) {
    let now = now_unix();
    self.last_error_at.store(now, Ordering::Relaxed);
    self.failure_total.fetch_add(1, Ordering::Relaxed);
    let cleaned: String = error.chars().take(512).collect();
    *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(cleaned);
  }

  pub fn set_next_check(&self, ts: u64) {
    self.next_check_at.store(ts, Ordering::Relaxed);
  }

  fn opt(ts: u64) -> Option<u64> {
    (ts > 0).then_some(ts)
  }

  pub fn snapshot(&self) -> AcmeStatusSnapshot {
    AcmeStatusSnapshot {
      enabled: self.cfg.enabled,
      domains: self.desired(&self.cfg).domains,
      directory_url: self.cfg.directory_url.clone(),
      renew_before_days: self.cfg.renew_before_days,
      check_interval_secs: self.cfg.check_interval_secs,
      timeout_secs: self.cfg.timeout_secs,
      eab_enabled: self.cfg.eab_kid.is_some() && self.cfg.eab_hmac_env.is_some(),
      challenge: match self.cfg.challenge {
        AcmeChallengeType::Http01 => "http-01".into(),
        AcmeChallengeType::Dns01 => "dns-01".into(),
      },
      dns_hook_configured: self
        .cfg
        .dns_hook
        .as_ref()
        .is_some_and(|h| !h.trim().is_empty()),
      dns_provider: self.cfg.dns_provider.as_str().to_string(),
      last_attempt_at: Self::opt(self.last_attempt_at.load(Ordering::Relaxed)),
      last_success_at: Self::opt(self.last_success_at.load(Ordering::Relaxed)),
      last_error_at: Self::opt(self.last_error_at.load(Ordering::Relaxed)),
      last_error: self
        .last_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      renewals_success_total: self.success_total.load(Ordering::Relaxed),
      renewals_failure_total: self.failure_total.load(Ordering::Relaxed),
      next_check_at: Self::opt(self.next_check_at.load(Ordering::Relaxed)),
    }
  }

  pub fn render_prometheus(&self) -> String {
    let snap = self.snapshot();
    let mut out = String::new();
    out.push_str("# TYPE intrax_acme_enabled gauge\n");
    out.push_str(&format!(
      "intrax_acme_enabled {}\n",
      if snap.enabled { 1 } else { 0 }
    ));
    out.push_str("# TYPE intrax_acme_renewals_total counter\n");
    out.push_str(&format!(
      "intrax_acme_renewals_total{{result=\"success\"}} {}\n",
      snap.renewals_success_total
    ));
    out.push_str(&format!(
      "intrax_acme_renewals_total{{result=\"failure\"}} {}\n",
      snap.renewals_failure_total
    ));
    out.push_str("# TYPE intrax_acme_last_success_timestamp_seconds gauge\n");
    out.push_str(&format!(
      "intrax_acme_last_success_timestamp_seconds {}\n",
      snap.last_success_at.unwrap_or(0)
    ));
    out.push_str("# TYPE intrax_acme_last_attempt_timestamp_seconds gauge\n");
    out.push_str(&format!(
      "intrax_acme_last_attempt_timestamp_seconds {}\n",
      snap.last_attempt_at.unwrap_or(0)
    ));
    out.push_str("# TYPE intrax_acme_last_error_timestamp_seconds gauge\n");
    out.push_str(&format!(
      "intrax_acme_last_error_timestamp_seconds {}\n",
      snap.last_error_at.unwrap_or(0)
    ));
    out.push_str("# TYPE intrax_acme_dns_operations_total counter\n");
    {
      let ops = self.dns_ops.lock().unwrap_or_else(|e| e.into_inner());
      for ((provider, result), n) in ops.iter() {
        out.push_str(&format!(
          "intrax_acme_dns_operations_total{{provider=\"{}\",result=\"{}\"}} {}\n",
          provider, result, n
        ));
      }
    }
    out
  }
}

#[derive(Deserialize, Serialize)]
struct StoredAccount {
  directory_url: String,
  credentials: AccountCredentials,
}

/// 签发结果摘要（不包含私钥）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcmeIssueResult {
  pub domains: Vec<String>,
  pub not_before: Option<i64>,
  pub not_after: Option<i64>,
  pub days_remaining: Option<i64>,
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
  std::fs::create_dir_all(dir).map_err(|e| format!("create ACME storage dir: {e}"))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
  }
  Ok(())
}

fn write_private_temp(dir: &Path, stem: &str, data: &[u8]) -> Result<PathBuf, String> {
  create_private_dir(dir)?;
  let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let tmp = dir.join(format!(".{stem}.tmp.{}.{seq}", std::process::id()));
  let mut opts = OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let mut f = opts
    .open(&tmp)
    .map_err(|e| format!("open ACME temp file: {e}"))?;
  let result = (|| -> Result<(), String> {
    f.write_all(data)
      .map_err(|e| format!("write ACME temp file: {e}"))?;
    f.sync_all()
      .map_err(|e| format!("sync ACME temp file: {e}"))?;
    Ok(())
  })();
  drop(f);
  if let Err(e) = result {
    let _ = std::fs::remove_file(&tmp);
    return Err(e);
  }
  Ok(tmp)
}

fn set_private_file_mode(path: &Path) {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
  }
  let _ = path;
}

fn write_private_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
  let parent = path
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .unwrap_or_else(|| Path::new("."));
  let stem = path
    .file_name()
    .and_then(|n| n.to_str())
    .ok_or_else(|| "invalid ACME storage path".to_string())?;
  let tmp = write_private_temp(parent, stem, data)?;
  if let Err(e) = std::fs::rename(&tmp, path) {
    let _ = std::fs::remove_file(&tmp);
    return Err(format!("rename ACME file: {e}"));
  }
  set_private_file_mode(path);
  Ok(())
}

fn decode_eab_hmac(raw: &str) -> Result<Vec<u8>, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("ACME EAB HMAC key is empty".into());
  }
  let decoded = [
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed),
    base64::engine::general_purpose::URL_SAFE.decode(trimmed),
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed),
    base64::engine::general_purpose::STANDARD.decode(trimmed),
  ]
  .into_iter()
  .find_map(Result::ok)
  .ok_or_else(|| "ACME EAB HMAC key is not valid base64/base64url".to_string())?;
  if decoded.is_empty() {
    return Err("ACME EAB HMAC key is empty".into());
  }
  Ok(decoded)
}

fn resolve_eab_key(cfg: &AcmeConfig) -> Result<Option<ExternalAccountKey>, String> {
  match (&cfg.eab_kid, &cfg.eab_hmac_env) {
    (Some(kid), Some(env)) => {
      let raw = std::env::var(env).map_err(|_| format!("ACME eab_hmac_env {env} is not set"))?;
      let decoded = decode_eab_hmac(&raw)?;
      Ok(Some(ExternalAccountKey::new(kid.clone(), &decoded)))
    }
    (None, None) => Ok(None),
    _ => Err("ACME eab_kid and eab_hmac_env must be configured together".into()),
  }
}

async fn load_or_create_account<F>(cfg: &AcmeConfig, mut builder: F) -> Result<Account, String>
where
  F: FnMut() -> Result<AccountBuilder, String>,
{
  let account_path = cfg.account_path();
  if account_path.exists() {
    let text =
      std::fs::read_to_string(&account_path).map_err(|e| format!("read ACME account: {e}"))?;
    let stored: StoredAccount =
      serde_json::from_str(&text).map_err(|e| format!("parse ACME account: {e}"))?;
    if stored.directory_url != cfg.directory_url {
      return Err(format!(
        "ACME account directory mismatch (stored {} vs configured {}); use the same directory_url or clear {}",
        stored.directory_url,
        cfg.directory_url,
        account_path.display()
      ));
    }
    builder()?
      .from_credentials(stored.credentials)
      .await
      .map_err(|e| format!("ACME account load: {e}"))
  } else {
    let eab = resolve_eab_key(cfg)?;
    let contacts: Vec<String> = cfg
      .email
      .as_ref()
      .map(|email| format!("mailto:{email}"))
      .into_iter()
      .collect();
    let contact_refs: Vec<&str> = contacts.iter().map(String::as_str).collect();
    let (account, credentials) = builder()?
      .create(
        &NewAccount {
          contact: &contact_refs,
          terms_of_service_agreed: true,
          only_return_existing: false,
        },
        cfg.directory_url.clone(),
        eab.as_ref(),
      )
      .await
      .map_err(|e| format!("ACME account create: {e}"))?;
    let stored = StoredAccount {
      directory_url: cfg.directory_url.clone(),
      credentials,
    };
    let data =
      serde_json::to_vec_pretty(&stored).map_err(|e| format!("serialize ACME account: {e}"))?;
    write_private_atomic(&account_path, &data)?;
    Ok(account)
  }
}

fn install_certificate(
  cfg: &AcmeConfig,
  certificate_chain_pem: &str,
  private_key_pem: &str,
) -> Result<AcmeIssueResult, String> {
  if cfg.challenge == AcmeChallengeType::Dns01 {
    intrax_io::cert::validate_cert_key_pair(certificate_chain_pem, private_key_pem)?;
  }
  let cert_path = cfg.certificate_path();
  let key_path = cfg.key_path();
  let previous = match std::fs::read(&key_path) {
    Ok(key) => Some(key),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
    Err(e) => return Err(format!("read prior ACME key: {e}")),
  };
  let dir = cert_path
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .unwrap_or_else(|| Path::new("."));
  let tmp_key = write_private_temp(dir, "key.pem", private_key_pem.as_bytes())?;
  let tmp_cert = match write_private_temp(dir, "cert.pem", certificate_chain_pem.as_bytes()) {
    Ok(p) => p,
    Err(e) => {
      let _ = std::fs::remove_file(&tmp_key);
      return Err(e);
    }
  };
  let cleanup = |a: &Path, b: &Path| {
    let _ = std::fs::remove_file(a);
    let _ = std::fs::remove_file(b);
  };
  if let Err(e) = load_private_key(&tmp_key) {
    cleanup(&tmp_key, &tmp_cert);
    return Err(format!("ACME returned invalid private key: {e}"));
  }
  let info = inspect_certificate("acme", &tmp_cert);
  if info.error.is_some() || info.expired || info.not_after.is_none() {
    cleanup(&tmp_key, &tmp_cert);
    return Err(format!(
      "ACME returned invalid certificate: {}",
      info
        .error
        .unwrap_or_else(|| "expired or missing notAfter".into())
    ));
  }
  if cfg.challenge == AcmeChallengeType::Dns01
    && (info.not_before.is_none_or(|ts| ts > now_unix() as i64)
      || !intrax_io::cert::certificate_has_dns_names(&tmp_cert, &cfg.domains))
  {
    cleanup(&tmp_key, &tmp_cert);
    return Err("ACME certificate not yet valid or missing requested DNS names".into());
  }
  if let Err(e) = std::fs::rename(&tmp_key, &key_path) {
    cleanup(&tmp_key, &tmp_cert);
    return Err(format!("install ACME key: {e}"));
  }
  if let Err(e) = std::fs::rename(&tmp_cert, &cert_path) {
    let _ = std::fs::remove_file(&tmp_cert);
    if let Some(key) = previous {
      write_private_atomic(&key_path, &key)?;
    } else {
      std::fs::remove_file(&key_path).map_err(|err| format!("rollback ACME key: {err}"))?;
    }
    return Err(format!("install ACME certificate: {e}"));
  }
  set_private_file_mode(&key_path);
  set_private_file_mode(&cert_path);
  Ok(AcmeIssueResult {
    domains: cfg.domains.clone(),
    not_before: info.not_before,
    not_after: info.not_after,
    days_remaining: info.days_remaining,
  })
}

async fn issue_certificate_with_builder<F>(
  cfg: &AcmeConfig,
  store: &AcmeChallengeStore,
  factory: F,
) -> Result<AcmeIssueResult, String>
where
  F: FnMut() -> Result<AccountBuilder, String>,
{
  issue_certificate_observed(cfg, store, factory, None, None).await
}

/// v0.12：测试/嵌入用签发入口（注入 `AccountBuilder` 工厂，不经 HTTPS-only 默认客户端）。
#[doc(hidden)]
pub async fn issue_certificate_with_factory<F>(
  cfg: &AcmeConfig,
  store: &AcmeChallengeStore,
  factory: F,
) -> Result<AcmeIssueResult, String>
where
  F: FnMut() -> Result<AccountBuilder, String>,
{
  issue_certificate_observed(cfg, store, factory, None, None).await
}

/// v0.12：签发流程（可携带状态与观测句柄，用于 DNS provider 指标/审计/告警）。
async fn issue_certificate_observed<F>(
  cfg: &AcmeConfig,
  store: &AcmeChallengeStore,
  mut factory: F,
  acme_status: Option<&AcmeStatus>,
  obs: Option<&AcmeObservability>,
) -> Result<AcmeIssueResult, String>
where
  F: FnMut() -> Result<AccountBuilder, String>,
{
  let timeout_secs = cfg.timeout_secs.max(1);
  let mut inserted = Vec::new();
  let mut dns_presented: Vec<DnsPresented> = Vec::new();
  validate_dns_hook_runtime(cfg)?;
  let dns_provider: Option<Box<dyn crate::dns_provider::DnsProvider>> =
    if cfg.challenge == AcmeChallengeType::Dns01 {
      Some(crate::dns_provider::create_provider(cfg)?)
    } else {
      None
    };
  let work = async {
    let account = load_or_create_account(cfg, &mut factory).await?;
    let identifiers: Vec<Identifier> = cfg.domains.iter().cloned().map(Identifier::Dns).collect();
    let new_order = NewOrder::new(&identifiers);
    let mut order = account
      .new_order(&new_order)
      .await
      .map_err(|e| format!("ACME order create: {e}"))?;
    let status = order.state().status;
    if status == OrderStatus::Pending {
      {
        let mut authorizations = order.authorizations();
        while let Some(auth_result) = authorizations.next().await {
          let mut authz = auth_result.map_err(|e| format!("ACME authorization: {e}"))?;
          match authz.status {
            AuthorizationStatus::Pending => match cfg.challenge {
              AcmeChallengeType::Http01 => {
                let mut challenge = authz
                  .challenge(ChallengeType::Http01)
                  .ok_or_else(|| "ACME order has no http-01 challenge".to_string())?;
                let token = challenge.token.clone();
                if token.is_empty() {
                  return Err("ACME http-01 challenge token is empty".into());
                }
                let key_auth = challenge.key_authorization().as_str().to_string();
                store.insert(token.clone(), key_auth);
                inserted.push(token);
                challenge
                  .set_ready()
                  .await
                  .map_err(|e| format!("ACME http-01 set_ready: {e}"))?;
              }
              AcmeChallengeType::Dns01 => {
                let mut challenge = authz
                  .challenge(ChallengeType::Dns01)
                  .ok_or_else(|| "ACME order has no dns-01 challenge".to_string())?;
                let token = challenge.token.clone();
                if token.is_empty() {
                  return Err("ACME dns-01 challenge token is empty".into());
                }
                let key_auth = challenge.key_authorization().as_str().to_string();
                let txt = dns01_txt_value(&key_auth);
                let identifier = challenge.identifier().to_string();
                let dns_name = dns01_record_name(&identifier);
                let rec = crate::dns_provider::DnsRecord {
                  record: dns_name.clone(),
                  value: txt.clone(),
                  identifier: identifier.clone(),
                  token: token.clone(),
                };
                dns_apply(
                  dns_provider.as_deref().expect("dns provider for dns-01"),
                  "present",
                  &rec,
                  acme_status,
                  obs,
                )
                .await
                .map_err(|e| {
                  format!(
                    "ACME dns-01 present {} ({dns_name}) failed: {e}",
                    rec.identifier
                  )
                })?;
                dns_presented.push(DnsPresented {
                  rec,
                  dns_name: dns_name.clone(),
                });
                let prop = cfg.dns_propagation_secs;
                if prop > 0 {
                  tokio::time::sleep(Duration::from_secs(prop)).await;
                }
                challenge
                  .set_ready()
                  .await
                  .map_err(|e| format!("ACME dns-01 set_ready: {e}"))?;
              }
            },
            AuthorizationStatus::Valid => {}
            other => {
              return Err(format!("ACME authorization unexpected status: {other:?}"));
            }
          }
        }
      }
      let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .map_err(|e| format!("ACME order poll_ready: {e}"))?;
      if status != OrderStatus::Ready {
        return Err(format!("ACME order not ready: {status:?}"));
      }
    } else if status != OrderStatus::Ready {
      return Err(format!("ACME order unexpected status: {status:?}"));
    }
    let private_key_pem = order
      .finalize()
      .await
      .map_err(|e| format!("ACME finalize: {e}"))?;
    let certificate_chain_pem = order
      .poll_certificate(&RetryPolicy::default())
      .await
      .map_err(|e| format!("ACME certificate download: {e}"))?;
    if acme_status.is_some_and(|s| s.managed.is_some() && s.desired(&s.cfg).domains != cfg.domains)
    {
      return Err("managed ACME names changed during issuance".into());
    }
    install_certificate(cfg, &certificate_chain_pem, &private_key_pem)
  };
  let result = match tokio::time::timeout(Duration::from_secs(timeout_secs), work).await {
    Ok(result) => result,
    Err(_) => Err(format!("ACME issuance timed out after {timeout_secs}s")),
  };
  for token in inserted {
    store.remove(&token);
  }
  for dns in dns_presented {
    let Some(provider) = dns_provider.as_deref() else {
      continue;
    };
    if let Err(e) = dns_apply(provider, "cleanup", &dns.rec, acme_status, obs).await {
      tracing::warn!(
        "ACME dns-01 cleanup failed provider={} domain={} dns_name={}: {e}",
        provider.name(),
        dns.rec.identifier,
        dns.dns_name
      );
      if let Some(o) = obs {
        dispatch_alert(
          o.alerts.as_ref(),
          "acme.dns_cleanup_failed",
          "warning",
          format!("ACME dns-01 cleanup failed for {}: {e}", dns.rec.identifier),
          serde_json::json!({
            "provider": provider.name(),
            "domain": dns.rec.identifier,
            "dns_name": dns.dns_name,
          }),
        );
      }
    }
  }
  result
}

/// v0.12：执行一次 DNS provider present/cleanup 并记录指标、审计与告警。
async fn dns_apply(
  provider: &dyn crate::dns_provider::DnsProvider,
  action: &str,
  rec: &crate::dns_provider::DnsRecord,
  status: Option<&AcmeStatus>,
  obs: Option<&AcmeObservability>,
) -> Result<(), String> {
  let outcome = if action == "present" {
    provider.present(rec).await
  } else {
    provider.cleanup(rec).await
  };
  let result = if outcome.is_ok() { "ok" } else { "error" };
  if let Some(st) = status {
    st.record_dns_op(provider.name(), result);
  }
  if let Some(o) = obs {
    let audit_action = if action == "present" {
      "acme.dns_present"
    } else {
      "acme.dns_cleanup"
    };
    record_audit(
      o.audit.as_ref(),
      audit_action,
      if outcome.is_ok() { "ok" } else { "error" },
      serde_json::json!({
        "provider": provider.name(),
        "domain": rec.identifier,
        "dns_name": rec.record,
        "error": outcome.as_ref().err(),
      }),
    );
  }
  outcome
}

#[derive(Debug, Clone)]
struct DnsPresented {
  rec: crate::dns_provider::DnsRecord,
  dns_name: String,
}

/// RFC 8555 DNS-01 TXT 值：base64url(SHA-256(key authorization))，无填充。
fn dns01_txt_value(key_authorization: &str) -> String {
  let digest = ring::digest::digest(&ring::digest::SHA256, key_authorization.as_bytes());
  base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
}

/// 将 ACME identifier（可含 `*.`）转换为 `_acme-challenge.<base>` TXT 记录名。
fn dns01_record_name(identifier: &str) -> String {
  let base = identifier.strip_prefix("*.").unwrap_or(identifier);
  format!("_acme-challenge.{base}")
}

/// 校验 ACME DNS-01 hook 文件存在、为常规文件且可执行（不修改文件）。
pub fn validate_dns_hook_file(hook: &str) -> Result<(), String> {
  let meta =
    std::fs::metadata(hook).map_err(|e| format!("ACME dns_hook {hook} is not accessible: {e}"))?;
  if !meta.is_file() {
    return Err(format!("ACME dns_hook {hook} is not a regular file"));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o111 == 0 {
      return Err(format!("ACME dns_hook {hook} is not executable"));
    }
  }
  Ok(())
}

fn validate_dns_hook_runtime(cfg: &AcmeConfig) -> Result<(), String> {
  if cfg.challenge != AcmeChallengeType::Dns01 {
    return Ok(());
  }
  if cfg.dns_provider != intrax_core::config::DnsProviderKind::Hook {
    let missing = crate::dns_provider::missing_env_vars(cfg);
    if !missing.is_empty() {
      return Err(format!(
        "acme dns_provider {} requires environment variable(s): {}",
        cfg.dns_provider.as_str(),
        missing.join(", ")
      ));
    }
    return Ok(());
  }
  let hook = cfg
    .dns_hook
    .as_deref()
    .ok_or_else(|| "ACME dns-01 requires dns_hook".to_string())?;
  validate_dns_hook_file(hook)
}

/// 保留 v0.11 测试接口：经 `dns_provider::run_hook_command` 执行 hook（生产路径统一走 DnsProvider）。
#[cfg(all(test, unix))]
async fn run_dns_hook(
  cfg: &AcmeConfig,
  action: &str,
  dns_name: &str,
  identifier: &str,
  token: &str,
  txt: &str,
) -> Result<(), String> {
  let hook = cfg
    .dns_hook
    .as_deref()
    .ok_or_else(|| "ACME dns_hook not configured".to_string())?;
  let rec = crate::dns_provider::DnsRecord {
    record: dns_name.to_string(),
    value: txt.to_string(),
    identifier: identifier.to_string(),
    token: token.to_string(),
  };
  crate::dns_provider::run_hook_command(hook, cfg.dns_hook_timeout_secs.max(1), action, &rec).await
}

/// 执行一次 ACME 下单/HTTP-01/签发/原子落盘。调用方需保证 HTTP-01 challenge 路径可被访问。
pub async fn issue_certificate(
  cfg: &AcmeConfig,
  store: &AcmeChallengeStore,
) -> Result<AcmeIssueResult, String> {
  issue_certificate_with_builder(cfg, store, || {
    Account::builder().map_err(|e| format!("ACME client init: {e}"))
  })
  .await
}

fn record_audit(audit: Option<&AuditLog>, action: &str, outcome: &str, detail: serde_json::Value) {
  if let Some(log) = audit {
    let event = AuditEvent::new(action, "system", "acme", outcome).with_detail(detail);
    let _ = log.record(event);
  }
}

fn dispatch_alert(
  alerts: Option<&AlertDispatcher>,
  event: &str,
  severity: &str,
  message: String,
  detail: serde_json::Value,
) {
  if let Some(dispatcher) = alerts {
    dispatcher.dispatch(Alert::new(event, severity, message).with_details(detail));
  }
}

fn record_issue_failure(
  status: &AcmeStatus,
  error: &str,
  audit: Option<&AuditLog>,
  alerts: Option<&AlertDispatcher>,
  cfg: &AcmeConfig,
) {
  status.record_failure(error);
  let detail = serde_json::json!({"domains": cfg.domains, "error": error});
  record_audit(audit, "acme.failed", "error", detail.clone());
  dispatch_alert(
    alerts,
    "acme.failed",
    "error",
    format!("ACME certificate issuance failed: {error}"),
    detail,
  );
}

fn record_issue_success(
  status: &AcmeStatus,
  audit: Option<&AuditLog>,
  alerts: Option<&AlertDispatcher>,
  result: &AcmeIssueResult,
  action: &str,
) {
  status.record_success();
  let detail = serde_json::json!({
    "domains": result.domains,
    "not_before": result.not_before,
    "not_after": result.not_after,
    "days_remaining": result.days_remaining,
  });
  record_audit(audit, action, "ok", detail.clone());
  dispatch_alert(
    alerts,
    "acme.renewed",
    "info",
    format!(
      "ACME certificate issued for {} ({} days remaining)",
      result.domains.join(", "),
      result.days_remaining.unwrap_or(0)
    ),
    detail,
  );
}

/// ACME 观测/告警依赖集合（审计、告警与可选 OTel span）。
#[derive(Clone, Default)]
pub struct AcmeObservability {
  pub audit: Option<AuditLog>,
  pub alerts: Option<AlertDispatcher>,
  pub telemetry: Option<TelemetryHandle>,
}

/// 启动阶段：若无有效 ACME 证书，则临时绑定 `http_port` 提供 HTTP-01 挑战并完成首次签发。
pub async fn ensure_startup_certificate(
  cfg: &AcmeConfig,
  bind: &str,
  http_port: u16,
  store: &AcmeChallengeStore,
  status: &AcmeStatus,
  obs: &AcmeObservability,
) -> Result<(), String> {
  ensure_startup_certificate_with_factory(cfg, bind, http_port, store, status, obs, || {
    Account::builder().map_err(|e| format!("ACME client init: {e}"))
  })
  .await
}

/// v0.12：可注入 `AccountBuilder` 工厂的启动签发入口（测试/嵌入）。
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn ensure_startup_certificate_with_factory<F>(
  cfg: &AcmeConfig,
  bind: &str,
  http_port: u16,
  store: &AcmeChallengeStore,
  status: &AcmeStatus,
  obs: &AcmeObservability,
  factory: F,
) -> Result<(), String>
where
  F: FnMut() -> Result<AccountBuilder, String>,
{
  let cert = inspect_certificate("acme", &cfg.certificate_path());
  let has_valid_cert = cert.error.is_none() && !cert.expired && cert.not_after.is_some();
  let usable_pair = || {
    let Ok(cert) = std::fs::read_to_string(cfg.certificate_path()) else {
      return false;
    };
    let Ok(key) = std::fs::read_to_string(cfg.key_path()) else {
      return false;
    };
    intrax_io::cert::validate_cert_key_pair(&cert, &key).is_ok()
  };
  // Keep serving a working base pair while the renewal worker expands its SANs.
  if has_valid_cert
    && (cfg.challenge != AcmeChallengeType::Dns01
      || (cert.not_before.is_some_and(|t| t <= now_unix() as i64) && usable_pair()))
  {
    return Ok(());
  }
  let cfg = &status.desired(cfg);
  let (stop_tx, server_task) = if cfg.challenge == AcmeChallengeType::Http01 {
    let listener = TcpListener::bind((bind, http_port)).await.map_err(|e| {
      format!("ACME initial issuance requires http_port {http_port} but bind failed: {e}")
    })?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let server_store = store.clone();
    let task = tokio::spawn(serve_challenge_listener(listener, server_store, stop_rx));
    (Some(stop_tx), Some(task))
  } else {
    (None, None)
  };
  status.record_attempt();
  let mut span = obs.telemetry.as_ref().and_then(|t| t.span("acme.issue"));
  if let Some(span) = span.as_mut() {
    span.add_attr("operation", "initial");
    span.add_attr("domains", cfg.domains.join(","));
  }
  let result = issue_certificate_observed(cfg, store, factory, Some(status), Some(obs)).await;
  if let Some(stop_tx) = stop_tx {
    let _ = stop_tx.send(true);
  }
  if let Some(task) = server_task {
    let _ = task.await;
  }
  match result {
    Ok(info) => {
      if let Some(span) = span.as_mut() {
        span.set_failed(false);
      }
      record_issue_success(
        status,
        obs.audit.as_ref(),
        obs.alerts.as_ref(),
        &info,
        "acme.issued",
      );
      Ok(())
    }
    Err(e) => {
      if let Some(span) = span.as_mut() {
        span.set_failed(true);
      }
      record_issue_failure(status, &e, obs.audit.as_ref(), obs.alerts.as_ref(), cfg);
      Err(format!("ACME initial certificate issuance failed: {e}"))
    }
  }
}

/// 判断证书是否需要新签发（错误/过期/剩余时间 <= renew_before_days）。
pub fn cert_needs_renewal(cert: &CertificateInfo, now_unix: i64, renew_before_days: u32) -> bool {
  if cert.error.is_some() {
    return true;
  }
  let Some(not_after) = cert.not_after else {
    return true;
  };
  not_after - now_unix <= renew_before_days as i64 * 86_400
}

/// 启动后台续期任务：按 interval 检查证书，续期成功后调用 `on_renewed` 触发热轮换。
pub fn spawn_renewal_task(
  cfg: AcmeConfig,
  store: AcmeChallengeStore,
  status: Arc<AcmeStatus>,
  obs: AcmeObservability,
  on_renewed: Arc<dyn Fn() -> Result<(), String> + Send + Sync>,
  shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
  spawn_renewal_task_with_factory(cfg, store, status, obs, on_renewed, shutdown_rx, || {
    Account::builder().map_err(|e| format!("ACME client init: {e}"))
  })
}

/// v0.12：可注入 `AccountBuilder` 工厂的续期任务（测试/嵌入）。
#[doc(hidden)]
pub fn spawn_renewal_task_with_factory<F>(
  cfg: AcmeConfig,
  store: AcmeChallengeStore,
  status: Arc<AcmeStatus>,
  obs: AcmeObservability,
  on_renewed: Arc<dyn Fn() -> Result<(), String> + Send + Sync>,
  mut shutdown_rx: watch::Receiver<bool>,
  mut factory: F,
) -> tokio::task::JoinHandle<()>
where
  F: FnMut() -> Result<AccountBuilder, String> + Send + 'static,
{
  tokio::spawn(async move {
    let base = cfg;
    let base_interval = if status.managed.is_some() {
      base.check_interval_secs.clamp(1, 60)
    } else {
      base.check_interval_secs.max(1)
    };
    let mut reload_pending = false;
    let mut retry_delay = base_interval;
    loop {
      let cfg = status.desired(&base);
      let forced = status.take_forced_renewal();
      let cert = inspect_certificate("acme", &cfg.certificate_path());
      let due = !reload_pending
        && (forced
          || (cfg.challenge == AcmeChallengeType::Dns01
            && !intrax_io::cert::certificate_has_dns_names(&cfg.certificate_path(), &cfg.domains))
          || cert_needs_renewal(&cert, now_unix() as i64, cfg.renew_before_days));
      let mut sleep_secs = base_interval;
      if due {
        status.record_attempt();
        let mut span = obs.telemetry.as_ref().and_then(|t| t.span("acme.issue"));
        if let Some(span) = span.as_mut() {
          span.add_attr("operation", "renewal");
          span.add_attr("domains", cfg.domains.join(","));
        }
        match issue_certificate_observed(
          &cfg,
          &store,
          &mut factory,
          Some(status.as_ref()),
          Some(&obs),
        )
        .await
        {
          Ok(info) => {
            status.force_renew.store(false, Ordering::Release);
            if let Some(span) = span.as_mut() {
              span.set_failed(false);
            }
            record_issue_success(
              &status,
              obs.audit.as_ref(),
              obs.alerts.as_ref(),
              &info,
              "acme.renewed",
            );
            reload_pending = true;
            retry_delay = base_interval;
          }
          Err(e) => {
            if let Some(span) = span.as_mut() {
              span.set_failed(true);
            }
            tracing::warn!("ACME certificate renewal failed: {e}");
            record_issue_failure(&status, &e, obs.audit.as_ref(), obs.alerts.as_ref(), &cfg);
            retry_delay = retry_delay
              .saturating_mul(2)
              .clamp(base_interval, 3600.max(base_interval));
            sleep_secs = retry_delay;
          }
        }
      } else {
        retry_delay = base_interval;
      }
      if reload_pending {
        if let Err(e) = on_renewed() {
          tracing::error!("ACME certificate hot reload failed: {e}");
          let detail = serde_json::json!({"domains": cfg.domains, "error": e});
          record_audit(
            obs.audit.as_ref(),
            "acme.reload_failed",
            "error",
            detail.clone(),
          );
          dispatch_alert(
            obs.alerts.as_ref(),
            "acme.reload_failed",
            "error",
            format!("ACME certificate hot reload failed: {e}"),
            detail,
          );
        } else {
          reload_pending = false;
        }
        if reload_pending {
          sleep_secs = base_interval.min(30);
        }
      }
      status.set_next_check(now_unix().saturating_add(sleep_secs));
      tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
        changed = shutdown_rx.changed() => {
          if changed.is_err() || *shutdown_rx.borrow() {
            break;
          }
        }
        _ = async {
          loop {
            status.wake.notified().await;
            if status.force_renew.load(Ordering::Acquire) { break; }
          }
        } => {}
      }
    }
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::config::DEFAULT_ACME_DIRECTORY_URL;

  fn test_cfg() -> AcmeConfig {
    AcmeConfig {
      enabled: true,
      domains: vec!["app.example.com".into()],
      email: Some("ops@example.com".into()),
      directory_url: DEFAULT_ACME_DIRECTORY_URL.into(),
      storage_dir: format!(
        "/tmp/intrax-acme-test-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
      ),
      renew_before_days: 30,
      check_interval_secs: 3600,
      timeout_secs: 120,
      eab_kid: None,
      eab_hmac_env: None,
      ..AcmeConfig::default()
    }
  }

  #[test]
  fn decode_eab_hmac_supports_base64url_and_standard_encodings() {
    let raw = b"external-account-hmac";
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let std_padded = base64::engine::general_purpose::STANDARD.encode(raw);
    assert_eq!(decode_eab_hmac(&url).unwrap(), raw);
    assert_eq!(decode_eab_hmac(&format!(" {std_padded}\n")).unwrap(), raw);
    assert!(decode_eab_hmac("").unwrap_err().contains("empty"));
    assert!(
      decode_eab_hmac("not valid base64!!")
        .unwrap_err()
        .contains("not valid base64")
    );
  }

  #[test]
  fn challenge_store_serves_only_known_token() {
    let store = AcmeChallengeStore::new();
    store.insert("tok_1-2", "tok_1-2.thumbprint");
    let get = b"GET /.well-known/acme-challenge/tok_1-2 HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    let resp = store.response_for_head(get).unwrap();
    let text = String::from_utf8(resp).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("Content-Type: text/plain"));
    assert!(text.ends_with("\r\n\r\ntok_1-2.thumbprint"));

    let unknown = b"GET /.well-known/acme-challenge/nope HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    let resp = store.response_for_head(unknown).unwrap();
    assert!(resp.starts_with(b"HTTP/1.1 404 Not Found\r\n"));

    let other = b"GET /hello HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    assert!(store.response_for_head(other).is_none());

    let post =
      b"POST /.well-known/acme-challenge/tok_1-2 HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    let resp = store.response_for_head(post).unwrap();
    assert!(resp.starts_with(b"HTTP/1.1 405 Method Not Allowed\r\n"));

    let head =
      b"HEAD /.well-known/acme-challenge/tok_1-2 HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    let resp = store.response_for_head(head).unwrap();
    let text = String::from_utf8(resp).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
  }

  #[tokio::test]
  async fn challenge_listener_serves_http01() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store = AcmeChallengeStore::new();
    store.insert("abc", "abc.key");
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_challenge_listener(listener, store, rx));
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /.well-known/acme-challenge/abc HTTP/1.1\r\nHost: x\r\n\r\n")
      .await
      .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
      let n = tokio::io::AsyncReadExt::read(&mut s, &mut chunk)
        .await
        .unwrap();
      if n == 0 {
        break;
      }
      buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8(buf).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK"));
    assert!(text.ends_with("abc.key"));
    let _ = tx.send(true);
    task.await.unwrap();
  }

  #[test]
  fn renewal_predicate_handles_error_expiry_and_threshold() {
    let now = 1_700_000_000i64;
    let mut cert = CertificateInfo {
      kind: "acme".into(),
      not_before: Some(now - 100),
      not_after: Some(now + 10 * 86_400),
      days_remaining: Some(10),
      ..Default::default()
    };
    assert!(cert_needs_renewal(&cert, now, 30));
    cert.not_after = Some(now + 40 * 86_400);
    assert!(!cert_needs_renewal(&cert, now, 30));
    cert.not_after = Some(now - 1);
    assert!(cert_needs_renewal(&cert, now, 30));
    cert.error = Some("unreadable".into());
    assert!(cert_needs_renewal(&cert, now, 30));
  }

  #[test]
  fn status_snapshot_and_prometheus() {
    let cfg = test_cfg();
    let status = AcmeStatus::new(&cfg);
    status.record_attempt();
    status.record_failure("boom");
    let snap = status.snapshot();
    assert!(snap.enabled);
    assert_eq!(snap.domains, vec!["app.example.com"]);
    assert_eq!(snap.renewals_failure_total, 1);
    assert_eq!(snap.last_error.as_deref(), Some("boom"));
    let prom = status.render_prometheus();
    assert!(prom.contains("intrax_acme_enabled 1"));
    assert!(prom.contains("intrax_acme_renewals_total{result=\"failure\"} 1"));
    status.record_success();
    let snap = status.snapshot();
    assert_eq!(snap.renewals_success_total, 1);
    assert!(snap.last_error.is_none());
  }

  #[tokio::test]
  async fn request_renewal_wakes_enabled_status_only() {
    let cfg = test_cfg();
    let status = AcmeStatus::new(&cfg);
    let wait = status.wake.notified();
    assert!(status.request_renewal());
    tokio::time::timeout(Duration::from_millis(100), wait)
      .await
      .expect("wake notification should resolve");
    assert!(status.take_forced_renewal());
    let mut disabled_cfg = cfg.clone();
    disabled_cfg.enabled = false;
    let disabled = AcmeStatus::new(&disabled_cfg);
    assert!(!disabled.request_renewal());
  }

  #[tokio::test]
  async fn startup_skips_issuance_when_existing_certificate_is_valid() {
    let mut cfg = test_cfg();
    let dir = PathBuf::from(&cfg.storage_dir);
    let certs_dir = dir.join("certs");
    intrax_io::cert::gencert_files(&certs_dir).unwrap();
    let storage = dir.join("acme");
    std::fs::create_dir_all(&storage).unwrap();
    std::fs::copy(certs_dir.join("server.crt"), storage.join("cert.pem")).unwrap();
    std::fs::copy(certs_dir.join("server.key"), storage.join("key.pem")).unwrap();
    cfg.storage_dir = storage.to_string_lossy().into_owned();
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = occupied.local_addr().unwrap().port();
    let status = AcmeStatus::new(&cfg);
    let result = ensure_startup_certificate(
      &cfg,
      "127.0.0.1",
      port,
      &AcmeChallengeStore::new(),
      &status,
      &AcmeObservability::default(),
    )
    .await;
    assert!(
      result.is_ok(),
      "valid cert should skip initial issuance: {result:?}"
    );
    assert!(!cfg.account_path().exists());
    assert_eq!(status.snapshot().renewals_success_total, 0);
    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn private_file_writes_are_atomic_and_restricted() {
    let cfg = test_cfg();
    let dir = PathBuf::from(&cfg.storage_dir);
    let path = dir.join("secret.bin");
    write_private_atomic(&path, b"first").unwrap();
    write_private_atomic(&path, b"second").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"second");
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
      assert_eq!(mode, 0o600);
    }
    let _ = std::fs::remove_dir_all(&dir);
  }

  fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
      out.push_str(std::str::from_utf8(chunk).unwrap());
      out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
  }

  fn mock_resp(
    status: &str,
    content_type: Option<&str>,
    body: &str,
    extra: &[(&str, &str)],
  ) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    if let Some(ct) = content_type {
      out.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra {
      out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
      "Content-Length: {}\r\nConnection: close\r\nReplay-Nonce: mock-nonce-1\r\n\r\n",
      body.len()
    ));
    out.push_str(body);
    out.into_bytes()
  }

  fn account_request_has_eab_binding(body: &str) -> bool {
    let Ok(request) = serde_json::from_str::<serde_json::Value>(body) else {
      return false;
    };
    let Some(payload) = request["payload"].as_str() else {
      return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
      return false;
    };
    let Ok(inner) = serde_json::from_slice::<serde_json::Value>(&decoded) else {
      return false;
    };
    inner.get("externalAccountBinding").is_some()
  }

  async fn read_mock_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
  ) -> Result<(String, String, Vec<u8>), String> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos;
      }
      if buf.len() > 64 * 1024 {
        return Err("mock ACME header too large".into());
      }
      let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
      if n == 0 {
        return Err("mock ACME eof".into());
      }
      buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut body_len = 0usize;
    for line in head.split("\r\n").skip(1) {
      if let Some((k, v)) = line.split_once(':')
        && k.trim().eq_ignore_ascii_case("content-length")
      {
        body_len = v.trim().parse::<usize>().unwrap_or(0);
      }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < body_len {
      let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
      if n == 0 {
        break;
      }
      body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(body_len);
    let line = head
      .split("\r\n")
      .next()
      .ok_or_else(|| "missing request line".to_string())?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    Ok((method, path, body))
  }

  #[tokio::test]
  async fn mock_acme_http01_issue_and_account_directory_check() {
    use intrax_io::cert::generate_test_certs;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let certs = generate_test_certs();
    let server_cert_pem = der_to_pem(certs.server_cert.as_ref());
    let mut server_cfg =
      rustls::ServerConfig::builder_with_provider(intrax_io::cert::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
          vec![certs.server_cert.clone()],
          certs.server_key.clone_key(),
        )
        .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("https://localhost:{port}");
    let store = AcmeChallengeStore::new();
    // (challenge_ready, finalized, last_new_account_body, challenge_delay_ms)
    let mock_state = Arc::new(Mutex::new((false, false, None::<String>, 0u64)));
    let server_store = store.clone();
    let server_cert = server_cert_pem.clone();
    let server_base = base.clone();
    let server_state = mock_state.clone();
    let server_task = tokio::spawn(async move {
      loop {
        let (tcp, _) = match listener.accept().await {
          Ok(v) => v,
          Err(_) => break,
        };
        let acceptor = acceptor.clone();
        let store = server_store.clone();
        let base = server_base.clone();
        let cert_pem = server_cert.clone();
        let state = server_state.clone();
        tokio::spawn(async move {
          let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
          };
          let Ok((method, path, request_body)) = read_mock_request(&mut tls).await else {
            return;
          };
          let path_only = path.split('?').next().unwrap_or(&path);
          let (status, ct, body, location): (&str, Option<&str>, String, Option<String>) = match (
            method.as_str(),
            path_only,
          ) {
            (_, "/directory") => (
              "200 OK",
              Some("application/json"),
              format!(
                r#"{{"newNonce":"{base}/new-nonce","newAccount":"{base}/new-account","newOrder":"{base}/new-order","revokeCert":"{base}/revoke-cert","keyChange":"{base}/key-change"}}"#
              ),
              None,
            ),
            ("HEAD", "/new-nonce") => ("200 OK", None, String::new(), None),
            ("POST", "/new-account") => {
              state.lock().unwrap().2 = Some(String::from_utf8_lossy(&request_body).into_owned());
              (
                "200 OK",
                Some("application/json"),
                "{}".into(),
                Some(format!("{base}/acct/1")),
              )
            }
            ("POST", "/new-order") => (
              "201 Created",
              Some("application/json"),
              format!(
                r#"{{"status":"pending","authorizations":["{base}/authz/1"],"finalize":"{base}/finalize/1"}}"#
              ),
              Some(format!("{base}/order/1")),
            ),
            ("POST", "/authz/1") => (
              "200 OK",
              Some("application/json"),
              format!(
                r#"{{"identifier":{{"type":"dns","value":"app.example.com"}},"status":"pending","challenges":[{{"type":"http-01","url":"{base}/challenge/1","token":"mock-token-1","status":"pending"}}],"wildcard":false}}"#
              ),
              None,
            ),
            ("POST", "/challenge/1") => {
              if store.lookup("mock-token-1").is_none() {
                (
                    "400 Bad Request",
                    Some("application/problem+json"),
                    r#"{"type":"urn:ietf:params:acme:error:unauthorized","detail":"challenge token not installed"}"#.into(),
                    None,
                  )
              } else {
                let delay_ms = state.lock().unwrap().3;
                if delay_ms > 0 {
                  tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                state.lock().unwrap().0 = true;
                (
                  "200 OK",
                  Some("application/json"),
                  format!(
                    r#"{{"type":"http-01","url":"{base}/challenge/1","token":"mock-token-1","status":"valid"}}"#
                  ),
                  None,
                )
              }
            }
            ("POST", "/finalize/1") => {
              state.lock().unwrap().1 = true;
              (
                "200 OK",
                Some("application/json"),
                format!(
                  r#"{{"status":"valid","authorizations":["{base}/authz/1"],"finalize":"{base}/finalize/1","certificate":"{base}/cert/1"}}"#
                ),
                None,
              )
            }
            ("POST", "/order/1") => {
              let guard = state.lock().unwrap();
              let (ready, finalized) = (guard.0, guard.1);
              drop(guard);
              if finalized {
                (
                  "200 OK",
                  Some("application/json"),
                  format!(
                    r#"{{"status":"valid","authorizations":["{base}/authz/1"],"finalize":"{base}/finalize/1","certificate":"{base}/cert/1"}}"#
                  ),
                  None,
                )
              } else if ready {
                (
                  "200 OK",
                  Some("application/json"),
                  format!(
                    r#"{{"status":"ready","authorizations":["{base}/authz/1"],"finalize":"{base}/finalize/1"}}"#
                  ),
                  None,
                )
              } else {
                (
                  "200 OK",
                  Some("application/json"),
                  format!(
                    r#"{{"status":"pending","authorizations":["{base}/authz/1"],"finalize":"{base}/finalize/1"}}"#
                  ),
                  None,
                )
              }
            }
            ("POST", "/cert/1") => (
              "200 OK",
              Some("application/pem-certificate-chain"),
              cert_pem,
              None,
            ),
            _ => (
              "404 Not Found",
              Some("application/problem+json"),
              r#"{"type":"urn:ietf:params:acme:error:malformed","detail":"unknown mock endpoint"}"#
                .into(),
              None,
            ),
          };
          let extra_refs: Vec<(&str, &str)> = location
            .as_deref()
            .map(|loc| vec![("Location", loc)])
            .unwrap_or_default();
          let resp = mock_resp(status, ct, &body, &extra_refs);
          let _ = tls.write_all(&resp).await;
          let _ = tls.shutdown().await;
          let _ = tls.read(&mut [0u8; 1]).await;
        });
      }
    });

    let dir = PathBuf::from(format!(
      "/tmp/intrax-acme-mock-{}-{}",
      std::process::id(),
      TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca_pem_path = dir.join("ca.pem");
    std::fs::write(&ca_pem_path, der_to_pem(certs.ca_der.as_ref())).unwrap();
    let cfg = AcmeConfig {
      enabled: true,
      domains: vec!["app.example.com".into()],
      email: Some("ops@example.com".into()),
      directory_url: format!("{base}/directory"),
      storage_dir: dir.join("acme").to_string_lossy().into_owned(),
      renew_before_days: 30,
      check_interval_secs: 3600,
      timeout_secs: 120,
      eab_kid: None,
      eab_hmac_env: None,
      ..AcmeConfig::default()
    };
    let result = issue_certificate_with_builder(&cfg, &store, || {
      Account::builder_with_root(&ca_pem_path).map_err(|e| format!("ACME test client init: {e}"))
    })
    .await
    .unwrap();
    assert_eq!(result.domains, vec!["app.example.com"]);
    assert!(result.not_after.is_some());
    assert!(
      store.is_empty(),
      "challenge tokens must be cleared after issuance"
    );
    assert!(cfg.account_path().exists());
    assert!(cfg.certificate_path().exists());
    assert!(cfg.key_path().exists());
    let first_account_body = mock_state.lock().unwrap().2.clone().unwrap_or_default();
    assert!(
      !account_request_has_eab_binding(&first_account_body),
      "account without EAB must not include externalAccountBinding"
    );
    let info = inspect_certificate("acme", &cfg.certificate_path());
    assert!(info.error.is_none() && !info.expired);
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      for p in [cfg.account_path(), cfg.certificate_path(), cfg.key_path()] {
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "file {p:?} must be 0600");
      }
    }

    // EAB：新账号创建请求需携带 externalAccountBinding（HMAC 密钥来自环境变量）
    let eab_dir = dir.join("eab-acme");
    let eab_env = format!(
      "INTRAX_TEST_EAB_HMAC_{}_{}",
      std::process::id(),
      TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    // SAFETY: unique test-only environment name scoped to this test process.
    unsafe { std::env::set_var(&eab_env, "c2VjcmV0LWtleQ==") };
    let mut eab_cfg = cfg.clone();
    eab_cfg.storage_dir = eab_dir.to_string_lossy().into_owned();
    eab_cfg.eab_kid = Some("kid-123".into());
    eab_cfg.eab_hmac_env = Some(eab_env.clone());
    *mock_state.lock().unwrap() = (false, false, None, 0);
    let result = issue_certificate_with_builder(&eab_cfg, &store, || {
      Account::builder_with_root(&ca_pem_path).map_err(|e| format!("ACME test client init: {e}"))
    })
    .await
    .unwrap();
    assert_eq!(result.domains, vec!["app.example.com"]);
    let eab_body = mock_state.lock().unwrap().2.clone().unwrap_or_default();
    assert!(
      account_request_has_eab_binding(&eab_body),
      "account with EAB must include externalAccountBinding: {eab_body}"
    );
    assert!(eab_cfg.account_path().exists());
    assert!(store.is_empty());
    // SAFETY: cleanup the unique test-only environment variable.
    unsafe { std::env::remove_var(&eab_env) };

    // 超时：挑战阶段超时后必须返回错误并清理 challenge token
    let mut timeout_cfg = cfg.clone();
    timeout_cfg.storage_dir = dir.join("timeout-acme").to_string_lossy().into_owned();
    timeout_cfg.timeout_secs = 1;
    *mock_state.lock().unwrap() = (false, false, None, 2500);
    let err = issue_certificate_with_builder(&timeout_cfg, &store, || {
      Account::builder_with_root(&ca_pem_path).map_err(|e| format!("ACME test client init: {e}"))
    })
    .await
    .unwrap_err();
    assert!(
      err.contains("ACME issuance timed out after 1s"),
      "unexpected error: {err}"
    );
    assert!(
      store.is_empty(),
      "challenge tokens must be cleared after timeout"
    );
    assert!(!timeout_cfg.certificate_path().exists());

    // 账号凭据 directory 不匹配时必须拒绝静默复用
    let mut wrong = cfg.clone();
    wrong.directory_url = format!("{base}/other-directory");
    let err = issue_certificate(&wrong, &store).await.unwrap_err();
    assert!(
      err.contains("directory mismatch"),
      "unexpected error: {err}"
    );

    server_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn dns01_txt_value_and_record_names() {
    assert_eq!(
      dns01_txt_value("test-key-auth"),
      "4GZMxm8Y5iwjmVTvcWJ44K2wMWBpH71g2NBzEIW10A0"
    );
    assert_eq!(
      dns01_txt_value("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"),
      "fqCqppIU5x4CzrsYu4Z3Ngm3MCCbqr9g5D1JmZef8Tk"
    );
    assert_eq!(
      dns01_record_name("*.example.com"),
      "_acme-challenge.example.com"
    );
    assert_eq!(
      dns01_record_name("sub.example.com"),
      "_acme-challenge.sub.example.com"
    );
  }

  #[test]
  fn status_snapshot_reports_challenge_and_hook_configuration() {
    let mut cfg = test_cfg();
    cfg.challenge = AcmeChallengeType::Dns01;
    // 仅检查“已配置”：用各平台都是绝对路径的临时目录，避免硬编码 Unix 路径。
    cfg.dns_hook = Some(
      std::env::temp_dir()
        .join("dns-hook")
        .to_string_lossy()
        .into_owned(),
    );
    let snap = AcmeStatus::new(&cfg).snapshot();
    assert_eq!(snap.challenge, "dns-01");
    assert!(snap.dns_hook_configured);
    let http_snap = AcmeStatus::new(&test_cfg()).snapshot();
    assert_eq!(http_snap.challenge, "http-01");
    assert!(!http_snap.dns_hook_configured);
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn dns_hook_runs_fixed_argv_env_and_handles_failure_and_timeout() {
    use std::os::unix::fs::PermissionsExt;
    let dir = format!(
      "/tmp/intrax-acme-hook-test-{}-{}",
      std::process::id(),
      TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    std::fs::create_dir_all(&dir).unwrap();
    let record = format!("{dir}/record.txt");
    let script = format!("{dir}/hook.sh");
    std::fs::write(
      &script,
      format!(
        "#!/bin/sh\nprintf '%s|%s|%s|%s|%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" \"$INTRAX_ACME_ACTION\" \"$INTRAX_ACME_DOMAIN\" \"$INTRAX_ACME_TOKEN\" \"$INTRAX_ACME_DNS_NAME\" >> {record}\n"
      ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cfg = test_cfg();
    cfg.challenge = AcmeChallengeType::Dns01;
    cfg.dns_hook = Some(script.clone());
    cfg.dns_propagation_secs = 0;
    cfg.dns_hook_timeout_secs = 5;

    run_dns_hook(
      &cfg,
      "present",
      "_acme-challenge.example.com",
      "*.example.com",
      "tok-1",
      "txt-value-1",
    )
    .await
    .unwrap();
    run_dns_hook(
      &cfg,
      "cleanup",
      "_acme-challenge.example.com",
      "*.example.com",
      "tok-1",
      "txt-value-1",
    )
    .await
    .unwrap();
    let text = std::fs::read_to_string(&record).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
      lines[0],
      "present|_acme-challenge.example.com|txt-value-1|present|*.example.com|tok-1|_acme-challenge.example.com"
    );
    assert!(lines[1].starts_with("cleanup|_acme-challenge.example.com|txt-value-1|cleanup|"));

    // 非零退出报错（输出截断）
    let bad = format!("{dir}/bad.sh");
    std::fs::write(&bad, "#!/bin/sh\necho nope >&2\nexit 3\n").unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
    cfg.dns_hook = Some(bad);
    let err = run_dns_hook(
      &cfg,
      "present",
      "_acme-challenge.example.com",
      "example.com",
      "t",
      "v",
    )
    .await
    .unwrap_err();
    assert!(err.contains("exited with 3"), "err={err}");

    // 超时必须中止子进程
    let slow = format!("{dir}/slow.sh");
    std::fs::write(&slow, "#!/bin/sh\nsleep 5\n").unwrap();
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
    cfg.dns_hook = Some(slow);
    cfg.dns_hook_timeout_secs = 1;
    let started = std::time::Instant::now();
    let err = run_dns_hook(
      &cfg,
      "present",
      "_acme-challenge.example.com",
      "example.com",
      "t",
      "v",
    )
    .await
    .unwrap_err();
    assert!(err.contains("timed out"), "err={err}");
    assert!(started.elapsed() < Duration::from_secs(4));

    // 无执行权限/不存在校验
    assert!(validate_dns_hook_file(&script).is_ok());
    let nonexec = format!("{dir}/nonexec.sh");
    std::fs::write(&nonexec, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&nonexec, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
      validate_dns_hook_file(&nonexec)
        .unwrap_err()
        .contains("not executable")
    );
    assert!(validate_dns_hook_file(&format!("{dir}/missing")).is_err());

    // dns-01 运行时校验：相对/不存在/无权限 hook 在签发前失败
    let mut bad_cfg = cfg.clone();
    bad_cfg.dns_hook = Some("relative-hook".into());
    assert!(
      issue_certificate(&bad_cfg, &AcmeChallengeStore::new())
        .await
        .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
  }
}
