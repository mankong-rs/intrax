//! v0.10：访客 OIDC/SSO 认证（Authorization Code + PKCE、Discovery/JWKS、会话 Cookie）。
//!
//! 仅服务 HTTP/HTTPS 终结路径；默认关闭；不记录 token/code/secret；会话仅内存有界。

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use intrax_core::config::OidcConfig;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde_json::Value;

use crate::alerts::{Alert, AlertDispatcher};
use crate::audit::{AuditEvent, AuditLog};
use crate::jwt::{self, Jwks, JwtError};
use crate::outbound_http;
use crate::share::{path_within_prefix, tunnel_path_prefix, validate_next_path};

pub const OIDC_COOKIE_NAME: &str = "intrax_oidc";
pub const OIDC_PATH_PREFIX: &str = "/.well-known/intrax/oidc";
pub const OIDC_LOGIN_PATH: &str = "/.well-known/intrax/oidc/login";
pub const OIDC_CALLBACK_PATH: &str = "/.well-known/intrax/oidc/callback";
pub const OIDC_LOGOUT_PATH: &str = "/.well-known/intrax/oidc/logout";

const PENDING_TTL_SECS: u64 = 300;
const PENDING_CAPACITY: usize = 4096;
const SESSION_ID_LEN: usize = 32;
const METADATA_TTL: Duration = Duration::from_secs(3600);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;
const CLOCK_SKEW_SECS: i64 = 60;
const FAILURE_WINDOW_SECS: u64 = 60;
const FAILURE_LIMIT: u32 = 20;
const FAILURE_BLOCK_SECS: u64 = 60;

pub fn is_oidc_reserved_path(path: &str) -> bool {
  path == OIDC_PATH_PREFIX || path.starts_with(&format!("{OIDC_PATH_PREFIX}/"))
}

pub fn redact_oidc_path(path: &str) -> String {
  if is_oidc_reserved_path(path) {
    format!("{OIDC_PATH_PREFIX}/<redacted>")
  } else {
    path.to_string()
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcError {
  Disabled,
  BadRequest(&'static str),
  RateLimited { retry_after_secs: u64 },
  Unauthorized(&'static str),
  Forbidden(&'static str),
  Upstream(&'static str),
  Capacity,
}

impl OidcError {
  pub fn status_code(&self) -> u16 {
    match self {
      OidcError::Disabled => 501,
      OidcError::BadRequest(_) => 400,
      OidcError::RateLimited { .. } => 429,
      OidcError::Unauthorized(_) => 401,
      OidcError::Forbidden(_) => 403,
      OidcError::Upstream(_) => 502,
      OidcError::Capacity => 503,
    }
  }

  pub fn reason_label(&self) -> &'static str {
    match self {
      OidcError::Disabled => "disabled",
      OidcError::BadRequest(r) => r,
      OidcError::RateLimited { .. } => "rate_limited",
      OidcError::Unauthorized(r) => r,
      OidcError::Forbidden(r) => r,
      OidcError::Upstream(r) => r,
      OidcError::Capacity => "capacity",
    }
  }

  fn metric_result(&self) -> &'static str {
    match self {
      OidcError::BadRequest(_) | OidcError::Unauthorized(_) | OidcError::Forbidden(_) => "denied",
      OidcError::RateLimited { .. } => "rate_limited",
      OidcError::Disabled | OidcError::Upstream(_) | OidcError::Capacity => "error",
    }
  }
}

#[derive(Debug, Clone)]
pub struct CallbackOutcome {
  pub session_id: String,
  pub next: String,
  pub subject: String,
  pub email: Option<String>,
  pub tunnel: String,
  pub max_age_secs: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OidcStatusSnapshot {
  pub enabled: bool,
  pub issuer_url: String,
  pub client_id: String,
  pub client_secret_configured: bool,
  pub scopes: Vec<String>,
  pub allowed_emails: usize,
  pub allowed_domains: usize,
  pub allowed_groups: usize,
  pub groups_claim: String,
  pub active_sessions: usize,
  pub max_sessions: usize,
  pub session_ttl_secs: u64,
  pub cookie_secure: String,
}

#[derive(Debug, Clone)]
struct Metadata {
  authorization_endpoint: String,
  token_endpoint: String,
  jwks_uri: String,
}

#[derive(Debug, Clone)]
struct CachedMetadata {
  value: Metadata,
  at: Instant,
}

#[derive(Debug, Clone)]
struct CachedJwks {
  value: Jwks,
  at: Instant,
}

#[derive(Debug, Clone)]
struct PendingLogin {
  tunnel: String,
  next: String,
  redirect_uri: String,
  nonce: String,
  verifier: String,
  created_at: u64,
}

#[derive(Debug, Clone)]
struct OidcSession {
  subject: String,
  email: Option<String>,
  groups: Vec<String>,
  expires_at: u64,
}

/// 已认证访客身份（用于注入上游可信身份头）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIdentity {
  pub subject: String,
  pub email: Option<String>,
  pub groups: Vec<String>,
}

#[derive(Debug, Default)]
struct FailureState {
  window_start: u64,
  failures: u32,
  blocked_until: u64,
}

#[derive(Default)]
struct State {
  sessions: HashMap<String, OidcSession>,
  pending: HashMap<String, PendingLogin>,
  metadata: Option<CachedMetadata>,
  jwks: Option<CachedJwks>,
  failures: HashMap<IpAddr, FailureState>,
  logins: BTreeMap<String, u64>,
}

#[derive(Clone)]
pub struct OidcService {
  cfg: OidcConfig,
  state: Arc<Mutex<State>>,
  fetch_lock: Arc<tokio::sync::Mutex<()>>,
  audit: Option<AuditLog>,
  alerts: Option<AlertDispatcher>,
}

fn random_token(len: usize) -> Result<String, String> {
  let mut bytes = vec![0u8; len];
  SystemRandom::new()
    .fill(&mut bytes)
    .map_err(|_| "system random unavailable".to_string())?;
  Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn sha256_b64(input: &[u8]) -> String {
  let d = digest::digest(&digest::SHA256, input);
  URL_SAFE_NO_PAD.encode(d.as_ref())
}

fn percent_decode(input: &str) -> String {
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while i < bytes.len() {
    match bytes[i] {
      b'%' if i + 2 < bytes.len() => {
        let hi = (bytes[i + 1] as char).to_digit(16);
        let lo = (bytes[i + 2] as char).to_digit(16);
        if let (Some(hi), Some(lo)) = (hi, lo) {
          out.push(((hi << 4) | lo) as u8);
          i += 3;
        } else {
          out.push(bytes[i]);
          i += 1;
        }
      }
      b'+' => {
        out.push(b' ');
        i += 1;
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn url_encode(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  for b in input.bytes() {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

pub fn parse_query_map(query: Option<&str>) -> HashMap<String, String> {
  let mut out = HashMap::new();
  let Some(q) = query else {
    return out;
  };
  for pair in q.split('&') {
    if pair.is_empty() {
      continue;
    }
    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
    let key = percent_decode(k);
    let value = percent_decode(v);
    out.entry(key).or_insert(value);
  }
  out
}

fn validate_redirect_host(host: &str) -> Result<&str, String> {
  if host.is_empty() || host.len() > 255 {
    return Err("invalid Host header".into());
  }
  if !host
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
  {
    return Err("invalid Host header".into());
  }
  Ok(host)
}

fn metadata_field(v: &Value, key: &str) -> Result<String, String> {
  v.get(key)
    .and_then(Value::as_str)
    .map(str::to_string)
    .filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
    .ok_or_else(|| format!("discovery missing {key}"))
}

fn validate_endpoint_scheme(endpoint: &str, issuer_https: bool) -> Result<(), String> {
  if endpoint.starts_with("https://") {
    return Ok(());
  }
  if !issuer_https && endpoint.starts_with("http://") {
    return Ok(());
  }
  Err("oidc endpoint must use https".into())
}

fn claim_groups(claims: &Value, claim: &str) -> Vec<String> {
  let mut cur = claims;
  for part in claim.split('.') {
    let Some(next) = cur.get(part) else {
      return Vec::new();
    };
    cur = next;
  }
  match cur {
    Value::String(s) => vec![s.clone()],
    Value::Array(items) => items
      .iter()
      .filter_map(Value::as_str)
      .map(str::to_string)
      .collect(),
    _ => Vec::new(),
  }
}

fn check_whitelists(
  cfg: &OidcConfig,
  email: Option<&str>,
  groups: &[String],
) -> Result<(), OidcError> {
  let email = email.map(|e| e.trim().to_ascii_lowercase());
  if !cfg.allowed_emails.is_empty() {
    let ok = email.as_deref().is_some_and(|e| {
      cfg
        .allowed_emails
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(e))
    });
    if !ok {
      return Err(OidcError::Forbidden("email_not_allowed"));
    }
  }
  if !cfg.allowed_domains.is_empty() {
    let ok = email
      .as_deref()
      .and_then(|e| e.rsplit_once('@').map(|(_, d)| d))
      .is_some_and(|domain| {
        cfg
          .allowed_domains
          .iter()
          .any(|allowed| allowed.trim().eq_ignore_ascii_case(domain))
      });
    if !ok {
      return Err(OidcError::Forbidden("domain_not_allowed"));
    }
  }
  if !cfg.allowed_groups.is_empty() {
    let ok = groups.iter().any(|g| {
      cfg
        .allowed_groups
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(g))
    });
    if !ok {
      return Err(OidcError::Forbidden("group_not_allowed"));
    }
  }
  Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedClaims {
  subject: String,
  email: Option<String>,
  groups: Vec<String>,
}

fn validate_claims(
  cfg: &OidcConfig,
  claims: &Value,
  expected_nonce: &str,
  now: u64,
) -> Result<VerifiedClaims, OidcError> {
  let configured_issuer = cfg.issuer_url.trim_end_matches('/');
  let iss = claims.get("iss").and_then(Value::as_str).unwrap_or("");
  if iss.trim_end_matches('/') != configured_issuer {
    return Err(OidcError::Unauthorized("issuer_mismatch"));
  }
  let aud_ok = match claims.get("aud") {
    Some(Value::String(s)) => s == &cfg.client_id,
    Some(Value::Array(items)) => items
      .iter()
      .any(|v| v.as_str() == Some(cfg.client_id.as_str())),
    _ => false,
  };
  if !aud_ok {
    return Err(OidcError::Unauthorized("audience_mismatch"));
  }
  let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
  let exp = claims.get("exp").and_then(Value::as_i64).unwrap_or(0);
  if exp <= now_i64.saturating_sub(CLOCK_SKEW_SECS) {
    return Err(OidcError::Unauthorized("token_expired"));
  }
  if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64)
    && nbf > now_i64.saturating_add(CLOCK_SKEW_SECS)
  {
    return Err(OidcError::Unauthorized("token_not_yet_valid"));
  }
  let nonce = claims.get("nonce").and_then(Value::as_str).unwrap_or("");
  if nonce != expected_nonce {
    return Err(OidcError::Unauthorized("nonce_mismatch"));
  }
  let subject = claims
    .get("sub")
    .and_then(Value::as_str)
    .filter(|s| !s.is_empty() && s.len() <= 512)
    .ok_or(OidcError::Unauthorized("missing_sub"))?
    .to_string();
  let email = claims
    .get("email")
    .and_then(Value::as_str)
    .filter(|s| !s.is_empty() && s.len() <= 512)
    .map(str::to_string);
  let groups = claim_groups(claims, &cfg.groups_claim);
  check_whitelists(cfg, email.as_deref(), &groups)?;
  Ok(VerifiedClaims {
    subject,
    email,
    groups,
  })
}

struct ErrorCtx {
  err: OidcError,
  tunnel: Option<String>,
}

impl ErrorCtx {
  fn new(err: OidcError) -> Self {
    Self { err, tunnel: None }
  }
}

impl OidcService {
  pub fn new(cfg: OidcConfig) -> Self {
    Self {
      cfg,
      state: Arc::new(Mutex::new(State::default())),
      fetch_lock: Arc::new(tokio::sync::Mutex::new(())),
      audit: None,
      alerts: None,
    }
  }

  pub fn with_observability(
    mut self,
    audit: Option<AuditLog>,
    alerts: Option<AlertDispatcher>,
  ) -> Self {
    self.audit = audit;
    self.alerts = alerts;
    self
  }

  pub fn enabled(&self) -> bool {
    self.cfg.enabled
  }

  pub fn config(&self) -> &OidcConfig {
    &self.cfg
  }

  pub fn status_snapshot(&self) -> OidcStatusSnapshot {
    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let client_secret_configured = self
      .cfg
      .client_secret_env
      .as_deref()
      .is_some_and(|name| std::env::var(name).is_ok_and(|v| !v.is_empty()));
    OidcStatusSnapshot {
      enabled: self.cfg.enabled,
      issuer_url: self.cfg.issuer_url.clone(),
      client_id: self.cfg.client_id.clone(),
      client_secret_configured,
      scopes: self.cfg.scopes.clone(),
      allowed_emails: self.cfg.allowed_emails.len(),
      allowed_domains: self.cfg.allowed_domains.len(),
      allowed_groups: self.cfg.allowed_groups.len(),
      groups_claim: self.cfg.groups_claim.clone(),
      active_sessions: st.sessions.len(),
      max_sessions: self.cfg.max_sessions,
      session_ttl_secs: self.cfg.session_ttl_secs,
      cookie_secure: self.cfg.cookie_secure.as_str().to_string(),
    }
  }

  pub fn clear_sessions(&self) -> usize {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let n = st.sessions.len();
    st.sessions.clear();
    n
  }

  pub fn active_sessions(&self) -> usize {
    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.sessions.len()
  }

  pub fn login_counts(&self) -> BTreeMap<String, u64> {
    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.logins.clone()
  }

  #[cfg(test)]
  pub(crate) fn insert_test_session(&self, id: &str, subject: &str, expires_at: u64) {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.sessions.insert(
      id.to_string(),
      OidcSession {
        subject: subject.to_string(),
        email: None,
        groups: Vec::new(),
        expires_at,
      },
    );
  }

  fn audit_event(
    &self,
    action: &str,
    actor: &str,
    target: impl Into<String>,
    outcome: &str,
    detail: Option<Value>,
  ) {
    if let Some(log) = &self.audit {
      let mut ev = AuditEvent::new(action, actor, target, outcome);
      if let Some(detail) = detail {
        ev = ev.with_detail(detail);
      }
      let _ = log.record(ev);
    }
  }

  fn report_upstream_error(&self, stage: &str, error: &str) {
    tracing::warn!("oidc {stage} error: {error}");
    self.audit_event(
      "oidc.metadata_error",
      "system",
      "oidc",
      "error",
      Some(serde_json::json!({"stage": stage, "error": error})),
    );
    if let Some(alerts) = &self.alerts {
      alerts.dispatch(Alert::new(
        "oidc.metadata_error",
        "error",
        format!("oidc {stage} error: {error}"),
      ));
    }
  }

  fn inc_login(&self, result: &str) {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    *st.logins.entry(result.to_string()).or_default() += 1;
  }

  async fn metadata(&self) -> Result<Metadata, String> {
    {
      let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(c) = &st.metadata
        && c.at.elapsed() < METADATA_TTL
      {
        return Ok(c.value.clone());
      }
    }
    let _guard = self.fetch_lock.lock().await;
    {
      let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(c) = &st.metadata
        && c.at.elapsed() < METADATA_TTL
      {
        return Ok(c.value.clone());
      }
    }
    let issuer = self.cfg.issuer_url.trim_end_matches('/');
    let url = format!("{issuer}/.well-known/openid-configuration");
    let resp = outbound_http::request(
      "GET",
      &url,
      &[("Accept".into(), "application/json".into())],
      None,
      HTTP_TIMEOUT,
      MAX_HTTP_BODY,
    )
    .await?;
    if !(200..300).contains(&resp.status) {
      return Err(format!("discovery returned http {}", resp.status));
    }
    let v: Value = serde_json::from_slice(&resp.body)
      .map_err(|_| "discovery response is not json".to_string())?;
    let issuer_meta = metadata_field(&v, "issuer")?;
    if issuer_meta.trim_end_matches('/') != issuer {
      return Err("discovery issuer mismatch".into());
    }
    let authorization_endpoint = metadata_field(&v, "authorization_endpoint")?;
    let token_endpoint = metadata_field(&v, "token_endpoint")?;
    let jwks_uri = metadata_field(&v, "jwks_uri")?;
    let issuer_https = issuer.starts_with("https://");
    validate_endpoint_scheme(&authorization_endpoint, issuer_https)?;
    validate_endpoint_scheme(&token_endpoint, issuer_https)?;
    validate_endpoint_scheme(&jwks_uri, issuer_https)?;
    for endpoint in [&authorization_endpoint, &token_endpoint, &jwks_uri] {
      outbound_http::parse_url(endpoint)?;
    }
    let _ = issuer_meta;
    let meta = Metadata {
      authorization_endpoint,
      token_endpoint,
      jwks_uri,
    };
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.metadata = Some(CachedMetadata {
      value: meta.clone(),
      at: Instant::now(),
    });
    Ok(meta)
  }

  async fn jwks(&self, meta: &Metadata, force: bool) -> Result<Jwks, String> {
    if !force {
      let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(c) = &st.jwks
        && c.at.elapsed() < METADATA_TTL
      {
        return Ok(c.value.clone());
      }
    }
    let _guard = self.fetch_lock.lock().await;
    if !force {
      let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(c) = &st.jwks
        && c.at.elapsed() < METADATA_TTL
      {
        return Ok(c.value.clone());
      }
    }
    let resp = outbound_http::request(
      "GET",
      &meta.jwks_uri,
      &[("Accept".into(), "application/json".into())],
      None,
      HTTP_TIMEOUT,
      MAX_HTTP_BODY,
    )
    .await?;
    if !(200..300).contains(&resp.status) {
      return Err(format!("jwks returned http {}", resp.status));
    }
    let v: Value =
      serde_json::from_slice(&resp.body).map_err(|_| "jwks response is not json".to_string())?;
    let parsed = Jwks::from_json(&v)?;
    if parsed.is_empty() {
      return Err("jwks contains no usable signing keys".into());
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.jwks = Some(CachedJwks {
      value: parsed.clone(),
      at: Instant::now(),
    });
    Ok(parsed)
  }

  fn blocked_for(&self, ip: IpAddr, now: u64) -> Option<u64> {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let entry = st.failures.get_mut(&ip)?;
    if entry.blocked_until > now {
      return Some(entry.blocked_until - now);
    }
    if entry.blocked_until != 0 || now.saturating_sub(entry.window_start) > FAILURE_WINDOW_SECS {
      st.failures.remove(&ip);
    }
    None
  }

  fn record_failure(&self, ip: IpAddr, now: u64) {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    if st.failures.len() > 4096 {
      st.failures.retain(|_, s| {
        s.blocked_until > now || now.saturating_sub(s.window_start) <= FAILURE_WINDOW_SECS
      });
    }
    let entry = st.failures.entry(ip).or_default();
    if entry.window_start == 0 || now.saturating_sub(entry.window_start) > FAILURE_WINDOW_SECS {
      entry.window_start = now;
      entry.failures = 0;
    }
    entry.failures = entry.failures.saturating_add(1);
    if entry.failures >= FAILURE_LIMIT {
      entry.blocked_until = now.saturating_add(FAILURE_BLOCK_SECS);
      entry.failures = 0;
      entry.window_start = 0;
    }
  }

  fn clear_failure(&self, ip: IpAddr) {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.failures.remove(&ip);
  }

  fn prune_pending(st: &mut State, now: u64) {
    st.pending
      .retain(|_, p| now.saturating_sub(p.created_at) < PENDING_TTL_SECS);
  }

  fn insert_pending(&self, state_key: String, pending: PendingLogin, now: u64) {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    Self::prune_pending(&mut st, now);
    if st.pending.len() >= PENDING_CAPACITY
      && let Some(oldest) = st
        .pending
        .iter()
        .min_by_key(|(_, p)| p.created_at)
        .map(|(k, _)| k.clone())
    {
      st.pending.remove(&oldest);
    }
    st.pending.insert(state_key, pending);
  }

  /// 开始登录流程：返回 IdP authorization_endpoint 重定向 URL。
  #[allow(clippy::too_many_arguments)]
  pub async fn begin_login(
    &self,
    tunnel: &str,
    scheme: &str,
    host_header: &str,
    next: Option<&str>,
    now: u64,
  ) -> Result<String, OidcError> {
    self
      .begin_login_with_callback(tunnel, (scheme, host_header, OIDC_CALLBACK_PATH), next, now)
      .await
  }

  pub async fn begin_login_with_callback(
    &self,
    tunnel: &str,
    redirect: (&str, &str, &str),
    next: Option<&str>,
    now: u64,
  ) -> Result<String, OidcError> {
    let (scheme, host_header, callback_path) = redirect;
    if !callback_path.starts_with('/')
      || callback_path.starts_with("//")
      || callback_path.bytes().any(|b| {
        b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'?' | b'#' | b'\\')
      })
    {
      return Err(OidcError::BadRequest("invalid_callback"));
    }
    if !self.enabled() {
      return Err(OidcError::Disabled);
    }
    let tunnel_prefix = tunnel_path_prefix(tunnel);
    let default_next = tunnel_prefix.clone().unwrap_or_else(|| "/".to_string());
    let next = match next {
      Some(n) => {
        let valid = validate_next_path(n).map_err(|_| OidcError::BadRequest("invalid_next"))?;
        let path = valid.split('?').next().unwrap_or(&valid);
        if !path_within_prefix(tunnel_prefix.as_deref(), path) {
          return Err(OidcError::BadRequest("invalid_next"));
        }
        valid
      }
      None => default_next,
    };
    let redirect_host =
      validate_redirect_host(host_header).map_err(|_| OidcError::BadRequest("invalid_host"))?;
    if scheme != "http" && scheme != "https" {
      return Err(OidcError::BadRequest("invalid_scheme"));
    }
    let meta = match self.metadata().await {
      Ok(m) => m,
      Err(e) => {
        self.report_upstream_error("discovery", &e);
        return Err(OidcError::Upstream("discovery"));
      }
    };
    let state_token = random_token(32).map_err(|_| OidcError::Capacity)?;
    let nonce = random_token(32).map_err(|_| OidcError::Capacity)?;
    let verifier = random_token(64).map_err(|_| OidcError::Capacity)?;
    let challenge = sha256_b64(verifier.as_bytes());
    let redirect_uri = format!(
      "{scheme}://{redirect_host}{}{callback_path}",
      tunnel_prefix.as_deref().unwrap_or("")
    );
    self.insert_pending(
      state_token.clone(),
      PendingLogin {
        tunnel: tunnel.to_string(),
        next,
        redirect_uri: redirect_uri.clone(),
        nonce: nonce.clone(),
        verifier,
        created_at: now,
      },
      now,
    );
    let scope = self.cfg.scopes.join(" ");
    let sep = if meta.authorization_endpoint.contains('?') {
      '&'
    } else {
      '?'
    };
    let url = format!(
      "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256&response_mode=query",
      meta.authorization_endpoint,
      url_encode(&self.cfg.client_id),
      url_encode(&redirect_uri),
      url_encode(&scope),
      url_encode(&state_token),
      url_encode(&nonce),
      url_encode(&challenge),
    );
    Ok(url)
  }

  async fn complete_callback_inner(
    &self,
    expected_tunnel: &str,
    query: Option<&str>,
    now: u64,
  ) -> Result<CallbackOutcome, ErrorCtx> {
    let params = parse_query_map(query);
    if params.contains_key("error") {
      return Err(ErrorCtx::new(OidcError::BadRequest("provider_error")));
    }
    let state = params
      .get("state")
      .filter(|s| !s.is_empty())
      .ok_or_else(|| ErrorCtx::new(OidcError::BadRequest("missing_state")))?;
    let code = params
      .get("code")
      .filter(|c| !c.is_empty() && c.len() <= 4096)
      .ok_or_else(|| ErrorCtx::new(OidcError::BadRequest("missing_code")))?;
    let pending = {
      let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      let Some(p) = st.pending.remove(state) else {
        return Err(ErrorCtx::new(OidcError::BadRequest("invalid_state")));
      };
      p
    };
    if now.saturating_sub(pending.created_at) >= PENDING_TTL_SECS {
      return Err(ErrorCtx::new(OidcError::BadRequest("state_expired")));
    }
    if pending.tunnel != expected_tunnel {
      return Err(ErrorCtx::new(OidcError::BadRequest("tunnel_mismatch")));
    }
    let pending_tunnel = pending.tunnel.clone();
    let fail = |err: OidcError| ErrorCtx {
      err,
      tunnel: Some(pending_tunnel.clone()),
    };
    let meta = match self.metadata().await {
      Ok(m) => m,
      Err(e) => {
        self.report_upstream_error("discovery", &e);
        return Err(fail(OidcError::Upstream("discovery")));
      }
    };
    let jwks = match self.jwks(&meta, false).await {
      Ok(j) => j,
      Err(e) => {
        self.report_upstream_error("jwks", &e);
        return Err(fail(OidcError::Upstream("jwks")));
      }
    };

    let form = [
      ("grant_type", "authorization_code"),
      ("code", code.as_str()),
      ("redirect_uri", pending.redirect_uri.as_str()),
      ("client_id", self.cfg.client_id.as_str()),
      ("code_verifier", pending.verifier.as_str()),
    ];
    let encoded = form
      .iter()
      .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
      .collect::<Vec<_>>()
      .join("&");
    let mut headers = vec![
      (
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
      ),
      ("Accept".to_string(), "application/json".to_string()),
    ];
    if let Some(env_name) = &self.cfg.client_secret_env {
      let secret = std::env::var(env_name).map_err(|_| {
        self.report_upstream_error("token", "client_secret_env is not set");
        fail(OidcError::Upstream("token_exchange"))
      })?;
      let basic = STANDARD.encode(format!("{}:{}", self.cfg.client_id, secret));
      headers.push(("Authorization".to_string(), format!("Basic {basic}")));
    }
    let resp = match outbound_http::request(
      "POST",
      &meta.token_endpoint,
      &headers,
      Some(encoded.as_bytes()),
      HTTP_TIMEOUT,
      MAX_HTTP_BODY,
    )
    .await
    {
      Ok(r) => r,
      Err(e) => {
        let msg = if e.contains("timed out") {
          "token exchange timed out"
        } else {
          "token exchange failed"
        };
        self.report_upstream_error("token", &e);
        return Err(fail(OidcError::Upstream(msg)));
      }
    };
    if !(200..300).contains(&resp.status) {
      return Err(fail(OidcError::Unauthorized("token_exchange_rejected")));
    }
    let token_json: Value = match serde_json::from_slice(&resp.body) {
      Ok(v) => v,
      Err(_) => return Err(fail(OidcError::Unauthorized("invalid_token_response"))),
    };
    let id_token = token_json
      .get("id_token")
      .and_then(Value::as_str)
      .filter(|s| !s.is_empty() && s.len() <= 128 * 1024)
      .ok_or_else(|| fail(OidcError::Unauthorized("missing_id_token")))?;

    let verified = match jwt::parse_and_verify(id_token, &jwks) {
      Ok(v) => v,
      Err(JwtError::UnknownKey) => {
        let fresh = match self.jwks(&meta, true).await {
          Ok(j) => j,
          Err(e) => {
            self.report_upstream_error("jwks", &e);
            return Err(fail(OidcError::Upstream("jwks")));
          }
        };
        jwt::parse_and_verify(id_token, &fresh).map_err(|e| match e {
          JwtError::UnknownKey => fail(OidcError::Unauthorized("unknown_key")),
          JwtError::Malformed => fail(OidcError::Unauthorized("malformed_token")),
          JwtError::UnsupportedAlg => fail(OidcError::Unauthorized("unsupported_alg")),
          JwtError::BadSignature => fail(OidcError::Unauthorized("bad_signature")),
        })?
      }
      Err(JwtError::Malformed) => return Err(fail(OidcError::Unauthorized("malformed_token"))),
      Err(JwtError::UnsupportedAlg) => {
        return Err(fail(OidcError::Unauthorized("unsupported_alg")));
      }
      Err(JwtError::BadSignature) => {
        return Err(fail(OidcError::Unauthorized("bad_signature")));
      }
    };
    let verified_claims =
      validate_claims(&self.cfg, &verified.claims, &pending.nonce, now).map_err(&fail)?;
    let subject = verified_claims.subject;
    let email = verified_claims.email;
    let groups = verified_claims.groups;

    // 创建会话（有界，清理过期）。
    let session_id = random_token(SESSION_ID_LEN).map_err(|_| fail(OidcError::Capacity))?;
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.sessions.retain(|_, s| s.expires_at > now);
    if st.sessions.len() >= self.cfg.max_sessions {
      return Err(fail(OidcError::Capacity));
    }
    st.sessions.insert(
      session_id.clone(),
      OidcSession {
        subject: subject.clone(),
        email: email.clone(),
        groups,
        expires_at: now.saturating_add(self.cfg.session_ttl_secs),
      },
    );
    Ok(CallbackOutcome {
      session_id,
      next: pending.next,
      subject,
      email,
      tunnel: pending_tunnel,
      max_age_secs: self.cfg.session_ttl_secs,
    })
  }

  pub async fn complete_callback(
    &self,
    expected_tunnel: &str,
    query: Option<&str>,
    peer_ip: IpAddr,
    now: u64,
  ) -> Result<CallbackOutcome, OidcError> {
    if !self.enabled() {
      return Err(OidcError::Disabled);
    }
    if let Some(remaining) = self.blocked_for(peer_ip, now) {
      self.inc_login("rate_limited");
      return Err(OidcError::RateLimited {
        retry_after_secs: remaining.max(1),
      });
    }
    match self
      .complete_callback_inner(expected_tunnel, query, now)
      .await
    {
      Ok(outcome) => {
        self.clear_failure(peer_ip);
        self.inc_login("ok");
        let actor = outcome
          .email
          .clone()
          .unwrap_or_else(|| outcome.subject.clone());
        self.audit_event(
          "oidc.login",
          &actor,
          format!("tunnel:{}", outcome.tunnel),
          "ok",
          Some(serde_json::json!({
            "client_ip": peer_ip.to_string(),
            "email": outcome.email,
            "sub": outcome.subject,
          })),
        );
        Ok(outcome)
      }
      Err(ctx) => {
        self.record_failure(peer_ip, now);
        let result = ctx.err.metric_result();
        self.inc_login(result);
        self.audit_event(
          "oidc.login",
          "anonymous",
          ctx
            .tunnel
            .as_deref()
            .map(|t| format!("tunnel:{t}"))
            .unwrap_or_else(|| "oidc".to_string()),
          "denied",
          Some(serde_json::json!({
            "client_ip": peer_ip.to_string(),
            "reason": ctx.err.reason_label(),
          })),
        );
        Err(ctx.err)
      }
    }
  }

  pub fn session_identity(&self, session_id: &str, now: u64) -> Option<SessionIdentity> {
    if session_id.is_empty() {
      return None;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let valid = st
      .sessions
      .get(session_id)
      .filter(|s| s.expires_at > now)
      .map(|s| SessionIdentity {
        subject: s.subject.clone(),
        email: s.email.clone(),
        groups: s.groups.clone(),
      });
    if valid.is_none() {
      st.sessions.remove(session_id);
    }
    valid
  }

  pub fn session_expires_at(&self, session_id: &str) -> Option<u64> {
    self
      .state
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .sessions
      .get(session_id)
      .map(|s| s.expires_at)
  }

  pub fn validate_session(&self, session_id: &str, now: u64) -> bool {
    self.session_identity(session_id, now).is_some()
  }

  pub fn logout(&self, session_id: &str, peer_ip: IpAddr, now: u64) -> bool {
    if session_id.is_empty() {
      return false;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let removed = st.sessions.remove(session_id);
    drop(st);
    if let Some(session) = removed {
      let actor = session
        .email
        .clone()
        .unwrap_or_else(|| session.subject.clone());
      self.audit_event(
        "oidc.logout",
        &actor,
        "oidc",
        "ok",
        Some(serde_json::json!({"client_ip": peer_ip.to_string()})),
      );
      let _ = now;
      true
    } else {
      false
    }
  }

  pub fn metrics_prometheus(&self) -> String {
    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = String::new();
    out.push_str("# TYPE intrax_oidc_enabled gauge\n");
    out.push_str(&format!(
      "intrax_oidc_enabled {}\n",
      if self.cfg.enabled { 1 } else { 0 }
    ));
    out.push_str("# TYPE intrax_oidc_sessions_active gauge\n");
    out.push_str(&format!(
      "intrax_oidc_sessions_active {}\n",
      st.sessions.len()
    ));
    out.push_str("# TYPE intrax_oidc_logins_total counter\n");
    for result in ["ok", "denied", "error", "rate_limited"] {
      let n = st.logins.get(result).copied().unwrap_or(0);
      out.push_str(&format!(
        "intrax_oidc_logins_total{{result=\"{result}\"}} {n}\n"
      ));
    }
    out
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn base_cfg(issuer: &str) -> OidcConfig {
    OidcConfig {
      enabled: true,
      issuer_url: issuer.to_string(),
      client_id: "client-1".into(),
      scopes: vec!["openid".into(), "email".into()],
      session_ttl_secs: 600,
      max_sessions: 100,
      ..OidcConfig::default()
    }
  }

  fn claims(now: i64) -> Value {
    serde_json::json!({
      "iss": "https://idp.example.com",
      "sub": "user-123",
      "aud": "client-1",
      "exp": now + 300,
      "iat": now,
      "nonce": "n1",
      "email": "alice@example.com",
      "groups": ["devs", "ops"]
    })
  }

  #[test]
  fn pkce_challenge_and_query_helpers() {
    // RFC 7636 appendix B 向量
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    assert_eq!(
      sha256_b64(verifier.as_bytes()),
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let map = parse_query_map(Some("code=a%2Bb&state=s+1&empty="));
    assert_eq!(map.get("code").map(String::as_str), Some("a+b"));
    assert_eq!(map.get("state").map(String::as_str), Some("s 1"));
    assert_eq!(url_encode("a b/c"), "a%20b%2Fc");
    assert!(is_oidc_reserved_path(OIDC_CALLBACK_PATH));
    assert_eq!(
      redact_oidc_path("/.well-known/intrax/oidc/callback?x=1"),
      "/.well-known/intrax/oidc/<redacted>"
    );
    assert!(!is_oidc_reserved_path("/other"));
    assert!(validate_redirect_host("app.example.com:8443").is_ok());
    assert!(validate_redirect_host("bad host").is_err());
    assert!(validate_redirect_host("evil.com/path").is_err());
  }

  #[test]
  fn validate_claims_enforces_issuer_audience_time_nonce_and_whitelists() {
    let now = 1_800_000_000u64;
    let cfg = base_cfg("https://idp.example.com");
    let good = validate_claims(&cfg, &claims(now as i64), "n1", now).unwrap();
    assert_eq!(good.subject, "user-123");
    assert_eq!(good.email.as_deref(), Some("alice@example.com"));
    assert_eq!(good.groups, vec!["devs", "ops"]);

    let mut c = claims(now as i64);
    c["iss"] = Value::String("https://evil.example.com".into());
    assert_eq!(
      validate_claims(&cfg, &c, "n1", now),
      Err(OidcError::Unauthorized("issuer_mismatch"))
    );
    let mut c = claims(now as i64);
    c["aud"] = serde_json::json!(["other", "client-1"]);
    assert!(validate_claims(&cfg, &c, "n1", now).is_ok());
    c["aud"] = Value::String("other".into());
    assert_eq!(
      validate_claims(&cfg, &c, "n1", now),
      Err(OidcError::Unauthorized("audience_mismatch"))
    );
    let mut c = claims(now as i64);
    c["exp"] = Value::from(now as i64 - 120);
    assert_eq!(
      validate_claims(&cfg, &c, "n1", now),
      Err(OidcError::Unauthorized("token_expired"))
    );
    let mut c = claims(now as i64);
    c["nbf"] = Value::from(now as i64 + 120);
    assert_eq!(
      validate_claims(&cfg, &c, "n1", now),
      Err(OidcError::Unauthorized("token_not_yet_valid"))
    );
    let c = claims(now as i64);
    assert_eq!(
      validate_claims(&cfg, &c, "other", now),
      Err(OidcError::Unauthorized("nonce_mismatch"))
    );
    let mut c = claims(now as i64);
    c.as_object_mut().unwrap().remove("sub");
    assert_eq!(
      validate_claims(&cfg, &c, "n1", now),
      Err(OidcError::Unauthorized("missing_sub"))
    );

    let mut cfg_domain = cfg.clone();
    cfg_domain.allowed_domains = vec!["corp.example.com".into()];
    assert_eq!(
      validate_claims(&cfg_domain, &claims(now as i64), "n1", now),
      Err(OidcError::Forbidden("domain_not_allowed"))
    );
    let mut cfg_email = cfg.clone();
    cfg_email.allowed_emails = vec!["ALICE@example.com".into()];
    assert!(validate_claims(&cfg_email, &claims(now as i64), "n1", now).is_ok());
    cfg_email.allowed_emails = vec!["bob@example.com".into()];
    assert_eq!(
      validate_claims(&cfg_email, &claims(now as i64), "n1", now),
      Err(OidcError::Forbidden("email_not_allowed"))
    );
    let mut cfg_groups = cfg.clone();
    cfg_groups.allowed_groups = vec!["admins".into()];
    assert_eq!(
      validate_claims(&cfg_groups, &claims(now as i64), "n1", now),
      Err(OidcError::Forbidden("group_not_allowed"))
    );
    cfg_groups.allowed_groups = vec!["ops".into()];
    cfg_groups.groups_claim = "realm.groups".into();
    let mut c = claims(now as i64);
    c.as_object_mut().unwrap().remove("groups");
    c["realm"] = serde_json::json!({"groups": ["ops"]});
    let v = validate_claims(&cfg_groups, &c, "n1", now).unwrap();
    assert_eq!(v.groups, vec!["ops"]);
    // 多个白名单之间为 AND
    cfg_groups.allowed_domains = vec!["other.example.com".into()];
    assert_eq!(
      validate_claims(&cfg_groups, &c, "n1", now),
      Err(OidcError::Forbidden("domain_not_allowed"))
    );
  }

  #[test]
  fn session_lifecycle_expiry_and_logout() {
    let svc = OidcService::new(base_cfg("https://idp.example.com"));
    assert!(!svc.validate_session("missing", 100));
    svc.insert_test_session("s1", "alice", 1_000);
    assert_eq!(svc.status_snapshot().active_sessions, 1);
    assert!(svc.validate_session("s1", 999));
    let ident = svc.session_identity("s1", 999).unwrap();
    assert_eq!(ident.subject, "alice");
    assert_eq!(ident.email, None);
    assert!(ident.groups.is_empty());
    assert!(!svc.validate_session("s1", 1_000));
    assert_eq!(svc.status_snapshot().active_sessions, 0);

    svc.insert_test_session("s2", "bob", 2_000);
    assert!(svc.logout("s2", "127.0.0.1".parse().unwrap(), 500));
    assert!(!svc.logout("s2", "127.0.0.1".parse().unwrap(), 500));
    assert!(!svc.validate_session("s2", 500));
    assert_eq!(svc.status_snapshot().active_sessions, 0);
    assert_eq!(svc.clear_sessions(), 0);
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn begin_login_redirects_to_discovery_authorization_endpoint() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let issuer_task = issuer.clone();
    let task = tokio::spawn(async move {
      let Ok((mut s, _)) = listener.accept().await else {
        return;
      };
      let mut buf = [0u8; 2048];
      let _ = s.read(&mut buf).await;
      let body = serde_json::json!({
        "issuer": issuer_task,
        "authorization_endpoint": format!("{issuer_task}/authorize"),
        "token_endpoint": format!("{issuer_task}/token"),
        "jwks_uri": format!("{issuer_task}/jwks"),
      })
      .to_string();
      let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
      );
      let _ = s.write_all(resp.as_bytes()).await;
    });
    let svc = OidcService::new(base_cfg(&issuer));
    let now = 1_800_000_000u64;
    let url = svc
      .begin_login(
        "http:app.example.com",
        "http",
        "app.example.com",
        Some("/private?x=1"),
        now,
      )
      .await
      .unwrap();
    assert!(url.starts_with(&format!("{issuer}/authorize?")));
    assert!(url.contains("response_type=code"));
    assert!(url.contains("client_id=client-1"));
    assert!(url.contains(
      "redirect_uri=http%3A%2F%2Fapp.example.com%2F.well-known%2Fintrax%2Foidc%2Fcallback"
    ));
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains("scope=openid%20email"));
    assert!(url.contains("state="));
    assert!(url.contains("nonce="));
    let err = svc
      .begin_login(
        "http:app.example.com",
        "http",
        "app.example.com",
        Some("//evil.com"),
        now,
      )
      .await
      .unwrap_err();
    assert_eq!(err, OidcError::BadRequest("invalid_next"));
    assert!(matches!(
      svc
        .begin_login("http:app.example.com", "http", "bad host", None, now)
        .await,
      Err(OidcError::BadRequest("invalid_host"))
    ));
    // 路径前缀隧道：回调 URI 含前缀、默认 next 回到前缀、next 不得越出前缀
    let url = svc
      .begin_login(
        "http:app.example.com/docs",
        "http",
        "app.example.com",
        None,
        now,
      )
      .await
      .unwrap();
    let parsed = parse_query_map(url.split_once('?').map(|(_, q)| q));
    assert_eq!(parsed.get("state").map(|s| !s.is_empty()), Some(true));
    assert_eq!(
      parsed.get("redirect_uri").map(String::as_str),
      Some("http://app.example.com/docs/.well-known/intrax/oidc/callback")
    );
    assert!(
      svc
        .begin_login(
          "http:app.example.com/docs",
          "http",
          "app.example.com",
          Some("/docs/private?x=1"),
          now,
        )
        .await
        .is_ok()
    );
    assert_eq!(
      svc
        .begin_login(
          "http:app.example.com/docs",
          "http",
          "app.example.com",
          Some("/other"),
          now,
        )
        .await
        .unwrap_err(),
      OidcError::BadRequest("invalid_next")
    );
    task.abort();
  }
}
