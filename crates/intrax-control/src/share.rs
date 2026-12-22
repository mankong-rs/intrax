//! v0.9 临时分享链接与访客会话：shares.json（0600 原子写/mtime 热加载）、
//! 一次性 token（仅存 SHA-256）、TTL/次数/撤销、内存会话与兑换防爆破。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use intrax_core::config::ShareConfig;
use intrax_core::constant_time_eq;
use intrax_core::tunnel::{DomainRoute, parse_domain_route};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::alerts::{Alert, AlertDispatcher};
use crate::audit::{AuditEvent, AuditLog};

pub const SHARES_FILE_VERSION: u32 = 1;
pub const SHARE_TOKEN_LEN: usize = 32;
pub const SHARE_SESSION_LEN: usize = 32;
pub const SHARE_COOKIE_NAME: &str = "intrax_share";
pub const SHARE_PATH_PREFIX: &str = "/.well-known/intrax/share/";

const SHARE_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const SHARE_FAILURE_LIMIT: u32 = 10;
const SHARE_FAILURE_BLOCK: Duration = Duration::from_secs(60);

fn hex_encode(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    out.push_str(&format!("{b:02x}"));
  }
  out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
  if !s.len().is_multiple_of(2) {
    return None;
  }
  let bytes = s.as_bytes();
  let mut out = Vec::with_capacity(s.len() / 2);
  for pair in bytes.chunks(2) {
    let hi = (pair[0] as char).to_digit(16)?;
    let lo = (pair[1] as char).to_digit(16)?;
    out.push(((hi << 4) | lo) as u8);
  }
  Some(out)
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
  let mut out = vec![0u8; n];
  SystemRandom::new()
    .fill(&mut out)
    .map_err(|_| "system random unavailable".to_string())?;
  Ok(out)
}

fn sha256_hex(input: &[u8]) -> String {
  let digest = digest::digest(&digest::SHA256, input);
  hex_encode(digest.as_ref())
}

fn now_system_unix() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn parse_share_tunnel(tunnel: &str) -> Result<(&str, DomainRoute), String> {
  let Some((scheme, rest)) = tunnel.split_once(':') else {
    return Err("share tunnel must be http:<domain> or https:<domain>".into());
  };
  if scheme != "http" && scheme != "https" {
    return Err("share tunnel must be http:<domain> or https:<domain>".into());
  }
  if rest.is_empty() || rest.len() > 512 {
    return Err("share tunnel has invalid domain".into());
  }
  let route =
    parse_domain_route(rest).map_err(|_| "share tunnel has invalid domain".to_string())?;
  if route.is_wildcard() {
    return Err(
      "share tunnel must not use wildcard domain (share links require a concrete host)".into(),
    );
  }
  Ok((scheme, route))
}

/// 校验隧道 metrics id 属于 HTTP/HTTPS 终结精确 host 隧道（可选路径前缀；不支持通配符）。
pub fn validate_share_tunnel(tunnel: &str) -> Result<(), String> {
  parse_share_tunnel(tunnel).map(|_| ())
}

/// 从 HTTP/HTTPS metrics id 提取路径前缀（如 `http:app.example.com/docs` → `/docs`）。
pub(crate) fn tunnel_path_prefix(tunnel: &str) -> Option<String> {
  let (scheme, rest) = tunnel.split_once(':')?;
  if scheme != "http" && scheme != "https" {
    return None;
  }
  parse_domain_route(rest).ok().and_then(|r| r.path_prefix)
}

/// 分享链接触发路径（保留命名空间 `/.well-known/intrax/share/<token>`）。
pub fn share_token_from_path(path: &str) -> Option<&str> {
  let token = path.strip_prefix(SHARE_PATH_PREFIX)?;
  if token.is_empty() || token.contains('/') || token.len() > 256 {
    return None;
  }
  Some(token)
}

/// 请求路径是否属于分享保留命名空间（用于 Inspector 脱敏 token）。
pub fn is_share_reserved_path(path: &str) -> bool {
  path.starts_with(SHARE_PATH_PREFIX)
}

/// 将保留路径替换为不含 token 的占位符。
pub fn redact_share_path(path: &str) -> String {
  if is_share_reserved_path(path) {
    format!("{SHARE_PATH_PREFIX}<redacted>")
  } else {
    path.to_string()
  }
}

fn percent_decode(input: &str) -> String {
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'%'
      && i + 2 < bytes.len()
      && let (Some(hi), Some(lo)) = (
        (bytes[i + 1] as char).to_digit(16),
        (bytes[i + 2] as char).to_digit(16),
      )
    {
      out.push(((hi << 4) | lo) as u8);
      i += 3;
      continue;
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).into_owned()
}

/// 规范化可选分享路径前缀：None/`/` 表示整个隧道；返回 `Some("/prefix")` 时仅授权该前缀。
pub fn normalize_share_path_prefix(raw: Option<&str>) -> Result<Option<String>, String> {
  let Some(raw) = raw else {
    return Ok(None);
  };
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("path_prefix must not be empty (omit for all paths)".into());
  }
  if !trimmed.starts_with('/')
    || trimmed.starts_with("//")
    || trimmed.contains('?')
    || trimmed.contains('#')
    || trimmed.len() > 256
    || trimmed.chars().any(|c| c.is_control() || c == '\\')
  {
    return Err("path_prefix must be an absolute path without query/fragment/control chars".into());
  }
  if trimmed.split('/').any(|seg| seg == ".." || seg == ".") {
    return Err("path_prefix must not contain traversal segments".into());
  }
  let normalized = trimmed.trim_end_matches('/');
  if normalized.is_empty() || normalized == "/" {
    return Ok(None);
  }
  Ok(Some(normalized.to_string()))
}

pub fn path_within_prefix(prefix: Option<&str>, path: &str) -> bool {
  let Some(prefix) = prefix else {
    return true;
  };
  if prefix == "/" {
    return true;
  }
  path == prefix
    || path
      .strip_prefix(prefix)
      .is_some_and(|rest| rest.starts_with('/'))
}

/// 解析并校验 `?next=`：仅允许站内相对路径；未提供时返回 None。
pub fn parse_next_path(query: Option<&str>) -> Result<Option<String>, String> {
  let Some(query) = query else {
    return Ok(None);
  };
  let mut raw = None;
  for pair in query.split('&') {
    let Some((k, v)) = pair.split_once('=') else {
      continue;
    };
    if percent_decode(k) == "next" {
      raw = Some(v.to_string());
      break;
    }
  }
  let Some(raw) = raw else {
    return Ok(None);
  };
  let decoded = percent_decode(&raw);
  validate_next_path(&decoded).map(Some)
}

pub(crate) fn validate_next_path(next: &str) -> Result<String, String> {
  if !next.starts_with('/') || next.starts_with("//") || next.starts_with("/\\") {
    return Err("next must be a relative path".into());
  }
  if next.len() > 2048
    || next
      .chars()
      .any(|c| c.is_control() || c == '\\' || c == '#')
  {
    return Err("next contains invalid characters".into());
  }
  let path_part = next.split('?').next().unwrap_or(next);
  if path_part
    .split('/')
    .any(|segment| segment == ".." || segment == ".")
  {
    return Err("next must not contain traversal segments".into());
  }
  Ok(next.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRecord {
  pub id: String,
  pub tunnel: String,
  #[serde(default)]
  pub label: String,
  #[serde(default)]
  pub path_prefix: Option<String>,
  pub token_sha256: String,
  pub created_at: u64,
  pub created_by: String,
  pub expires_at: u64,
  #[serde(default)]
  pub max_uses: Option<u32>,
  #[serde(default)]
  pub used_total: u32,
  #[serde(default)]
  pub last_used_at: Option<u64>,
  #[serde(default)]
  pub revoked_at: Option<u64>,
}

impl ShareRecord {
  pub fn status_at(&self, now: u64) -> &'static str {
    if self.revoked_at.is_some() {
      "revoked"
    } else if self.expires_at <= now {
      "expired"
    } else if self.max_uses.is_some_and(|m| self.used_total >= m) {
      "exhausted"
    } else {
      "active"
    }
  }

  pub fn is_active_at(&self, now: u64) -> bool {
    self.status_at(now) == "active"
  }

  pub fn view(&self, now: u64) -> ShareView {
    ShareView {
      id: self.id.clone(),
      tunnel: self.tunnel.clone(),
      label: self.label.clone(),
      path_prefix: self.path_prefix.clone(),
      created_at: self.created_at,
      created_by: self.created_by.clone(),
      expires_at: self.expires_at,
      max_uses: self.max_uses,
      used_total: self.used_total,
      last_used_at: self.last_used_at,
      revoked_at: self.revoked_at,
      status: self.status_at(now).to_string(),
    }
  }
}

/// 对外 API/面板视图：不包含 token 或 token_sha256。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareView {
  pub id: String,
  pub tunnel: String,
  pub label: String,
  pub path_prefix: Option<String>,
  pub created_at: u64,
  pub created_by: String,
  pub expires_at: u64,
  pub max_uses: Option<u32>,
  pub used_total: u32,
  pub last_used_at: Option<u64>,
  pub revoked_at: Option<u64>,
  pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharesFile {
  pub version: u32,
  #[serde(default)]
  pub shares: Vec<ShareRecord>,
}

impl Default for SharesFile {
  fn default() -> Self {
    Self {
      version: SHARES_FILE_VERSION,
      shares: Vec::new(),
    }
  }
}

fn validate_shares_file(file: &SharesFile) -> Result<(), String> {
  if file.version != SHARES_FILE_VERSION {
    return Err(format!("unsupported shares.json version {}", file.version));
  }
  let mut ids = std::collections::BTreeSet::new();
  let mut hashes = std::collections::BTreeSet::new();
  for s in &file.shares {
    if s.id.is_empty()
      || s.id.len() > 64
      || s.id.chars().any(|c| c.is_control() || c.is_whitespace())
    {
      return Err("invalid share id".into());
    }
    if !ids.insert(s.id.as_str()) {
      return Err(format!("duplicate share id {}", s.id));
    }
    validate_share_tunnel(&s.tunnel)?;
    if s.token_sha256.len() != 64 || hex_decode(&s.token_sha256).is_none() {
      return Err(format!("invalid token_sha256 for share {}", s.id));
    }
    if !hashes.insert(s.token_sha256.to_ascii_lowercase()) {
      return Err(format!("duplicate token_sha256 for share {}", s.id));
    }
    if s.max_uses == Some(0) || s.max_uses.is_some_and(|v| v > 100_000) {
      return Err(format!("invalid max_uses for share {}", s.id));
    }
    if s.label.chars().any(char::is_control) || s.label.len() > 128 {
      return Err(format!("invalid label for share {}", s.id));
    }
    let normalized = normalize_share_path_prefix(s.path_prefix.as_deref())
      .map_err(|e| format!("invalid path_prefix for share {}: {e}", s.id))?;
    if normalized != s.path_prefix {
      return Err(format!("unnormalized path_prefix for share {}", s.id));
    }
  }
  Ok(())
}

fn read_shares_file(path: &Path) -> Result<SharesFile, String> {
  match std::fs::read_to_string(path) {
    Ok(text) => {
      let file: SharesFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
      validate_shares_file(&file)?;
      Ok(file)
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SharesFile::default()),
    Err(e) => Err(e.to_string()),
  }
}

fn write_atomic(path: &Path, contents: &str) -> Result<(), String> {
  use std::io::Write;
  static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
  let dir = path.parent().unwrap_or_else(|| Path::new("."));
  if !dir.as_os_str().is_empty() {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
  }
  let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let tmp = dir.join(format!(
    ".shares.json.{}.{}.{}.tmp",
    std::process::id(),
    SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0),
    seq
  ));
  {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
    f.write_all(contents.as_bytes())
      .map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
  }
  std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  #[cfg(unix)]
  if let Ok(d) = std::fs::File::open(dir) {
    let _ = d.sync_all();
  }
  Ok(())
}

fn write_shares_file(path: &Path, file: &SharesFile) -> Result<(), String> {
  validate_shares_file(file)?;
  let json = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
  write_atomic(path, &json)
}

#[derive(Debug, Clone)]
pub struct CreateShareInput {
  pub tunnel: String,
  pub label: Option<String>,
  pub path_prefix: Option<String>,
  pub ttl_secs: u64,
  pub max_uses: Option<u32>,
  pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ShareStatusSnapshot {
  pub enabled: bool,
  pub redemptions_success_total: u64,
  pub redemptions_failure_total: u64,
  pub sessions_active: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreatedShare {
  pub share: ShareView,
  pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedeemError {
  Disabled,
  NotFound,
  Gone,
  InvalidTarget,
  Capacity,
  Persist(String),
}

impl RedeemError {
  pub fn as_str(&self) -> &'static str {
    match self {
      Self::Disabled => "disabled",
      Self::NotFound => "not_found",
      Self::Gone => "gone",
      Self::InvalidTarget => "invalid_target",
      Self::Capacity => "capacity",
      Self::Persist(_) => "persist",
    }
  }
}

#[derive(Debug, Clone)]
pub struct RedeemOutcome {
  pub share: ShareView,
  pub session_id: String,
  pub max_age_secs: u64,
  pub redirect_to: String,
}

#[derive(Debug, Clone)]
struct ShareSession {
  share_id: String,
  tunnel: String,
  expires_at: u64,
}

struct ShareState {
  file: SharesFile,
  mtime: Option<SystemTime>,
  sessions: HashMap<String, ShareSession>,
}

#[derive(Default)]
struct FailureState {
  window_start: Option<Instant>,
  failures: u32,
  blocked_until: Option<Instant>,
}

#[derive(Clone)]
pub struct ShareService {
  cfg: Arc<RwLock<ShareConfig>>,
  path: PathBuf,
  state: std::sync::Arc<Mutex<ShareState>>,
  failures: std::sync::Arc<Mutex<HashMap<std::net::IpAddr, FailureState>>>,
  redemptions_ok: std::sync::Arc<AtomicU64>,
  redemptions_failure: std::sync::Arc<AtomicU64>,
  audit: Option<AuditLog>,
  alerts: Option<AlertDispatcher>,
}

impl ShareService {
  /// 打开分享服务（加载 `shares.json`；文件损坏则返回错误）。
  pub fn open(cfg: ShareConfig) -> Result<Self, String> {
    let path = PathBuf::from(&cfg.registry_file);
    let file = read_shares_file(&path)?;
    let mtime = std::fs::metadata(&path)
      .ok()
      .and_then(|m| m.modified().ok());
    Ok(Self {
      cfg: Arc::new(RwLock::new(cfg)),
      path,
      state: std::sync::Arc::new(Mutex::new(ShareState {
        file,
        mtime,
        sessions: HashMap::new(),
      })),
      failures: std::sync::Arc::new(Mutex::new(HashMap::new())),
      redemptions_ok: std::sync::Arc::new(AtomicU64::new(0)),
      redemptions_failure: std::sync::Arc::new(AtomicU64::new(0)),
      audit: None,
      alerts: None,
    })
  }

  /// 构造禁用状态服务（不做文件读取/写入）。
  pub fn disabled(cfg: ShareConfig) -> Self {
    let path = PathBuf::from(&cfg.registry_file);
    Self {
      cfg: Arc::new(RwLock::new(cfg)),
      path,
      state: std::sync::Arc::new(Mutex::new(ShareState {
        file: SharesFile::default(),
        mtime: None,
        sessions: HashMap::new(),
      })),
      failures: std::sync::Arc::new(Mutex::new(HashMap::new())),
      redemptions_ok: std::sync::Arc::new(AtomicU64::new(0)),
      redemptions_failure: std::sync::Arc::new(AtomicU64::new(0)),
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

  pub fn config(&self) -> ShareConfig {
    self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
  }

  pub fn path(&self) -> &Path {
    &self.path
  }

  pub fn enabled(&self) -> bool {
    self.cfg.read().unwrap_or_else(|e| e.into_inner()).enabled
  }

  /// v0.20：校验可热更新的分享配置；registry_file 路径变更仍需重启。
  pub fn validate_update(&self, next: &ShareConfig) -> Result<(), String> {
    self.validate_update_fields(next)?;
    if next.enabled && !self.enabled() {
      read_shares_file(&self.path)?;
    }
    Ok(())
  }

  fn validate_update_fields(&self, next: &ShareConfig) -> Result<(), String> {
    next.validate().map_err(|e| e.to_string())?;
    if Path::new(&next.registry_file) != self.path.as_path() {
      return Err("share.registry_file changes require restart".into());
    }
    Ok(())
  }

  /// v0.20：应用运行时分享配置。关闭时清空内存会话，保留磁盘记录。
  pub fn update_config(&self, next: ShareConfig) -> Result<(), String> {
    self.validate_update_fields(&next)?;
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = self.cfg.write().unwrap_or_else(|e| e.into_inner());
    if cfg.enabled && !next.enabled {
      st.sessions.clear();
    } else if !cfg.enabled && next.enabled {
      let file = read_shares_file(&self.path)?;
      st.mtime = std::fs::metadata(&self.path)
        .ok()
        .and_then(|m| m.modified().ok());
      st.file = file;
    }
    *cfg = next;
    Ok(())
  }

  fn reload_locked(&self, st: &mut ShareState) {
    let mtime = std::fs::metadata(&self.path)
      .ok()
      .and_then(|m| m.modified().ok());
    if st.mtime == mtime && (mtime.is_some() || !self.path.exists()) {
      return;
    }
    match read_shares_file(&self.path) {
      Ok(file) => {
        st.file = file;
        st.mtime = mtime;
        // 清理已不再有效/被移除的会话（撤销/过期在请求校验时也会再次检查）。
        st.sessions
          .retain(|_, session| st.file.shares.iter().any(|s| s.id == session.share_id));
      }
      Err(e) => {
        st.mtime = mtime;
        tracing::warn!("share registry reload failed (keeping old): {e}");
        if let Some(audit) = &self.audit {
          let _ = audit.record(
            AuditEvent::new("share.registry_reload_failed", "system", "share", "error")
              .with_detail(serde_json::json!({"error": e})),
          );
        }
        if let Some(alerts) = &self.alerts {
          alerts.dispatch(Alert::new(
            "share.registry_reload_failed",
            "error",
            format!("share registry reload failed (keeping old): {e}"),
          ));
        }
      }
    }
  }

  fn purge_expired_sessions(st: &mut ShareState, now: u64) {
    st.sessions.retain(|_, s| s.expires_at > now);
  }

  pub fn create(&self, input: CreateShareInput, now: u64) -> Result<CreatedShare, String> {
    let cfg = self.config();
    if !cfg.enabled {
      return Err("share not enabled".into());
    }
    let (scheme, route) = parse_share_tunnel(&input.tunnel)?;
    let normalized_tunnel = format!("{scheme}:{}", route.route_domain());
    if input.ttl_secs == 0 || input.ttl_secs > cfg.max_ttl_secs {
      return Err(format!(
        "ttl_secs must be 1..={} (share.max_ttl_secs)",
        cfg.max_ttl_secs
      ));
    }
    if let Some(max) = input.max_uses
      && (max == 0 || max > 100_000)
    {
      return Err("max_uses must be 1..=100000".into());
    }
    let label = input.label.unwrap_or_default();
    if label.len() > 128 || label.chars().any(char::is_control) {
      return Err("label must be <=128 chars without control characters".into());
    }
    let path_prefix = normalize_share_path_prefix(input.path_prefix.as_deref())?;
    if let Some(prefix) = &path_prefix
      && !path_within_prefix(route.path_prefix.as_deref(), prefix)
    {
      return Err(format!(
        "path_prefix must be within tunnel path prefix {}",
        route.path_prefix.as_deref().unwrap_or("/")
      ));
    }
    if input.created_by.is_empty() || input.created_by.len() > 128 {
      return Err("created_by must be 1..=128 chars".into());
    }
    let token = {
      let bytes = random_bytes(SHARE_TOKEN_LEN)?;
      base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    };
    let token_hash = sha256_hex(token.as_bytes());
    let id = loop {
      let bytes = random_bytes(4)?;
      let candidate = format!("sh_{}", hex_encode(&bytes));
      let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      if !st.file.shares.iter().any(|s| s.id == candidate) {
        break candidate;
      }
    };
    let public_port = if scheme == "https" {
      cfg.public_https_port
    } else {
      cfg.public_http_port
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port_suffix = match public_port {
      Some(port) if port != default_port => format!(":{port}"),
      _ => String::new(),
    };
    let tunnel_prefix = route.path_prefix.as_deref().unwrap_or("");
    let url = format!(
      "{scheme}://{}{port_suffix}{tunnel_prefix}{SHARE_PATH_PREFIX}{token}",
      route.host
    );
    let record = ShareRecord {
      id: id.clone(),
      tunnel: normalized_tunnel,
      label: label.clone(),
      path_prefix: path_prefix.clone(),
      token_sha256: token_hash,
      created_at: now,
      created_by: input.created_by.clone(),
      expires_at: now.saturating_add(input.ttl_secs),
      max_uses: input.max_uses,
      used_total: 0,
      last_used_at: None,
      revoked_at: None,
    };
    {
      let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      self.reload_locked(&mut st);
      let mut next = st.file.clone();
      if next.shares.iter().any(|s| s.id == id) {
        return Err("share id collision".into());
      }
      next.shares.push(record.clone());
      write_shares_file(&self.path, &next)?;
      st.file = next;
      st.mtime = std::fs::metadata(&self.path)
        .ok()
        .and_then(|m| m.modified().ok());
    }
    if let Some(audit) = &self.audit {
      let _ = audit.record(
        AuditEvent::new(
          "share.create",
          &input.created_by,
          format!("share:{id}"),
          "ok",
        )
        .with_detail(serde_json::json!({
            "tunnel": record.tunnel,
            "label": record.label,
            "expires_at": record.expires_at,
            "max_uses": record.max_uses,
        })),
      );
    }
    Ok(CreatedShare {
      share: record.view(now),
      url,
    })
  }

  pub fn list(&self, now: u64) -> Result<Vec<ShareView>, String> {
    if !self.enabled() {
      return Err("share not enabled".into());
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    self.reload_locked(&mut st);
    let mut out: Vec<ShareView> = st.file.shares.iter().map(|s| s.view(now)).collect();
    out.sort_by(|a, b| {
      b.created_at
        .cmp(&a.created_at)
        .then_with(|| a.id.cmp(&b.id))
    });
    Ok(out)
  }

  pub fn snapshot_records(&self, now: u64) -> Vec<ShareView> {
    if !self.enabled() {
      return Vec::new();
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    self.reload_locked(&mut st);
    let mut out: Vec<ShareView> = st.file.shares.iter().map(|s| s.view(now)).collect();
    out.sort_by(|a, b| {
      b.created_at
        .cmp(&a.created_at)
        .then_with(|| a.id.cmp(&b.id))
    });
    out
  }

  pub fn revoke(&self, id: &str, actor: &str, now: u64) -> Result<ShareView, String> {
    if !self.enabled() {
      return Err("share not enabled".into());
    }
    let view = {
      let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      self.reload_locked(&mut st);
      let Some(idx) = st.file.shares.iter().position(|s| s.id == id) else {
        return Err("share not found".into());
      };
      let mut next = st.file.clone();
      let rec = &mut next.shares[idx];
      if rec.revoked_at.is_none() {
        rec.revoked_at = Some(now);
      }
      let view = rec.view(now);
      write_shares_file(&self.path, &next)?;
      st.file = next;
      st.mtime = std::fs::metadata(&self.path)
        .ok()
        .and_then(|m| m.modified().ok());
      st.sessions.retain(|_, s| s.share_id != id);
      view
    };
    if let Some(audit) = &self.audit {
      let _ = audit.record(
        AuditEvent::new("share.revoke", actor, format!("share:{id}"), "ok")
          .with_detail(serde_json::json!({"tunnel": view.tunnel})),
      );
    }
    Ok(view)
  }

  /// 兑换分享链接：原子递增 used_total 并持久化，成功后创建内存访客会话。
  pub fn redeem(
    &self,
    token: &str,
    tunnel: &str,
    requested_next: Option<&str>,
    now: u64,
  ) -> Result<RedeemOutcome, RedeemError> {
    let cfg = self.config();
    if !cfg.enabled {
      return Err(RedeemError::Disabled);
    }
    if token.is_empty() || token.len() > 256 || token.contains('/') {
      self.record_failure();
      return Err(RedeemError::NotFound);
    }
    let token_hash = sha256_hex(token.as_bytes());
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    self.reload_locked(&mut st);
    let Some(idx) = st
      .file
      .shares
      .iter()
      .position(|s| constant_time_eq(s.token_sha256.as_bytes(), token_hash.as_bytes()))
    else {
      drop(st);
      self.record_failure();
      return Err(RedeemError::NotFound);
    };
    let rec = st.file.shares[idx].clone();
    if rec.tunnel != tunnel {
      drop(st);
      self.record_failure();
      return Err(RedeemError::NotFound);
    }
    if rec.revoked_at.is_some() || rec.expires_at <= now {
      drop(st);
      self.record_failure();
      return Err(RedeemError::Gone);
    }
    if rec.max_uses.is_some_and(|m| rec.used_total >= m) {
      drop(st);
      self.record_failure();
      return Err(RedeemError::Gone);
    }
    let tunnel_prefix = tunnel_path_prefix(tunnel);
    let redirect_to = match requested_next {
      Some(next) => {
        let path = next.split('?').next().unwrap_or(next);
        if !next.starts_with('/')
          || !path_within_prefix(rec.path_prefix.as_deref(), path)
          || !path_within_prefix(tunnel_prefix.as_deref(), path)
        {
          return Err(RedeemError::InvalidTarget);
        }
        next.to_string()
      }
      None => rec
        .path_prefix
        .clone()
        .or_else(|| tunnel_prefix.clone())
        .unwrap_or_else(|| "/".into()),
    };
    Self::purge_expired_sessions(&mut st, now);
    if st.sessions.len() >= cfg.max_sessions {
      self.record_failure();
      return Err(RedeemError::Capacity);
    }
    let mut next = st.file.clone();
    next.shares[idx].used_total = next.shares[idx].used_total.saturating_add(1);
    next.shares[idx].last_used_at = Some(now);
    if let Err(e) = write_shares_file(&self.path, &next) {
      self.record_failure();
      return Err(RedeemError::Persist(e));
    }
    st.file = next;
    st.mtime = std::fs::metadata(&self.path)
      .ok()
      .and_then(|m| m.modified().ok());
    let max_age_secs = cfg
      .session_ttl_secs
      .min(rec.expires_at.saturating_sub(now))
      .max(1);
    let session_id = {
      let bytes = match random_bytes(SHARE_SESSION_LEN) {
        Ok(b) => b,
        Err(e) => {
          self.record_failure();
          return Err(RedeemError::Persist(e));
        }
      };
      base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    };
    st.sessions.insert(
      session_id.clone(),
      ShareSession {
        share_id: rec.id.clone(),
        tunnel: rec.tunnel.clone(),
        expires_at: now.saturating_add(max_age_secs),
      },
    );
    let view = st.file.shares[idx].view(now);
    self.redemptions_ok.fetch_add(1, Ordering::Relaxed);
    Ok(RedeemOutcome {
      share: view,
      session_id,
      max_age_secs,
      redirect_to,
    })
  }

  pub fn validate_session(&self, session_id: &str, tunnel: &str, path: &str, now: u64) -> bool {
    if !self.enabled() || session_id.is_empty() {
      return false;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    self.reload_locked(&mut st);
    Self::purge_expired_sessions(&mut st, now);
    let Some(session) = st.sessions.get(session_id).cloned() else {
      return false;
    };
    if session.tunnel != tunnel || session.expires_at <= now {
      st.sessions.remove(session_id);
      return false;
    }
    let share = st
      .file
      .shares
      .iter()
      .find(|s| s.id == session.share_id)
      .filter(|s| s.tunnel == tunnel && s.revoked_at.is_none() && s.expires_at > now)
      .cloned();
    let Some(share) = share else {
      st.sessions.remove(session_id);
      return false;
    };
    let tunnel_prefix = tunnel_path_prefix(tunnel);
    path_within_prefix(tunnel_prefix.as_deref(), path)
      && path_within_prefix(share.path_prefix.as_deref(), path)
  }

  pub fn session_count(&self, now: u64) -> usize {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    Self::purge_expired_sessions(&mut st, now);
    st.sessions.len()
  }

  fn record_failure(&self) {
    self.redemptions_failure.fetch_add(1, Ordering::Relaxed);
  }

  /// 兑换失败防爆破：60s 内 10 次失败封禁 60s（按访客 IP）。
  pub fn blocked_for(&self, ip: std::net::IpAddr) -> Option<Duration> {
    let now = Instant::now();
    let mut map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
    let st = map.get_mut(&ip)?;
    if let Some(until) = st.blocked_until {
      if until > now {
        return Some(until - now);
      }
      st.blocked_until = None;
      st.failures = 0;
      st.window_start = None;
    }
    if let Some(start) = st.window_start
      && now.duration_since(start) > SHARE_FAILURE_WINDOW
    {
      *st = FailureState::default();
    }
    None
  }

  pub fn record_failure_for_ip(&self, ip: std::net::IpAddr) {
    let now = Instant::now();
    let mut map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 4096 {
      map.retain(|_, st| {
        st.blocked_until.is_some_and(|until| until > now)
          || st
            .window_start
            .is_some_and(|start| now.duration_since(start) <= SHARE_FAILURE_WINDOW)
      });
    }
    let st = map.entry(ip).or_default();
    let within = st
      .window_start
      .is_some_and(|start| now.duration_since(start) <= SHARE_FAILURE_WINDOW);
    if !within {
      st.window_start = Some(now);
      st.failures = 0;
    }
    st.failures = st.failures.saturating_add(1);
    if st.failures >= SHARE_FAILURE_LIMIT {
      st.blocked_until = Some(now + SHARE_FAILURE_BLOCK);
      st.failures = 0;
      st.window_start = None;
    }
  }

  pub fn record_success_for_ip(&self, ip: std::net::IpAddr) {
    self
      .failures
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(&ip);
  }

  pub fn status_snapshot(&self, now: u64) -> ShareStatusSnapshot {
    ShareStatusSnapshot {
      enabled: self.enabled(),
      redemptions_success_total: self.redemptions_ok.load(Ordering::Relaxed),
      redemptions_failure_total: self.redemptions_failure.load(Ordering::Relaxed),
      sessions_active: self.session_count(now) as u64,
    }
  }

  pub fn render_prometheus(&self) -> String {
    let now = now_system_unix();
    let sessions = self.session_count(now);
    let enabled = self.enabled();
    let mut out = String::new();
    out.push_str("# TYPE intrax_share_enabled gauge\n");
    out.push_str(&format!(
      "intrax_share_enabled {}\n",
      if enabled { 1 } else { 0 }
    ));
    out.push_str("# TYPE intrax_share_redemptions_total counter\n");
    out.push_str(&format!(
      "intrax_share_redemptions_total{{result=\"success\"}} {}\n",
      self.redemptions_ok.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
      "intrax_share_redemptions_total{{result=\"failure\"}} {}\n",
      self.redemptions_failure.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_share_sessions_active gauge\n");
    out.push_str(&format!("intrax_share_sessions_active {sessions}\n"));
    out
  }
}

/// 从 HTTP 请求头块提取指定 cookie 值（同时支持多条 Cookie 头与 `;` 分隔）。
pub fn cookie_value(head: &[u8], name: &str) -> Option<String> {
  let text = std::str::from_utf8(head).ok()?;
  let mut lines = text.split("\r\n");
  lines.next()?;
  for line in lines {
    if line.is_empty() {
      break;
    }
    let Some((k, v)) = line.split_once(':') else {
      continue;
    };
    if !k.trim().eq_ignore_ascii_case("cookie") {
      continue;
    }
    for part in v.split(';') {
      let Some((ck, cv)) = part.trim().split_once('=') else {
        continue;
      };
      if ck.trim() == name {
        let value = cv.trim();
        if !value.is_empty() {
          return Some(value.to_string());
        }
      }
    }
  }
  None
}

#[cfg(test)]
mod tests {
  use super::*;

  fn cfg(path: &Path) -> ShareConfig {
    ShareConfig {
      enabled: true,
      registry_file: path.to_string_lossy().into_owned(),
      max_ttl_secs: 3600,
      session_ttl_secs: 300,
      max_sessions: 100,
      cookie_secure: intrax_core::config::CookieSecureMode::Auto,
      ..ShareConfig::default()
    }
  }

  fn tmp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
      "intrax-share-{}-{}-{}",
      name,
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
    ))
  }

  fn input(tunnel: &str) -> CreateShareInput {
    CreateShareInput {
      tunnel: tunnel.into(),
      label: Some("preview".into()),
      path_prefix: None,
      ttl_secs: 600,
      max_uses: Some(2),
      created_by: "admin".into(),
    }
  }

  #[test]
  fn create_redeem_validate_and_revoke_lifecycle() {
    let path = tmp_path("life").join("shares.json");
    let svc = ShareService::open(cfg(&path)).unwrap();
    let created = svc.create(input("https:app.example.com"), 1_000).unwrap();
    assert!(
      created
        .url
        .starts_with("https://app.example.com/.well-known/intrax/share/")
    );
    assert_eq!(created.share.used_total, 0);
    let token = created.url.rsplit('/').next().unwrap().to_string();
    assert_eq!(token.len(), 43);
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
      );
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
      !text.contains(&token),
      "plaintext token must not be persisted"
    );
    assert!(text.contains(&created.share.id));
    // 错误隧道不兑换
    assert_eq!(
      svc
        .redeem(&token, "https:other.example.com", None, 1_001)
        .unwrap_err(),
      RedeemError::NotFound
    );
    let first = svc
      .redeem(&token, "https:app.example.com", None, 1_010)
      .unwrap();
    assert!(svc.validate_session(&first.session_id, "https:app.example.com", "/", 1_020));
    assert!(!svc.validate_session(&first.session_id, "https:other.example.com", "/", 1_020));
    assert!(!svc.validate_session(&first.session_id, "https:app.example.com", "/", 1_010 + 301));
    // 再次兑换到达 max_uses=2，之后 Gone
    let second = svc
      .redeem(&token, "https:app.example.com", None, 1_030)
      .unwrap();
    assert!(svc.validate_session(&second.session_id, "https:app.example.com", "/", 1_031));
    assert_eq!(
      svc
        .redeem(&token, "https:app.example.com", None, 1_040)
        .unwrap_err(),
      RedeemError::Gone
    );
    // 撤销使已有会话立即失效
    svc.revoke(&created.share.id, "admin", 1_050).unwrap();
    assert!(!svc.validate_session(&first.session_id, "https:app.example.com", "/", 1_051));
    assert_eq!(
      svc
        .redeem(&token, "https:app.example.com", None, 1_060)
        .unwrap_err(),
      RedeemError::Gone
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn runtime_config_toggle_preserves_registry_and_clears_sessions() {
    let path = tmp_path("toggle").join("shares.json");
    let svc = ShareService::open(cfg(&path)).unwrap();
    let created = svc.create(input("https:app.example.com"), 1_000).unwrap();
    let token = created.url.rsplit('/').next().unwrap().to_string();
    let redeemed = svc
      .redeem(&token, "https:app.example.com", None, 1_000)
      .unwrap();
    assert!(svc.validate_session(&redeemed.session_id, "https:app.example.com", "/", 1_000));

    let mut next = svc.config();
    next.enabled = false;
    svc.update_config(next.clone()).unwrap();
    assert!(!svc.enabled());
    assert_eq!(svc.session_count(1_000), 0);
    assert!(svc.create(input("https:app.example.com"), 1_001).is_err());
    assert!(!svc.validate_session(&redeemed.session_id, "https:app.example.com", "/", 1_001));

    next.enabled = true;
    next.max_ttl_secs = 120;
    next.max_sessions = 200;
    svc.update_config(next).unwrap();
    assert!(svc.enabled());
    assert_eq!(svc.config().max_ttl_secs, 120);
    assert_eq!(svc.config().max_sessions, 200);
    assert_eq!(svc.list(1_002).unwrap().len(), 1);
    let mut too_long = input("https:app.example.com");
    too_long.ttl_secs = 600;
    assert!(svc.create(too_long, 1_002).is_err());
    assert!(
      svc
        .redeem(&token, "https:app.example.com", None, 1_002)
        .is_ok()
    );
  }

  #[test]
  fn runtime_config_rejects_path_change_and_corrupt_registry_on_enable() {
    let path = tmp_path("disabled").join("shares.json");
    let mut initial = cfg(&path);
    initial.enabled = false;
    let svc = ShareService::disabled(initial.clone());
    let mut changed_path = initial.clone();
    changed_path.registry_file = tmp_path("other").to_string_lossy().into_owned();
    assert!(svc.update_config(changed_path).is_err());

    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "{ not valid json").unwrap();
    let mut enable = initial;
    enable.enabled = true;
    assert!(svc.validate_update(&enable).is_err());
    assert!(svc.update_config(enable).is_err());
    assert!(!svc.enabled());
  }

  #[test]
  fn expiry_and_tunnel_validation() {
    let path = tmp_path("expiry").join("shares.json");
    let svc = ShareService::open(cfg(&path)).unwrap();
    let created = svc
      .create(
        CreateShareInput {
          ttl_secs: 5,
          ..input("http:app.example.com")
        },
        100,
      )
      .unwrap();
    let token = created.url.rsplit('/').next().unwrap().to_string();
    assert_eq!(
      svc
        .redeem(&token, "http:app.example.com", None, 106)
        .unwrap_err(),
      RedeemError::Gone
    );
    assert!(svc.create(input("tcp:2222"), 100).is_err());
    assert!(svc.create(input("https:"), 100).is_err());
    assert!(svc.create(input("https:*.example.com"), 100).is_err());
    let docs = svc
      .create(input("https:app.example.com/docs"), 100)
      .unwrap();
    assert!(
      docs
        .url
        .starts_with("https://app.example.com/docs/.well-known/intrax/share/")
    );
    let mut too_long = input("https:app.example.com");
    too_long.ttl_secs = 3601;
    assert!(svc.create(too_long, 100).is_err());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn path_prefix_tunnel_share_url_and_redirect() {
    let path = tmp_path("tunnel-prefix").join("shares.json");
    let svc = ShareService::open(cfg(&path)).unwrap();
    let mut unlimited = input("https:app.example.com/docs");
    unlimited.max_uses = None;
    let created = svc.create(unlimited, 100).unwrap();
    assert!(
      created
        .url
        .starts_with("https://app.example.com/docs/.well-known/intrax/share/")
    );
    let token = created.url.rsplit('/').next().unwrap().to_string();
    let out = svc
      .redeem(&token, "https:app.example.com/docs", None, 101)
      .unwrap();
    assert_eq!(out.redirect_to, "/docs");
    assert!(svc.validate_session(&out.session_id, "https:app.example.com/docs", "/docs", 102));
    assert!(svc.validate_session(
      &out.session_id,
      "https:app.example.com/docs",
      "/docs/a",
      102
    ));
    assert!(!svc.validate_session(&out.session_id, "https:app.example.com/docs", "/other", 102));
    assert!(!svc.validate_session(&out.session_id, "https:app.example.com/docs", "/docs2", 102));
    let out2 = svc
      .redeem(
        &token,
        "https:app.example.com/docs",
        Some("/docs/a?q=1"),
        103,
      )
      .unwrap();
    assert_eq!(out2.redirect_to, "/docs/a?q=1");
    assert_eq!(
      svc
        .redeem(&token, "https:app.example.com/docs", Some("/other"), 104)
        .unwrap_err(),
      RedeemError::InvalidTarget
    );

    let mut scoped = input("https:app.example.com/docs");
    scoped.max_uses = None;
    scoped.path_prefix = Some("/docs/private".into());
    let created2 = svc.create(scoped, 105).unwrap();
    assert!(
      created2
        .url
        .starts_with("https://app.example.com/docs/.well-known/intrax/share/")
    );
    let token2 = created2.url.rsplit('/').next().unwrap().to_string();
    let out3 = svc
      .redeem(&token2, "https:app.example.com/docs", None, 106)
      .unwrap();
    assert_eq!(out3.redirect_to, "/docs/private");
    assert_eq!(
      svc
        .redeem(
          &token2,
          "https:app.example.com/docs",
          Some("/docs/other"),
          107
        )
        .unwrap_err(),
      RedeemError::InvalidTarget
    );
    let out4 = svc
      .redeem(
        &token2,
        "https:app.example.com/docs",
        Some("/docs/private/x"),
        108,
      )
      .unwrap();
    assert!(svc.validate_session(
      &out4.session_id,
      "https:app.example.com/docs",
      "/docs/private/x",
      109
    ));
    assert!(!svc.validate_session(
      &out4.session_id,
      "https:app.example.com/docs",
      "/docs/public",
      109
    ));

    let mut outside = input("https:app.example.com/docs");
    outside.path_prefix = Some("/other".into());
    assert!(svc.create(outside, 110).is_err());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn share_url_uses_configured_public_ports() {
    let path = tmp_path("public-port").join("shares.json");
    let mut c = cfg(&path);
    c.public_http_port = Some(18081);
    c.public_https_port = Some(8443);
    let svc = ShareService::open(c).unwrap();
    let http = svc.create(input("http:app.example.com"), 100).unwrap();
    assert!(
      http
        .url
        .starts_with("http://app.example.com:18081/.well-known/intrax/share/")
    );
    let https = svc.create(input("https:app.example.com"), 101).unwrap();
    assert!(
      https
        .url
        .starts_with("https://app.example.com:8443/.well-known/intrax/share/")
    );
    drop(svc);

    let mut defaults = cfg(&path);
    defaults.public_http_port = Some(80);
    defaults.public_https_port = Some(443);
    let svc = ShareService::open(defaults).unwrap();
    let http = svc.create(input("http:app.example.com"), 102).unwrap();
    assert!(
      http
        .url
        .starts_with("http://app.example.com/.well-known/intrax/share/")
    );
    let https = svc.create(input("https:app.example.com"), 103).unwrap();
    assert!(
      https
        .url
        .starts_with("https://app.example.com/.well-known/intrax/share/")
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn reload_keeps_old_on_invalid_file_and_hot_loads_valid() {
    let path = tmp_path("reload").join("shares.json");
    let svc = ShareService::open(cfg(&path)).unwrap();
    let created = svc.create(input("https:app.example.com"), 100).unwrap();
    let token = created.url.rsplit('/').next().unwrap().to_string();
    std::fs::write(&path, "{invalid").unwrap();
    assert!(
      svc
        .redeem(&token, "https:app.example.com", None, 101)
        .is_ok()
    );
    // 写回有效文件后会重新加载（旧令牌仍可，新状态读取）
    std::fs::remove_file(&path).unwrap();
    let listed = svc.list(102).unwrap();
    assert!(listed.is_empty());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn share_path_prefix_scopes_redirect_and_session() {
    let path = tmp_path("prefix").join("shares.json");
    let svc = ShareService::open(cfg(&path)).unwrap();
    let mut req = input("https:app.example.com");
    req.path_prefix = Some("/docs/".into());
    let created = svc.create(req, 100).unwrap();
    assert_eq!(created.share.path_prefix.as_deref(), Some("/docs"));
    let token = created.url.rsplit('/').next().unwrap().to_string();
    // 未提供 next 时默认跳转到前缀路径
    let out = svc
      .redeem(&token, "https:app.example.com", None, 101)
      .unwrap();
    assert_eq!(out.redirect_to, "/docs");
    assert!(svc.validate_session(&out.session_id, "https:app.example.com", "/docs", 102));
    assert!(svc.validate_session(&out.session_id, "https:app.example.com", "/docs/a?x=1", 102));
    assert!(!svc.validate_session(&out.session_id, "https:app.example.com", "/docs2", 102));
    assert!(!svc.validate_session(&out.session_id, "https:app.example.com", "/", 102));
    // 显式 next 超出前缀时拒绝且不消耗次数
    let mut req2 = input("https:app.example.com");
    req2.path_prefix = Some("/docs".into());
    let created2 = svc.create(req2, 103).unwrap();
    let token2 = created2.url.rsplit('/').next().unwrap().to_string();
    assert_eq!(
      svc
        .redeem(&token2, "https:app.example.com", Some("/other"), 104)
        .unwrap_err(),
      RedeemError::InvalidTarget
    );
    let out2 = svc
      .redeem(&token2, "https:app.example.com", Some("/docs/a?b=1"), 105)
      .unwrap();
    assert_eq!(out2.redirect_to, "/docs/a?b=1");
    // 非法前缀拒绝
    let mut bad = input("https:app.example.com");
    bad.path_prefix = Some("/docs/../secret".into());
    assert!(svc.create(bad, 106).is_err());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn next_path_validation_rejects_open_redirects() {
    assert_eq!(parse_next_path(None).unwrap(), None);
    assert_eq!(
      parse_next_path(Some("next=%2Fdashboard%3Fx%3D1"))
        .unwrap()
        .as_deref(),
      Some("/dashboard?x=1")
    );
    for bad in [
      "next=//evil.com",
      "next=https%3A%2F%2Fevil.com",
      "next=%2F%5Cevil",
      "next=%2F%2Fevil",
      "next=%2F..%2Fsecret",
      "next=%2Fbad%0D%0AHeader",
      "next=%2Ffoo%23bar",
    ] {
      assert!(parse_next_path(Some(bad)).is_err(), "should reject {bad}");
    }
  }

  #[test]
  fn cookie_value_parses_multiple_headers_and_pairs() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: a=1; intrax_share=sess123\r\n\r\n";
    assert_eq!(
      cookie_value(head, SHARE_COOKIE_NAME).as_deref(),
      Some("sess123")
    );
    assert_eq!(cookie_value(head, "a").as_deref(), Some("1"));
    assert!(cookie_value(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", SHARE_COOKIE_NAME).is_none());
  }

  #[test]
  fn failure_limiter_blocks_after_threshold() {
    let path = tmp_path("fail").join("shares.json");
    let svc = ShareService::open(cfg(&path)).unwrap();
    let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    assert!(svc.blocked_for(ip).is_none());
    for _ in 0..10 {
      svc.record_failure_for_ip(ip);
    }
    assert!(svc.blocked_for(ip).is_some());
    svc.record_success_for_ip(ip);
    assert!(svc.blocked_for(ip).is_none());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }
}
