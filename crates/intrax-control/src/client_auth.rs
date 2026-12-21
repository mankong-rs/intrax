//! v0.7 客户端凭据注册表（clients.json）与隧道注册 ACL。

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use base64::Engine;
use intrax_core::config::AccessConfig;
use intrax_core::{TunnelSpec, TunnelType, constant_time_eq, validate_client_id};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

pub const CLIENTS_FILE_VERSION: u32 = 1;
pub const TOKEN_LEN: usize = 32;
pub const SALT_LEN: usize = 16;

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

pub fn normalize_fingerprint(input: &str) -> Result<String, String> {
  let compact: String = input.chars().filter(|c| *c != ':' && *c != ' ').collect();
  if compact.len() != 64 || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
    return Err("fingerprint must be 64 hex chars (SHA-256)".into());
  }
  Ok(compact.to_ascii_lowercase())
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
  let mut out = vec![0u8; n];
  SystemRandom::new()
    .fill(&mut out)
    .map_err(|_| "system random unavailable".to_string())?;
  Ok(out)
}

/// 生成 256-bit base64url token（仅创建/轮换时返回一次）。
pub fn generate_client_token() -> Result<String, String> {
  let bytes = random_bytes(TOKEN_LEN)?;
  Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn hash_token(salt: &[u8], token: &str) -> String {
  let mut ctx = digest::Context::new(&digest::SHA256);
  ctx.update(salt);
  ctx.update(token.as_bytes());
  let d = ctx.finish();
  hex_encode(d.as_ref())
}

/// 客户端允许注册的隧道规则（空 allow_tunnels 表示允许全部）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelAclRule {
  pub tunnel_type: String,
  #[serde(default)]
  pub public_ports: Vec<u16>,
  #[serde(default)]
  pub domain_suffix: Option<String>,
}

impl TunnelAclRule {
  pub fn parse(spec: &str) -> Result<Self, String> {
    let (ty, rest) = spec
      .split_once(':')
      .ok_or_else(|| format!("invalid --allow {spec} (expected type:value)"))?;
    let ty = ty.trim().to_ascii_lowercase();
    let rest = rest.trim();
    match ty.as_str() {
      "tcp" | "udp" => {
        let mut public_ports = Vec::new();
        if !rest.is_empty() && rest != "*" {
          for p in rest.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let port: u16 = p
              .parse()
              .map_err(|_| format!("invalid port {p} in --allow {spec}"))?;
            if port == 0 {
              return Err(format!("invalid port 0 in --allow {spec}"));
            }
            public_ports.push(port);
          }
        }
        Ok(Self {
          tunnel_type: ty,
          public_ports,
          domain_suffix: None,
        })
      }
      "http" | "https" => {
        if rest.is_empty() {
          return Err(format!("domain required in --allow {spec}"));
        }
        Ok(Self {
          tunnel_type: ty,
          public_ports: Vec::new(),
          domain_suffix: Some(rest.to_ascii_lowercase()),
        })
      }
      other => Err(format!("unknown tunnel type {other} in --allow {spec}")),
    }
  }

  pub fn validate(&self) -> Result<(), String> {
    match self.tunnel_type.as_str() {
      "tcp" | "udp" => {
        if self.public_ports.contains(&0) {
          return Err("public_ports must be 1..=65535".into());
        }
      }
      "http" | "https" => {
        if self
          .domain_suffix
          .as_deref()
          .is_none_or(|s| s.trim().is_empty())
        {
          return Err("domain_suffix required for http/https ACL rule".into());
        }
      }
      other => return Err(format!("unknown tunnel_type {other}")),
    }
    Ok(())
  }

  pub fn matches(&self, spec: &TunnelSpec) -> bool {
    let ty = match spec.tunnel_type {
      TunnelType::Tcp => "tcp",
      TunnelType::Udp => "udp",
      TunnelType::Http => "http",
      TunnelType::Https => "https",
      TunnelType::Ext(_) => "ext",
    };
    if !self.tunnel_type.eq_ignore_ascii_case(ty) {
      return false;
    }
    if !self.public_ports.is_empty()
      && !spec
        .public_port
        .is_some_and(|p| self.public_ports.contains(&p))
    {
      return false;
    }
    if let Some(suffix) = &self.domain_suffix {
      let Some(domain) = spec.domain.as_deref() else {
        return false;
      };
      let d = domain.to_ascii_lowercase();
      let s = suffix.to_ascii_lowercase();
      if let Some(bare) = s.strip_prefix('.') {
        if d != bare && !d.ends_with(&s) {
          return false;
        }
      } else if d != s && !d.ends_with(&format!(".{s}")) {
        return false;
      }
    }
    true
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientRecord {
  pub client_id: String,
  pub token_hash: String,
  pub token_salt: String,
  #[serde(default)]
  pub fingerprint_sha256: Option<String>,
  #[serde(default = "default_true")]
  pub enabled: bool,
  pub created_at: u64,
  #[serde(default)]
  pub expires_at: Option<u64>,
  #[serde(default)]
  pub revoked_at: Option<u64>,
  #[serde(default)]
  pub allow_tunnels: Vec<TunnelAclRule>,
  /// v0.15：Enrollment 签发/轮换的客户端证书到期时间（Unix 秒）；手工记录为 None。
  #[serde(default)]
  pub cert_not_after: Option<u64>,
}

/// v0.15：Enrollment 注册/轮换对注册表操作的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEnrollError {
  ClientExists,
  ClientNotFound,
  Disabled,
  Revoked,
  Expired,
  TokenMismatch,
  FingerprintMismatch,
  Invalid(String),
  Io(String),
}

impl ClientEnrollError {
  pub fn as_str(&self) -> &'static str {
    match self {
      Self::ClientExists => "client_exists",
      Self::ClientNotFound => "client_not_found",
      Self::Disabled => "disabled",
      Self::Revoked => "revoked",
      Self::Expired => "expired",
      Self::TokenMismatch => "token_mismatch",
      Self::FingerprintMismatch => "fingerprint_mismatch",
      Self::Invalid(_) => "invalid",
      Self::Io(_) => "registry_io",
    }
  }
}

impl std::fmt::Display for ClientEnrollError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::ClientExists => write!(f, "client already exists"),
      Self::ClientNotFound => write!(f, "client not found"),
      Self::Disabled => write!(f, "client disabled"),
      Self::Revoked => write!(f, "client revoked"),
      Self::Expired => write!(f, "client expired"),
      Self::TokenMismatch => write!(f, "client token mismatch"),
      Self::FingerprintMismatch => write!(f, "client certificate fingerprint mismatch"),
      Self::Invalid(m) => write!(f, "{m}"),
      Self::Io(m) => write!(f, "registry I/O error: {m}"),
    }
  }
}

impl std::error::Error for ClientEnrollError {}

fn default_true() -> bool {
  true
}

impl ClientRecord {
  pub fn is_active_at(&self, now: u64) -> bool {
    self.enabled && self.revoked_at.is_none() && self.expires_at.is_none_or(|exp| exp > now)
  }

  pub fn allow_tunnel(&self, spec: &TunnelSpec) -> bool {
    self.allow_tunnels.is_empty() || self.allow_tunnels.iter().any(|r| r.matches(spec))
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientsFile {
  pub version: u32,
  #[serde(default)]
  pub clients: Vec<ClientRecord>,
}

impl Default for ClientsFile {
  fn default() -> Self {
    Self {
      version: CLIENTS_FILE_VERSION,
      clients: Vec::new(),
    }
  }
}

fn validate_clients_file(file: &ClientsFile) -> Result<(), String> {
  if file.version != CLIENTS_FILE_VERSION {
    return Err(format!("unsupported clients.json version {}", file.version));
  }
  let mut seen = std::collections::BTreeSet::new();
  for c in &file.clients {
    validate_client_id(&c.client_id).map_err(|e| e.to_string())?;
    if !seen.insert(c.client_id.as_str()) {
      return Err(format!("duplicate client_id {} in registry", c.client_id));
    }
    if hex_decode(&c.token_salt).is_none() || c.token_salt.len() != SALT_LEN * 2 {
      return Err(format!("invalid token_salt for {}", c.client_id));
    }
    if hex_decode(&c.token_hash).is_none() || c.token_hash.len() != 64 {
      return Err(format!("invalid token_hash for {}", c.client_id));
    }
    if let Some(fp) = &c.fingerprint_sha256 {
      normalize_fingerprint(fp).map_err(|e| format!("{}: {e}", c.client_id))?;
    }
    for rule in &c.allow_tunnels {
      rule.validate()?;
    }
  }
  Ok(())
}

fn read_clients_file(path: &Path) -> Result<ClientsFile, String> {
  match std::fs::read_to_string(path) {
    Ok(text) => {
      let file: ClientsFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
      validate_clients_file(&file)?;
      Ok(file)
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ClientsFile::default()),
    Err(e) => Err(e.to_string()),
  }
}

pub(crate) fn write_atomic(path: &Path, contents: &str) -> Result<(), String> {
  use std::io::Write;
  let dir = path.parent().unwrap_or_else(|| Path::new("."));
  if !dir.as_os_str().is_empty() {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
  }
  let tmp = dir.join(format!(
    ".clients.json.{}.{}.tmp",
    std::process::id(),
    SystemTime::now()
      .duration_since(SystemTime::UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0)
  ));
  {
    let mut f = std::fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .open(&tmp)
      .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    }
    f.write_all(contents.as_bytes())
      .map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
  }
  std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  #[cfg(unix)]
  if let Ok(d) = std::fs::File::open(dir) {
    let _ = d.sync_all();
  }
  Ok(())
}

fn write_clients_file(path: &Path, file: &ClientsFile) -> Result<(), String> {
  validate_clients_file(file)?;
  let json = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
  write_atomic(path, &json)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailureReason {
  Unknown,
  Disabled,
  Expired,
  Revoked,
  Token,
  Fingerprint,
}

impl AuthFailureReason {
  pub fn as_str(&self) -> &'static str {
    match self {
      Self::Unknown => "unknown",
      Self::Disabled => "disabled",
      Self::Expired => "expired",
      Self::Revoked => "revoked",
      Self::Token => "token",
      Self::Fingerprint => "fingerprint",
    }
  }
}

#[derive(Debug, Clone)]
pub struct AuthOutcome {
  pub record: ClientRecord,
  pub tofu_bound: bool,
}

struct RegistryInner {
  file: ClientsFile,
  mtime: Option<SystemTime>,
}

/// 运行期客户端凭据注册表（文件热重载 + TOFU 指纹绑定）。
#[derive(Clone)]
pub struct AuthRegistry {
  path: PathBuf,
  inner: Arc<RwLock<RegistryInner>>,
}

impl AuthRegistry {
  pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
    let path = path.into();
    let file = read_clients_file(&path)?;
    let mtime = std::fs::metadata(&path)
      .ok()
      .and_then(|m| m.modified().ok());
    Ok(Self {
      path,
      inner: Arc::new(RwLock::new(RegistryInner { file, mtime })),
    })
  }

  pub fn path(&self) -> &Path {
    &self.path
  }

  pub fn snapshot(&self) -> Vec<ClientRecord> {
    self
      .inner
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .file
      .clients
      .clone()
  }

  pub fn get(&self, client_id: &str) -> Option<ClientRecord> {
    self
      .inner
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .file
      .clients
      .iter()
      .find(|c| c.client_id == client_id)
      .cloned()
  }

  pub fn record_for_session(&self, client_id: &str) -> Option<ClientRecord> {
    self.get(client_id)
  }

  pub fn authenticate(
    &self,
    client_id: Option<&str>,
    token: &str,
    fingerprint: Option<&str>,
    now: u64,
  ) -> Result<AuthOutcome, AuthFailureReason> {
    let Some(client_id) = client_id.filter(|s| !s.is_empty()) else {
      return Err(AuthFailureReason::Unknown);
    };
    let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
    let Some(idx) = inner
      .file
      .clients
      .iter()
      .position(|c| c.client_id == client_id)
    else {
      return Err(AuthFailureReason::Unknown);
    };
    let rec = &inner.file.clients[idx];
    if rec.revoked_at.is_some() {
      return Err(AuthFailureReason::Revoked);
    }
    if !rec.enabled {
      return Err(AuthFailureReason::Disabled);
    }
    if rec.expires_at.is_some_and(|exp| exp <= now) {
      return Err(AuthFailureReason::Expired);
    }
    let Some(salt) = hex_decode(&rec.token_salt) else {
      return Err(AuthFailureReason::Token);
    };
    let computed = hash_token(&salt, token);
    if !constant_time_eq(
      computed.as_bytes(),
      rec.token_hash.to_ascii_lowercase().as_bytes(),
    ) {
      return Err(AuthFailureReason::Token);
    }
    let Some(actual_fp) = fingerprint.and_then(|f| normalize_fingerprint(f).ok()) else {
      return Err(AuthFailureReason::Fingerprint);
    };
    let mut tofu_bound = false;
    match &rec.fingerprint_sha256 {
      Some(expected) => {
        if !constant_time_eq(
          actual_fp.as_bytes(),
          expected.to_ascii_lowercase().as_bytes(),
        ) {
          return Err(AuthFailureReason::Fingerprint);
        }
      }
      None => {
        inner.file.clients[idx].fingerprint_sha256 = Some(actual_fp);
        tofu_bound = true;
        if let Err(e) = write_clients_file(&self.path, &inner.file) {
          tracing::error!("persist TOFU fingerprint failed for {client_id}: {e}");
        }
      }
    }
    let record = inner.file.clients[idx].clone();
    Ok(AuthOutcome { record, tofu_bound })
  }

  pub fn is_active_at(&self, client_id: &str, now: u64) -> bool {
    self.get(client_id).is_some_and(|r| r.is_active_at(now))
  }

  /// 检测文件 mtime 变化并重载；返回 None 表示未变化或首次不存在。
  pub fn reload_if_changed(&self) -> Option<Result<(), String>> {
    let meta = std::fs::metadata(&self.path);
    let mtime = meta.as_ref().ok().and_then(|m| m.modified().ok());
    {
      let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
      if inner.mtime == mtime && (mtime.is_some() || !self.path.exists()) {
        return None;
      }
    }
    match read_clients_file(&self.path) {
      Ok(file) => {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.file = file;
        inner.mtime = mtime;
        Some(Ok(()))
      }
      Err(e) => {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.mtime = mtime;
        Some(Err(e))
      }
    }
  }

  /// 显式重载（面板修改 registry 后调用）。
  pub fn reload(&self) -> Result<(), String> {
    let file = read_clients_file(&self.path)?;
    let mtime = std::fs::metadata(&self.path)
      .ok()
      .and_then(|m| m.modified().ok());
    let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
    inner.file = file;
    inner.mtime = mtime;
    Ok(())
  }
}

/// 根据启动 AccessConfig 初始化只读策略容器（后续热更新由 M4 扩展）。
pub fn normalize_access_config(cfg: &AccessConfig) -> Result<AccessConfig, String> {
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg.clone())
}

// ---------------- 文件 CRUD（CLI 与面板共用） ----------------

fn mutate_file<F, T>(path: &Path, f: F) -> Result<T, String>
where
  F: FnOnce(&mut ClientsFile) -> Result<T, String>,
{
  let mut file = read_clients_file(path)?;
  let out = f(&mut file)?;
  write_clients_file(path, &file)?;
  Ok(out)
}

pub fn list_clients(path: &Path) -> Result<Vec<ClientRecord>, String> {
  Ok(read_clients_file(path)?.clients)
}

pub fn add_client(
  path: &Path,
  client_id: &str,
  fingerprint: Option<&str>,
  expires_at: Option<u64>,
  allow_tunnels: Vec<TunnelAclRule>,
  now: u64,
) -> Result<(ClientRecord, String), String> {
  validate_client_id(client_id).map_err(|e| e.to_string())?;
  let fingerprint = match fingerprint {
    Some(fp) => Some(normalize_fingerprint(fp)?),
    None => None,
  };
  for rule in &allow_tunnels {
    rule.validate()?;
  }
  let token = generate_client_token()?;
  let salt = random_bytes(SALT_LEN)?;
  let token_hash = hash_token(&salt, &token);
  let record = ClientRecord {
    client_id: client_id.to_string(),
    token_hash,
    token_salt: hex_encode(&salt),
    fingerprint_sha256: fingerprint,
    enabled: true,
    created_at: now,
    expires_at,
    revoked_at: None,
    allow_tunnels,
    cert_not_after: None,
  };
  mutate_file(path, |file| {
    if file.clients.iter().any(|c| c.client_id == client_id) {
      return Err(format!("client {client_id} already exists"));
    }
    file.clients.push(record.clone());
    Ok(())
  })?;
  Ok((record, token))
}

pub fn revoke_client(path: &Path, client_id: &str, now: u64) -> Result<ClientRecord, String> {
  mutate_file(path, |file| {
    let rec = file
      .clients
      .iter_mut()
      .find(|c| c.client_id == client_id)
      .ok_or_else(|| format!("client {client_id} not found"))?;
    if rec.revoked_at.is_none() {
      rec.revoked_at = Some(now);
    }
    rec.enabled = false;
    Ok(rec.clone())
  })
}

pub fn rotate_client_token(path: &Path, client_id: &str) -> Result<(ClientRecord, String), String> {
  let token = generate_client_token()?;
  let salt = random_bytes(SALT_LEN)?;
  let token_hash = hash_token(&salt, &token);
  let salt_hex = hex_encode(&salt);
  let rec = mutate_file(path, |file| {
    let rec = file
      .clients
      .iter_mut()
      .find(|c| c.client_id == client_id)
      .ok_or_else(|| format!("client {client_id} not found"))?;
    rec.token_salt = salt_hex;
    rec.token_hash = token_hash;
    Ok(rec.clone())
  })?;
  Ok((rec, token))
}

pub fn bind_client_cert(
  path: &Path,
  client_id: &str,
  fingerprint: &str,
) -> Result<ClientRecord, String> {
  let fp = normalize_fingerprint(fingerprint)?;
  mutate_file(path, |file| {
    let rec = file
      .clients
      .iter_mut()
      .find(|c| c.client_id == client_id)
      .ok_or_else(|| format!("client {client_id} not found"))?;
    rec.fingerprint_sha256 = Some(fp);
    Ok(rec.clone())
  })
}

/// v0.15：Enrollment 首次注册/替换已有客户端的输入。
#[derive(Debug, Clone)]
pub struct EnrollClientInput {
  pub client_id: String,
  pub fingerprint_sha256: String,
  pub token: String,
  pub cert_not_after: Option<u64>,
  pub expires_at: Option<u64>,
  /// None：新客户端为空 ACL，替换已有客户端时沿用旧 ACL；Some 覆盖。
  pub allow_tunnels: Option<Vec<TunnelAclRule>>,
  pub replace_existing: bool,
}

fn hash_new_client_token(token: &str) -> Result<(String, String), ClientEnrollError> {
  if token.is_empty() || token.len() > 256 || token.chars().any(|c| c.is_whitespace()) {
    return Err(ClientEnrollError::Invalid(
      "client token must be 1..=256 non-space chars".into(),
    ));
  }
  let salt = random_bytes(SALT_LEN).map_err(ClientEnrollError::Io)?;
  let hash = hash_token(&salt, token);
  Ok((hex_encode(&salt), hash))
}

/// v0.15：写入/替换客户端记录（含证书指纹与有效期）；不修改其他客户端。
pub fn enroll_client(
  path: &Path,
  input: EnrollClientInput,
  now: u64,
) -> Result<ClientRecord, ClientEnrollError> {
  validate_client_id(&input.client_id).map_err(|e| ClientEnrollError::Invalid(e.to_string()))?;
  let fingerprint =
    normalize_fingerprint(&input.fingerprint_sha256).map_err(ClientEnrollError::Invalid)?;
  if let Some(rules) = &input.allow_tunnels {
    for rule in rules {
      rule.validate().map_err(ClientEnrollError::Invalid)?;
    }
  }
  let (salt_hex, token_hash) = hash_new_client_token(&input.token)?;
  let mut file = read_clients_file(path).map_err(ClientEnrollError::Io)?;
  let record = if let Some(idx) = file
    .clients
    .iter()
    .position(|c| c.client_id == input.client_id)
  {
    if !input.replace_existing {
      return Err(ClientEnrollError::ClientExists);
    }
    let rec = &mut file.clients[idx];
    rec.token_salt = salt_hex;
    rec.token_hash = token_hash;
    rec.fingerprint_sha256 = Some(fingerprint);
    rec.cert_not_after = input.cert_not_after;
    if let Some(allow) = input.allow_tunnels {
      rec.allow_tunnels = allow;
    }
    if let Some(exp) = input.expires_at {
      rec.expires_at = Some(exp);
    }
    rec.enabled = true;
    rec.revoked_at = None;
    rec.clone()
  } else {
    let rec = ClientRecord {
      client_id: input.client_id,
      token_hash,
      token_salt: salt_hex,
      fingerprint_sha256: Some(fingerprint),
      enabled: true,
      created_at: now,
      expires_at: input.expires_at,
      revoked_at: None,
      allow_tunnels: input.allow_tunnels.unwrap_or_default(),
      cert_not_after: input.cert_not_after,
    };
    file.clients.push(rec.clone());
    rec
  };
  write_clients_file(path, &file).map_err(ClientEnrollError::Io)?;
  Ok(record)
}

fn check_renew_record(
  rec: &ClientRecord,
  token: &str,
  expected_fingerprint: &str,
  now: u64,
) -> Result<(), ClientEnrollError> {
  if rec.revoked_at.is_some() {
    return Err(ClientEnrollError::Revoked);
  }
  if !rec.enabled {
    return Err(ClientEnrollError::Disabled);
  }
  if rec.expires_at.is_some_and(|exp| exp <= now) {
    return Err(ClientEnrollError::Expired);
  }
  let salt = hex_decode(&rec.token_salt).ok_or(ClientEnrollError::TokenMismatch)?;
  let computed = hash_token(&salt, token);
  if !constant_time_eq(
    computed.as_bytes(),
    rec.token_hash.to_ascii_lowercase().as_bytes(),
  ) {
    return Err(ClientEnrollError::TokenMismatch);
  }
  let Some(current_fp) = rec.fingerprint_sha256.as_deref() else {
    return Err(ClientEnrollError::FingerprintMismatch);
  };
  let current_fp =
    normalize_fingerprint(current_fp).map_err(|_| ClientEnrollError::FingerprintMismatch)?;
  let expected_fp = normalize_fingerprint(expected_fingerprint)
    .map_err(|_| ClientEnrollError::FingerprintMismatch)?;
  if !constant_time_eq(current_fp.as_bytes(), expected_fp.as_bytes()) {
    return Err(ClientEnrollError::FingerprintMismatch);
  }
  Ok(())
}

/// v0.15：续期前校验（活跃状态 + token + 当前证书指纹），不写入。
pub fn verify_client_renewal(
  path: &Path,
  client_id: &str,
  token: &str,
  expected_fingerprint: &str,
  now: u64,
) -> Result<ClientRecord, ClientEnrollError> {
  let file = read_clients_file(path).map_err(ClientEnrollError::Io)?;
  let rec = file
    .clients
    .iter()
    .find(|c| c.client_id == client_id)
    .ok_or(ClientEnrollError::ClientNotFound)?;
  check_renew_record(rec, token, expected_fingerprint, now)?;
  Ok(rec.clone())
}

/// v0.15：证书轮换校验（活跃状态 + token + 当前证书指纹）并原子更新指纹与到期时间。
pub fn renew_client_cert(
  path: &Path,
  client_id: &str,
  token: &str,
  expected_fingerprint: &str,
  new_fingerprint: &str,
  cert_not_after: u64,
  now: u64,
) -> Result<ClientRecord, ClientEnrollError> {
  let new_fp = normalize_fingerprint(new_fingerprint).map_err(ClientEnrollError::Invalid)?;
  let mut file = read_clients_file(path).map_err(ClientEnrollError::Io)?;
  let idx = file
    .clients
    .iter()
    .position(|c| c.client_id == client_id)
    .ok_or(ClientEnrollError::ClientNotFound)?;
  check_renew_record(&file.clients[idx], token, expected_fingerprint, now)?;
  let rec = &mut file.clients[idx];
  rec.fingerprint_sha256 = Some(new_fp);
  rec.cert_not_after = Some(cert_not_after);
  let updated = rec.clone();
  write_clients_file(path, &file).map_err(ClientEnrollError::Io)?;
  Ok(updated)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn tmp_path(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
      "intrax-auth-{}-{}-{}",
      tag,
      std::process::id(),
      SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
    ));
    dir.join("clients.json")
  }

  #[test]
  fn add_authenticate_rotate_revoke_and_tofu() {
    let path = tmp_path("flow");
    let fp = "a".repeat(64);
    let allow = vec![TunnelAclRule::parse("tcp:2222").unwrap()];
    let (rec, token) = add_client(&path, "office-nas", None, None, allow, 100).unwrap();
    assert_eq!(rec.client_id, "office-nas");
    assert!(!rec.token_hash.contains(&token));
    let reg = AuthRegistry::open(&path).unwrap();
    // 首次成功握手 TOFU 绑定指纹
    let outcome = reg
      .authenticate(Some("office-nas"), &token, Some(&fp), 101)
      .unwrap();
    assert!(outcome.tofu_bound);
    assert_eq!(
      outcome.record.fingerprint_sha256.as_deref(),
      Some(fp.as_str())
    );
    // 错误指纹拒绝
    let other = "b".repeat(64);
    assert_eq!(
      reg
        .authenticate(Some("office-nas"), &token, Some(&other), 102)
        .unwrap_err(),
      AuthFailureReason::Fingerprint
    );
    assert_eq!(
      reg
        .authenticate(Some("office-nas"), "bad", Some(&fp), 102)
        .unwrap_err(),
      AuthFailureReason::Token
    );
    // 重新打开后 TOFU 指纹已持久化
    let reg2 = AuthRegistry::open(&path).unwrap();
    let out2 = reg2
      .authenticate(Some("office-nas"), &token, Some(&fp), 103)
      .unwrap();
    assert!(!out2.tofu_bound);
    // 轮换 token 后旧 token 失效
    let (_, token2) = rotate_client_token(&path, "office-nas").unwrap();
    reg2.reload().unwrap();
    assert_eq!(
      reg2
        .authenticate(Some("office-nas"), &token, Some(&fp), 104)
        .unwrap_err(),
      AuthFailureReason::Token
    );
    assert!(
      reg2
        .authenticate(Some("office-nas"), &token2, Some(&fp), 104)
        .is_ok()
    );
    // 吊销拒绝
    revoke_client(&path, "office-nas", 105).unwrap();
    reg2.reload().unwrap();
    assert_eq!(
      reg2
        .authenticate(Some("office-nas"), &token2, Some(&fp), 106)
        .unwrap_err(),
      AuthFailureReason::Revoked
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn expiry_and_acl_rules() {
    let path = tmp_path("expiry");
    let (_, token) = add_client(
      &path,
      "expiring",
      Some(&"c".repeat(64)),
      Some(200),
      vec![
        TunnelAclRule::parse("tcp:2222,2223").unwrap(),
        TunnelAclRule::parse("https:.example.com").unwrap(),
      ],
      100,
    )
    .unwrap();
    let reg = AuthRegistry::open(&path).unwrap();
    let fp = "c".repeat(64);
    assert!(
      reg
        .authenticate(Some("expiring"), &token, Some(&fp), 150)
        .is_ok()
    );
    assert_eq!(
      reg
        .authenticate(Some("expiring"), &token, Some(&fp), 200)
        .unwrap_err(),
      AuthFailureReason::Expired
    );
    assert_eq!(
      reg.authenticate(None, &token, Some(&fp), 150).unwrap_err(),
      AuthFailureReason::Unknown
    );
    let rule = ClientRecord {
      client_id: "x".into(),
      token_hash: String::new(),
      token_salt: String::new(),
      fingerprint_sha256: None,
      enabled: true,
      created_at: 0,
      expires_at: None,
      revoked_at: None,
      allow_tunnels: vec![TunnelAclRule::parse("tcp:2222").unwrap()],
      cert_not_after: None,
    };
    let mut spec = TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    assert!(rule.allow_tunnel(&spec));
    spec.public_port = Some(2223);
    assert!(!rule.allow_tunnel(&spec));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }

  #[test]
  fn invalid_registry_reload_keeps_previous_table() {
    let path = tmp_path("invalid-reload");
    let (_, token) = add_client(&path, "keep-me", Some(&"d".repeat(64)), None, vec![], 1).unwrap();
    let reg = AuthRegistry::open(&path).unwrap();
    assert!(reg.get("keep-me").is_some());
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&path, "{ not valid json").unwrap();
    assert!(matches!(reg.reload_if_changed(), Some(Err(_))));
    assert!(reg.get("keep-me").is_some());
    assert!(
      reg
        .authenticate(Some("keep-me"), &token, Some(&"d".repeat(64)), 5)
        .is_ok()
    );
    assert!(reg.reload().is_err());
    assert!(reg.get("keep-me").is_some());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
  }
}
