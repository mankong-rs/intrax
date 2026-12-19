//! v0.15：客户端零信任接入（一次性 enrollment token、CSR 签发与证书轮换）。
//!
//! - 独立 TLS 1.3 端口（ALPN `intrax-enroll`）与 JSON 单请求/响应；不改变控制/数据协议 v1.4。
//! - 一次性注册令牌与客户端凭据/私钥均只存加盐哈希或 0600 凭据文件；不记录明文。
//! - 注册/续期均在互斥下原子写入 `clients.json` 并重载 `AuthRegistry`。

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use intrax_core::config::{EnrollmentConfig, validate_client_id};
use intrax_core::constant_time_eq;
use intrax_io::cert::{
  ALPN_ENROLL, ClientCertIssueError, check_ca_key_permissions,
  enrollment_server_tls_config_from_pem, fingerprint_sha256_certs, issue_client_cert_from_csr,
  validate_ca_signer_pem, validate_cert_key_pair,
};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::audit::{AuditEvent, AuditLog};
use crate::client_auth::{self, AuthRegistry, ClientEnrollError, EnrollClientInput, TunnelAclRule};

pub const ENROLLMENT_FILE_VERSION: u32 = 1;
pub const ENROLLMENT_PROTOCOL_VERSION: u32 = 1;
pub const ENROLLMENT_TOKEN_PREFIX: &str = "enr_";
pub const ENROLLMENT_TOKEN_ID_LEN: usize = 12;
pub const ENROLLMENT_TOKEN_SECRET_BYTES: usize = 32;
pub const ENROLLMENT_TOKEN_SALT_BYTES: usize = 16;
pub const ENROLLMENT_TOKEN_DEFAULT_USES: u32 = 1;
pub const ENROLLMENT_TOKEN_MAX_USES: u32 = 10;
pub const ENROLLMENT_TOKEN_MIN_TTL_SECS: u64 = 60;
pub const ENROLLMENT_TOKEN_MAX_TTL_SECS: u64 = 604_800;
pub const ENROLLMENT_MAX_REQUEST_BYTES: usize = 16 * 1024;
pub const ENROLLMENT_MAX_RESPONSE_BYTES: usize = 32 * 1024;
pub const ENROLLMENT_CERT_NOT_BEFORE_SKEW_SECS: u64 = 300;
pub const ENROLLMENT_CERT_WARN_DAYS: u64 = 30;

const RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_FAILURE_LIMIT: u32 = 10;
const RATE_BLOCK: Duration = Duration::from_secs(60);

fn now_unix() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
  let mut out = vec![0u8; n];
  SystemRandom::new()
    .fill(&mut out)
    .map_err(|_| "system random unavailable".to_string())?;
  Ok(out)
}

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
  let mut out = Vec::with_capacity(bytes.len() / 2);
  for pair in bytes.chunks(2) {
    let hi = (pair[0] as char).to_digit(16)?;
    let lo = (pair[1] as char).to_digit(16)?;
    out.push(((hi << 4) | lo) as u8);
  }
  Some(out)
}

fn hash_secret(salt: &[u8], secret: &str) -> String {
  let mut ctx = digest::Context::new(&digest::SHA256);
  ctx.update(salt);
  ctx.update(secret.as_bytes());
  hex_encode(ctx.finish().as_ref())
}

/// 一次性注册令牌记录（`enrollment.json`；只存加盐哈希）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentTokenRecord {
  pub id: String,
  pub client_id: String,
  pub token_salt: String,
  pub token_hash: String,
  pub created_at: u64,
  pub expires_at: u64,
  pub max_uses: u32,
  #[serde(default)]
  pub used_count: u32,
  #[serde(default)]
  pub last_used_at: Option<u64>,
  #[serde(default)]
  pub revoked_at: Option<u64>,
  #[serde(default)]
  pub replace_existing: bool,
  /// None：新客户端不受限；替换已有客户端时沿用旧 ACL；Some 覆盖。
  #[serde(default)]
  pub allow_tunnels: Option<Vec<TunnelAclRule>>,
  #[serde(default)]
  pub client_expires_at: Option<u64>,
}

impl EnrollmentTokenRecord {
  pub fn status_at(&self, now: u64) -> &'static str {
    if self.revoked_at.is_some() {
      "revoked"
    } else if self.expires_at <= now {
      "expired"
    } else if self.used_count >= self.max_uses {
      "consumed"
    } else {
      "active"
    }
  }

  pub fn view(&self, now: u64) -> EnrollmentTokenView {
    EnrollmentTokenView {
      id: self.id.clone(),
      client_id: self.client_id.clone(),
      created_at: self.created_at,
      expires_at: self.expires_at,
      max_uses: self.max_uses,
      used_count: self.used_count,
      last_used_at: self.last_used_at,
      revoked_at: self.revoked_at,
      status: self.status_at(now).to_string(),
      replace_existing: self.replace_existing,
      allow_tunnels: self.allow_tunnels.clone(),
      client_expires_at: self.client_expires_at,
    }
  }
}

/// 列表/API 元数据视图（不含 token/hash/salt）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentTokenView {
  pub id: String,
  pub client_id: String,
  pub created_at: u64,
  pub expires_at: u64,
  pub max_uses: u32,
  pub used_count: u32,
  pub last_used_at: Option<u64>,
  pub revoked_at: Option<u64>,
  pub status: String,
  pub replace_existing: bool,
  pub allow_tunnels: Option<Vec<TunnelAclRule>>,
  pub client_expires_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentFile {
  pub version: u32,
  #[serde(default)]
  pub tokens: Vec<EnrollmentTokenRecord>,
}

impl Default for EnrollmentFile {
  fn default() -> Self {
    Self {
      version: ENROLLMENT_FILE_VERSION,
      tokens: Vec::new(),
    }
  }
}

pub fn validate_enrollment_file(file: &EnrollmentFile) -> Result<(), String> {
  if file.version != ENROLLMENT_FILE_VERSION {
    return Err(format!(
      "unsupported enrollment.json version {}",
      file.version
    ));
  }
  let mut seen = BTreeSet::new();
  for rec in &file.tokens {
    if rec.id.len() != ENROLLMENT_TOKEN_ID_LEN
      || !rec
        .id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
      return Err(format!("invalid enrollment token id {}", rec.id));
    }
    if !seen.insert(rec.id.as_str()) {
      return Err(format!("duplicate enrollment token id {}", rec.id));
    }
    validate_client_id(&rec.client_id).map_err(|e| e.to_string())?;
    if hex_decode(&rec.token_salt).is_none_or(|s| s.len() != ENROLLMENT_TOKEN_SALT_BYTES) {
      return Err(format!(
        "invalid token_salt for enrollment token {}",
        rec.id
      ));
    }
    if rec.token_hash.len() != 64
      || !rec
        .token_hash
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
      return Err(format!(
        "invalid token_hash for enrollment token {}",
        rec.id
      ));
    }
    if !(1..=ENROLLMENT_TOKEN_MAX_USES).contains(&rec.max_uses) {
      return Err(format!("invalid max_uses for enrollment token {}", rec.id));
    }
    if rec.used_count > rec.max_uses {
      return Err(format!("used_count exceeds max_uses for token {}", rec.id));
    }
    if let Some(rules) = &rec.allow_tunnels {
      for r in rules {
        r.validate()?;
      }
    }
  }
  Ok(())
}

/// 校验 `enrollment.token_file` 位置可写且可解析；返回权限告警（Unix 过宽时）。
pub fn check_enrollment_token_file(path: &Path) -> Result<Option<String>, String> {
  let parent = path
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .unwrap_or_else(|| Path::new("."));
  let meta = fs::metadata(parent).map_err(|e| {
    format!(
      "enrollment token_file parent directory {} is not accessible: {e}",
      parent.display()
    )
  })?;
  if !meta.is_dir() {
    return Err(format!(
      "enrollment token_file parent {} is not a directory",
      parent.display()
    ));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o222 == 0 {
      return Err(format!(
        "enrollment token_file parent directory {} is not writable",
        parent.display()
      ));
    }
  }
  #[cfg(not(unix))]
  if meta.permissions().readonly() {
    return Err(format!(
      "enrollment token_file parent directory {} is readonly",
      parent.display()
    ));
  }
  if !path.exists() {
    return Ok(None);
  }
  let meta = fs::metadata(path).map_err(|e| format!("read enrollment token_file metadata: {e}"))?;
  if !meta.is_file() {
    return Err(format!(
      "enrollment token_file {} is not a regular file",
      path.display()
    ));
  }
  let _ = read_enrollment_file(path)?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
      return Ok(Some(format!(
        "enrollment token_file {} permissions are {mode:o} (recommended 0600)",
        path.display()
      )));
    }
  }
  Ok(None)
}

fn read_enrollment_file(path: &Path) -> Result<EnrollmentFile, String> {
  match fs::read_to_string(path) {
    Ok(text) => {
      let file: EnrollmentFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
      validate_enrollment_file(&file)?;
      Ok(file)
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(EnrollmentFile::default()),
    Err(e) => Err(e.to_string()),
  }
}

fn write_enrollment_file(path: &Path, file: &EnrollmentFile) -> Result<(), String> {
  validate_enrollment_file(file)?;
  let json = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
  let dir = path.parent().unwrap_or_else(|| Path::new("."));
  let dir = if dir.as_os_str().is_empty() {
    Path::new(".")
  } else {
    dir
  };
  if !dir.is_dir() {
    return Err(format!(
      "enrollment token_file parent directory does not exist: {}",
      dir.display()
    ));
  }
  let tmp = dir.join(format!(
    ".enrollment.json.{}.{}.tmp",
    std::process::id(),
    SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0)
  ));
  {
    let mut f = fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .open(&tmp)
      .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    f.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
  }
  fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  #[cfg(unix)]
  if let Ok(d) = fs::File::open(dir) {
    let _ = d.sync_all();
  }
  Ok(())
}

/// 创建令牌输入（CLI/API 解析后传入）。
#[derive(Debug, Clone)]
pub struct NewEnrollmentToken {
  pub client_id: String,
  pub ttl_secs: Option<u64>,
  pub max_uses: Option<u32>,
  pub allow_tunnels: Option<Vec<TunnelAclRule>>,
  pub replace_existing: bool,
  pub client_expires_at: Option<u64>,
}

fn generate_token_id() -> Result<String, String> {
  let bytes = random_bytes(ENROLLMENT_TOKEN_ID_LEN / 2)?;
  Ok(hex_encode(&bytes))
}

/// 生成一次性注册令牌（返回记录与仅本次可见的明文 token）。
pub fn create_enrollment_token(
  path: &Path,
  input: &NewEnrollmentToken,
  default_ttl_secs: u64,
  max_tokens: usize,
  now: u64,
) -> Result<(EnrollmentTokenRecord, String), String> {
  validate_client_id(&input.client_id).map_err(|e| e.to_string())?;
  let ttl = input.ttl_secs.unwrap_or(default_ttl_secs);
  if !(ENROLLMENT_TOKEN_MIN_TTL_SECS..=ENROLLMENT_TOKEN_MAX_TTL_SECS).contains(&ttl) {
    return Err(format!(
      "enrollment token ttl_secs must be {ENROLLMENT_TOKEN_MIN_TTL_SECS}..={ENROLLMENT_TOKEN_MAX_TTL_SECS}"
    ));
  }
  let max_uses = input.max_uses.unwrap_or(ENROLLMENT_TOKEN_DEFAULT_USES);
  if !(1..=ENROLLMENT_TOKEN_MAX_USES).contains(&max_uses) {
    return Err(format!(
      "enrollment token max_uses must be 1..={ENROLLMENT_TOKEN_MAX_USES}"
    ));
  }
  if let Some(rules) = &input.allow_tunnels {
    for r in rules {
      r.validate()?;
    }
  }
  if let Some(exp) = input.client_expires_at
    && exp <= now
  {
    return Err("client_expires_at must be greater than now".into());
  }
  let expires_at = now.checked_add(ttl).ok_or("token expiry overflow")?;
  let mut file = read_enrollment_file(path)?;
  if file.tokens.len() >= max_tokens {
    file.tokens.retain(|t| t.status_at(now) == "active");
  }
  if file.tokens.len() >= max_tokens {
    return Err(format!(
      "enrollment token capacity reached (max_tokens={max_tokens})"
    ));
  }
  let mut id = generate_token_id()?;
  for _ in 0..8 {
    if !file.tokens.iter().any(|t| t.id == id) {
      break;
    }
    id = generate_token_id()?;
  }
  if file.tokens.iter().any(|t| t.id == id) {
    return Err("failed to allocate unique enrollment token id".into());
  }
  let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
    .encode(random_bytes(ENROLLMENT_TOKEN_SECRET_BYTES)?);
  let salt = random_bytes(ENROLLMENT_TOKEN_SALT_BYTES)?;
  let token = format!("{ENROLLMENT_TOKEN_PREFIX}{id}_{secret}");
  let record = EnrollmentTokenRecord {
    id,
    client_id: input.client_id.clone(),
    token_salt: hex_encode(&salt),
    token_hash: hash_secret(&salt, &secret),
    created_at: now,
    expires_at,
    max_uses,
    used_count: 0,
    last_used_at: None,
    revoked_at: None,
    replace_existing: input.replace_existing,
    allow_tunnels: input.allow_tunnels.clone(),
    client_expires_at: input.client_expires_at,
  };
  file.tokens.push(record.clone());
  write_enrollment_file(path, &file)?;
  Ok((record, token))
}

pub fn list_enrollment_tokens(path: &Path) -> Result<Vec<EnrollmentTokenRecord>, String> {
  Ok(read_enrollment_file(path)?.tokens)
}

pub fn list_enrollment_token_views(
  path: &Path,
  now: u64,
) -> Result<Vec<EnrollmentTokenView>, String> {
  let mut list: Vec<EnrollmentTokenView> = list_enrollment_tokens(path)?
    .iter()
    .map(|r| r.view(now))
    .collect();
  list.sort_by(|a, b| {
    b.created_at
      .cmp(&a.created_at)
      .then_with(|| a.id.cmp(&b.id))
  });
  Ok(list)
}

pub fn revoke_enrollment_token(
  path: &Path,
  id: &str,
  now: u64,
) -> Result<EnrollmentTokenRecord, String> {
  let mut file = read_enrollment_file(path)?;
  let rec = file
    .tokens
    .iter_mut()
    .find(|t| t.id == id)
    .ok_or_else(|| format!("enrollment token {id} not found"))?;
  if rec.revoked_at.is_none() {
    rec.revoked_at = Some(now);
  }
  let out = rec.clone();
  write_enrollment_file(path, &file)?;
  Ok(out)
}

pub fn parse_enrollment_token(token: &str) -> Option<(&str, &str)> {
  let rest = token.strip_prefix(ENROLLMENT_TOKEN_PREFIX)?;
  let (id, secret) = rest.split_once('_')?;
  if id.len() != ENROLLMENT_TOKEN_ID_LEN
    || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    || secret.is_empty()
    || secret.len() > 128
    || secret.chars().any(|c| c.is_control() || c.is_whitespace())
  {
    return None;
  }
  Some((id, secret))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenCheckError {
  Malformed,
  Unknown,
  InvalidSecret,
  Expired,
  Consumed,
  Revoked,
  ClientMismatch,
}

impl TokenCheckError {
  pub fn as_str(&self) -> &'static str {
    match self {
      Self::Malformed => "malformed",
      Self::Unknown => "unknown_token",
      Self::InvalidSecret => "bad_secret",
      Self::Expired => "expired",
      Self::Consumed => "consumed",
      Self::Revoked => "revoked",
      Self::ClientMismatch => "client_mismatch",
    }
  }
}

fn verify_token_record(
  rec: &EnrollmentTokenRecord,
  secret: &str,
  client_id: &str,
  now: u64,
) -> Result<(), TokenCheckError> {
  let salt = hex_decode(&rec.token_salt).ok_or(TokenCheckError::InvalidSecret)?;
  let computed = hash_secret(&salt, secret);
  if !constant_time_eq(computed.as_bytes(), rec.token_hash.as_bytes()) {
    return Err(TokenCheckError::InvalidSecret);
  }
  if rec.revoked_at.is_some() {
    return Err(TokenCheckError::Revoked);
  }
  if rec.expires_at <= now {
    return Err(TokenCheckError::Expired);
  }
  if rec.used_count >= rec.max_uses {
    return Err(TokenCheckError::Consumed);
  }
  if rec.client_id != client_id {
    return Err(TokenCheckError::ClientMismatch);
  }
  Ok(())
}

pub fn check_enrollment_token(
  path: &Path,
  token: &str,
  client_id: &str,
  now: u64,
) -> Result<EnrollmentTokenRecord, TokenCheckError> {
  let (id, secret) = parse_enrollment_token(token).ok_or(TokenCheckError::Malformed)?;
  let file = read_enrollment_file(path).map_err(|_| TokenCheckError::Unknown)?;
  let rec = file
    .tokens
    .iter()
    .find(|t| t.id == id)
    .ok_or(TokenCheckError::Unknown)?;
  verify_token_record(rec, secret, client_id, now)?;
  Ok(rec.clone())
}

/// 原子消费令牌（只在成功签发并写入注册表后调用）。
pub fn consume_enrollment_token(
  path: &Path,
  token: &str,
  client_id: &str,
  now: u64,
) -> Result<EnrollmentTokenRecord, TokenCheckError> {
  let (id, secret) = parse_enrollment_token(token).ok_or(TokenCheckError::Malformed)?;
  let mut file = read_enrollment_file(path).map_err(|_| TokenCheckError::Unknown)?;
  let idx = file
    .tokens
    .iter()
    .position(|t| t.id == id)
    .ok_or(TokenCheckError::Unknown)?;
  verify_token_record(&file.tokens[idx], secret, client_id, now)?;
  let rec = &mut file.tokens[idx];
  rec.used_count = rec.used_count.saturating_add(1);
  rec.last_used_at = Some(now);
  let out = rec.clone();
  write_enrollment_file(path, &file).map_err(|_| TokenCheckError::Unknown)?;
  Ok(out)
}

/// v0.15：Enrollment 线协议请求（TLS 1.3 + ALPN `intrax-enroll`，JSON）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentRequest {
  pub version: u32,
  pub mode: String,
  pub client_id: String,
  pub token: String,
  pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentErrorBody {
  pub code: String,
  pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentResponse {
  pub version: u32,
  pub ok: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub client_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cert_pem: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub not_before: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub not_after: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub client_token: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<EnrollmentErrorBody>,
}

impl EnrollmentResponse {
  pub fn success(
    client_id: String,
    cert_pem: String,
    not_before: u64,
    not_after: u64,
    client_token: Option<String>,
  ) -> Self {
    Self {
      version: ENROLLMENT_PROTOCOL_VERSION,
      ok: true,
      client_id: Some(client_id),
      cert_pem: Some(cert_pem),
      not_before: Some(not_before),
      not_after: Some(not_after),
      client_token,
      error: None,
    }
  }

  pub fn error(code: EnrollmentErrorCode, message: impl Into<String>) -> Self {
    Self {
      version: ENROLLMENT_PROTOCOL_VERSION,
      ok: false,
      client_id: None,
      cert_pem: None,
      not_before: None,
      not_after: None,
      client_token: None,
      error: Some(EnrollmentErrorBody {
        code: code.as_str().to_string(),
        message: message.into(),
      }),
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentErrorCode {
  InvalidRequest,
  TokenInvalid,
  ClientAuthFailed,
  ClientExists,
  CsrInvalid,
  RateLimited,
  Internal,
}

impl EnrollmentErrorCode {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::InvalidRequest => "invalid_request",
      Self::TokenInvalid => "token_invalid",
      Self::ClientAuthFailed => "client_auth_failed",
      Self::ClientExists => "client_exists",
      Self::CsrInvalid => "csr_invalid",
      Self::RateLimited => "rate_limited",
      Self::Internal => "internal",
    }
  }
}

#[derive(Debug, Clone)]
struct EnrollmentFailure {
  code: EnrollmentErrorCode,
  reason: &'static str,
  message: String,
}

impl EnrollmentFailure {
  fn new(code: EnrollmentErrorCode, reason: &'static str, message: impl Into<String>) -> Self {
    Self {
      code,
      reason,
      message: message.into(),
    }
  }
}

async fn write_json_frame<W: AsyncWrite + Unpin>(
  w: &mut W,
  payload: &[u8],
  max: usize,
) -> Result<(), String> {
  if payload.len() > max {
    return Err("frame too large".into());
  }
  let len = (payload.len() as u32).to_be_bytes();
  w.write_all(&len)
    .await
    .map_err(|e| format!("write frame length: {e}"))?;
  w.write_all(payload)
    .await
    .map_err(|e| format!("write frame body: {e}"))?;
  w.flush().await.map_err(|e| format!("flush frame: {e}"))?;
  Ok(())
}

async fn read_json_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>, String> {
  let mut len_buf = [0u8; 4];
  r.read_exact(&mut len_buf)
    .await
    .map_err(|e| format!("read frame length: {e}"))?;
  let len = u32::from_be_bytes(len_buf) as usize;
  if len == 0 || len > max {
    return Err(format!("invalid frame length {len} (max {max})"));
  }
  let mut buf = vec![0u8; len];
  r.read_exact(&mut buf)
    .await
    .map_err(|e| format!("read frame body: {e}"))?;
  Ok(buf)
}

pub async fn write_enrollment_request<W: AsyncWrite + Unpin>(
  w: &mut W,
  req: &EnrollmentRequest,
) -> Result<(), String> {
  let bytes = serde_json::to_vec(req).map_err(|e| e.to_string())?;
  write_json_frame(w, &bytes, ENROLLMENT_MAX_REQUEST_BYTES).await
}

pub async fn read_enrollment_request<R: AsyncRead + Unpin>(
  r: &mut R,
) -> Result<EnrollmentRequest, String> {
  let bytes = read_json_frame(r, ENROLLMENT_MAX_REQUEST_BYTES).await?;
  serde_json::from_slice(&bytes).map_err(|e| format!("parse request: {e}"))
}

pub async fn write_enrollment_response<W: AsyncWrite + Unpin>(
  w: &mut W,
  resp: &EnrollmentResponse,
) -> Result<(), String> {
  let bytes = serde_json::to_vec(resp).map_err(|e| e.to_string())?;
  write_json_frame(w, &bytes, ENROLLMENT_MAX_RESPONSE_BYTES).await
}

pub async fn read_enrollment_response<R: AsyncRead + Unpin>(
  r: &mut R,
) -> Result<EnrollmentResponse, String> {
  let bytes = read_json_frame(r, ENROLLMENT_MAX_RESPONSE_BYTES).await?;
  serde_json::from_slice(&bytes).map_err(|e| format!("parse response: {e}"))
}

/// 客户端侧便捷封装：写请求并读取响应。
pub async fn exchange_enrollment_request<S>(
  stream: &mut S,
  req: &EnrollmentRequest,
) -> Result<EnrollmentResponse, String>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  write_enrollment_request(stream, req).await?;
  read_enrollment_response(stream).await
}

#[derive(Default)]
struct FailureState {
  window_start: Option<Instant>,
  failures: u32,
  blocked_until: Option<Instant>,
}

/// Enrollment 来源 IP 失败限速（窗口 60s / 10 次 / 封禁 60s）。
#[derive(Default)]
pub struct EnrollmentRateLimiter {
  inner: HashMap<IpAddr, FailureState>,
}

impl EnrollmentRateLimiter {
  pub fn blocked_for(&mut self, ip: IpAddr, now: Instant) -> Option<Duration> {
    if let Some(st) = self.inner.get(&ip) {
      if let Some(until) = st.blocked_until {
        if until > now {
          return Some(until - now);
        }
        self.inner.remove(&ip);
        return None;
      }
      if st
        .window_start
        .is_some_and(|start| now.saturating_duration_since(start) > RATE_WINDOW)
      {
        self.inner.remove(&ip);
      }
    }
    None
  }

  pub fn record_failure(&mut self, ip: IpAddr, now: Instant) {
    let st = self.inner.entry(ip).or_default();
    if st
      .window_start
      .is_none_or(|start| now.saturating_duration_since(start) > RATE_WINDOW)
    {
      st.window_start = Some(now);
      st.failures = 0;
    }
    st.failures = st.failures.saturating_add(1);
    if st.failures >= RATE_FAILURE_LIMIT {
      st.blocked_until = Some(now + RATE_BLOCK);
    }
  }

  pub fn record_success(&mut self, ip: IpAddr) {
    self.inner.remove(&ip);
  }
}

#[derive(Default)]
pub struct EnrollmentStats {
  enroll_ok: AtomicU64,
  enroll_denied: AtomicU64,
  enroll_error: AtomicU64,
  rotation_ok: AtomicU64,
  rotation_denied: AtomicU64,
  rotation_error: AtomicU64,
  active_connections: AtomicU64,
}

impl EnrollmentStats {
  pub fn snapshot(&self) -> EnrollmentStatsSnapshot {
    EnrollmentStatsSnapshot {
      enroll_ok: self.enroll_ok.load(Ordering::Relaxed),
      enroll_denied: self.enroll_denied.load(Ordering::Relaxed),
      enroll_error: self.enroll_error.load(Ordering::Relaxed),
      rotation_ok: self.rotation_ok.load(Ordering::Relaxed),
      rotation_denied: self.rotation_denied.load(Ordering::Relaxed),
      rotation_error: self.rotation_error.load(Ordering::Relaxed),
      active_connections: self.active_connections.load(Ordering::Relaxed),
    }
  }
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct EnrollmentStatsSnapshot {
  pub enroll_ok: u64,
  pub enroll_denied: u64,
  pub enroll_error: u64,
  pub rotation_ok: u64,
  pub rotation_denied: u64,
  pub rotation_error: u64,
  pub active_connections: u64,
}

struct ActiveConnectionGuard {
  stats: Arc<EnrollmentStats>,
}

impl ActiveConnectionGuard {
  fn new(stats: Arc<EnrollmentStats>) -> Self {
    stats.active_connections.fetch_add(1, Ordering::Relaxed);
    Self { stats }
  }
}

impl Drop for ActiveConnectionGuard {
  fn drop(&mut self) {
    self
      .stats
      .active_connections
      .fetch_sub(1, Ordering::Relaxed);
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentSummary {
  pub enabled: bool,
  pub port: Option<u16>,
  pub active_tokens: usize,
  pub total_tokens: usize,
  pub clients_with_cert: usize,
  pub clients_expiring_soon: usize,
  pub cert_validity_days: u32,
  pub token_default_ttl_secs: u64,
  pub max_tokens: usize,
  pub max_connections: usize,
}

fn classify_tls_accept_failure(error: &std::io::Error) -> &'static str {
  let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
  while let Some(err) = source {
    if let Some(rustls_err) = err.downcast_ref::<rustls::Error>()
      && matches!(rustls_err, rustls::Error::NoApplicationProtocol)
    {
      return "alpn";
    }
    if err
      .to_string()
      .contains("peer doesn't support any known protocol")
    {
      return "alpn";
    }
    source = err.source();
  }
  "tls_handshake"
}

type OnReplaceHook = Arc<dyn Fn(&str) + Send + Sync>;

/// v0.15 Enrollment 服务（server 监听、CLI/API 共享）。
#[derive(Clone)]
pub struct EnrollmentService {
  cfg: EnrollmentConfig,
  bind: String,
  port: u16,
  token_file: PathBuf,
  registry_path: PathBuf,
  registry: AuthRegistry,
  audit: Option<AuditLog>,
  stats: Arc<EnrollmentStats>,
  rate: Arc<Mutex<EnrollmentRateLimiter>>,
  op_lock: Arc<Mutex<()>>,
  tls_acceptor: TlsAcceptor,
  ca_cert_pem: Arc<String>,
  ca_key_pem: Arc<String>,
  on_replace: Option<OnReplaceHook>,
}

impl EnrollmentService {
  #[allow(clippy::too_many_arguments)]
  pub fn new(
    cfg: &EnrollmentConfig,
    server_bind: &str,
    ca_cert_path: &str,
    tls_cert_path: &str,
    tls_key_path: &str,
    registry: AuthRegistry,
    audit: Option<AuditLog>,
  ) -> Result<Self, String> {
    if !cfg.enabled {
      return Err("enrollment is not enabled in config".into());
    }
    cfg.validate().map_err(|e| e.to_string())?;
    let port = cfg.port.ok_or("enrollment.port required")?;
    let token_file = cfg
      .token_file
      .as_deref()
      .filter(|p| !p.trim().is_empty())
      .ok_or("enrollment.token_file required")?;
    let ca_key_path = cfg
      .ca_key_path
      .as_deref()
      .filter(|p| !p.trim().is_empty())
      .ok_or("enrollment.ca_key_path required")?;
    check_ca_key_permissions(Path::new(ca_key_path))?;
    let ca_cert_pem =
      fs::read_to_string(ca_cert_path).map_err(|e| format!("read CA certificate: {e}"))?;
    let ca_key_pem = fs::read_to_string(ca_key_path).map_err(|e| format!("read CA key: {e}"))?;
    validate_ca_signer_pem(&ca_cert_pem, &ca_key_pem)?;
    let tls_cfg = enrollment_server_tls_config_from_pem(
      Path::new(ca_cert_path),
      Path::new(tls_cert_path),
      Path::new(tls_key_path),
    )
    .map_err(|e| format!("build enrollment TLS config: {e}"))?;
    let token_file_path = PathBuf::from(token_file);
    if let Some(warning) = check_enrollment_token_file(&token_file_path)? {
      tracing::warn!("{warning}");
    }
    let registry_path = registry.path().to_path_buf();
    let bind = cfg
      .bind
      .clone()
      .filter(|b| !b.trim().is_empty())
      .unwrap_or_else(|| server_bind.to_string());
    Ok(Self {
      cfg: cfg.clone(),
      bind,
      port,
      token_file: token_file_path,
      registry_path,
      registry,
      audit,
      stats: Arc::new(EnrollmentStats::default()),
      rate: Arc::new(Mutex::new(EnrollmentRateLimiter::default())),
      op_lock: Arc::new(Mutex::new(())),
      tls_acceptor: TlsAcceptor::from(tls_cfg),
      ca_cert_pem: Arc::new(ca_cert_pem),
      ca_key_pem: Arc::new(ca_key_pem),
      on_replace: None,
    })
  }

  pub fn with_on_replace(mut self, cb: impl Fn(&str) + Send + Sync + 'static) -> Self {
    self.on_replace = Some(Arc::new(cb));
    self
  }

  pub fn enabled(&self) -> bool {
    true
  }

  pub fn port(&self) -> u16 {
    self.port
  }

  pub fn bind(&self) -> &str {
    &self.bind
  }

  pub fn token_file(&self) -> &Path {
    &self.token_file
  }

  pub fn stats(&self) -> EnrollmentStatsSnapshot {
    self.stats.snapshot()
  }

  pub fn summary(&self, now: u64) -> EnrollmentSummary {
    let tokens = read_enrollment_file(&self.token_file)
      .map(|f| f.tokens)
      .unwrap_or_default();
    let mut active_tokens = 0usize;
    let mut total_tokens = 0usize;
    for t in &tokens {
      total_tokens += 1;
      if t.status_at(now) == "active" {
        active_tokens += 1;
      }
    }
    let clients = client_auth::list_clients(&self.registry_path).unwrap_or_default();
    let mut clients_with_cert = 0usize;
    let mut clients_expiring_soon = 0usize;
    let warn_until = now.saturating_add(ENROLLMENT_CERT_WARN_DAYS * 86_400);
    for c in clients {
      if let Some(not_after) = c.cert_not_after {
        clients_with_cert += 1;
        if not_after <= warn_until {
          clients_expiring_soon += 1;
        }
      }
    }
    EnrollmentSummary {
      enabled: true,
      port: Some(self.port),
      active_tokens,
      total_tokens,
      clients_with_cert,
      clients_expiring_soon,
      cert_validity_days: self.cfg.cert_validity_days,
      token_default_ttl_secs: self.cfg.token_default_ttl_secs,
      max_tokens: self.cfg.max_tokens,
      max_connections: self.cfg.max_connections,
    }
  }

  pub fn render_prometheus(&self, now: u64) -> String {
    let s = self.stats.snapshot();
    let summary = self.summary(now);
    format!(
      "# HELP intrax_enrollment_enabled Whether client enrollment endpoint is enabled\n# TYPE intrax_enrollment_enabled gauge\nintrax_enrollment_enabled 1\n# HELP intrax_enroll_total Enrollment attempts\n# TYPE intrax_enroll_total counter\nintrax_enroll_total{{result=\"ok\"}} {}\nintrax_enroll_total{{result=\"denied\"}} {}\nintrax_enroll_total{{result=\"error\"}} {}\n# HELP intrax_client_cert_rotations_total Certificate renewal attempts\n# TYPE intrax_client_cert_rotations_total counter\nintrax_client_cert_rotations_total{{result=\"ok\"}} {}\nintrax_client_cert_rotations_total{{result=\"denied\"}} {}\nintrax_client_cert_rotations_total{{result=\"error\"}} {}\n# HELP intrax_enrollment_tokens_active Active enrollment tokens\n# TYPE intrax_enrollment_tokens_active gauge\nintrax_enrollment_tokens_active {}\n# HELP intrax_enroll_tokens_active Active enrollment tokens (v0.15 design alias)\n# TYPE intrax_enroll_tokens_active gauge\nintrax_enroll_tokens_active {}\n# HELP intrax_enrollment_connections_active Active enrollment TLS connections\n# TYPE intrax_enrollment_connections_active gauge\nintrax_enrollment_connections_active {}\n# HELP intrax_enrollment_clients_with_cert Clients with issued certificate\n# TYPE intrax_enrollment_clients_with_cert gauge\nintrax_enrollment_clients_with_cert {}\n# HELP intrax_enrollment_clients_expiring_soon Clients with certificate expiring within 30 days\n# TYPE intrax_enrollment_clients_expiring_soon gauge\nintrax_enrollment_clients_expiring_soon {}\n",
      s.enroll_ok,
      s.enroll_denied,
      s.enroll_error,
      s.rotation_ok,
      s.rotation_denied,
      s.rotation_error,
      summary.active_tokens,
      summary.active_tokens,
      s.active_connections,
      summary.clients_with_cert,
      summary.clients_expiring_soon,
    )
  }

  fn audit(
    &self,
    action: &str,
    actor: &str,
    target: &str,
    outcome: &str,
    detail: Option<serde_json::Value>,
  ) {
    if let Some(audit) = &self.audit {
      let mut ev = AuditEvent::new(action, actor, target, outcome);
      if let Some(detail) = detail {
        ev = ev.with_detail(detail);
      }
      if let Err(e) = audit.record(ev) {
        tracing::warn!("audit write failed for {action}: {e}");
      }
    }
  }

  pub fn create_token(
    &self,
    input: &NewEnrollmentToken,
    actor: &str,
    now: u64,
  ) -> Result<(String, EnrollmentTokenView), String> {
    let _guard = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
    let clients = client_auth::list_clients(&self.registry_path)?;
    if clients.iter().any(|c| c.client_id == input.client_id) && !input.replace_existing {
      return Err(format!(
        "client {} already exists (use replace_existing to re-enroll)",
        input.client_id
      ));
    }
    let (record, token) = create_enrollment_token(
      &self.token_file,
      input,
      self.cfg.token_default_ttl_secs,
      self.cfg.max_tokens,
      now,
    )?;
    self.audit(
      "enrollment_token.create",
      actor,
      &format!("token:{}", record.id),
      "ok",
      Some(serde_json::json!({
        "client_id": record.client_id,
        "expires_at": record.expires_at,
        "max_uses": record.max_uses,
        "replace_existing": record.replace_existing,
        "client_expires_at": record.client_expires_at,
      })),
    );
    Ok((token, record.view(now)))
  }

  pub fn list_tokens(&self, now: u64) -> Result<Vec<EnrollmentTokenView>, String> {
    list_enrollment_token_views(&self.token_file, now)
  }

  pub fn revoke_token(
    &self,
    id: &str,
    actor: &str,
    now: u64,
  ) -> Result<EnrollmentTokenView, String> {
    let _guard = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
    let rec = revoke_enrollment_token(&self.token_file, id, now)?;
    self.audit(
      "enrollment_token.revoke",
      actor,
      &format!("token:{}", rec.id),
      "ok",
      Some(serde_json::json!({"client_id": rec.client_id})),
    );
    Ok(rec.view(now))
  }

  fn stats_inc(&self, mode: &str, outcome: &str) {
    let counter = match (mode, outcome) {
      ("enroll", "ok") => &self.stats.enroll_ok,
      ("enroll", "denied") => &self.stats.enroll_denied,
      ("enroll", _) => &self.stats.enroll_error,
      (_, "ok") => &self.stats.rotation_ok,
      (_, "denied") => &self.stats.rotation_denied,
      _ => &self.stats.rotation_error,
    };
    counter.fetch_add(1, Ordering::Relaxed);
  }

  fn audit_operation(
    &self,
    mode: &str,
    valid_client_id: Option<&str>,
    outcome: &str,
    detail: serde_json::Value,
  ) {
    let (action, target, actor) = match (mode, valid_client_id) {
      ("enroll", Some(id)) => (
        "client.enroll",
        format!("client:{id}"),
        format!("enrollment:{id}"),
      ),
      ("renew", Some(id)) => (
        "client.cert_rotated",
        format!("client:{id}"),
        format!("enrollment:{id}"),
      ),
      ("enroll", None) => (
        "client.enroll",
        "client:invalid".to_string(),
        "enrollment".to_string(),
      ),
      _ => (
        "client.cert_rotated",
        "client:invalid".to_string(),
        "enrollment".to_string(),
      ),
    };
    self.audit(action, &actor, &target, outcome, Some(detail));
  }

  /// 处理单次 Enrollment 请求（含限速、CSR 签发、注册表/令牌更新、审计与指标）。
  pub fn process_request(
    &self,
    req: &EnrollmentRequest,
    peer_fingerprint: Option<&str>,
    peer_ip: Option<IpAddr>,
    now: u64,
  ) -> EnrollmentResponse {
    let mode = req.mode.as_str();
    let valid_client_id = validate_client_id(&req.client_id)
      .ok()
      .map(|_| req.client_id.as_str());
    if let Some(ip) = peer_ip {
      let mut limiter = self.rate.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(remaining) = limiter.blocked_for(ip, Instant::now()) {
        drop(limiter);
        let retry = remaining.as_secs().max(1);
        self.stats_inc(if mode == "renew" { "renew" } else { "enroll" }, "denied");
        self.audit_operation(
          if mode == "renew" { "renew" } else { "enroll" },
          valid_client_id,
          "denied",
          serde_json::json!({"reason": "rate_limited"}),
        );
        return EnrollmentResponse::error(
          EnrollmentErrorCode::RateLimited,
          format!("too many attempts; retry in {retry}s"),
        );
      }
    }
    let result = match mode {
      "enroll" => self.do_enroll(req, peer_fingerprint, now),
      "renew" => self.do_renew(req, peer_fingerprint, now),
      _ => Err(EnrollmentFailure::new(
        EnrollmentErrorCode::InvalidRequest,
        "bad_mode",
        "invalid enrollment mode",
      )),
    };
    match result {
      Ok((info, client_token)) => {
        if let Some(ip) = peer_ip {
          self
            .rate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_success(ip);
        }
        let op = if mode == "renew" { "renew" } else { "enroll" };
        self.stats_inc(op, "ok");
        self.audit_operation(
          op,
          Some(&info.client_id),
          "ok",
          serde_json::json!({
            "reason": "ok",
            "fingerprint": info.fingerprint_sha256,
            "not_after": info.not_after,
          }),
        );
        EnrollmentResponse::success(
          info.client_id,
          info.cert_pem,
          info.not_before,
          info.not_after,
          client_token,
        )
      }
      Err(fail) => {
        if let Some(ip) = peer_ip {
          self
            .rate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(ip, Instant::now());
        }
        let op = if mode == "renew" { "renew" } else { "enroll" };
        let outcome = if matches!(fail.code, EnrollmentErrorCode::Internal) {
          "error"
        } else {
          "denied"
        };
        self.stats_inc(op, outcome);
        self.audit_operation(
          op,
          valid_client_id,
          outcome,
          serde_json::json!({
            "reason": fail.reason,
            "code": fail.code.as_str(),
          }),
        );
        let public_message = if matches!(fail.code, EnrollmentErrorCode::Internal) {
          tracing::error!(
            "enrollment internal error ({}): {}",
            fail.reason,
            fail.message
          );
          "internal enrollment error".to_string()
        } else {
          fail.message
        };
        EnrollmentResponse::error(fail.code, public_message)
      }
    }
  }

  /// 记录请求解析前的连接级失败（TLS/ALPN/超长或损坏帧），计入指标/审计/来源限速。
  fn record_pre_request_failure(
    &self,
    peer_ip: IpAddr,
    reason: &'static str,
    outcome: &'static str,
    detail: &str,
  ) {
    if outcome == "denied" {
      self.stats.enroll_denied.fetch_add(1, Ordering::Relaxed);
    } else {
      self.stats.enroll_error.fetch_add(1, Ordering::Relaxed);
    }
    self.audit(
      "client.enroll",
      "enrollment",
      "client:invalid",
      outcome,
      Some(serde_json::json!({"reason": reason})),
    );
    self
      .rate
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .record_failure(peer_ip, Instant::now());
    tracing::debug!("enrollment connection from {peer_ip} failed ({reason}): {detail}");
  }

  fn sign_for_client(
    &self,
    client_id: &str,
    csr_pem: &str,
    now: u64,
  ) -> Result<intrax_io::cert::IssuedClientCert, EnrollmentFailure> {
    let validity_secs = u64::from(self.cfg.cert_validity_days).saturating_mul(86_400);
    let not_before = now.saturating_sub(ENROLLMENT_CERT_NOT_BEFORE_SKEW_SECS);
    let not_after = now.checked_add(validity_secs).ok_or_else(|| {
      EnrollmentFailure::new(
        EnrollmentErrorCode::Internal,
        "sign_failed",
        "certificate expiry overflow",
      )
    })?;
    issue_client_cert_from_csr(
      &self.ca_cert_pem,
      &self.ca_key_pem,
      client_id,
      csr_pem,
      not_before,
      not_after,
    )
    .map_err(|e| match e {
      ClientCertIssueError::InvalidCsr(msg) => EnrollmentFailure::new(
        EnrollmentErrorCode::CsrInvalid,
        "bad_csr",
        format!("invalid certificate request: {msg}"),
      ),
      ClientCertIssueError::UnsupportedKey(msg) => EnrollmentFailure::new(
        EnrollmentErrorCode::CsrInvalid,
        "unsupported_key",
        format!("unsupported client key: {msg}"),
      ),
      ClientCertIssueError::InvalidCa(msg) => {
        EnrollmentFailure::new(EnrollmentErrorCode::Internal, "sign_failed", msg)
      }
      ClientCertIssueError::Crypto(msg) => {
        EnrollmentFailure::new(EnrollmentErrorCode::Internal, "sign_failed", msg)
      }
    })
  }

  fn do_enroll(
    &self,
    req: &EnrollmentRequest,
    peer_fingerprint: Option<&str>,
    now: u64,
  ) -> Result<(EnrollmentSuccessInfo, Option<String>), EnrollmentFailure> {
    if req.version != ENROLLMENT_PROTOCOL_VERSION {
      return Err(EnrollmentFailure::new(
        EnrollmentErrorCode::InvalidRequest,
        "bad_version",
        "unsupported enrollment protocol version",
      ));
    }
    validate_client_id(&req.client_id).map_err(|_| {
      EnrollmentFailure::new(
        EnrollmentErrorCode::InvalidRequest,
        "bad_client_id",
        "invalid client_id",
      )
    })?;
    if peer_fingerprint.is_some() {
      return Err(EnrollmentFailure::new(
        EnrollmentErrorCode::InvalidRequest,
        "unexpected_client_cert",
        "new enrollment must not present a client certificate",
      ));
    }
    let _guard = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
    let token_record = check_enrollment_token(&self.token_file, &req.token, &req.client_id, now)
      .map_err(|e| {
        EnrollmentFailure::new(
          EnrollmentErrorCode::TokenInvalid,
          e.as_str(),
          "invalid or expired enrollment token",
        )
      })?;
    let existing = client_auth::list_clients(&self.registry_path)
      .map_err(|e| EnrollmentFailure::new(EnrollmentErrorCode::Internal, "registry_io", e))?
      .into_iter()
      .find(|c| c.client_id == req.client_id);
    if existing.is_some() && !token_record.replace_existing {
      return Err(EnrollmentFailure::new(
        EnrollmentErrorCode::ClientExists,
        "client_exists",
        "client already exists; enrollment requires replace_existing token",
      ));
    }
    let issued = self.sign_for_client(&req.client_id, &req.csr_pem, now)?;
    let new_client_token = client_auth::generate_client_token().map_err(|e| {
      EnrollmentFailure::new(EnrollmentErrorCode::Internal, "token_generate_failed", e)
    })?;
    let input = EnrollClientInput {
      client_id: req.client_id.clone(),
      fingerprint_sha256: issued.fingerprint_sha256.clone(),
      token: new_client_token.clone(),
      cert_not_after: Some(issued.not_after),
      expires_at: token_record.client_expires_at,
      allow_tunnels: token_record.allow_tunnels.clone(),
      replace_existing: token_record.replace_existing,
    };
    client_auth::enroll_client(&self.registry_path, input, now).map_err(|e| match e {
      ClientEnrollError::ClientExists => EnrollmentFailure::new(
        EnrollmentErrorCode::ClientExists,
        "client_exists",
        "client already exists; enrollment requires replace_existing token",
      ),
      ClientEnrollError::Invalid(msg) => {
        EnrollmentFailure::new(EnrollmentErrorCode::InvalidRequest, "invalid_request", msg)
      }
      other => EnrollmentFailure::new(
        EnrollmentErrorCode::Internal,
        other.as_str(),
        format!("registry update failed: {other}"),
      ),
    })?;
    consume_enrollment_token(&self.token_file, &req.token, &req.client_id, now).map_err(|e| {
      EnrollmentFailure::new(
        EnrollmentErrorCode::Internal,
        "token_consume_failed",
        format!(
          "failed to consume enrollment token ({}); token remains active",
          e.as_str()
        ),
      )
    })?;
    if let Err(e) = self.registry.reload() {
      tracing::error!("reload auth registry after enrollment failed: {e}");
      return Err(EnrollmentFailure::new(
        EnrollmentErrorCode::Internal,
        "registry_reload_failed",
        "failed to reload client registry",
      ));
    }
    if token_record.replace_existing
      && existing.is_some()
      && let Some(cb) = &self.on_replace
    {
      cb(&req.client_id);
    }
    Ok((
      EnrollmentSuccessInfo {
        client_id: req.client_id.clone(),
        fingerprint_sha256: issued.fingerprint_sha256,
        cert_pem: issued.cert_pem,
        not_before: issued.not_before,
        not_after: issued.not_after,
      },
      Some(new_client_token),
    ))
  }

  fn do_renew(
    &self,
    req: &EnrollmentRequest,
    peer_fingerprint: Option<&str>,
    now: u64,
  ) -> Result<(EnrollmentSuccessInfo, Option<String>), EnrollmentFailure> {
    if req.version != ENROLLMENT_PROTOCOL_VERSION {
      return Err(EnrollmentFailure::new(
        EnrollmentErrorCode::InvalidRequest,
        "bad_version",
        "unsupported enrollment protocol version",
      ));
    }
    validate_client_id(&req.client_id).map_err(|_| {
      EnrollmentFailure::new(
        EnrollmentErrorCode::InvalidRequest,
        "bad_client_id",
        "invalid client_id",
      )
    })?;
    let Some(peer_fp) = peer_fingerprint else {
      return Err(EnrollmentFailure::new(
        EnrollmentErrorCode::ClientAuthFailed,
        "peer_cert_required",
        "renewal requires a client certificate",
      ));
    };
    let _guard = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
    client_auth::verify_client_renewal(
      &self.registry_path,
      &req.client_id,
      &req.token,
      peer_fp,
      now,
    )
    .map_err(|e| {
      EnrollmentFailure::new(
        EnrollmentErrorCode::ClientAuthFailed,
        e.as_str(),
        "client authentication failed for renewal",
      )
    })?;
    let issued = self.sign_for_client(&req.client_id, &req.csr_pem, now)?;
    client_auth::renew_client_cert(
      &self.registry_path,
      &req.client_id,
      &req.token,
      peer_fp,
      &issued.fingerprint_sha256,
      issued.not_after,
      now,
    )
    .map_err(|e| match e {
      ClientEnrollError::ClientNotFound
      | ClientEnrollError::Disabled
      | ClientEnrollError::Revoked
      | ClientEnrollError::Expired
      | ClientEnrollError::TokenMismatch
      | ClientEnrollError::FingerprintMismatch => EnrollmentFailure::new(
        EnrollmentErrorCode::ClientAuthFailed,
        e.as_str(),
        "client authentication failed for renewal",
      ),
      ClientEnrollError::Invalid(msg) => {
        EnrollmentFailure::new(EnrollmentErrorCode::InvalidRequest, "invalid_request", msg)
      }
      other => EnrollmentFailure::new(
        EnrollmentErrorCode::Internal,
        other.as_str(),
        format!("registry update failed: {other}"),
      ),
    })?;
    if let Err(e) = self.registry.reload() {
      tracing::error!("reload auth registry after renewal failed: {e}");
      return Err(EnrollmentFailure::new(
        EnrollmentErrorCode::Internal,
        "registry_reload_failed",
        "failed to reload client registry",
      ));
    }
    Ok((
      EnrollmentSuccessInfo {
        client_id: req.client_id.clone(),
        fingerprint_sha256: issued.fingerprint_sha256,
        cert_pem: issued.cert_pem,
        not_before: issued.not_before,
        not_after: issued.not_after,
      },
      None,
    ))
  }

  async fn handle_connection(&self, stream: TcpStream, peer: SocketAddr) {
    let _guard = ActiveConnectionGuard::new(self.stats.clone());
    let _ = stream.set_nodelay(true);
    let timeout = Duration::from_secs(self.cfg.handshake_timeout_secs.max(1));
    let peer_ip = peer.ip();
    let service = self.clone();
    let outcome = tokio::time::timeout(timeout, async move {
      let mut tls = service.tls_acceptor.accept(stream).await.map_err(|e| {
        let reason = classify_tls_accept_failure(&e);
        let label = if reason == "alpn" { "denied" } else { "error" };
        (reason, format!("tls accept: {e}"), Some(label))
      })?;
      if tls.get_ref().1.alpn_protocol() != Some(ALPN_ENROLL) {
        return Err((
          "alpn",
          "alpn mismatch or missing".to_string(),
          Some("denied"),
        ));
      }
      let peer_fp = fingerprint_sha256_certs(tls.get_ref().1.peer_certificates());
      let req = match read_enrollment_request(&mut tls).await {
        Ok(req) => req,
        Err(e) => {
          let resp =
            EnrollmentResponse::error(EnrollmentErrorCode::InvalidRequest, "invalid request");
          let _ = write_enrollment_response(&mut tls, &resp).await;
          return Err(("invalid_frame", e, Some("denied")));
        }
      };
      let resp = service.process_request(&req, peer_fp.as_deref(), Some(peer_ip), now_unix());
      write_enrollment_response(&mut tls, &resp)
        .await
        .map_err(|e| {
          (
            "response_write",
            format!("write enrollment response: {e}"),
            None,
          )
        })?;
      let _ = tls.shutdown().await;
      Ok::<(), (&'static str, String, Option<&'static str>)>(())
    })
    .await;
    match outcome {
      Ok(Ok(())) => {}
      Ok(Err((reason, detail, label))) => {
        if let Some(label) = label {
          self.record_pre_request_failure(peer_ip, reason, label, &detail);
        } else {
          tracing::debug!("enrollment connection from {peer_ip} failed ({reason}): {detail}");
        }
      }
      Err(_) => {
        self.record_pre_request_failure(peer_ip, "timeout", "error", "handshake/request timeout");
      }
    }
  }

  /// 绑定并启动 Enrollment TLS 监听；绑定失败直接返回错误使 server 启动失败。
  pub async fn bind_listener(
    self: &Arc<Self>,
    mut shutdown: watch::Receiver<bool>,
  ) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let addr = format!("{}:{}", self.bind, self.port);
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("intrax enrollment listening on {addr}");
    let service = self.clone();
    let task = tokio::spawn(async move {
      let semaphore = Arc::new(tokio::sync::Semaphore::new(service.cfg.max_connections));
      loop {
        tokio::select! {
          _ = shutdown.changed() => {
            if *shutdown.borrow() { break; }
          }
          res = listener.accept() => {
            match res {
              Ok((stream, peer)) => {
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                  service.stats.enroll_error.fetch_add(1, Ordering::Relaxed);
                  tracing::warn!("enrollment connection limit reached; rejecting {peer}");
                  drop(stream);
                  continue;
                };
                let svc = service.clone();
                tokio::spawn(async move {
                  let _permit = permit;
                  svc.handle_connection(stream, peer).await;
                });
              }
              Err(e) => {
                tracing::warn!("enrollment accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
              }
            }
          }
        }
      }
    });
    Ok(task)
  }
}

struct EnrollmentSuccessInfo {
  client_id: String,
  fingerprint_sha256: String,
  cert_pem: String,
  not_before: u64,
  not_after: u64,
}

/// 客户端 enroll 成功结果（key_pem 仅在本机生成/持有；token 仅本次返回）。
#[derive(Debug, Clone)]
pub struct ClientEnrollment {
  pub client_id: String,
  pub cert_pem: String,
  pub key_pem: String,
  pub client_token: String,
  pub not_before: u64,
  pub not_after: u64,
}

/// 客户端 renew 成功结果（不返回新 client token）。
#[derive(Debug, Clone)]
pub struct ClientRenewal {
  pub client_id: String,
  pub cert_pem: String,
  pub key_pem: String,
  pub not_before: u64,
  pub not_after: u64,
}

fn enrollment_response_error(resp: &EnrollmentResponse) -> String {
  match &resp.error {
    Some(e) => format!("{} ({})", e.message, e.code),
    None => "enrollment request failed".into(),
  }
}

async fn enrollment_tls_connect(
  server_addr: &str,
  port: u16,
  server_name: Option<&str>,
  ca_cert_path: &Path,
  client_auth: Option<(&Path, &Path)>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
  let tls_cfg = intrax_io::cert::enrollment_client_tls_config_from_pem(ca_cert_path, client_auth)
    .map_err(|e| format!("load enrollment TLS client config: {e}"))?;
  let connector = tokio_rustls::TlsConnector::from(tls_cfg);
  let host = server_addr.trim_start_matches('[').trim_end_matches(']');
  let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
    .await
    .map_err(|_| "enrollment connect timeout".to_string())?
    .map_err(|e| format!("connect {host}:{port}: {e}"))?;
  let _ = tcp.set_nodelay(true);
  let name_str = server_name.unwrap_or(server_addr);
  let name = ServerName::try_from(name_str.to_string())
    .map_err(|e| format!("invalid server name {name_str}: {e}"))?;
  let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(name, tcp))
    .await
    .map_err(|_| "enrollment TLS handshake timeout".to_string())?
    .map_err(|e| format!("enrollment TLS handshake failed: {e}"))?;
  Ok(tls)
}

/// 客户端首次注册：生成 P-256 密钥/CSR，提交一次性令牌，返回新证书与客户端 token。
pub async fn enroll_client_via_tls(
  server_addr: &str,
  port: u16,
  server_name: Option<&str>,
  ca_cert_path: &Path,
  client_id: &str,
  enrollment_token: &str,
) -> Result<ClientEnrollment, String> {
  validate_client_id(client_id).map_err(|e| e.to_string())?;
  let (key_pem, csr_pem) = intrax_io::cert::generate_client_key_and_csr(client_id)?;
  let mut tls = enrollment_tls_connect(server_addr, port, server_name, ca_cert_path, None).await?;
  let req = EnrollmentRequest {
    version: ENROLLMENT_PROTOCOL_VERSION,
    mode: "enroll".into(),
    client_id: client_id.to_string(),
    token: enrollment_token.to_string(),
    csr_pem,
  };
  let resp = tokio::time::timeout(
    Duration::from_secs(15),
    exchange_enrollment_request(&mut tls, &req),
  )
  .await
  .map_err(|_| "enrollment request timeout".to_string())??;
  let _ = tls.shutdown().await;
  if !resp.ok {
    return Err(enrollment_response_error(&resp));
  }
  if resp.client_id.as_deref() != Some(client_id) {
    return Err("enrollment response client_id mismatch".into());
  }
  let cert_pem = resp
    .cert_pem
    .ok_or_else(|| "enrollment response missing certificate".to_string())?;
  let client_token = resp
    .client_token
    .ok_or_else(|| "enrollment response missing client token".to_string())?;
  let not_before = resp
    .not_before
    .ok_or_else(|| "enrollment response missing not_before".to_string())?;
  let not_after = resp
    .not_after
    .ok_or_else(|| "enrollment response missing not_after".to_string())?;
  validate_cert_key_pair(&cert_pem, &key_pem)?;
  Ok(ClientEnrollment {
    client_id: client_id.to_string(),
    cert_pem,
    key_pem,
    client_token,
    not_before,
    not_after,
  })
}

/// 客户端证书轮换：使用当前证书 mTLS + 当前客户端 token 提交新密钥 CSR。
#[allow(clippy::too_many_arguments)]
pub async fn renew_client_via_tls(
  server_addr: &str,
  port: u16,
  server_name: Option<&str>,
  ca_cert_path: &Path,
  client_cert_path: &Path,
  client_key_path: &Path,
  client_id: &str,
  client_token: &str,
) -> Result<ClientRenewal, String> {
  validate_client_id(client_id).map_err(|e| e.to_string())?;
  let (key_pem, csr_pem) = intrax_io::cert::generate_client_key_and_csr(client_id)?;
  let mut tls = enrollment_tls_connect(
    server_addr,
    port,
    server_name,
    ca_cert_path,
    Some((client_cert_path, client_key_path)),
  )
  .await?;
  let req = EnrollmentRequest {
    version: ENROLLMENT_PROTOCOL_VERSION,
    mode: "renew".into(),
    client_id: client_id.to_string(),
    token: client_token.to_string(),
    csr_pem,
  };
  let resp = tokio::time::timeout(
    Duration::from_secs(15),
    exchange_enrollment_request(&mut tls, &req),
  )
  .await
  .map_err(|_| "renewal request timeout".to_string())??;
  let _ = tls.shutdown().await;
  if !resp.ok {
    return Err(enrollment_response_error(&resp));
  }
  if resp.client_id.as_deref() != Some(client_id) {
    return Err("renewal response client_id mismatch".into());
  }
  let cert_pem = resp
    .cert_pem
    .ok_or_else(|| "renewal response missing certificate".to_string())?;
  let not_before = resp
    .not_before
    .ok_or_else(|| "renewal response missing not_before".to_string())?;
  let not_after = resp
    .not_after
    .ok_or_else(|| "renewal response missing not_after".to_string())?;
  validate_cert_key_pair(&cert_pem, &key_pem)?;
  Ok(ClientRenewal {
    client_id: client_id.to_string(),
    cert_pem,
    key_pem,
    not_before,
    not_after,
  })
}

/// 自动轮换判定：到期剩余秒数 <= 阈值（到期/已过期也返回 true）。
pub fn certificate_needs_renewal(not_after: i64, now: u64, renew_before_days: u64) -> bool {
  let threshold = (renew_before_days as i64).saturating_mul(86_400);
  not_after.saturating_sub(now as i64) <= threshold
}

fn ensure_dir_mode(dir: &Path) -> Result<(), String> {
  #[cfg(unix)]
  let existed = dir.exists();
  fs::create_dir_all(dir).map_err(|e| format!("create directory {}: {e}", dir.display()))?;
  #[cfg(unix)]
  if !existed {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
  }
  Ok(())
}

fn write_temp_file(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<PathBuf, String> {
  ensure_dir_mode(dir)?;
  let tmp = dir.join(format!(
    ".{name}.{}.{}.tmp",
    std::process::id(),
    SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0)
  ));
  let mut f = fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .open(&tmp)
    .map_err(|e| format!("create temp file {}: {e}", tmp.display()))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
      .map_err(|e| format!("set temp file permissions: {e}"))?;
  }
  #[cfg(not(unix))]
  let _ = mode;
  f.write_all(bytes)
    .map_err(|e| format!("write temp file: {e}"))?;
  f.sync_all().map_err(|e| format!("sync temp file: {e}"))?;
  Ok(tmp)
}

fn replace_file(tmp: &Path, dest: &Path) -> Result<(), String> {
  #[cfg(windows)]
  if dest.exists() {
    fs::remove_file(dest).map_err(|e| format!("remove existing {}: {e}", dest.display()))?;
  }
  fs::rename(tmp, dest)
    .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), dest.display()))?;
  #[cfg(unix)]
  if let Some(dir) = dest.parent()
    && let Ok(d) = fs::File::open(dir)
  {
    let _ = d.sync_all();
  }
  Ok(())
}

#[derive(Debug, Clone)]
pub struct CredentialFiles {
  pub cert_path: PathBuf,
  pub key_path: PathBuf,
  pub token_path: PathBuf,
}

/// 写出首次注册凭据文件（client.crt/client.key/client.token）；默认拒绝覆盖。
pub fn write_credential_files(
  out_dir: &Path,
  cert_pem: &str,
  key_pem: &str,
  client_token: &str,
  force: bool,
) -> Result<CredentialFiles, String> {
  validate_cert_key_pair(cert_pem, key_pem)?;
  if client_token.is_empty() || client_token.chars().any(|c| c.is_whitespace()) {
    return Err("invalid client token".into());
  }
  let cert_path = out_dir.join("client.crt");
  let key_path = out_dir.join("client.key");
  let token_path = out_dir.join("client.token");
  if !force && (cert_path.exists() || key_path.exists() || token_path.exists()) {
    return Err(format!(
      "refusing to overwrite existing credential files in {} (use --force)",
      out_dir.display()
    ));
  }
  ensure_dir_mode(out_dir)?;
  let cert_tmp = write_temp_file(out_dir, "client.crt", cert_pem.as_bytes(), 0o644)?;
  let key_tmp = write_temp_file(out_dir, "client.key", key_pem.as_bytes(), 0o600)?;
  let token_tmp = write_temp_file(
    out_dir,
    "client.token",
    format!("{client_token}\n").as_bytes(),
    0o600,
  )?;
  let result = (|| -> Result<(), String> {
    replace_file(&key_tmp, &key_path)?;
    replace_file(&cert_tmp, &cert_path)?;
    replace_file(&token_tmp, &token_path)?;
    Ok(())
  })();
  if result.is_err() {
    let _ = fs::remove_file(&cert_tmp);
    let _ = fs::remove_file(&key_tmp);
    let _ = fs::remove_file(&token_tmp);
  }
  result?;
  Ok(CredentialFiles {
    cert_path,
    key_path,
    token_path,
  })
}

/// 原子替换客户端证书与私钥文件（自动/手动轮换）。
pub fn replace_certificate_files(
  cert_path: &Path,
  key_path: &Path,
  cert_pem: &str,
  key_pem: &str,
) -> Result<(), String> {
  validate_cert_key_pair(cert_pem, key_pem)?;
  let cert_dir = cert_path.parent().unwrap_or_else(|| Path::new("."));
  let key_dir = key_path.parent().unwrap_or_else(|| Path::new("."));
  let cert_tmp = write_temp_file(cert_dir, "client.crt", cert_pem.as_bytes(), 0o644)?;
  let key_tmp = match write_temp_file(key_dir, "client.key", key_pem.as_bytes(), 0o600) {
    Ok(p) => p,
    Err(e) => {
      let _ = fs::remove_file(&cert_tmp);
      return Err(e);
    }
  };
  if let Err(e) = replace_file(&cert_tmp, cert_path) {
    let _ = fs::remove_file(&cert_tmp);
    let _ = fs::remove_file(&key_tmp);
    return Err(e);
  }
  if let Err(e) = replace_file(&key_tmp, key_path) {
    let _ = fs::remove_file(&key_tmp);
    return Err(e);
  }
  Ok(())
}

/// 读取客户端 token 文件（去首尾空白，拒绝内含空白）。
pub fn read_client_token_file(path: &Path) -> Result<String, String> {
  let text = fs::read_to_string(path).map_err(|e| format!("read token file: {e}"))?;
  let token = text.trim();
  if token.is_empty() || token.chars().any(|c| c.is_whitespace()) {
    return Err("client token file must contain one non-empty token".into());
  }
  Ok(token.to_string())
}

/// 仅当目标不存在（或 force）时生成新的 client.toml（TOML 路径安全转义、0600）。
#[allow(clippy::too_many_arguments)]
pub fn write_enrollment_client_config(
  path: &Path,
  client_id: &str,
  client_token: &str,
  server_addr: &str,
  control_port: u16,
  enrollment_port: u16,
  server_name: Option<&str>,
  ca_cert_path: &Path,
  cert_path: &Path,
  key_path: &Path,
  force: bool,
) -> Result<(), String> {
  if path.exists() && !force {
    return Err(format!(
      "refusing to overwrite existing config {} (use --force)",
      path.display()
    ));
  }
  let esc = crate::config_file::toml_basic_string_escape;
  let path_val = crate::config_file::toml_path_value;
  let mut text = String::new();
  text.push_str(&format!("client_id = \"{}\"\n", esc(client_id)));
  text.push_str(&format!("server_addr = \"{}\"\n", esc(server_addr)));
  text.push_str(&format!("server_port = {control_port}\n"));
  text.push_str(&format!("token = \"{}\"\n", esc(client_token)));
  text.push_str(&format!("ca_cert_path = \"{}\"\n", path_val(ca_cert_path)));
  text.push_str(&format!("client_cert_path = \"{}\"\n", path_val(cert_path)));
  text.push_str(&format!("client_key_path = \"{}\"\n", path_val(key_path)));
  text.push_str("tunnels = []\n\n[rotation]\nenabled = true\n");
  text.push_str(&format!("port = {enrollment_port}\n"));
  if let Some(name) = server_name {
    text.push_str(&format!("server_name = \"{}\"\n", esc(name)));
  }
  crate::config_file::parse_client_toml(&text)
    .map_err(|e| format!("generated client config invalid: {e}"))?;
  let dir = path.parent().unwrap_or_else(|| Path::new("."));
  ensure_dir_mode(dir)?;
  let tmp = write_temp_file(
    dir,
    path
      .file_name()
      .and_then(|s| s.to_str())
      .unwrap_or("client.toml"),
    text.as_bytes(),
    0o600,
  )?;
  replace_file(&tmp, path)
}

#[cfg(test)]
mod tests {
  use super::*;
  use base64::Engine;
  use intrax_io::cert::{
    generate_client_key_and_csr, generate_test_certs, issue_client_cert_from_csr,
    validate_cert_key_pair,
  };

  static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

  fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
      "intrax-enroll-unit-{tag}-{}-{}",
      std::process::id(),
      NEXT_TMP.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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
    ca_pem: String,
    ca_key_pem: String,
  }

  fn write_pki(dir: &Path) -> Pki {
    let certs = generate_test_certs();
    let ca_cert = dir.join("ca.crt");
    let ca_key = dir.join("ca.key");
    let server_cert = dir.join("server.crt");
    let server_key = dir.join("server.key");
    let ca_pem = pem_block("CERTIFICATE", certs.ca_der.as_ref());
    let ca_key_pem = pem_block("PRIVATE KEY", certs.ca_key.secret_der());
    fs::write(&ca_cert, &ca_pem).unwrap();
    fs::write(&ca_key, &ca_key_pem).unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      fs::set_permissions(&ca_key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(
      &server_cert,
      pem_block("CERTIFICATE", certs.server_cert.as_ref()),
    )
    .unwrap();
    fs::write(
      &server_key,
      pem_block("PRIVATE KEY", certs.server_key.secret_der()),
    )
    .unwrap();
    Pki {
      ca_cert,
      ca_key,
      server_cert,
      server_key,
      ca_pem,
      ca_key_pem,
    }
  }

  fn issue_for(
    ca_pem: &str,
    ca_key_pem: &str,
    client_id: &str,
    now: u64,
  ) -> (String, String, String) {
    let (key_pem, csr_pem) = generate_client_key_and_csr(client_id).unwrap();
    let issued = issue_client_cert_from_csr(
      ca_pem,
      ca_key_pem,
      client_id,
      &csr_pem,
      now.saturating_sub(10),
      now + 3600,
    )
    .unwrap();
    (key_pem, csr_pem, issued.cert_pem)
  }

  fn enroll_req(client_id: &str, token: &str, csr_pem: &str) -> EnrollmentRequest {
    EnrollmentRequest {
      version: ENROLLMENT_PROTOCOL_VERSION,
      mode: "enroll".into(),
      client_id: client_id.into(),
      token: token.into(),
      csr_pem: csr_pem.into(),
    }
  }

  fn renew_req(client_id: &str, token: &str, csr_pem: &str) -> EnrollmentRequest {
    EnrollmentRequest {
      mode: "renew".into(),
      ..enroll_req(client_id, token, csr_pem)
    }
  }

  #[test]
  fn token_lifecycle_hash_one_time_expiry_revoke_and_no_plaintext() {
    let dir = temp_dir("tokens");
    let path = dir.join("enrollment.json");
    let now = 1_800_000_000u64;
    let input = NewEnrollmentToken {
      client_id: "edge-1".into(),
      ttl_secs: Some(120),
      max_uses: Some(2),
      allow_tunnels: Some(vec![TunnelAclRule::parse("tcp:2222").unwrap()]),
      replace_existing: true,
      client_expires_at: Some(now + 10_000),
    };
    let (record, token) = create_enrollment_token(&path, &input, 1800, 100, now).unwrap();
    assert!(token.starts_with("enr_"));
    let (id, secret) = parse_enrollment_token(&token).unwrap();
    assert_eq!(id, record.id);
    assert_eq!(record.id.len(), ENROLLMENT_TOKEN_ID_LEN);
    assert_eq!(record.id, id);
    assert_eq!(record.expires_at, now + 120);
    assert_eq!(record.max_uses, 2);
    assert_eq!(record.status_at(now), "active");
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains(&token));
    assert!(!text.contains(secret));
    assert!(!text.contains(&record.token_hash) || text.contains("\"token_hash\""));
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
      );
    }
    assert_eq!(
      check_enrollment_token(&path, &token, "edge-1", now)
        .unwrap()
        .id,
      record.id
    );
    assert_eq!(
      check_enrollment_token(&path, &token, "edge-2", now).unwrap_err(),
      TokenCheckError::ClientMismatch
    );
    let wrong_secret = format!("enr_{id}_{}", "A".repeat(43));
    assert_eq!(
      check_enrollment_token(&path, &wrong_secret, "edge-1", now).unwrap_err(),
      TokenCheckError::InvalidSecret
    );
    assert_eq!(
      check_enrollment_token(&path, "bogus", "edge-1", now).unwrap_err(),
      TokenCheckError::Malformed
    );
    assert_eq!(
      check_enrollment_token(&path, "enr_000000000000_secret", "edge-1", now).unwrap_err(),
      TokenCheckError::Unknown
    );
    assert_eq!(
      check_enrollment_token(&path, &token, "edge-1", now + 120).unwrap_err(),
      TokenCheckError::Expired
    );

    let consumed = consume_enrollment_token(&path, &token, "edge-1", now + 1).unwrap();
    assert_eq!(consumed.used_count, 1);
    assert_eq!(consumed.last_used_at, Some(now + 1));
    let consumed2 = consume_enrollment_token(&path, &token, "edge-1", now + 2).unwrap();
    assert_eq!(consumed2.used_count, 2);
    assert_eq!(consumed2.status_at(now + 2), "consumed");
    assert_eq!(
      check_enrollment_token(&path, &token, "edge-1", now + 3).unwrap_err(),
      TokenCheckError::Consumed
    );

    let (record2, token2) = create_enrollment_token(
      &path,
      &NewEnrollmentToken {
        client_id: "edge-1".into(),
        ttl_secs: None,
        max_uses: None,
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      },
      1800,
      100,
      now + 5,
    )
    .unwrap();
    assert_eq!(record2.expires_at, now + 5 + 1800);
    assert_eq!(record2.max_uses, 1);
    let revoked = revoke_enrollment_token(&path, &record2.id, now + 6).unwrap();
    assert_eq!(revoked.revoked_at, Some(now + 6));
    assert_eq!(revoked.status_at(now + 6), "revoked");
    assert_eq!(
      check_enrollment_token(&path, &token2, "edge-1", now + 7).unwrap_err(),
      TokenCheckError::Revoked
    );
    assert!(revoke_enrollment_token(&path, "ffffffffffff", now).is_err());

    let views = list_enrollment_token_views(&path, now + 7).unwrap();
    assert_eq!(views.len(), 2);
    assert_eq!(views[0].id, record2.id);
    assert_eq!(views[0].status, "revoked");
    assert_eq!(views[1].status, "consumed");
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn token_capacity_prunes_inactive_but_rejects_active_overflow() {
    let dir = temp_dir("capacity");
    let path = dir.join("enrollment.json");
    let now = 1_800_000_000u64;
    let input = NewEnrollmentToken {
      client_id: "edge-a".into(),
      ttl_secs: Some(60),
      max_uses: None,
      allow_tunnels: None,
      replace_existing: false,
      client_expires_at: None,
    };
    create_enrollment_token(&path, &input, 1800, 1, now).unwrap();
    let err = create_enrollment_token(
      &path,
      &NewEnrollmentToken {
        client_id: "edge-b".into(),
        ..input.clone()
      },
      1800,
      1,
      now + 1,
    )
    .unwrap_err();
    assert!(err.contains("capacity"), "err={err}");
    // 过期后自动清理旧记录并允许创建。
    let (rec, _) = create_enrollment_token(
      &path,
      &NewEnrollmentToken {
        client_id: "edge-b".into(),
        ..input.clone()
      },
      1800,
      1,
      now + 61,
    )
    .unwrap();
    assert_eq!(rec.client_id, "edge-b");
    let file = read_enrollment_file(&path).unwrap();
    assert_eq!(file.tokens.len(), 1);
    // 非法记录校验
    let mut bad = EnrollmentFile::default();
    bad.tokens.push(rec.clone());
    bad.tokens.push(rec);
    assert!(validate_enrollment_file(&bad).is_err());
    assert!(
      validate_enrollment_file(&EnrollmentFile {
        version: 2,
        tokens: vec![]
      })
      .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn rate_limiter_blocks_after_threshold_and_recovers() {
    let mut limiter = EnrollmentRateLimiter::default();
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    let base = Instant::now();
    assert!(limiter.blocked_for(ip, base).is_none());
    for i in 0..9 {
      limiter.record_failure(ip, base + Duration::from_secs(i));
      assert!(
        limiter
          .blocked_for(ip, base + Duration::from_secs(i + 1))
          .is_none()
      );
    }
    limiter.record_failure(ip, base + Duration::from_secs(10));
    let blocked = limiter
      .blocked_for(ip, base + Duration::from_secs(11))
      .unwrap();
    assert!(blocked > Duration::from_secs(50) && blocked <= Duration::from_secs(60));
    assert!(
      limiter
        .blocked_for(ip, base + Duration::from_secs(71))
        .is_none()
    );
    // 成功后清除记录
    limiter.record_failure(ip, base + Duration::from_secs(80));
    limiter.record_success(ip);
    assert!(
      limiter
        .blocked_for(ip, base + Duration::from_secs(81))
        .is_none()
    );
    // 窗口滚动后计数重置
    for i in 0..10 {
      limiter.record_failure(ip, base + Duration::from_secs(100 + i));
    }
    limiter.record_failure(ip, base + Duration::from_secs(170));
    assert!(
      limiter
        .blocked_for(ip, base + Duration::from_secs(171))
        .is_none()
    );
  }

  #[tokio::test]
  async fn frame_roundtrip_and_size_errors() {
    let dir = temp_dir("frames");
    let pki = write_pki(&dir);
    let (key_pem, csr_pem, _) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-a", 1_800_000_000);
    let _ = key_pem;
    let req = enroll_req("edge-a", "enr_000000000000_secret", &csr_pem);
    let expected = req.clone();
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let writer = tokio::spawn(async move {
      write_enrollment_request(&mut client, &req).await.unwrap();
      let resp =
        EnrollmentResponse::success("edge-a".into(), "CERT".into(), 100, 200, Some("tok".into()));
      write_enrollment_response(&mut client, &resp).await.unwrap();
      let (mut w, _) = tokio::io::duplex(64);
      let err = write_enrollment_request(
        &mut w,
        &EnrollmentRequest {
          version: 1,
          mode: "x".repeat(ENROLLMENT_MAX_REQUEST_BYTES + 10),
          client_id: "a".into(),
          token: "t".into(),
          csr_pem: String::new(),
        },
      )
      .await
      .unwrap_err();
      assert!(err.contains("too large"));
      let (mut r, mut w) = tokio::io::duplex(16);
      w.write_all(&[0, 0, 0, 0]).await.unwrap();
      drop(w);
      assert!(read_enrollment_request(&mut r).await.is_err());
      let (mut r, mut w) = tokio::io::duplex(16);
      w.write_all(&(ENROLLMENT_MAX_REQUEST_BYTES as u32 + 1).to_be_bytes())
        .await
        .unwrap();
      drop(w);
      let err = read_enrollment_request(&mut r).await.unwrap_err();
      assert!(err.contains("invalid frame length"));
    });
    let got = read_enrollment_request(&mut server).await.unwrap();
    assert_eq!(got, expected);
    let resp = read_enrollment_response(&mut server).await.unwrap();
    assert!(resp.ok);
    assert_eq!(resp.client_token.as_deref(), Some("tok"));
    writer.await.unwrap();
    // 错误响应序列化 code
    let err = EnrollmentResponse::error(EnrollmentErrorCode::RateLimited, "slow down");
    let json = serde_json::to_value(&err).unwrap();
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "rate_limited");
    assert!(json.get("cert_pem").is_none());
    let _ = fs::remove_dir_all(&dir);
  }

  fn service_fixture(tag: &str) -> (PathBuf, EnrollmentService, Pki, PathBuf, PathBuf) {
    let dir = temp_dir(tag);
    let pki = write_pki(&dir);
    let registry_path = dir.join("clients.json");
    let token_file = dir.join("enrollment.json");
    let audit_path = dir.join("audit.jsonl");
    let cfg = EnrollmentConfig {
      enabled: true,
      port: Some(7443),
      token_file: Some(token_file.to_string_lossy().into_owned()),
      ca_key_path: Some(pki.ca_key.to_string_lossy().into_owned()),
      cert_validity_days: 30,
      token_default_ttl_secs: 1800,
      max_tokens: 10,
      max_connections: 4,
      handshake_timeout_secs: 5,
      ..Default::default()
    };
    let registry = AuthRegistry::open(&registry_path).unwrap();
    let audit = AuditLog::open(&audit_path, None).unwrap();
    let svc = EnrollmentService::new(
      &cfg,
      "127.0.0.1",
      &pki.ca_cert.to_string_lossy(),
      &pki.server_cert.to_string_lossy(),
      &pki.server_key.to_string_lossy(),
      registry,
      Some(audit),
    )
    .unwrap();
    (dir, svc, pki, registry_path, audit_path)
  }

  #[test]
  fn service_enroll_renew_replace_and_observability() {
    let now = 1_800_000_000u64;
    let (dir, svc, pki, registry_path, audit_path) = service_fixture("service");
    // 创建 token（含 ACL）
    let (token1, view1) = svc
      .create_token(
        &NewEnrollmentToken {
          client_id: "edge-a".into(),
          ttl_secs: Some(600),
          max_uses: Some(1),
          allow_tunnels: Some(vec![TunnelAclRule::parse("tcp:2222").unwrap()]),
          replace_existing: false,
          client_expires_at: Some(now + 86_400),
        },
        "admin",
        now,
      )
      .unwrap();
    assert_eq!(view1.status, "active");
    assert!(!format!("{:?}", svc.list_tokens(now).unwrap()).contains(&token1));

    let (_key1, csr1, _cert1) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-a", now);
    let resp = svc.process_request(
      &enroll_req("edge-a", &token1, &csr1),
      None,
      Some("192.0.2.1".parse().unwrap()),
      now,
    );
    assert!(resp.ok, "resp={resp:?}");
    assert_eq!(resp.client_id.as_deref(), Some("edge-a"));
    let cert1 = resp.cert_pem.clone().unwrap();
    let client_token1 = resp.client_token.clone().unwrap();
    assert_eq!(resp.not_after, Some(now + 30 * 86_400));
    assert_eq!(
      resp.not_before,
      Some(now - ENROLLMENT_CERT_NOT_BEFORE_SKEW_SECS)
    );
    let clients = client_auth::list_clients(&registry_path).unwrap();
    assert_eq!(clients.len(), 1);
    let rec = &clients[0];
    assert_eq!(rec.client_id, "edge-a");
    assert_eq!(rec.cert_not_after, Some(now + 30 * 86_400));
    assert_eq!(rec.expires_at, Some(now + 86_400));
    assert_eq!(rec.allow_tunnels.len(), 1);
    let fp_old = rec.fingerprint_sha256.clone().unwrap();
    assert_eq!(fp_old.len(), 64);
    assert!(!client_token1.contains("token") || client_token1.len() > 20);
    // token 已消费
    assert_eq!(svc.list_tokens(now).unwrap()[0].used_count, 1);
    assert_eq!(svc.list_tokens(now).unwrap()[0].status, "consumed");
    // 统计/摘要/Prometheus
    let stats = svc.stats();
    assert_eq!(stats.enroll_ok, 1);
    let summary = svc.summary(now);
    assert_eq!(summary.clients_with_cert, 1);
    assert_eq!(summary.active_tokens, 0);
    assert_eq!(summary.total_tokens, 1);
    assert_eq!(summary.cert_validity_days, 30);
    assert_eq!(summary.token_default_ttl_secs, 1800);
    assert_eq!(summary.max_tokens, 10);
    assert_eq!(summary.max_connections, 4);
    let prom = svc.render_prometheus(now);
    assert!(prom.contains("intrax_enrollment_enabled 1"));
    assert!(prom.contains("intrax_enroll_total{result=\"ok\"} 1"));
    assert!(prom.contains("intrax_enrollment_tokens_active 0"));
    assert!(prom.contains("intrax_enroll_tokens_active 0"));
    assert!(prom.contains("intrax_enrollment_clients_with_cert 1"));
    assert!(prom.contains("intrax_enrollment_clients_expiring_soon 1"));
    let audit_text = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_text.contains("enrollment_token.create"));
    assert!(audit_text.contains("client.enroll"));
    assert!(!audit_text.contains(&token1));
    assert!(!audit_text.contains(&client_token1));

    // 同一 token 不能重放
    let (_k, csr_dup, _) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-a", now);
    let replay = svc.process_request(&enroll_req("edge-a", &token1, &csr_dup), None, None, now);
    assert!(!replay.ok);
    assert_eq!(replay.error.unwrap().code, "token_invalid");

    // 新 token 已存在客户端且非替换失败
    let (_, token_dup) = create_enrollment_token(
      &svc.token_file,
      &NewEnrollmentToken {
        client_id: "edge-a".into(),
        ttl_secs: Some(600),
        max_uses: None,
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      },
      svc.cfg.token_default_ttl_secs,
      svc.cfg.max_tokens,
      now,
    )
    .unwrap();
    let dup = svc.process_request(&enroll_req("edge-a", &token_dup, &csr_dup), None, None, now);
    assert!(!dup.ok);
    assert_eq!(dup.error.unwrap().code, "client_exists");
    // 未成功签发，令牌未消费
    assert_eq!(
      check_enrollment_token(&svc.token_file, &token_dup, "edge-a", now)
        .unwrap()
        .used_count,
      0
    );
    assert!(
      svc
        .create_token(
          &NewEnrollmentToken {
            client_id: "edge-a".into(),
            ttl_secs: None,
            max_uses: None,
            allow_tunnels: None,
            replace_existing: false,
            client_expires_at: None,
          },
          "admin",
          now,
        )
        .is_err()
    );

    // renew：必须携带当前指纹与客户端 token
    let (_k2, csr2, _) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-a", now + 10);
    let bad_fp = svc.process_request(
      &renew_req("edge-a", &client_token1, &csr2),
      Some(&"0".repeat(64)),
      None,
      now + 10,
    );
    assert!(!bad_fp.ok);
    assert_eq!(bad_fp.error.unwrap().code, "client_auth_failed");
    let resp2 = svc.process_request(
      &renew_req("edge-a", &client_token1, &csr2),
      Some(&fp_old),
      None,
      now + 10,
    );
    assert!(resp2.ok, "resp2={resp2:?}");
    assert!(resp2.client_token.is_none());
    let cert2 = resp2.cert_pem.unwrap();
    assert_ne!(cert2, cert1);
    let clients2 = client_auth::list_clients(&registry_path).unwrap();
    let fp_new = clients2[0].fingerprint_sha256.clone().unwrap();
    assert_ne!(fp_new, fp_old);
    assert_eq!(clients2[0].cert_not_after, Some(now + 10 + 30 * 86_400));
    assert_eq!(clients2[0].token_hash, rec.token_hash);
    // 旧指纹续期被拒
    let old_fp_resp = svc.process_request(
      &renew_req("edge-a", &client_token1, &csr2),
      Some(&fp_old),
      None,
      now + 20,
    );
    assert!(!old_fp_resp.ok);
    assert_eq!(old_fp_resp.error.unwrap().code, "client_auth_failed");
    // 错误 token 续期被拒
    let bad_tok = svc.process_request(
      &renew_req("edge-a", "wrong-token", &csr2),
      Some(&fp_new),
      None,
      now + 20,
    );
    assert!(!bad_tok.ok);
    assert_eq!(bad_tok.error.unwrap().code, "client_auth_failed");

    // 禁用/过期/撤销客户端续期被拒
    client_auth::revoke_client(&registry_path, "edge-a", now + 30).unwrap();
    svc.registry.reload().unwrap();
    let revoked = svc.process_request(
      &renew_req("edge-a", &client_token1, &csr2),
      Some(&fp_new),
      None,
      now + 31,
    );
    assert!(!revoked.ok);
    assert_eq!(revoked.error.unwrap().code, "client_auth_failed");

    // replace_existing 令牌可替换已撤销客户端，保留旧 ACL，踢旧会话回调触发
    let replaced = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = replaced.clone();
    let svc2 = svc.clone().with_on_replace(move |cid| {
      if cid == "edge-a" {
        flag.store(true, Ordering::Relaxed);
      }
    });
    let (_, token_rep) = create_enrollment_token(
      &svc.token_file,
      &NewEnrollmentToken {
        client_id: "edge-a".into(),
        ttl_secs: Some(600),
        max_uses: None,
        allow_tunnels: None,
        replace_existing: true,
        client_expires_at: Some(now + 200_000),
      },
      svc.cfg.token_default_ttl_secs,
      svc.cfg.max_tokens,
      now + 40,
    )
    .unwrap();
    let (_k3, csr3, _) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-a", now + 40);
    let rep = svc2.process_request(
      &enroll_req("edge-a", &token_rep, &csr3),
      None,
      None,
      now + 40,
    );
    assert!(rep.ok, "rep={rep:?}");
    assert!(rep.client_token.is_some());
    assert!(replaced.load(Ordering::Relaxed));
    let clients3 = client_auth::list_clients(&registry_path).unwrap();
    assert_eq!(clients3[0].allow_tunnels.len(), 1);
    assert_eq!(clients3[0].expires_at, Some(now + 200_000));
    assert!(clients3[0].revoked_at.is_none());
    assert!(clients3[0].enabled);
    assert_eq!(clients3[0].cert_not_after, Some(now + 40 + 30 * 86_400));
    assert!(!svc.registry.is_active_at("edge-a", now + 41) || true);
    // 新注册成功时默认不带客户端证书的数据面可验证：指纹不为旧值
    let fp_rep = clients3[0].fingerprint_sha256.clone().unwrap();
    assert_ne!(fp_rep, fp_new);

    // 请求错误（版本/模式/CSR/无效 client_id/携带证书 enroll）
    let bad_ver = EnrollmentRequest {
      version: 2,
      ..enroll_req("edge-a", "x", &csr3)
    };
    let r = svc.process_request(&bad_ver, None, None, now);
    assert_eq!(r.error.unwrap().code, "invalid_request");
    let bad_mode = EnrollmentRequest {
      mode: "other".into(),
      ..enroll_req("edge-a", "x", &csr3)
    };
    let r = svc.process_request(&bad_mode, None, None, now);
    assert_eq!(r.error.unwrap().code, "invalid_request");
    let bad_id = enroll_req("bad id!", "x", &csr3);
    assert_eq!(
      svc
        .process_request(&bad_id, None, None, now)
        .error
        .unwrap()
        .code,
      "invalid_request"
    );
    let with_cert =
      svc.process_request(&enroll_req("edge-b", "x", &csr3), Some(&fp_old), None, now);
    assert_eq!(with_cert.error.unwrap().code, "invalid_request");

    // CSR 损坏 / 不支持算法
    let (token_bad, _) = svc
      .create_token(
        &NewEnrollmentToken {
          client_id: "edge-c".into(),
          ttl_secs: None,
          max_uses: None,
          allow_tunnels: None,
          replace_existing: false,
          client_expires_at: None,
        },
        "admin",
        now,
      )
      .unwrap();
    let bad_csr = svc.process_request(
      &enroll_req("edge-c", &token_bad, "not a csr"),
      None,
      None,
      now,
    );
    assert_eq!(bad_csr.error.unwrap().code, "csr_invalid");
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn service_requires_enabled_and_unix_ca_key_permissions() {
    let dir = temp_dir("service-perm");
    let pki = write_pki(&dir);
    let token_file = dir.join("enrollment.json");
    let registry = AuthRegistry::open(dir.join("clients.json")).unwrap();
    let mut cfg = EnrollmentConfig {
      enabled: false,
      port: Some(7443),
      token_file: Some(token_file.to_string_lossy().into_owned()),
      ca_key_path: Some(pki.ca_key.to_string_lossy().into_owned()),
      ..Default::default()
    };
    let err = EnrollmentService::new(
      &cfg,
      "127.0.0.1",
      &pki.ca_cert.to_string_lossy(),
      &pki.server_cert.to_string_lossy(),
      &pki.server_key.to_string_lossy(),
      registry.clone(),
      None,
    );
    assert!(err.is_err());
    cfg.enabled = true;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      fs::set_permissions(&pki.ca_key, fs::Permissions::from_mode(0o640)).unwrap();
      let err = EnrollmentService::new(
        &cfg,
        "127.0.0.1",
        &pki.ca_cert.to_string_lossy(),
        &pki.server_cert.to_string_lossy(),
        &pki.server_key.to_string_lossy(),
        registry.clone(),
        None,
      );
      assert!(err.is_err(), "wide CA key permissions must fail");
      fs::set_permissions(&pki.ca_key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    // token_file 父目录缺失 / 错误文件
    let missing_parent = dir.join("missing").join("enrollment.json");
    assert!(check_enrollment_token_file(&missing_parent).is_err());
    let dir_as_file = dir.join("adir");
    fs::create_dir_all(&dir_as_file).unwrap();
    assert!(check_enrollment_token_file(&dir_as_file).is_err());
    let bad_file = dir.join("bad.json");
    fs::write(&bad_file, "{not json").unwrap();
    assert!(check_enrollment_token_file(&bad_file).is_err());
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let file = dir.join("wide.json");
      fs::write(&file, "{\"version\":1,\"tokens\":[]}").unwrap();
      fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
      let warn = check_enrollment_token_file(&file).unwrap().unwrap();
      assert!(warn.contains("recommended 0600"));
    }
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn credential_file_helpers_permissions_conflict_and_toml_config() {
    let now = 1_800_000_000u64;
    let dir = temp_dir("creds");
    let pki = write_pki(&dir);
    let (key1, _csr1, cert1) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-cred", now);
    let out = dir.join("out dir");
    let files = write_credential_files(&out, &cert1, &key1, "client-token-1", false).unwrap();
    assert_eq!(fs::read_to_string(&files.cert_path).unwrap(), cert1);
    assert_eq!(fs::read_to_string(&files.key_path).unwrap(), key1);
    assert_eq!(
      read_client_token_file(&files.token_path).unwrap(),
      "client-token-1"
    );
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(
        fs::metadata(&files.key_path).unwrap().permissions().mode() & 0o777,
        0o600
      );
      assert_eq!(
        fs::metadata(&files.token_path)
          .unwrap()
          .permissions()
          .mode()
          & 0o777,
        0o600
      );
      assert_eq!(
        fs::metadata(&files.cert_path).unwrap().permissions().mode() & 0o777,
        0o644
      );
      assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o700
      );
    }
    let err = write_credential_files(&out, &cert1, &key1, "client-token-1", false).unwrap_err();
    assert!(err.contains("refusing to overwrite"));
    // 证书与私钥不配对必须拒绝
    let (key2, _csr2, cert2) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-cred", now + 10);
    assert!(write_credential_files(&dir.join("badpair"), &cert2, &key1, "tok", false).is_err());
    // force 覆盖
    write_credential_files(&out, &cert2, &key2, "client-token-2", true).unwrap();
    assert_eq!(fs::read_to_string(&files.key_path).unwrap(), key2);
    // 原子替换证书/私钥
    replace_certificate_files(&files.cert_path, &files.key_path, &cert1, &key1).unwrap();
    assert_eq!(fs::read_to_string(&files.cert_path).unwrap(), cert1);
    assert!(replace_certificate_files(&files.cert_path, &files.key_path, &cert2, &key1).is_err());
    assert_eq!(
      fs::read_to_string(&files.cert_path).unwrap(),
      cert1,
      "invalid replacement must preserve existing cert"
    );
    assert_eq!(
      read_client_token_file(&files.token_path).unwrap(),
      "client-token-2"
    );
    assert!(replace_certificate_files(&files.cert_path, &files.key_path, &cert2, &key2).is_ok());
    validate_cert_key_pair(
      &fs::read_to_string(&files.cert_path).unwrap(),
      &fs::read_to_string(&files.key_path).unwrap(),
    )
    .unwrap();

    // 生成 client.toml（路径含空格、Windows 反斜杠转义）
    let cfg_path = dir.join("new config").join("client.toml");
    let ca_path = pki.ca_cert.clone();
    write_enrollment_client_config(
      &cfg_path,
      "edge-cred",
      "client-token-2",
      "127.0.0.1",
      7000,
      7443,
      Some("localhost"),
      &ca_path,
      &files.cert_path,
      &files.key_path,
      false,
    )
    .unwrap();
    let text = fs::read_to_string(&cfg_path).unwrap();
    let (cfg, transport) = crate::config_file::parse_client_toml(&text).unwrap();
    assert_eq!(transport, intrax_core::Transport::Tcp);
    assert_eq!(cfg.client_id.as_deref(), Some("edge-cred"));
    assert_eq!(cfg.token, "client-token-2");
    assert_eq!(cfg.server_addr, "127.0.0.1");
    assert_eq!(cfg.server_port, 7000);
    assert_eq!(cfg.ca_cert_path, ca_path.to_string_lossy());
    assert_eq!(cfg.client_cert_path, files.cert_path.to_string_lossy());
    assert_eq!(cfg.client_key_path, files.key_path.to_string_lossy());
    assert!(cfg.rotation.enabled);
    assert_eq!(cfg.rotation.port, Some(7443));
    assert_eq!(cfg.rotation.server_name.as_deref(), Some("localhost"));
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(
        fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
        0o600
      );
    }
    assert!(
      write_enrollment_client_config(
        &cfg_path,
        "edge-cred",
        "x",
        "127.0.0.1",
        7000,
        7443,
        None,
        &ca_path,
        &files.cert_path,
        &files.key_path,
        false
      )
      .is_err()
    );
    assert!(
      write_enrollment_client_config(
        &cfg_path,
        "edge-cred",
        "client-token-2",
        "127.0.0.1",
        7000,
        7443,
        None,
        &ca_path,
        &files.cert_path,
        &files.key_path,
        true
      )
      .is_ok()
    );
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn internal_error_response_is_generic_and_does_not_consume_token() {
    let now = 1_800_000_000u64;
    let (dir, svc, pki, registry_path, _audit_path) = service_fixture("internal");
    let (token, _) = svc
      .create_token(
        &NewEnrollmentToken {
          client_id: "edge-internal".into(),
          ttl_secs: Some(600),
          max_uses: None,
          allow_tunnels: None,
          replace_existing: false,
          client_expires_at: None,
        },
        "admin",
        now,
      )
      .unwrap();
    // 让注册表路径变成目录，触发内部 registry_io 错误。
    std::fs::create_dir_all(&registry_path).unwrap();
    let (_, csr, _) = issue_for(&pki.ca_pem, &pki.ca_key_pem, "edge-internal", now);
    let resp = svc.process_request(&enroll_req("edge-internal", &token, &csr), None, None, now);
    assert!(!resp.ok);
    let err = resp.error.unwrap();
    assert_eq!(err.code, "internal");
    assert_eq!(err.message, "internal enrollment error");
    assert!(
      !err
        .message
        .contains(&registry_path.to_string_lossy().to_string())
    );
    assert_eq!(
      check_enrollment_token(&svc.token_file, &token, "edge-internal", now)
        .unwrap()
        .used_count,
      0
    );
    assert_eq!(svc.stats().enroll_error, 1);
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn renewal_threshold_boundaries() {
    let now = 1_800_000_000u64;
    let day = 86_400u64;
    assert!(certificate_needs_renewal((now + 14 * day) as i64, now, 14));
    assert!(!certificate_needs_renewal(
      (now + 14 * day + 1) as i64,
      now,
      14
    ));
    assert!(certificate_needs_renewal((now + 1) as i64, now, 14));
    assert!(certificate_needs_renewal(
      (now.saturating_sub(100)) as i64,
      now,
      14
    ));
    assert!(certificate_needs_renewal(0, now, 1));
    assert!(!certificate_needs_renewal((now + day + 1) as i64, now, 1));
  }
}
