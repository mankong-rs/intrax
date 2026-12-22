use std::collections::BTreeMap;

use crate::capability::Transport;
use crate::error::IntraxError;
use crate::tunnel::TunnelSpec;

/// 审计日志默认轮转大小（64 MiB，0 可关闭轮转）。
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// 审计日志默认保留文件总数（含当前活跃文件）。
pub const DEFAULT_AUDIT_MAX_FILES: u32 = 5;

/// Linux 平台加速开关：首版只允许 auto/off。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinuxToggle {
  #[default]
  Off,
  Auto,
}

impl LinuxToggle {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "auto" => Some(Self::Auto),
      "off" => Some(Self::Off),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Off => "off",
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinuxConfig {
  /// `auto`: 探测内核能力并尝试 kTLS；`off`: 强制用户态 TLS。
  pub ktls: LinuxToggle,
  /// `auto`: 仅在 kTLS 与双向 splice 条件满足时启用零拷贝。
  pub zero_copy: LinuxToggle,
}

/// 数据面多路复用开关（TCP；默认 off）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataMuxMode {
  #[default]
  Off,
  Auto,
}

impl DataMuxMode {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "off" => Some(Self::Off),
      "auto" => Some(Self::Auto),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Off => "off",
      Self::Auto => "auto",
    }
  }
}

pub const DEFAULT_DATA_MUX_CONNECTIONS: u32 = 4;
pub const DEFAULT_DATA_MUX_STREAMS: u32 = 512;
fn validate_data_mux(mode: DataMuxMode, connections: u32, streams: u32) -> Result<(), IntraxError> {
  let _ = mode;
  if !(1..=16).contains(&connections) {
    return Err(IntraxError::InvalidData(
      "data_mux_connections must be 1..=16".into(),
    ));
  }
  if !(1..=4096).contains(&streams) {
    return Err(IntraxError::InvalidData(
      "data_mux_streams must be 1..=4096".into(),
    ));
  }
  Ok(())
}

/// 客户端身份绑定模式：默认 off 兼容旧行为；warn 仅审计/指标；enforce 拒绝不匹配握手。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IdentityBind {
  #[default]
  Off,
  Warn,
  Enforce,
}

impl IdentityBind {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "off" => Some(Self::Off),
      "warn" => Some(Self::Warn),
      "enforce" => Some(Self::Enforce),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Off => "off",
      Self::Warn => "warn",
      Self::Enforce => "enforce",
    }
  }
}

/// 服务端客户端身份绑定配置：client_id -> 客户端叶子证书 SHA-256（64 位小写 hex）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityConfig {
  pub bind: IdentityBind,
  pub clients: BTreeMap<String, String>,
}

impl IdentityConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    for (client_id, fp) in &self.clients {
      validate_client_id(client_id)?;
      validate_fingerprint_sha256(fp)?;
    }
    Ok(())
  }
}

/// 校验 64 位小写十六进制 SHA-256 指纹。
pub fn validate_fingerprint_sha256(fp: &str) -> Result<(), IntraxError> {
  if fp.len() != 64 || !fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
    return Err(IntraxError::InvalidData(
      "fingerprint_sha256 must be 64 lowercase hex characters".into(),
    ));
  }
  Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DashboardRole {
  #[default]
  Viewer,
  Operator,
  Admin,
}

impl DashboardRole {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "viewer" => Some(Self::Viewer),
      "operator" => Some(Self::Operator),
      "admin" => Some(Self::Admin),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Viewer => "viewer",
      Self::Operator => "operator",
      Self::Admin => "admin",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardTokenConfig {
  pub scope: Option<crate::governance::ServiceScope>,
  pub expires_at: Option<u64>,
  pub name: String,
  pub role: DashboardRole,
  pub token: String,
}

fn validate_dashboard_tokens(tokens: &[DashboardTokenConfig]) -> Result<(), IntraxError> {
  let mut names = std::collections::BTreeSet::new();
  let mut values = std::collections::BTreeSet::new();
  for t in tokens {
    if let Some(scope) = &t.scope {
      scope.validate().map_err(IntraxError::InvalidData)?;
    }
    if t.role == DashboardRole::Operator && t.scope.is_none() {
      return Err(IntraxError::InvalidData(
        "operator requires a service scope".into(),
      ));
    }
    if t.role == DashboardRole::Admin && t.scope.is_some() {
      return Err(IntraxError::InvalidData(
        "admin cannot have a service scope".into(),
      ));
    }
    if t.name.is_empty()
      || t.name.len() > 64
      || !t
        .name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
      return Err(IntraxError::InvalidData(
        "dashboard_tokens name must be 1..=64 [A-Za-z0-9._-]".into(),
      ));
    }
    if t.token.is_empty() {
      return Err(IntraxError::InvalidData(
        "dashboard_tokens token must not be empty".into(),
      ));
    }
    if !names.insert(t.name.as_str()) {
      return Err(IntraxError::InvalidData(format!(
        "duplicate dashboard_tokens name {}",
        t.name
      )));
    }
    if !values.insert(t.token.as_str()) {
      return Err(IntraxError::InvalidData(
        "duplicate dashboard_tokens token".into(),
      ));
    }
  }
  Ok(())
}

fn has_admin_token(legacy_token: Option<&str>, tokens: &[DashboardTokenConfig]) -> bool {
  legacy_token.is_some_and(|t| !t.is_empty())
    || tokens
      .iter()
      .any(|t| t.role == DashboardRole::Admin && t.expires_at.is_none())
}

/// 稳定客户端身份格式：1..=64 字节，仅 `[A-Za-z0-9._-]`，首字符为字母或数字。
pub fn validate_client_id(id: &str) -> Result<(), IntraxError> {
  if id.is_empty() || id.len() > 64 {
    return Err(IntraxError::InvalidData(
      "client_id must be 1..=64 bytes".into(),
    ));
  }
  let mut bytes = id.bytes();
  let first = bytes.next().expect("non-empty client_id");
  if !first.is_ascii_alphanumeric() {
    return Err(IntraxError::InvalidData(
      "client_id must start with an ASCII letter or digit".into(),
    ));
  }
  if let Some(bad) = bytes.find(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
  {
    return Err(IntraxError::InvalidData(format!(
      "client_id contains invalid byte {bad:#04x}"
    )));
  }
  Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitSpec {
  /// 每日 egress 配额（字节）；0 = 不限。
  pub daily_egress_bytes: u64,
  /// egress 速率上限（字节/秒）；0 = 不限。
  pub egress_bps: u64,
  /// 令牌桶突发容量（字节）；0 = 取 egress_bps（1 秒量）。
  pub burst_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitsConfig {
  /// 隧道默认限额。
  pub default: LimitSpec,
  /// 按隧道 id 覆盖。
  pub tunnels: BTreeMap<String, LimitSpec>,
  /// 稳定客户端默认限额（仅配置了 client_id 的会话生效）。
  pub client_default: LimitSpec,
  /// 按客户端 client_id 覆盖。
  pub clients: BTreeMap<String, LimitSpec>,
}

impl LimitsConfig {
  /// TOML integers are signed 64-bit; reject values that cannot round-trip.
  pub fn validate(&self) -> Result<(), IntraxError> {
    for id in self.clients.keys() {
      validate_client_id(id)?;
    }
    for (id, spec) in std::iter::once(("default", &self.default))
      .chain(std::iter::once(("client_default", &self.client_default)))
      .chain(self.tunnels.iter().map(|(id, spec)| (id.as_str(), spec)))
      .chain(self.clients.iter().map(|(id, spec)| (id.as_str(), spec)))
    {
      for (field, value) in [
        ("daily_egress_bytes", spec.daily_egress_bytes),
        ("egress_bps", spec.egress_bps),
        ("burst_bytes", spec.burst_bytes),
      ] {
        if i64::try_from(value).is_err() {
          return Err(IntraxError::InvalidData(format!(
            "limits.{id}.{field} exceeds the maximum TOML integer"
          )));
        }
      }
    }
    Ok(())
  }
}

fn default_smtp_port() -> u16 {
  587
}

fn default_webhook_timeout() -> u64 {
  5
}

fn default_min_interval() -> u64 {
  300
}

fn default_cert_warn_days() -> u32 {
  30
}

/// 主动告警配置（默认关闭；webhook 与/或 SMTP 至少配置一个通道才可启用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertsConfig {
  pub enabled: bool,
  pub webhook_url: Option<String>,
  pub webhook_timeout_secs: u64,
  /// v0.13：webhook HMAC-SHA256 签名密钥所在环境变量名（可选；值不落配置/日志）。
  pub webhook_secret_env: Option<String>,
  pub min_interval_secs: u64,
  pub cert_warn_days: u32,
  pub smtp_host: Option<String>,
  pub smtp_port: u16,
  pub smtp_from: Option<String>,
  pub smtp_to: Vec<String>,
  pub smtp_username: Option<String>,
  pub smtp_password_env: Option<String>,
  pub smtp_password_file: Option<String>,
  /// starttls（默认）| tls | none
  pub smtp_tls: String,
  /// v0.12：LB 成员健康转换告警（默认 true）。
  pub lb_transitions: bool,
  /// v0.12：同一 tunnel+owner+方向健康转换告警的最小间隔（秒，默认 60）。
  pub lb_min_interval_secs: u64,
}

impl Default for AlertsConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      webhook_url: None,
      webhook_timeout_secs: default_webhook_timeout(),
      webhook_secret_env: None,
      min_interval_secs: default_min_interval(),
      cert_warn_days: default_cert_warn_days(),
      smtp_host: None,
      smtp_port: default_smtp_port(),
      smtp_from: None,
      smtp_to: Vec::new(),
      smtp_username: None,
      smtp_password_env: None,
      smtp_password_file: None,
      smtp_tls: "starttls".into(),
      lb_transitions: true,
      lb_min_interval_secs: 60,
    }
  }
}

impl AlertsConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if let Some(var) = &self.webhook_secret_env
      && !is_valid_env_var_name(var)
    {
      return Err(IntraxError::InvalidData(
        "alerts.webhook_secret_env must be a valid environment variable name".into(),
      ));
    }
    if let Some(url) = &self.webhook_url {
      if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(IntraxError::InvalidData(
          "alerts.webhook_url must start with http:// or https://".into(),
        ));
      }
      if self.webhook_timeout_secs == 0 || self.webhook_timeout_secs > 120 {
        return Err(IntraxError::InvalidData(
          "alerts.webhook_timeout_secs must be 1..=120".into(),
        ));
      }
    }
    if self.min_interval_secs > 86400 {
      return Err(IntraxError::InvalidData(
        "alerts.min_interval_secs must be <= 86400".into(),
      ));
    }
    if !(1..=3600).contains(&self.lb_min_interval_secs) {
      return Err(IntraxError::InvalidData(
        "alerts.lb_min_interval_secs must be 1..=3600".into(),
      ));
    }
    if self.cert_warn_days == 0 || self.cert_warn_days > 3650 {
      return Err(IntraxError::InvalidData(
        "alerts.cert_warn_days must be 1..=3650".into(),
      ));
    }
    if !matches!(self.smtp_tls.as_str(), "starttls" | "tls" | "none") {
      return Err(IntraxError::InvalidData(
        "alerts.smtp_tls must be starttls|tls|none".into(),
      ));
    }
    let smtp_any = self.smtp_host.is_some()
      || self.smtp_from.is_some()
      || !self.smtp_to.is_empty()
      || self.smtp_username.is_some();
    if smtp_any {
      if self.smtp_host.as_deref().unwrap_or("").is_empty() {
        return Err(IntraxError::InvalidData("alerts.smtp_host required".into()));
      }
      if self.smtp_port == 0 {
        return Err(IntraxError::InvalidPort {
          port: self.smtp_port,
        });
      }
      if self.smtp_from.as_deref().unwrap_or("").is_empty() {
        return Err(IntraxError::InvalidData("alerts.smtp_from required".into()));
      }
      if self.smtp_to.is_empty() || self.smtp_to.iter().any(|x| x.is_empty()) {
        return Err(IntraxError::InvalidData(
          "alerts.smtp_to must contain at least one address".into(),
        ));
      }
    }
    if self.enabled && self.webhook_url.is_none() && !smtp_any {
      return Err(IntraxError::InvalidData(
        "alerts.enabled requires webhook_url or smtp_host".into(),
      ));
    }
    Ok(())
  }
}

pub const DEFAULT_TELEMETRY_INTERVAL_SECS: u64 = 15;
pub const DEFAULT_TELEMETRY_TIMEOUT_SECS: u64 = 5;

/// v0.11：W3C Trace Context 传播模式（server HTTP/HTTPS 终结）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceContextMode {
  #[default]
  Off,
  Propagate,
  Generate,
}

impl TraceContextMode {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "off" => Some(Self::Off),
      "propagate" => Some(Self::Propagate),
      "generate" => Some(Self::Generate),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Off => "off",
      Self::Propagate => "propagate",
      Self::Generate => "generate",
    }
  }
}

fn is_valid_env_var_name(var: &str) -> bool {
  let mut bytes = var.bytes();
  let first_ok = bytes
    .next()
    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
  first_ok && var.len() <= 128 && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// v0.8：可选 OpenTelemetry OTLP/HTTP JSON 导出配置（server/client；默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryConfig {
  pub enabled: bool,
  pub otlp_endpoint: Option<String>,
  pub service_name: Option<String>,
  /// 可选环境变量名，内容为 OTLP HTTP 附加头（`key=value,key2=value2`，值支持 `%XX` 编码）。
  pub headers_env: Option<String>,
  pub interval_secs: u64,
  pub timeout_secs: u64,
  /// v0.11：W3C traceparent/tracestate 传播模式（默认 off）。
  pub trace_context: TraceContextMode,
}

impl Default for TelemetryConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      otlp_endpoint: None,
      service_name: None,
      headers_env: None,
      interval_secs: DEFAULT_TELEMETRY_INTERVAL_SECS,
      timeout_secs: DEFAULT_TELEMETRY_TIMEOUT_SECS,
      trace_context: TraceContextMode::Off,
    }
  }
}

impl TelemetryConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if self.interval_secs == 0 || self.interval_secs > 3600 {
      return Err(IntraxError::InvalidData(
        "telemetry.interval_secs must be 1..=3600".into(),
      ));
    }
    if self.timeout_secs == 0 || self.timeout_secs > 30 {
      return Err(IntraxError::InvalidData(
        "telemetry.timeout_secs must be 1..=30".into(),
      ));
    }
    if let Some(name) = &self.service_name
      && (name.is_empty()
        || name.len() > 128
        || !name
          .bytes()
          .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
    {
      return Err(IntraxError::InvalidData(
        "telemetry.service_name must be 1..=128 [A-Za-z0-9._-]".into(),
      ));
    }
    if let Some(var) = &self.headers_env
      && !is_valid_env_var_name(var)
    {
      return Err(IntraxError::InvalidData(
        "telemetry.headers_env must be a valid environment variable name".into(),
      ));
    }
    if let Some(endpoint) = &self.otlp_endpoint
      && (!(endpoint.starts_with("https://") || endpoint.starts_with("http://"))
        || endpoint.chars().any(char::is_whitespace))
    {
      return Err(IntraxError::InvalidData(
        "telemetry.otlp_endpoint must be a http(s) URL".into(),
      ));
    }
    if self.enabled
      && self
        .otlp_endpoint
        .as_deref()
        .is_none_or(|endpoint| endpoint.trim().is_empty())
    {
      return Err(IntraxError::InvalidData(
        "telemetry.otlp_endpoint required when telemetry.enabled=true".into(),
      ));
    }
    Ok(())
  }
}

/// v0.11：ACME 挑战类型（默认 http-01）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcmeChallengeType {
  #[default]
  Http01,
  Dns01,
}

impl AcmeChallengeType {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "http-01" => Some(Self::Http01),
      "dns-01" => Some(Self::Dns01),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Http01 => "http-01",
      Self::Dns01 => "dns-01",
    }
  }
}

/// v0.12：ACME DNS-01 记录提供方：本地 hook（默认，v0.11 行为）或内置云厂商 API。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsProviderKind {
  #[default]
  Hook,
  Cloudflare,
  Alidns,
  Dnspod,
  Rfc2136,
}

impl DnsProviderKind {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "hook" => Some(Self::Hook),
      "cloudflare" => Some(Self::Cloudflare),
      "alidns" => Some(Self::Alidns),
      "dnspod" => Some(Self::Dnspod),
      "rfc2136" => Some(Self::Rfc2136),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Hook => "hook",
      Self::Cloudflare => "cloudflare",
      Self::Alidns => "alidns",
      Self::Dnspod => "dnspod",
      Self::Rfc2136 => "rfc2136",
    }
  }
}

/// v0.13：RFC 2136 TSIG 签名算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Rfc2136TsigAlgorithm {
  HmacSha1,
  #[default]
  HmacSha256,
  HmacSha512,
}

impl Rfc2136TsigAlgorithm {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "hmac-sha1" => Some(Self::HmacSha1),
      "hmac-sha256" => Some(Self::HmacSha256),
      "hmac-sha512" => Some(Self::HmacSha512),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::HmacSha1 => "hmac-sha1",
      Self::HmacSha256 => "hmac-sha256",
      Self::HmacSha512 => "hmac-sha512",
    }
  }

  pub fn wire_name(self) -> &'static str {
    match self {
      Self::HmacSha1 => "hmac-sha1.",
      Self::HmacSha256 => "hmac-sha256.",
      Self::HmacSha512 => "hmac-sha512.",
    }
  }
}

/// v0.13：ACME DNS-01 RFC 2136（仅 UDP + TSIG）配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rfc2136Config {
  /// `host[:port]`，缺省端口 53；仅 UDP。
  pub server: String,
  pub tsig_key_name: String,
  pub tsig_algorithm: Rfc2136TsigAlgorithm,
  /// 保存 base64 TSIG 密钥的环境变量名（值不写入配置/日志）。
  pub tsig_secret_env: String,
  pub ttl: u32,
}

impl Rfc2136Config {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if !valid_rfc2136_server(&self.server) {
      return Err(IntraxError::InvalidData(
        "acme.dns.rfc2136.server must be host[:port] (port 1..=65535)".into(),
      ));
    }
    if self.tsig_key_name.is_empty()
      || self.tsig_key_name.len() > 255
      || !self
        .tsig_key_name
        .bytes()
        .all(|b| (0x20..=0x7e).contains(&b))
    {
      return Err(IntraxError::InvalidData(
        "acme.dns.rfc2136.tsig_key_name must be 1..=255 printable ASCII characters".into(),
      ));
    }
    if !is_valid_env_var_name(&self.tsig_secret_env) {
      return Err(IntraxError::InvalidData(
        "acme.dns.rfc2136.tsig_secret_env must be a valid environment variable name".into(),
      ));
    }
    if !(1..=86_400).contains(&self.ttl) {
      return Err(IntraxError::InvalidData(
        "acme.dns.rfc2136.ttl must be 1..=86400".into(),
      ));
    }
    Ok(())
  }
}

fn valid_rfc2136_server(server: &str) -> bool {
  if server.is_empty() || server.len() > 255 || server.bytes().any(|b| b <= 0x20 || b == 0x7f) {
    return false;
  }
  let (host, port) = if let Some(rest) = server.strip_prefix('[') {
    let Some(end) = rest.find(']') else {
      return false;
    };
    let host = &rest[..end];
    let tail = &rest[end + 1..];
    let port = if tail.is_empty() {
      None
    } else if let Some(p) = tail.strip_prefix(':') {
      Some(p)
    } else {
      return false;
    };
    (host, port)
  } else if let Some((h, p)) = server.rsplit_once(':') {
    if h.contains(':') || h.is_empty() || p.is_empty() {
      return false;
    }
    (h, Some(p))
  } else {
    (server, None)
  };
  if host.is_empty() || host.len() > 255 {
    return false;
  }
  if !host
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
  {
    return false;
  }
  match port {
    None => true,
    Some(p) => {
      !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u16>().is_ok_and(|n| n != 0)
    }
  }
}

fn valid_dns_zone(zone: &str) -> bool {
  !zone.is_empty()
    && zone.len() <= 253
    && !zone.starts_with('.')
    && !zone.ends_with('.')
    && zone.split('.').all(|label| {
      !label.is_empty()
        && label.len() <= 63
        && label
          .bytes()
          .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// 默认 ACME directory（Let's Encrypt production）。
pub const DEFAULT_ACME_DIRECTORY_URL: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const DEFAULT_ACME_STORAGE_DIR: &str = "acme";
pub const DEFAULT_ACME_RENEW_BEFORE_DAYS: u32 = 30;
pub const DEFAULT_ACME_CHECK_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_ACME_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_ACME_DNS_PROPAGATION_SECS: u64 = 15;
pub const DEFAULT_ACME_DNS_HOOK_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_ACME_DNS_TIMEOUT_SECS: u64 = 30;

fn validate_acme_domain_with(
  domain: &str,
  challenge: AcmeChallengeType,
) -> Result<(), IntraxError> {
  let bad = || {
    IntraxError::InvalidData(format!(
      "acme.domains contains invalid DNS hostname {domain:?}"
    ))
  };
  if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
    return Err(bad());
  }
  let host = if let Some(base) = domain.strip_prefix("*.") {
    if challenge != AcmeChallengeType::Dns01 {
      return Err(IntraxError::InvalidData(format!(
        "acme.domains wildcard {domain} requires challenge=dns-01"
      )));
    }
    base
  } else {
    if domain.contains('*') {
      return Err(bad());
    }
    domain
  };
  let labels: Vec<&str> = host.split('.').collect();
  if labels.len() < 2 {
    return Err(bad());
  }
  for label in labels {
    if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
      return Err(bad());
    }
    if !label
      .bytes()
      .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
      return Err(bad());
    }
  }
  Ok(())
}

/// v0.8：ACME HTTP-01 自动证书配置（仅 server；默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeConfig {
  pub enabled: bool,
  pub domains: Vec<String>,
  pub email: Option<String>,
  pub directory_url: String,
  pub storage_dir: String,
  pub renew_before_days: u32,
  pub check_interval_secs: u64,
  /// 单次 ACME 下单/挑战/签发操作超时（秒），避免 ACME 服务端停滞阻塞启动或续期任务。
  pub timeout_secs: u64,
  /// 可选 External Account Binding Key ID（与 `eab_hmac_env` 成对配置；部分 ACME 服务商要求）。
  pub eab_kid: Option<String>,
  /// 可选环境变量名，保存 EAB HMAC 密钥（base64url/标准 base64；不写入配置文件）。
  pub eab_hmac_env: Option<String>,
  /// v0.11：挑战类型 `http-01`（默认）或 `dns-01`。
  pub challenge: AcmeChallengeType,
  /// dns-01 必填：本地 hook 可执行文件绝对路径（不经 shell）。
  pub dns_hook: Option<String>,
  /// dns-01 present 成功后等待传播的秒数。
  pub dns_propagation_secs: u64,
  /// 单次 dns hook 调用超时秒数。
  pub dns_hook_timeout_secs: u64,
  /// v0.12：DNS-01 记录提供方（默认 hook；cloudflare/alidns/dnspod 使用环境变量凭据）。
  pub dns_provider: DnsProviderKind,
  /// v0.12：内置 provider 单次 API 调用超时秒数（hook 仍用 dns_hook_timeout_secs）。
  pub dns_timeout_secs: u64,
  /// v0.12：`[acme.dns] zone` 托管域（可选，缺省由 provider 逐级向上推断）。
  pub dns_zone: Option<String>,
  /// v0.13：`[acme.dns.rfc2136]` 配置（仅 dns_provider=rfc2136 允许）。
  pub rfc2136: Option<Rfc2136Config>,
}

impl Default for AcmeConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      domains: Vec::new(),
      email: None,
      directory_url: DEFAULT_ACME_DIRECTORY_URL.to_string(),
      storage_dir: DEFAULT_ACME_STORAGE_DIR.to_string(),
      renew_before_days: DEFAULT_ACME_RENEW_BEFORE_DAYS,
      check_interval_secs: DEFAULT_ACME_CHECK_INTERVAL_SECS,
      timeout_secs: DEFAULT_ACME_TIMEOUT_SECS,
      eab_kid: None,
      eab_hmac_env: None,
      challenge: AcmeChallengeType::Http01,
      dns_hook: None,
      dns_propagation_secs: DEFAULT_ACME_DNS_PROPAGATION_SECS,
      dns_hook_timeout_secs: DEFAULT_ACME_DNS_HOOK_TIMEOUT_SECS,
      dns_provider: DnsProviderKind::Hook,
      dns_timeout_secs: DEFAULT_ACME_DNS_TIMEOUT_SECS,
      dns_zone: None,
      rfc2136: None,
    }
  }
}

impl AcmeConfig {
  pub fn certificate_path(&self) -> std::path::PathBuf {
    std::path::Path::new(&self.storage_dir).join("cert.pem")
  }

  pub fn key_path(&self) -> std::path::PathBuf {
    std::path::Path::new(&self.storage_dir).join("key.pem")
  }

  pub fn account_path(&self) -> std::path::PathBuf {
    std::path::Path::new(&self.storage_dir).join("account.json")
  }

  pub fn certificate_path_string(&self) -> String {
    self.certificate_path().to_string_lossy().into_owned()
  }

  pub fn key_path_string(&self) -> String {
    self.key_path().to_string_lossy().into_owned()
  }

  pub fn validate(&self) -> Result<(), IntraxError> {
    if self.storage_dir.trim().is_empty() {
      return Err(IntraxError::InvalidData(
        "acme.storage_dir must not be empty".into(),
      ));
    }
    if self.renew_before_days == 0 || self.renew_before_days > 365 {
      return Err(IntraxError::InvalidData(
        "acme.renew_before_days must be 1..=365".into(),
      ));
    }
    if self.check_interval_secs == 0 || self.check_interval_secs > 86_400 {
      return Err(IntraxError::InvalidData(
        "acme.check_interval_secs must be 1..=86400".into(),
      ));
    }
    if self.timeout_secs == 0 || self.timeout_secs > 600 {
      return Err(IntraxError::InvalidData(
        "acme.timeout_secs must be 1..=600".into(),
      ));
    }
    match (&self.eab_kid, &self.eab_hmac_env) {
      (None, None) => {}
      (Some(kid), Some(env)) => {
        if kid.is_empty()
          || kid.len() > 256
          || kid.chars().any(|c| c.is_control() || c.is_whitespace())
        {
          return Err(IntraxError::InvalidData(
            "acme.eab_kid must be 1..=256 non-whitespace characters".into(),
          ));
        }
        if !is_valid_env_var_name(env) {
          return Err(IntraxError::InvalidData(
            "acme.eab_hmac_env must be a valid environment variable name".into(),
          ));
        }
      }
      _ => {
        return Err(IntraxError::InvalidData(
          "acme.eab_kid and acme.eab_hmac_env must be configured together".into(),
        ));
      }
    }
    if !(self.directory_url.starts_with("https://") || self.directory_url.starts_with("http://"))
      || self.directory_url.chars().any(char::is_whitespace)
    {
      return Err(IntraxError::InvalidData(
        "acme.directory_url must be a http(s) URL".into(),
      ));
    }
    if let Some(email) = &self.email {
      let mut parts = email.split('@');
      let local = parts.next().unwrap_or("");
      let domain = parts.next().unwrap_or("");
      if local.is_empty()
        || domain.is_empty()
        || parts.next().is_some()
        || email.len() > 254
        || email.chars().any(char::is_whitespace)
        || !domain.contains('.')
      {
        return Err(IntraxError::InvalidData(
          "acme.email must be a valid email address".into(),
        ));
      }
    }
    if self.dns_propagation_secs > 600 {
      return Err(IntraxError::InvalidData(
        "acme.dns_propagation_secs must be 0..=600".into(),
      ));
    }
    if self.dns_hook_timeout_secs == 0 || self.dns_hook_timeout_secs > 120 {
      return Err(IntraxError::InvalidData(
        "acme.dns_hook_timeout_secs must be 1..=120".into(),
      ));
    }
    if !(1..=300).contains(&self.dns_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "acme.dns_timeout_secs must be 1..=300".into(),
      ));
    }
    if self.dns_provider != DnsProviderKind::Hook && self.challenge != AcmeChallengeType::Dns01 {
      return Err(IntraxError::InvalidData(
        "acme.dns_provider is only valid when challenge=dns-01".into(),
      ));
    }
    if let Some(zone) = &self.dns_zone {
      if self.challenge != AcmeChallengeType::Dns01 || self.dns_provider == DnsProviderKind::Hook {
        return Err(IntraxError::InvalidData(
          "acme.dns.zone is only valid with challenge=dns-01 and a built-in dns_provider".into(),
        ));
      }
      if !valid_dns_zone(zone) {
        return Err(IntraxError::InvalidData(
          "acme.dns.zone must be a valid DNS zone name".into(),
        ));
      }
    }
    if self.dns_provider == DnsProviderKind::Rfc2136 {
      if self.dns_zone.is_none() {
        return Err(IntraxError::InvalidData(
          "acme.dns.zone is required for dns_provider=rfc2136".into(),
        ));
      }
      let Some(rfc) = &self.rfc2136 else {
        return Err(IntraxError::InvalidData(
          "acme.dns.rfc2136 section is required for dns_provider=rfc2136".into(),
        ));
      };
      rfc.validate()?;
    } else if let Some(rfc) = &self.rfc2136 {
      if self.dns_provider == DnsProviderKind::Hook {
        return Err(IntraxError::InvalidData(
          "acme.dns.rfc2136 is only valid when dns_provider=rfc2136".into(),
        ));
      }
      // 其他内置 provider 也拒绝该表，避免误配置。
      let _ = rfc;
      return Err(IntraxError::InvalidData(
        "acme.dns.rfc2136 is only valid when dns_provider=rfc2136".into(),
      ));
    }
    match self.challenge {
      AcmeChallengeType::Http01 => {
        if let Some(hook) = &self.dns_hook {
          if hook.trim().is_empty() {
            return Err(IntraxError::InvalidData(
              "acme.dns_hook must not be empty".into(),
            ));
          }
          return Err(IntraxError::InvalidData(
            "acme.dns_hook is only valid when challenge=dns-01".into(),
          ));
        }
      }
      AcmeChallengeType::Dns01 => {
        if self.dns_provider == DnsProviderKind::Hook {
          let Some(hook) = &self.dns_hook else {
            return Err(IntraxError::InvalidData(
              "acme.dns_hook is required when challenge=dns-01 and dns_provider=hook".into(),
            ));
          };
          if hook.is_empty()
            || hook.len() > 4096
            || hook.chars().any(|c| c.is_control())
            || !std::path::Path::new(hook).is_absolute()
          {
            return Err(IntraxError::InvalidData(
              "acme.dns_hook must be an absolute path without control characters".into(),
            ));
          }
        }
      }
    }
    if !self.enabled {
      return Ok(());
    }
    if self.domains.is_empty() {
      return Err(IntraxError::InvalidData(
        "acme.domains must not be empty when acme.enabled=true".into(),
      ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for domain in &self.domains {
      validate_acme_domain_with(domain, self.challenge)?;
      if !seen.insert(domain.as_str()) {
        return Err(IntraxError::InvalidData(format!(
          "acme.domains contains duplicate domain {domain}"
        )));
      }
    }
    Ok(())
  }
}

pub const DEFAULT_OIDC_SESSION_TTL_SECS: u64 = 28_800;
pub const DEFAULT_OIDC_MAX_SESSIONS: usize = 10_000;
pub const DEFAULT_OIDC_GROUPS_CLAIM: &str = "groups";

/// v0.10：访客 OIDC/SSO 配置（仅 server；默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
  pub enabled: bool,
  pub issuer_url: String,
  pub client_id: String,
  /// 环境变量名：保存 client secret（不写入配置/日志/状态 API）；公共 PKCE 客户端可留空。
  pub client_secret_env: Option<String>,
  pub scopes: Vec<String>,
  pub allowed_emails: Vec<String>,
  pub allowed_domains: Vec<String>,
  pub allowed_groups: Vec<String>,
  pub groups_claim: String,
  pub session_ttl_secs: u64,
  pub max_sessions: usize,
  pub cookie_secure: CookieSecureMode,
}

impl Default for OidcConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      issuer_url: String::new(),
      client_id: String::new(),
      client_secret_env: None,
      scopes: vec!["openid".into(), "email".into(), "profile".into()],
      allowed_emails: Vec::new(),
      allowed_domains: Vec::new(),
      allowed_groups: Vec::new(),
      groups_claim: DEFAULT_OIDC_GROUPS_CLAIM.to_string(),
      session_ttl_secs: DEFAULT_OIDC_SESSION_TTL_SECS,
      max_sessions: DEFAULT_OIDC_MAX_SESSIONS,
      cookie_secure: CookieSecureMode::Auto,
    }
  }
}

fn is_loopback_host(host: &str) -> bool {
  let h = host.trim_matches(|c| c == '[' || c == ']');
  matches!(h, "localhost" | "127.0.0.1" | "::1")
}

impl OidcConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if !self.enabled {
      return Ok(());
    }
    let issuer = self.issuer_url.trim();
    if issuer.is_empty()
      || !(issuer.starts_with("https://") || issuer.starts_with("http://"))
      || issuer.chars().any(|c| c.is_whitespace() || c.is_control())
    {
      return Err(IntraxError::InvalidData(
        "oidc.issuer_url must be a http(s) URL when oidc.enabled=true".into(),
      ));
    }
    let after_scheme = issuer
      .strip_prefix("https://")
      .or_else(|| issuer.strip_prefix("http://"))
      .unwrap_or("");
    let (authority, rest) = match after_scheme.find(['/', '?', '#']) {
      Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
      None => (after_scheme, ""),
    };
    if authority.is_empty() || authority.contains('@') || rest.contains('?') || rest.contains('#') {
      return Err(IntraxError::InvalidData(
        "oidc.issuer_url must be an origin/path URL without query/fragment/userinfo".into(),
      ));
    }
    if issuer.starts_with("http://") {
      let host = authority.split(':').next().unwrap_or("");
      if !is_loopback_host(host) {
        return Err(IntraxError::InvalidData(
          "oidc.issuer_url must use https:// (http:// allowed only for loopback hosts)".into(),
        ));
      }
    }
    if self.client_id.is_empty()
      || self.client_id.len() > 256
      || self.client_id.chars().any(char::is_control)
      || self.client_id.chars().any(char::is_whitespace)
    {
      return Err(IntraxError::InvalidData(
        "oidc.client_id must be 1..=256 chars without whitespace/control".into(),
      ));
    }
    if let Some(var) = &self.client_secret_env
      && !is_valid_env_var_name(var)
    {
      return Err(IntraxError::InvalidData(
        "oidc.client_secret_env must be a valid environment variable name".into(),
      ));
    }
    if self.scopes.is_empty() || self.scopes.len() > 32 {
      return Err(IntraxError::InvalidData(
        "oidc.scopes must contain 1..=32 entries".into(),
      ));
    }
    let mut seen_scopes = BTreeMap::<&str, ()>::new();
    for scope in &self.scopes {
      if scope.is_empty()
        || scope.len() > 128
        || scope.chars().any(char::is_control)
        || scope.chars().any(char::is_whitespace)
      {
        return Err(IntraxError::InvalidData(
          "oidc.scopes entries must be 1..=128 printable non-space tokens".into(),
        ));
      }
      if seen_scopes.insert(scope.as_str(), ()).is_some() {
        return Err(IntraxError::InvalidData(format!(
          "oidc.scopes contains duplicate scope {scope}"
        )));
      }
    }
    if !seen_scopes.contains_key("openid") {
      return Err(IntraxError::InvalidData(
        "oidc.scopes must include openid".into(),
      ));
    }
    for (field, list) in [
      ("allowed_emails", &self.allowed_emails),
      ("allowed_domains", &self.allowed_domains),
      ("allowed_groups", &self.allowed_groups),
    ] {
      if list.len() > 256 {
        return Err(IntraxError::InvalidData(format!(
          "oidc.{field} allows at most 256 entries"
        )));
      }
      for item in list {
        if item.is_empty()
          || item.len() > 256
          || item.chars().any(char::is_control)
          || item.chars().any(char::is_whitespace)
        {
          return Err(IntraxError::InvalidData(format!(
            "oidc.{field} entries must be 1..=256 printable non-space values"
          )));
        }
      }
    }
    if self.groups_claim.is_empty()
      || self.groups_claim.len() > 64
      || !self
        .groups_claim
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
      return Err(IntraxError::InvalidData(
        "oidc.groups_claim must be 1..=64 [A-Za-z0-9_.:-]".into(),
      ));
    }
    if !(60..=604_800).contains(&self.session_ttl_secs) {
      return Err(IntraxError::InvalidData(
        "oidc.session_ttl_secs must be 60..=604800".into(),
      ));
    }
    if !(100..=100_000).contains(&self.max_sessions) {
      return Err(IntraxError::InvalidData(
        "oidc.max_sessions must be 100..=100000".into(),
      ));
    }
    Ok(())
  }
}

pub const DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS: u32 = 128;
pub const DEFAULT_HTTP2_MAX_HEADER_LIST_SIZE: u32 = 32_768;
pub const DEFAULT_HTTP2_UPSTREAM_HANDSHAKE_TIMEOUT_SECS: u64 = 5;

/// v0.11：HTTP/2 访客终结配置（server；默认启用 TLS h2，h2c 默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Config {
  pub enabled: bool,
  pub enable_h2c: bool,
  pub max_concurrent_streams: u32,
  pub max_header_list_size: u32,
  pub upstream_handshake_timeout_secs: u64,
  /// v0.12：广告 SETTINGS_ENABLE_CONNECT_PROTOCOL（RFC 8441 h2 WebSocket；默认关闭）。
  pub enable_connect_protocol: bool,
  /// v0.12：升级后的 WebSocket 流空闲超时秒数（10..=86400）。
  pub websocket_idle_timeout_secs: u64,
  /// v0.12：允许无 :protocol 的 CONNECT 进入已注册 TCP 隧道（默认关闭）。
  pub enable_connect_tunnel: bool,
}

impl Default for Http2Config {
  fn default() -> Self {
    Self {
      enabled: true,
      enable_h2c: false,
      max_concurrent_streams: DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS,
      max_header_list_size: DEFAULT_HTTP2_MAX_HEADER_LIST_SIZE,
      upstream_handshake_timeout_secs: DEFAULT_HTTP2_UPSTREAM_HANDSHAKE_TIMEOUT_SECS,
      enable_connect_protocol: false,
      websocket_idle_timeout_secs: 3600,
      enable_connect_tunnel: false,
    }
  }
}

impl Http2Config {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if !(1..=1024).contains(&self.max_concurrent_streams) {
      return Err(IntraxError::InvalidData(
        "http2.max_concurrent_streams must be 1..=1024".into(),
      ));
    }
    if !(4096..=131_072).contains(&self.max_header_list_size) {
      return Err(IntraxError::InvalidData(
        "http2.max_header_list_size must be 4096..=131072".into(),
      ));
    }
    if !(1..=30).contains(&self.upstream_handshake_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "http2.upstream_handshake_timeout_secs must be 1..=30".into(),
      ));
    }
    if !(10..=86400).contains(&self.websocket_idle_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "http2.websocket_idle_timeout_secs must be 10..=86400".into(),
      ));
    }
    if !self.enabled && (self.enable_connect_protocol || self.enable_connect_tunnel) {
      return Err(IntraxError::InvalidData(
        "http2.enable_connect_protocol/enable_connect_tunnel require http2.enabled=true".into(),
      ));
    }
    Ok(())
  }
}

pub const DEFAULT_HTTP3_MAX_CONCURRENT_STREAMS: u32 = 128;
pub const DEFAULT_HTTP3_MAX_CONNECTIONS: u32 = 1024;
pub const DEFAULT_HTTP3_IDLE_TIMEOUT_SECS: u64 = 30;

/// v0.13：HTTP/3 访客终结配置（server；默认关闭，启用需配置 https_port 且端口一致）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http3Config {
  pub enabled: bool,
  pub port: u16,
  pub max_concurrent_streams: u32,
  pub max_connections: u32,
  pub idle_timeout_secs: u64,
  pub advertise_alt_svc: bool,
}

impl Default for Http3Config {
  fn default() -> Self {
    Self {
      enabled: false,
      port: 443,
      max_concurrent_streams: DEFAULT_HTTP3_MAX_CONCURRENT_STREAMS,
      max_connections: DEFAULT_HTTP3_MAX_CONNECTIONS,
      idle_timeout_secs: DEFAULT_HTTP3_IDLE_TIMEOUT_SECS,
      advertise_alt_svc: true,
    }
  }
}

impl Http3Config {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if self.port == 0 {
      return Err(IntraxError::InvalidData(
        "http3.port must be 1..=65535".into(),
      ));
    }
    if !(1..=1024).contains(&self.max_concurrent_streams) {
      return Err(IntraxError::InvalidData(
        "http3.max_concurrent_streams must be 1..=1024".into(),
      ));
    }
    if !(1..=65535).contains(&self.max_connections) {
      return Err(IntraxError::InvalidData(
        "http3.max_connections must be 1..=65535".into(),
      ));
    }
    if !(5..=300).contains(&self.idle_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "http3.idle_timeout_secs must be 5..=300".into(),
      ));
    }
    Ok(())
  }
}

/// v0.11：隧道组负载均衡策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LbStrategy {
  #[default]
  RoundRobin,
  LeastConnections,
}

impl LbStrategy {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "round_robin" => Some(Self::RoundRobin),
      "least_connections" => Some(Self::LeastConnections),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::RoundRobin => "round_robin",
      Self::LeastConnections => "least_connections",
    }
  }
}

pub const DEFAULT_LB_MAX_MEMBERS: u32 = 16;
pub const DEFAULT_LB_FAILURE_THRESHOLD: u32 = 3;
pub const DEFAULT_LB_COOLDOWN_SECS: u64 = 30;
pub const DEFAULT_LB_HEALTH_TIMEOUT_SECS: u64 = 2;
pub const DEFAULT_LB_HEALTH_STATUS_MIN: u16 = 200;
pub const DEFAULT_LB_HEALTH_STATUS_MAX: u16 = 299;
pub const DEFAULT_LB_HEALTH_SUCCESS_THRESHOLD: u32 = 1;

/// v0.12：主动探测 HTTP 版本（`auto` 跟随该隧道 `upstream_http2`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HealthHttpVersion {
  #[default]
  Auto,
  Http1,
  H2,
}

impl HealthHttpVersion {
  pub fn as_str(self) -> &'static str {
    match self {
      HealthHttpVersion::Auto => "auto",
      HealthHttpVersion::Http1 => "http1",
      HealthHttpVersion::H2 => "h2",
    }
  }
}

/// v0.12：主动探测上游协议（`https` 经上游 TLS，复用 M4.1 上游连接）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HealthScheme {
  #[default]
  Http,
  Https,
}

impl HealthScheme {
  pub fn as_str(self) -> &'static str {
    match self {
      HealthScheme::Http => "http",
      HealthScheme::Https => "https",
    }
  }
}

/// v0.12：主动探测 HTTP 方法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HealthMethod {
  #[default]
  Get,
  Head,
}

impl HealthMethod {
  pub fn as_str(self) -> &'static str {
    match self {
      HealthMethod::Get => "GET",
      HealthMethod::Head => "HEAD",
    }
  }
}

/// v0.11：可选按隧道键的主动健康探测配置（v0.12 扩展协议/方法/主机/HTTPS/gRPC）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LbTunnelHealthConfig {
  pub health_path: Option<String>,
  pub health_expected_status_min: u16,
  pub health_expected_status_max: u16,
  pub health_http_version: HealthHttpVersion,
  pub health_scheme: HealthScheme,
  pub health_host: Option<String>,
  pub health_method: HealthMethod,
  /// 非空时改用 gRPC `grpc.health.v1.Health/Check`（期望 200 + trailer `grpc-status: 0`）。
  pub health_grpc_service: Option<String>,
}

impl Default for LbTunnelHealthConfig {
  fn default() -> Self {
    Self {
      health_path: None,
      health_expected_status_min: DEFAULT_LB_HEALTH_STATUS_MIN,
      health_expected_status_max: DEFAULT_LB_HEALTH_STATUS_MAX,
      health_http_version: HealthHttpVersion::Auto,
      health_scheme: HealthScheme::Http,
      health_host: None,
      health_method: HealthMethod::Get,
      health_grpc_service: None,
    }
  }
}

/// v0.11：隧道组与健康检查配置（server；默认策略生效但仅配置 group 的隧道启用多成员）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LbConfig {
  pub strategy: LbStrategy,
  pub max_members: u32,
  pub failure_threshold: u32,
  pub cooldown_secs: u64,
  pub health_interval_secs: u64,
  pub health_timeout_secs: u64,
  /// v0.12：连续主动探测成功达到阈值才恢复 healthy（1 = 立即恢复，v0.11 行为）。
  pub health_success_threshold: u32,
  pub tunnels: BTreeMap<String, LbTunnelHealthConfig>,
}

impl Default for LbConfig {
  fn default() -> Self {
    Self {
      strategy: LbStrategy::RoundRobin,
      max_members: DEFAULT_LB_MAX_MEMBERS,
      failure_threshold: DEFAULT_LB_FAILURE_THRESHOLD,
      cooldown_secs: DEFAULT_LB_COOLDOWN_SECS,
      health_interval_secs: 0,
      health_timeout_secs: DEFAULT_LB_HEALTH_TIMEOUT_SECS,
      health_success_threshold: DEFAULT_LB_HEALTH_SUCCESS_THRESHOLD,
      tunnels: BTreeMap::new(),
    }
  }
}

fn valid_lb_tunnel_key(id: &str) -> Option<&str> {
  let (scheme, rest) = id.split_once(':')?;
  if rest.is_empty() {
    return None;
  }
  match scheme {
    "tcp" => Some("tcp"),
    "http" => Some("http"),
    "https" => Some("https"),
    _ => None,
  }
}

fn valid_health_path(path: &str) -> bool {
  !path.is_empty()
    && path.len() <= 1024
    && path.starts_with('/')
    && !path.starts_with("//")
    && path
      .chars()
      .all(|c| !c.is_control() && !c.is_whitespace() && c != '\\' && c != '#')
}

impl LbConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if !(1..=64).contains(&self.max_members) {
      return Err(IntraxError::InvalidData(
        "lb.max_members must be 1..=64".into(),
      ));
    }
    if !(1..=20).contains(&self.failure_threshold) {
      return Err(IntraxError::InvalidData(
        "lb.failure_threshold must be 1..=20".into(),
      ));
    }
    if !(1..=600).contains(&self.cooldown_secs) {
      return Err(IntraxError::InvalidData(
        "lb.cooldown_secs must be 1..=600".into(),
      ));
    }
    if self.health_interval_secs > 3600 {
      return Err(IntraxError::InvalidData(
        "lb.health_interval_secs must be 0..=3600".into(),
      ));
    }
    if !(1..=30).contains(&self.health_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "lb.health_timeout_secs must be 1..=30".into(),
      ));
    }
    if !(1..=10).contains(&self.health_success_threshold) {
      return Err(IntraxError::InvalidData(
        "lb.health_success_threshold must be 1..=10".into(),
      ));
    }
    for (id, cfg) in &self.tunnels {
      let Some(kind) = valid_lb_tunnel_key(id) else {
        return Err(IntraxError::InvalidData(format!(
          "lb.tunnels.{id}: invalid tunnel key (expected tcp:/http:/https:)"
        )));
      };
      if cfg.health_path.is_none() && matches!(kind, "http" | "https") {
        return Err(IntraxError::InvalidData(format!(
          "lb.tunnels.{id}: health_path is required for http/https tunnels"
        )));
      }
      if cfg.health_path.is_some() && kind == "tcp" {
        return Err(IntraxError::InvalidData(format!(
          "lb.tunnels.{id}: health_path is not valid for tcp tunnels"
        )));
      }
      if let Some(path) = &cfg.health_path
        && !valid_health_path(path)
      {
        return Err(IntraxError::InvalidData(format!(
          "lb.tunnels.{id}: health_path must be an absolute path without whitespace/fragment/control chars"
        )));
      }
      if !(100..=599).contains(&cfg.health_expected_status_min)
        || !(100..=599).contains(&cfg.health_expected_status_max)
        || cfg.health_expected_status_min > cfg.health_expected_status_max
      {
        return Err(IntraxError::InvalidData(format!(
          "lb.tunnels.{id}: health_expected_status_min/max must be 100..=599 with min <= max"
        )));
      }
      // v0.12：探测协议扩展仅适用于配置了 health_path 的 HTTP/HTTPS 隧道。
      if kind == "tcp"
        && (cfg.health_http_version != HealthHttpVersion::Auto
          || cfg.health_scheme != HealthScheme::Http
          || cfg.health_host.is_some()
          || cfg.health_method != HealthMethod::Get
          || cfg.health_grpc_service.is_some())
      {
        return Err(IntraxError::InvalidData(format!(
          "lb.tunnels.{id}: health_http_version/health_scheme/health_host/health_method/health_grpc_service are only valid for http/https tunnels with health_path"
        )));
      }
      if let Some(host) = &cfg.health_host
        && !valid_upstream_sni(host)
      {
        return Err(IntraxError::InvalidData(format!(
          "lb.tunnels.{id}: health_host must be a valid hostname or IP literal"
        )));
      }
      if let Some(svc) = &cfg.health_grpc_service {
        if svc.is_empty()
          || svc.len() > 128
          || svc.chars().any(|c| c.is_control() || c.is_whitespace())
        {
          return Err(IntraxError::InvalidData(format!(
            "lb.tunnels.{id}: health_grpc_service must be 1..=128 non-whitespace chars"
          )));
        }
        if cfg.health_http_version == HealthHttpVersion::Http1 {
          return Err(IntraxError::InvalidData(format!(
            "lb.tunnels.{id}: health_grpc_service requires health_http_version h2 (or auto)"
          )));
        }
      }
    }
    Ok(())
  }
}

/// v0.15：客户端注册/证书轮换默认值。
pub const DEFAULT_ENROLLMENT_CERT_VALIDITY_DAYS: u32 = 90;
pub const DEFAULT_ENROLLMENT_TOKEN_TTL_SECS: u64 = 1800;
pub const DEFAULT_ENROLLMENT_MAX_TOKENS: usize = 1000;
pub const DEFAULT_ENROLLMENT_MAX_CONNECTIONS: usize = 64;
pub const DEFAULT_ENROLLMENT_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_ROTATION_RENEW_BEFORE_DAYS: u64 = 14;
pub const DEFAULT_ROTATION_CHECK_INTERVAL_SECS: u64 = 3600;

/// v0.15：服务端客户端注册/续期端点配置（默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentConfig {
  pub enabled: bool,
  /// 监听地址；缺省使用顶层 `bind`。
  pub bind: Option<String>,
  pub port: Option<u16>,
  pub token_file: Option<String>,
  /// 与顶层 `ca_cert_path` 配套的 CA 私钥（ECDSA P-256/P-384 或 Ed25519）。
  pub ca_key_path: Option<String>,
  pub cert_validity_days: u32,
  pub token_default_ttl_secs: u64,
  pub max_tokens: usize,
  pub max_connections: usize,
  pub handshake_timeout_secs: u64,
}

impl Default for EnrollmentConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      bind: None,
      port: None,
      token_file: None,
      ca_key_path: None,
      cert_validity_days: DEFAULT_ENROLLMENT_CERT_VALIDITY_DAYS,
      token_default_ttl_secs: DEFAULT_ENROLLMENT_TOKEN_TTL_SECS,
      max_tokens: DEFAULT_ENROLLMENT_MAX_TOKENS,
      max_connections: DEFAULT_ENROLLMENT_MAX_CONNECTIONS,
      handshake_timeout_secs: DEFAULT_ENROLLMENT_HANDSHAKE_TIMEOUT_SECS,
    }
  }
}

impl EnrollmentConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if !(1..=3650).contains(&self.cert_validity_days) {
      return Err(IntraxError::InvalidData(
        "enrollment.cert_validity_days must be 1..=3650".into(),
      ));
    }
    if !(60..=604_800).contains(&self.token_default_ttl_secs) {
      return Err(IntraxError::InvalidData(
        "enrollment.token_default_ttl_secs must be 60..=604800".into(),
      ));
    }
    if !(1..=10_000).contains(&self.max_tokens) {
      return Err(IntraxError::InvalidData(
        "enrollment.max_tokens must be 1..=10000".into(),
      ));
    }
    if !(1..=512).contains(&self.max_connections) {
      return Err(IntraxError::InvalidData(
        "enrollment.max_connections must be 1..=512".into(),
      ));
    }
    if !(1..=60).contains(&self.handshake_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "enrollment.handshake_timeout_secs must be 1..=60".into(),
      ));
    }
    if self.port == Some(0) {
      return Err(IntraxError::InvalidPort { port: 0 });
    }
    if let Some(bind) = &self.bind
      && bind.trim().is_empty()
    {
      return Err(IntraxError::InvalidData(
        "enrollment.bind must not be empty".into(),
      ));
    }
    Ok(())
  }
}

/// v0.15：客户端证书自动轮换配置（默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationConfig {
  pub enabled: bool,
  /// 服务端 `[enrollment] port`；启用或手动续期时使用。
  pub port: Option<u16>,
  /// TLS 校验用的服务端名称/SAN；缺省取主服务端 addr。
  pub server_name: Option<String>,
  pub renew_before_days: u64,
  pub check_interval_secs: u64,
}

impl Default for RotationConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      port: None,
      server_name: None,
      renew_before_days: DEFAULT_ROTATION_RENEW_BEFORE_DAYS,
      check_interval_secs: DEFAULT_ROTATION_CHECK_INTERVAL_SECS,
    }
  }
}

impl RotationConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if self.port == Some(0) {
      return Err(IntraxError::InvalidPort { port: 0 });
    }
    if !(1..=3650).contains(&self.renew_before_days) {
      return Err(IntraxError::InvalidData(
        "rotation.renew_before_days must be 1..=3650".into(),
      ));
    }
    if !(60..=86_400).contains(&self.check_interval_secs) {
      return Err(IntraxError::InvalidData(
        "rotation.check_interval_secs must be 60..=86400".into(),
      ));
    }
    if let Some(name) = &self.server_name
      && (name.is_empty()
        || name.len() > 253
        || name.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
      return Err(IntraxError::InvalidData(
        "rotation.server_name must be 1..=253 printable non-space chars".into(),
      ));
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
  /// Public ingress checks and explicit per-service DNS grants. Disabled by default.
  pub service_publication: crate::publication::ServicePublicationConfig,
  pub dashboard: crate::governance::DashboardConfig,
  pub bind: String,
  /// 可选独立监听地址；缺省使用 `bind`（控制面/HTTP/HTTPS）或 `0.0.0.0`（TCP/UDP 隧道）。
  pub control_bind: Option<String>,
  pub http_bind: Option<String>,
  pub https_bind: Option<String>,
  /// TCP/UDP 隧道 public_port 监听地址；缺省 `0.0.0.0` 保持旧行为。
  pub tunnel_bind: Option<String>,
  pub control_port: u16,
  pub tls_cert_path: String,
  pub tls_key_path: String,
  pub ca_cert_path: String,
  pub token: String,
  pub dashboard_port: Option<u16>,
  pub http_port: Option<u16>,
  pub https_port: Option<u16>,
  /// HTTPS 终结模式证书（面向公网访客，不要求客户端证书）；缺省等于 tls_cert/tls_key。
  pub https_cert_path: String,
  pub https_key_path: String,
  pub max_clients: usize,
  pub max_connections_per_client: usize,
  /// 账本目录；`None` 表示仅进程内计量（不持久化）。
  pub ledger_dir: Option<String>,
  /// 账本 flush 周期（秒）。
  pub ledger_flush_secs: u64,
  /// 账本保留天数；`None` 表示不自动清理。
  pub ledger_retain_days: Option<u32>,
  /// 配额与限速（per-tunnel + 全局默认）。
  pub limits: LimitsConfig,
  /// 面板绑定地址；缺省 `127.0.0.1`。
  pub dashboard_bind: Option<String>,
  /// 面板鉴权 Token（兼容字段，等价于 admin 身份）；绑定非 loopback 时至少需要一个 admin token。
  pub dashboard_token: Option<String>,
  /// 面板多身份 token（viewer/admin）；与 legacy dashboard_token 并存。
  pub dashboard_tokens: Vec<DashboardTokenConfig>,
  /// 客户端身份绑定（默认 off）。
  pub identity: IdentityConfig,
  /// 主动告警配置（默认关闭）。
  pub alerts: AlertsConfig,
  /// v0.7：客户端认证模式（默认 legacy；registry 使用 clients.json 每客户端凭据）。
  pub auth: AuthConfig,
  /// v0.7：访客访问策略（按隧道键配置 IP CIDR / HTTP Basic Auth）。
  pub access: AccessConfig,
  /// TCP 数据面多路复用（默认 off）。
  pub data_mux: DataMuxMode,
  pub data_mux_connections: u32,
  pub data_mux_streams: u32,
  /// 审计日志路径（可选；缺省关闭审计）。
  pub audit_log: Option<String>,
  /// 审计日志轮转阈值（字节；0=不轮转）。
  pub audit_max_bytes: u64,
  /// 审计日志保留文件总数（含当前文件；1..=100）。
  pub audit_max_files: u32,
  /// Linux 平台加速开关。
  pub linux: LinuxConfig,
  /// v0.8：ACME HTTP-01 自动证书（仅 HTTPS 访客终结；默认关闭）。
  pub acme: AcmeConfig,
  /// v0.8：可选 OpenTelemetry OTLP/HTTP JSON 导出（默认关闭）。
  pub telemetry: TelemetryConfig,
  /// v0.9：临时分享链接与访客会话（默认关闭）。
  pub share: ShareConfig,
  /// v0.9：HTTP 请求观测 Inspector（默认关闭）。
  pub inspector: InspectorConfig,
  /// v0.10：访客 OIDC/SSO 认证（默认关闭）。
  pub oidc: OidcConfig,
  /// v0.11：HTTP/2/gRPC 终结（默认启用 TLS h2，h2c 默认关闭）。
  pub http2: Http2Config,
  /// v0.13：HTTP/3 终结（默认关闭；启用需与 https_port 一致）。
  pub http3: Http3Config,
  /// v0.11：隧道分组负载均衡与健康检查。
  pub lb: LbConfig,
  /// v0.12：上游连接复用池（默认关闭；按隧道 `upstream_pool = "on"` 启用）。
  pub upstream_pool: UpstreamPoolConfig,
  /// v0.15：客户端零信任接入/注册与证书轮换端点（默认关闭）。
  pub enrollment: EnrollmentConfig,
  /// v0.19：公网出口容量参考（默认 0，仅观测展示）。
  pub capacity: CapacityConfig,
}

impl Default for ServerConfig {
  fn default() -> Self {
    Self {
      service_publication: Default::default(),
      dashboard: Default::default(),
      bind: "0.0.0.0".into(),
      control_bind: None,
      http_bind: None,
      https_bind: None,
      tunnel_bind: None,
      control_port: 7000,
      tls_cert_path: String::new(),
      tls_key_path: String::new(),
      ca_cert_path: String::new(),
      token: String::new(),
      dashboard_port: Some(7500),
      http_port: None,
      https_port: None,
      https_cert_path: String::new(),
      https_key_path: String::new(),
      max_clients: 1000,
      max_connections_per_client: 10_000,
      ledger_dir: None,
      ledger_flush_secs: 60,
      ledger_retain_days: None,
      limits: LimitsConfig::default(),
      dashboard_bind: None,
      dashboard_token: None,
      dashboard_tokens: Vec::new(),
      identity: IdentityConfig::default(),
      alerts: AlertsConfig::default(),
      auth: AuthConfig::default(),
      access: AccessConfig::default(),
      data_mux: DataMuxMode::default(),
      data_mux_connections: DEFAULT_DATA_MUX_CONNECTIONS,
      data_mux_streams: DEFAULT_DATA_MUX_STREAMS,
      audit_log: None,
      audit_max_bytes: DEFAULT_AUDIT_MAX_BYTES,
      audit_max_files: DEFAULT_AUDIT_MAX_FILES,
      linux: LinuxConfig::default(),
      acme: AcmeConfig::default(),
      telemetry: TelemetryConfig::default(),
      share: ShareConfig::default(),
      inspector: InspectorConfig::default(),
      oidc: OidcConfig::default(),
      http2: Http2Config::default(),
      http3: Http3Config::default(),
      lb: LbConfig::default(),
      upstream_pool: UpstreamPoolConfig::default(),
      enrollment: EnrollmentConfig::default(),
      capacity: CapacityConfig::default(),
    }
  }
}

impl ServerConfig {
  /// 控制面监听地址；未配置 `control_bind` 时沿用顶层 `bind`。
  pub fn effective_control_bind(&self) -> &str {
    self.control_bind.as_deref().unwrap_or(&self.bind)
  }

  /// HTTP 入口（含 ACME HTTP-01 启动监听）地址；缺省沿用 `bind`。
  pub fn effective_http_bind(&self) -> &str {
    self.http_bind.as_deref().unwrap_or(&self.bind)
  }

  /// HTTPS 入口（含 HTTP/3 UDP）地址；缺省沿用 `bind`。
  pub fn effective_https_bind(&self) -> &str {
    self.https_bind.as_deref().unwrap_or(&self.bind)
  }

  /// TCP/UDP 隧道 public_port 监听地址；缺省 `0.0.0.0`（兼容旧版本）。
  pub fn effective_tunnel_bind(&self) -> &str {
    self.tunnel_bind.as_deref().unwrap_or("0.0.0.0")
  }

  /// HTTPS 访客终结模式实际使用的证书路径；启用 ACME 时由 ACME 存储目录托管。
  pub fn effective_https_cert_path(&self) -> String {
    if self.acme.enabled {
      self.acme.certificate_path_string()
    } else {
      self.https_cert_path.clone()
    }
  }

  /// HTTPS 访客终结模式实际使用的私钥路径。
  pub fn effective_https_key_path(&self) -> String {
    if self.acme.enabled {
      self.acme.key_path_string()
    } else {
      self.https_key_path.clone()
    }
  }

  pub fn validate(&self) -> Result<(), IntraxError> {
    self.limits.validate()?;
    self.identity.validate()?;
    self.alerts.validate()?;
    self.auth.validate()?;
    self.access.validate()?;
    self.acme.validate()?;
    self.telemetry.validate()?;
    self.share.validate()?;
    self.inspector.validate()?;
    self.oidc.validate()?;
    self.http2.validate()?;
    self.http3.validate()?;
    self.lb.validate()?;
    self.upstream_pool.validate()?;
    self.enrollment.validate()?;
    self.capacity.validate()?;
    if self.enrollment.enabled {
      if self.auth.mode != AuthMode::Registry {
        return Err(IntraxError::InvalidData(
          "server: enrollment.enabled requires auth.mode=registry".into(),
        ));
      }
      let registry_file = self
        .auth
        .registry_file
        .as_deref()
        .ok_or_else(|| IntraxError::InvalidData("server: auth.registry_file required".into()))?;
      if registry_file.trim().is_empty() {
        return Err(IntraxError::InvalidData(
          "server: auth.registry_file required when enrollment.enabled=true".into(),
        ));
      }
      let Some(port) = self.enrollment.port else {
        return Err(IntraxError::InvalidData(
          "server: enrollment.port required when enrollment.enabled=true".into(),
        ));
      };
      let conflicts = [
        ("control_port", Some(self.control_port)),
        ("http_port", self.http_port),
        ("https_port", self.https_port),
        ("dashboard_port", self.dashboard_port),
      ];
      for (name, other) in conflicts {
        if other == Some(port) {
          return Err(IntraxError::InvalidData(format!(
            "server: enrollment.port conflicts with {name}"
          )));
        }
      }
      let token_file = self
        .enrollment
        .token_file
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
          IntraxError::InvalidData(
            "server: enrollment.token_file required when enrollment.enabled=true".into(),
          )
        })?;
      let ca_key_path = self
        .enrollment
        .ca_key_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
          IntraxError::InvalidData(
            "server: enrollment.ca_key_path required when enrollment.enabled=true".into(),
          )
        })?;
      if token_file == ca_key_path || token_file == self.ca_cert_path.as_str() {
        return Err(IntraxError::InvalidData(
          "server: enrollment.token_file must differ from CA paths".into(),
        ));
      }
      if token_file == registry_file {
        return Err(IntraxError::InvalidData(
          "server: enrollment.token_file must differ from auth.registry_file".into(),
        ));
      }
      if self.audit_log.as_deref() == Some(token_file) {
        return Err(IntraxError::InvalidData(
          "server: enrollment.token_file must differ from audit_log".into(),
        ));
      }
      if self.ledger_dir.as_deref() == Some(token_file) {
        return Err(IntraxError::InvalidData(
          "server: enrollment.token_file must differ from ledger_dir".into(),
        ));
      }
      if self.share.registry_file.as_str() == token_file {
        return Err(IntraxError::InvalidData(
          "server: enrollment.token_file must differ from share.registry_file".into(),
        ));
      }
    }
    if self.http3.enabled {
      let Some(https_port) = self.https_port else {
        return Err(IntraxError::InvalidData(
          "server: http3.enabled requires https_port".into(),
        ));
      };
      if self.http3.port != https_port {
        return Err(IntraxError::InvalidData(
          "server: http3.port must equal https_port when http3.enabled=true".into(),
        ));
      }
    }
    if !self.http2.enabled && self.access.tunnels.values().any(|r| r.upstream_http2) {
      return Err(IntraxError::InvalidData(
        "server: access.upstream_http2 requires http2.enabled=true".into(),
      ));
    }
    if !self.share.enabled && self.access.tunnels.values().any(|rule| rule.require_share) {
      return Err(IntraxError::InvalidData(
        "server: access.require_share requires share.enabled=true".into(),
      ));
    }
    if !self.oidc.enabled && self.access.tunnels.values().any(|rule| rule.require_oidc) {
      return Err(IntraxError::InvalidData(
        "server: access.require_oidc requires oidc.enabled=true".into(),
      ));
    }
    if self.acme.enabled {
      if self.acme.challenge == AcmeChallengeType::Http01 && self.http_port.is_none() {
        return Err(IntraxError::InvalidData(
          "server: acme.enabled requires http_port for HTTP-01 challenge".into(),
        ));
      }
      if self.https_port.is_none() {
        return Err(IntraxError::InvalidData(
          "server: acme.enabled requires https_port for HTTPS termination".into(),
        ));
      }
    }
    validate_data_mux(
      self.data_mux,
      self.data_mux_connections,
      self.data_mux_streams,
    )?;
    self
      .service_publication
      .validate()
      .map_err(IntraxError::InvalidData)?;
    let publication = &self.service_publication;
    let acme_records = publication
      .managed_records
      .iter()
      .filter(|r| r.certificate == crate::publication::CertificateMode::Acme && r.apply)
      .count();
    if publication.enabled
      && acme_records > 0
      && (!self.acme.enabled
        || self.acme.challenge != AcmeChallengeType::Dns01
        || self.acme.domains.len() + acme_records > 100)
    {
      return Err(IntraxError::InvalidData(
        "managed ACME requires DNS-01 and at most 100 base names plus grants".into(),
      ));
    }
    self
      .dashboard
      .validate()
      .map_err(IntraxError::InvalidData)?;
    validate_dashboard_tokens(&self.dashboard_tokens)?;
    if self.dashboard.oidc.enabled
      && !has_admin_token(self.dashboard_token.as_deref(), &self.dashboard_tokens)
    {
      return Err(IntraxError::InvalidData(
        "dashboard OIDC requires a recovery admin token".into(),
      ));
    }
    if self.audit_max_files == 0 || self.audit_max_files > 100 {
      return Err(IntraxError::InvalidData(
        "server: audit_max_files must be 1..=100".into(),
      ));
    }
    for (name, value) in [
      ("control_bind", self.control_bind.as_deref()),
      ("http_bind", self.http_bind.as_deref()),
      ("https_bind", self.https_bind.as_deref()),
      ("tunnel_bind", self.tunnel_bind.as_deref()),
    ] {
      if let Some(v) = value
        && v.trim().is_empty()
      {
        return Err(IntraxError::InvalidData(format!(
          "server: {name} must not be empty"
        )));
      }
    }
    if self.control_port == 0 {
      return Err(IntraxError::InvalidPort {
        port: self.control_port,
      });
    }
    if self.tls_cert_path.is_empty() {
      return Err(IntraxError::InvalidData(
        "server: tls_cert_path required".into(),
      ));
    }
    if self.tls_key_path.is_empty() {
      return Err(IntraxError::InvalidData(
        "server: tls_key_path required".into(),
      ));
    }
    if self.ca_cert_path.is_empty() {
      return Err(IntraxError::InvalidData(
        "server: ca_cert_path required".into(),
      ));
    }
    if self.token.is_empty() {
      return Err(IntraxError::InvalidData("server: token required".into()));
    }
    if self.dashboard_port == Some(0) {
      return Err(IntraxError::InvalidPort { port: 0 });
    }
    if self.http_port == Some(0) {
      return Err(IntraxError::InvalidPort { port: 0 });
    }
    if self.https_port == Some(0) {
      return Err(IntraxError::InvalidPort { port: 0 });
    }
    if let Some(bind) = &self.dashboard_bind {
      let is_loopback = bind == "127.0.0.1" || bind == "::1" || bind == "localhost";
      if !is_loopback && !has_admin_token(self.dashboard_token.as_deref(), &self.dashboard_tokens) {
        return Err(IntraxError::InvalidData(
          "server: dashboard admin token required when dashboard_bind is non-loopback".into(),
        ));
      }
    }
    Ok(())
  }
}

/// 服务端客户端认证模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMode {
  /// 兼容 v0.6：共享 token + 可选 identity 绑定。
  #[default]
  Legacy,
  /// 每客户端凭据注册表（clients.json）。
  Registry,
}

impl AuthMode {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "legacy" => Some(Self::Legacy),
      "registry" => Some(Self::Registry),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Legacy => "legacy",
      Self::Registry => "registry",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthConfig {
  pub mode: AuthMode,
  pub registry_file: Option<String>,
}

impl AuthConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if self.mode == AuthMode::Registry
      && self
        .registry_file
        .as_deref()
        .is_none_or(|p| p.trim().is_empty())
    {
      return Err(IntraxError::InvalidData(
        "server: auth.registry_file required when auth.mode=registry".into(),
      ));
    }
    Ok(())
  }
}

/// v0.12：上游协议（`[access.tunnels] upstream_scheme`，默认 http）。
///
/// `https` 时服务端在隧道 flow 上对本地服务做 TLS 握手（客户端仍只转发字节，协议不变）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamScheme {
  #[default]
  Http,
  Https,
}

impl UpstreamScheme {
  pub fn as_str(self) -> &'static str {
    match self {
      UpstreamScheme::Http => "http",
      UpstreamScheme::Https => "https",
    }
  }
}

/// v0.12：单隧道上游连接复用池开关（默认 off）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamPoolToggle {
  #[default]
  Off,
  On,
}

impl UpstreamPoolToggle {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "off" => Some(Self::Off),
      "on" => Some(Self::On),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Off => "off",
      Self::On => "on",
    }
  }
}

pub const DEFAULT_UPSTREAM_POOL_MAX_IDLE_PER_TUNNEL: usize = 8;
pub const DEFAULT_UPSTREAM_POOL_MAX_CONNS_PER_TUNNEL: usize = 64;
pub const DEFAULT_UPSTREAM_POOL_MAX_STREAMS_PER_CONN: usize = 100;
pub const DEFAULT_UPSTREAM_POOL_IDLE_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_UPSTREAM_POOL_MAX_LIFETIME_SECS: u64 = 600;
pub const DEFAULT_UPSTREAM_POOL_DRAIN_TIMEOUT_SECS: u64 = 5;

/// v0.19：公网出口容量参考（仅观测/展示，不参与限速）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapacityConfig {
  /// 公网出口上限（字节/秒）；0 表示不计算利用率。
  pub public_egress_bps: u64,
}

impl CapacityConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    // 仅作为参考展示，不在核心配置层限制上限。
    Ok(())
  }
}

/// v0.12：上游连接复用池全局配置（`[upstream_pool]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamPoolConfig {
  pub max_idle_per_tunnel: usize,
  pub max_conns_per_tunnel: usize,
  pub max_streams_per_conn: usize,
  pub idle_timeout_secs: u64,
  pub max_lifetime_secs: u64,
  pub drain_timeout_secs: u64,
}

impl Default for UpstreamPoolConfig {
  fn default() -> Self {
    Self {
      max_idle_per_tunnel: DEFAULT_UPSTREAM_POOL_MAX_IDLE_PER_TUNNEL,
      max_conns_per_tunnel: DEFAULT_UPSTREAM_POOL_MAX_CONNS_PER_TUNNEL,
      max_streams_per_conn: DEFAULT_UPSTREAM_POOL_MAX_STREAMS_PER_CONN,
      idle_timeout_secs: DEFAULT_UPSTREAM_POOL_IDLE_TIMEOUT_SECS,
      max_lifetime_secs: DEFAULT_UPSTREAM_POOL_MAX_LIFETIME_SECS,
      drain_timeout_secs: DEFAULT_UPSTREAM_POOL_DRAIN_TIMEOUT_SECS,
    }
  }
}

impl UpstreamPoolConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if !(1..=64).contains(&self.max_idle_per_tunnel) {
      return Err(IntraxError::InvalidData(
        "upstream_pool.max_idle_per_tunnel must be 1..=64".into(),
      ));
    }
    if !(1..=1024).contains(&self.max_conns_per_tunnel) {
      return Err(IntraxError::InvalidData(
        "upstream_pool.max_conns_per_tunnel must be 1..=1024".into(),
      ));
    }
    if !(1..=1000).contains(&self.max_streams_per_conn) {
      return Err(IntraxError::InvalidData(
        "upstream_pool.max_streams_per_conn must be 1..=1000".into(),
      ));
    }
    if !(1..=3600).contains(&self.idle_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "upstream_pool.idle_timeout_secs must be 1..=3600".into(),
      ));
    }
    if !(1..=86400).contains(&self.max_lifetime_secs) {
      return Err(IntraxError::InvalidData(
        "upstream_pool.max_lifetime_secs must be 1..=86400".into(),
      ));
    }
    if self.drain_timeout_secs > 60 {
      return Err(IntraxError::InvalidData(
        "upstream_pool.drain_timeout_secs must be 0..=60".into(),
      ));
    }
    Ok(())
  }
}

/// 客户端本地拨号超时默认值（秒）；v0.12 可经 `local_dial_timeout_secs` 配置。
pub const DEFAULT_LOCAL_DIAL_TIMEOUT_SECS: u64 = 10;

/// 访客访问策略（按隧道 metrics id，如 `tcp:2222` / `http:app.example.com`）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelAccessRule {
  pub allow_cidrs: Vec<String>,
  pub deny_cidrs: Vec<String>,
  pub basic_auth_user: Option<String>,
  pub basic_auth_password_hash: Option<String>,
  /// v0.9：HTTP method 白名单；空 = 不限。仅 HTTP/HTTPS 终结生效。
  pub allow_methods: Vec<String>,
  /// v0.9：每访客 IP 每隧道请求令牌速率（0 = 关闭）。
  pub rate_limit_rps: u32,
  /// v0.9：令牌桶突发；0 且 rps>0 时等于 rps。
  pub rate_limit_burst: u32,
  /// v0.9：是否要求有效分享链接访客会话（仅 HTTP/HTTPS 终结生效）。
  pub require_share: bool,
  /// v0.10：是否要求有效 OIDC 访客会话（仅 HTTP/HTTPS 终结生效；需 oidc.enabled=true）。
  pub require_oidc: bool,
  /// v0.10：发往上游前设置的请求头（大小写不敏感，禁止逐跳/转发敏感头）。
  pub set_request_headers: BTreeMap<String, String>,
  /// v0.10：发往上游前移除的请求头名称。
  pub remove_request_headers: Vec<String>,
  /// v0.10：写回访客前设置的响应头。
  pub set_response_headers: BTreeMap<String, String>,
  /// v0.10：写回访客前移除的响应头名称。
  pub remove_response_headers: Vec<String>,
  /// v0.11：HTTP/2 访客流以 h2c prior knowledge 转发到本地服务（gRPC 需要；默认 false）。
  pub upstream_http2: bool,
  /// v0.12：上游协议；`https` 时服务端在隧道 flow 上做 TLS 握手（默认 http）。
  pub upstream_scheme: UpstreamScheme,
  /// v0.12：上游 TLS SNI/校验证书名（默认取隧道 domain）。
  pub upstream_sni: Option<String>,
  /// v0.12：上游 TLS 的 CA 证书路径（PEM）；缺省使用内置根证书。
  pub upstream_ca_cert_path: Option<String>,
  /// v0.12：上游连接复用池（默认 off；仅 HTTP/HTTPS 上游）。
  pub upstream_pool: UpstreamPoolToggle,
  /// v0.12：允许 h2/h1 CONNECT 进入该 TCP 隧道的目标主机列表（精确或 `*.` 通配）。
  pub connect_hosts: Vec<String>,
  /// v0.16：覆盖全局 `[access] proxy_protocol`（仅 tcp 隧道规则允许；None 继承全局）。
  pub proxy_protocol: Option<bool>,
}

impl TunnelAccessRule {
  /// v0.16：解析该隧道最终是否要求 PROXY protocol（v1/v2，nginx 默认发送 v1）。
  pub fn proxy_protocol_enabled(&self, global: bool) -> bool {
    self.proxy_protocol.unwrap_or(global)
  }
}

fn valid_http_method(method: &str) -> bool {
  !method.is_empty()
    && method.len() <= 16
    && method
      .bytes()
      .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_upstream_sni(s: &str) -> bool {
  if s.parse::<std::net::IpAddr>().is_ok() {
    return true;
  }
  if s.is_empty() || s.len() > 253 {
    return false;
  }
  s.split('.').all(|label| {
    !label.is_empty()
      && label.len() <= 63
      && !label.starts_with('-')
      && !label.ends_with('-')
      && label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
  })
}

fn valid_connect_host(s: &str) -> bool {
  let s = s.trim();
  if s.is_empty() || s.len() > 253 || s != s.to_ascii_lowercase() {
    return false;
  }
  let host = s.strip_prefix("*.").unwrap_or(s);
  if host.is_empty() {
    return false;
  }
  host.split('.').all(|label| {
    !label.is_empty()
      && label.len() <= 63
      && !label.starts_with('-')
      && !label.ends_with('-')
      && label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
  })
}

fn valid_cidr(s: &str) -> bool {
  let Some((addr, prefix)) = s.split_once('/') else {
    return false;
  };
  let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
    return false;
  };
  let Ok(prefix) = prefix.parse::<u8>() else {
    return false;
  };
  match ip {
    std::net::IpAddr::V4(_) => prefix <= 32,
    std::net::IpAddr::V6(_) => prefix <= 128,
  }
}

fn valid_password_hash(hash: &str) -> bool {
  hash.starts_with("$argon2id$")
    || hash.starts_with("$2a$")
    || hash.starts_with("$2b$")
    || hash.starts_with("$2y$")
}

fn valid_header_name(name: &str) -> bool {
  !name.is_empty()
    && name.len() <= 128
    && name.bytes().all(|b| {
      b.is_ascii_alphanumeric()
        || matches!(
          b,
          b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
        )
    })
}

fn valid_header_value(value: &str) -> bool {
  value.len() <= 4096
    && value
      .bytes()
      .all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
}

fn header_forbidden_request(name_lower: &str) -> bool {
  name_lower.starts_with("x-intrax-oidc-")
    || matches!(
      name_lower,
      "host"
        | "content-length"
        | "transfer-encoding"
        | "connection"
        | "keep-alive"
        | "proxy-connection"
        | "upgrade"
        | "te"
        | "trailer"
        | "expect"
        | "x-forwarded-for"
        | "x-real-ip"
        | "x-forwarded-proto"
        | "x-request-id"
    )
}

fn header_forbidden_response(name_lower: &str) -> bool {
  matches!(
    name_lower,
    "content-length"
      | "transfer-encoding"
      | "connection"
      | "keep-alive"
      | "proxy-connection"
      | "upgrade"
      | "te"
      | "trailer"
      | "x-request-id"
  )
}

fn validate_header_policy(
  id: &str,
  field: &str,
  set: &BTreeMap<String, String>,
  remove: &[String],
  forbidden: fn(&str) -> bool,
) -> Result<(), IntraxError> {
  if set.len() > 64 || remove.len() > 64 {
    return Err(IntraxError::InvalidData(format!(
      "access.tunnels.{id}: {field} allows at most 64 entries"
    )));
  }
  let mut set_seen = BTreeMap::<String, ()>::new();
  for (name, value) in set {
    if !valid_header_name(name) {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} set contains invalid header name {name:?}"
      )));
    }
    let lower = name.to_ascii_lowercase();
    if forbidden(&lower) {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} must not set forbidden header {name}"
      )));
    }
    if set_seen.insert(lower, ()).is_some() {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} contains duplicate header name {name}"
      )));
    }
    if !valid_header_value(value) {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} value for {name} is invalid (max 4096 printable ASCII, no CR/LF)"
      )));
    }
  }
  let mut remove_seen = BTreeMap::<String, ()>::new();
  for name in remove {
    if !valid_header_name(name) {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} remove contains invalid header name {name:?}"
      )));
    }
    let lower = name.to_ascii_lowercase();
    if forbidden(&lower) {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} must not remove forbidden header {name}"
      )));
    }
    if remove_seen.insert(lower.clone(), ()).is_some() {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} contains duplicate remove header name {name}"
      )));
    }
    if set_seen.contains_key(&lower) {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: {field} header {name} cannot be both set and removed"
      )));
    }
  }
  Ok(())
}

impl TunnelAccessRule {
  pub fn validate(&self, id: &str) -> Result<(), IntraxError> {
    for cidr in &self.allow_cidrs {
      if !valid_cidr(cidr) {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: invalid allow_cidrs entry {cidr}"
        )));
      }
    }
    for cidr in &self.deny_cidrs {
      if !valid_cidr(cidr) {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: invalid deny_cidrs entry {cidr}"
        )));
      }
    }
    match (&self.basic_auth_user, &self.basic_auth_password_hash) {
      (None, None) => {}
      (Some(user), Some(hash)) => {
        if user.is_empty() {
          return Err(IntraxError::InvalidData(format!(
            "access.tunnels.{id}: basic_auth_user must not be empty"
          )));
        }
        if !valid_password_hash(hash) {
          return Err(IntraxError::InvalidData(format!(
            "access.tunnels.{id}: basic_auth_password_hash must be argon2id or bcrypt hash"
          )));
        }
      }
      _ => {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: basic_auth_user and basic_auth_password_hash must be set together"
        )));
      }
    }
    if self.has_http_policy() && !(id.starts_with("http:") || id.starts_with("https:")) {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: allow_methods/rate_limit_*/require_share/require_oidc/header policies/upstream_* are only valid for http/https tunnels"
      )));
    }
    if !id.starts_with("tcp:") && !self.connect_hosts.is_empty() {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: connect_hosts is only valid for tcp tunnels"
      )));
    }
    if self.proxy_protocol.is_some() && !id.starts_with("tcp:") {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: proxy_protocol is only valid for tcp tunnels"
      )));
    }
    for host in &self.connect_hosts {
      if !valid_connect_host(host) {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: invalid connect_hosts entry {host:?} (hostname or *.hostname)"
        )));
      }
    }
    if self.upstream_scheme != UpstreamScheme::Https
      && (self.upstream_sni.is_some() || self.upstream_ca_cert_path.is_some())
    {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: upstream_sni/upstream_ca_cert_path require upstream_scheme = \"https\""
      )));
    }
    if let Some(sni) = &self.upstream_sni
      && !valid_upstream_sni(sni)
    {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: invalid upstream_sni {sni:?} (hostname or IP literal, max 253 chars)"
      )));
    }
    if let Some(ca) = &self.upstream_ca_cert_path
      && (ca.is_empty() || ca.contains('\n') || ca.contains('\r') || ca.contains('\0'))
    {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: invalid upstream_ca_cert_path"
      )));
    }
    if self.require_share
      && let Some(rest) = id
        .strip_prefix("http:")
        .or_else(|| id.strip_prefix("https:"))
      && let Ok(route) = crate::tunnel::parse_domain_route(rest)
      && route.is_wildcard()
    {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: require_share is not supported on wildcard-domain tunnels (share links require a concrete host)"
      )));
    }
    validate_header_policy(
      id,
      "set_request_headers",
      &self.set_request_headers,
      &[],
      header_forbidden_request,
    )?;
    let empty = BTreeMap::new();
    validate_header_policy(
      id,
      "remove_request_headers",
      &empty,
      &self.remove_request_headers,
      header_forbidden_request,
    )?;
    validate_header_policy(
      id,
      "set_response_headers",
      &self.set_response_headers,
      &[],
      header_forbidden_response,
    )?;
    validate_header_policy(
      id,
      "remove_response_headers",
      &empty,
      &self.remove_response_headers,
      header_forbidden_response,
    )?;
    // 请求/响应策略各自检查 set 与 remove 同名冲突（分别调用时用空集合跳过）。
    for name in &self.remove_request_headers {
      if self
        .set_request_headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case(name))
      {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: set_request_headers/remove_request_headers conflict on {name}"
        )));
      }
    }
    for name in &self.remove_response_headers {
      if self
        .set_response_headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case(name))
      {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: set_response_headers/remove_response_headers conflict on {name}"
        )));
      }
    }
    let mut seen = BTreeMap::<&str, ()>::new();
    for method in &self.allow_methods {
      if !valid_http_method(method) {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: invalid allow_methods entry {method:?} (expected uppercase HTTP method token)"
        )));
      }
      if seen.insert(method.as_str(), ()).is_some() {
        return Err(IntraxError::InvalidData(format!(
          "access.tunnels.{id}: duplicate allow_methods entry {method}"
        )));
      }
    }
    if self.rate_limit_rps > 10_000 {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: rate_limit_rps must be 0..=10000"
      )));
    }
    if self.rate_limit_burst > 100_000 {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: rate_limit_burst must be 0..=100000"
      )));
    }
    if self.rate_limit_rps == 0 && self.rate_limit_burst != 0 {
      return Err(IntraxError::InvalidData(format!(
        "access.tunnels.{id}: rate_limit_burst requires rate_limit_rps > 0"
      )));
    }
    Ok(())
  }

  pub fn has_http_policy(&self) -> bool {
    !self.allow_methods.is_empty()
      || self.rate_limit_rps > 0
      || self.rate_limit_burst > 0
      || self.require_share
      || self.require_oidc
      || !self.set_request_headers.is_empty()
      || !self.remove_request_headers.is_empty()
      || !self.set_response_headers.is_empty()
      || !self.remove_response_headers.is_empty()
      || self.upstream_http2
      || self.upstream_scheme != UpstreamScheme::Http
      || self.upstream_sni.is_some()
      || self.upstream_ca_cert_path.is_some()
      || self.upstream_pool != UpstreamPoolToggle::Off
  }

  pub fn effective_rate_burst(&self) -> u32 {
    if self.rate_limit_rps == 0 {
      0
    } else if self.rate_limit_burst == 0 {
      self.rate_limit_rps
    } else {
      self.rate_limit_burst
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccessConfig {
  pub tunnels: BTreeMap<String, TunnelAccessRule>,
  /// v0.9：可信反向代理/CDN 的 CIDR 列表；仅来自这些地址的 HTTP(S) 请求信任 X-Forwarded-For，
  /// v0.16 起同时决定是否信任 X-Forwarded-Proto / X-Request-Id 与 PROXY protocol 来源。
  pub trusted_proxies: Vec<String>,
  /// v0.16：TCP 隧道要求来自可信代理的 PROXY protocol v1/v2 头；默认关闭。
  pub proxy_protocol: bool,
}

impl AccessConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    for cidr in &self.trusted_proxies {
      if !valid_cidr(cidr) {
        return Err(IntraxError::InvalidData(format!(
          "access.trusted_proxies contains invalid CIDR entry {cidr}"
        )));
      }
    }
    let any_tunnel_proxy = self
      .tunnels
      .values()
      .any(|rule| rule.proxy_protocol == Some(true));
    if (self.proxy_protocol || any_tunnel_proxy) && self.trusted_proxies.is_empty() {
      return Err(IntraxError::InvalidData(
        "access.proxy_protocol (global or per-tunnel) requires access.trusted_proxies".into(),
      ));
    }
    for (id, rule) in &self.tunnels {
      rule.validate(id)?;
    }
    Ok(())
  }
}

pub const DEFAULT_SHARE_REGISTRY_FILE: &str = "shares.json";
pub const DEFAULT_SHARE_MAX_TTL_SECS: u64 = 2_592_000;
pub const DEFAULT_SHARE_SESSION_TTL_SECS: u64 = 86_400;
pub const DEFAULT_SHARE_MAX_SESSIONS: usize = 10_000;

/// v0.9：访客会话 Cookie Secure 属性策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CookieSecureMode {
  #[default]
  Auto,
  Always,
  Never,
}

impl CookieSecureMode {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "auto" => Some(Self::Auto),
      "always" => Some(Self::Always),
      "never" => Some(Self::Never),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Always => "always",
      Self::Never => "never",
    }
  }
}

/// v0.9：临时分享链接与访客会话配置（仅 server；默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareConfig {
  pub enabled: bool,
  pub registry_file: String,
  pub max_ttl_secs: u64,
  pub session_ttl_secs: u64,
  pub max_sessions: usize,
  pub cookie_secure: CookieSecureMode,
  /// v0.10：分享链接中展示的公开 HTTP 端口（非 80；None 省略端口）。
  pub public_http_port: Option<u16>,
  /// v0.10：分享链接中展示的公开 HTTPS 端口（非 443；None 省略端口）。
  pub public_https_port: Option<u16>,
}

impl Default for ShareConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      registry_file: DEFAULT_SHARE_REGISTRY_FILE.to_string(),
      max_ttl_secs: DEFAULT_SHARE_MAX_TTL_SECS,
      session_ttl_secs: DEFAULT_SHARE_SESSION_TTL_SECS,
      max_sessions: DEFAULT_SHARE_MAX_SESSIONS,
      cookie_secure: CookieSecureMode::Auto,
      public_http_port: None,
      public_https_port: None,
    }
  }
}

impl ShareConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if self.registry_file.trim().is_empty() {
      return Err(IntraxError::InvalidData(
        "share.registry_file must not be empty".into(),
      ));
    }
    if self.max_ttl_secs == 0 || self.max_ttl_secs > 2_592_000 {
      return Err(IntraxError::InvalidData(
        "share.max_ttl_secs must be 1..=2592000".into(),
      ));
    }
    if !(60..=604_800).contains(&self.session_ttl_secs) {
      return Err(IntraxError::InvalidData(
        "share.session_ttl_secs must be 60..=604800".into(),
      ));
    }
    if !(100..=100_000).contains(&self.max_sessions) {
      return Err(IntraxError::InvalidData(
        "share.max_sessions must be 100..=100000".into(),
      ));
    }
    if self.public_http_port == Some(0) {
      return Err(IntraxError::InvalidPort { port: 0 });
    }
    if self.public_https_port == Some(0) {
      return Err(IntraxError::InvalidPort { port: 0 });
    }
    Ok(())
  }
}

pub const DEFAULT_INSPECTOR_MAX_EVENTS: usize = 500;

/// v0.9：HTTP 请求观测 Inspector 配置（仅 server；默认关闭）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectorConfig {
  pub enabled: bool,
  pub max_events: usize,
  pub capture_headers: bool,
  pub strip_query: bool,
}

impl Default for InspectorConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      max_events: DEFAULT_INSPECTOR_MAX_EVENTS,
      capture_headers: false,
      strip_query: true,
    }
  }
}

impl InspectorConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if !(10..=5000).contains(&self.max_events) {
      return Err(IntraxError::InvalidData(
        "inspector.max_events must be 10..=5000".into(),
      ));
    }
    Ok(())
  }
}

pub const DEFAULT_FAILOVER_AFTER_FAILURES: u32 = 3;
pub const DEFAULT_FAILOVER_BACKOFF_MAX_SECS: u64 = 30;

/// 回切策略：auto 稳定后后台探测更高优先级 server；manual 仅由用户/故障切换驱动。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailbackMode {
  #[default]
  Auto,
  Manual,
}

impl FailbackMode {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "auto" => Some(Self::Auto),
      "manual" => Some(Self::Manual),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Manual => "manual",
    }
  }
}

/// 客户端多服务端条目（`[[servers]]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoint {
  pub name: String,
  pub addr: String,
  pub port: u16,
  pub priority: u32,
  /// 覆盖顶层 transport；None 表示使用顶层配置。
  pub transport: Option<Transport>,
  /// 覆盖顶层 token；None 表示使用顶层 token / 凭据。
  pub token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
  /// 稳定客户端身份（可选）；未配置则服务端按 `session-N` 计量。
  pub client_id: Option<String>,
  /// 旧版单服务端地址；配置 `[[servers]]` 时为空（两者互斥）。
  pub server_addr: String,
  pub server_port: u16,
  /// 多服务端列表；为空时使用 legacy server_addr/server_port。
  pub servers: Vec<ServerEndpoint>,
  pub failover_after_failures: u32,
  pub failover_backoff_max_secs: u64,
  pub failback: FailbackMode,
  pub token: String,
  pub client_cert_path: String,
  pub client_key_path: String,
  pub ca_cert_path: String,
  pub transport: Transport,
  pub tunnels: Vec<TunnelSpec>,
  /// 本地面板端口；`None` 表示不启用面板。
  pub dashboard_port: Option<u16>,
  /// 面板绑定地址；缺省 `127.0.0.1`。
  pub dashboard_bind: Option<String>,
  /// 面板鉴权 Token（兼容字段，等价于 admin 身份）。
  pub dashboard_token: Option<String>,
  /// 面板多身份 token（viewer/admin）。
  pub dashboard_tokens: Vec<DashboardTokenConfig>,
  /// 主动告警配置（默认关闭）。
  pub alerts: AlertsConfig,
  /// TCP 数据面多路复用（默认 off）。
  pub data_mux: DataMuxMode,
  pub data_mux_connections: u32,
  pub data_mux_streams: u32,
  /// Linux 平台加速开关。
  pub linux: LinuxConfig,
  /// v0.8：可选 OpenTelemetry OTLP/HTTP JSON 导出（默认关闭）。
  pub telemetry: TelemetryConfig,
  /// v0.12：本地目标拨号超时（秒，默认 10，范围 1..=60）。
  pub local_dial_timeout_secs: u64,
  /// v0.15：客户端证书自动轮换配置（默认关闭）。
  pub rotation: RotationConfig,
}

impl Default for ClientConfig {
  fn default() -> Self {
    Self {
      client_id: None,
      server_addr: String::new(),
      server_port: 0,
      servers: Vec::new(),
      failover_after_failures: DEFAULT_FAILOVER_AFTER_FAILURES,
      failover_backoff_max_secs: DEFAULT_FAILOVER_BACKOFF_MAX_SECS,
      failback: FailbackMode::default(),
      token: String::new(),
      client_cert_path: String::new(),
      client_key_path: String::new(),
      ca_cert_path: String::new(),
      transport: Transport::Tcp,
      tunnels: Vec::new(),
      dashboard_port: None,
      dashboard_bind: None,
      dashboard_token: None,
      dashboard_tokens: Vec::new(),
      alerts: AlertsConfig::default(),
      data_mux: DataMuxMode::default(),
      data_mux_connections: DEFAULT_DATA_MUX_CONNECTIONS,
      data_mux_streams: DEFAULT_DATA_MUX_STREAMS,
      linux: LinuxConfig::default(),
      telemetry: TelemetryConfig::default(),
      local_dial_timeout_secs: DEFAULT_LOCAL_DIAL_TIMEOUT_SECS,
      rotation: RotationConfig::default(),
    }
  }
}

impl ClientConfig {
  /// 有效的服务端列表（按 priority 升序，同优先级保持配置顺序）；legacy 单服务端返回单项。
  pub fn effective_servers(&self) -> Vec<ServerEndpoint> {
    if !self.servers.is_empty() {
      let mut list = self.servers.clone();
      list.sort_by_key(|s| s.priority);
      list
    } else {
      vec![ServerEndpoint {
        name: "default".into(),
        addr: self.server_addr.clone(),
        port: self.server_port,
        priority: 1,
        transport: Some(self.transport),
        token: None,
      }]
    }
  }

  pub fn transport_for(&self, server: &ServerEndpoint) -> Transport {
    server.transport.unwrap_or(self.transport)
  }

  pub fn validate(&self) -> Result<(), IntraxError> {
    validate_dashboard_tokens(&self.dashboard_tokens)?;
    if self
      .dashboard_tokens
      .iter()
      .any(|t| t.role == DashboardRole::Operator || t.scope.is_some() || t.expires_at.is_some())
    {
      return Err(IntraxError::InvalidData(
        "service-scoped dashboard tokens are server-only".into(),
      ));
    }
    self.alerts.validate()?;
    self.telemetry.validate()?;
    validate_data_mux(
      self.data_mux,
      self.data_mux_connections,
      self.data_mux_streams,
    )?;
    if let Some(id) = &self.client_id {
      validate_client_id(id)?;
    }
    if !(1..=10).contains(&self.failover_after_failures) {
      return Err(IntraxError::InvalidData(
        "client: failover_after_failures must be 1..=10".into(),
      ));
    }
    if !(1..=60).contains(&self.local_dial_timeout_secs) {
      return Err(IntraxError::InvalidData(
        "client: local_dial_timeout_secs must be 1..=60".into(),
      ));
    }
    if !(1..=600).contains(&self.failover_backoff_max_secs) {
      return Err(IntraxError::InvalidData(
        "client: failover_backoff_max_secs must be 1..=600".into(),
      ));
    }
    if self.servers.is_empty() {
      if self.server_addr.is_empty() {
        return Err(IntraxError::InvalidData(
          "client: server_addr required".into(),
        ));
      }
      if self.server_port == 0 {
        return Err(IntraxError::InvalidPort {
          port: self.server_port,
        });
      }
      if self.token.is_empty() {
        return Err(IntraxError::InvalidData("client: token required".into()));
      }
    } else {
      if !self.server_addr.is_empty() || self.server_port != 0 {
        return Err(IntraxError::InvalidData(
          "client: [[servers]] cannot be combined with server_addr/server_port".into(),
        ));
      }
      let mut names = std::collections::BTreeSet::new();
      for s in &self.servers {
        if s.name.is_empty() || s.name.len() > 64 {
          return Err(IntraxError::InvalidData(
            "client: server name must be 1..=64 chars".into(),
          ));
        }
        if !names.insert(s.name.as_str()) {
          return Err(IntraxError::InvalidData(format!(
            "client: duplicate server name {}",
            s.name
          )));
        }
        if s.addr.is_empty() {
          return Err(IntraxError::InvalidData(
            "client: server addr required".into(),
          ));
        }
        if s.port == 0 {
          return Err(IntraxError::InvalidPort { port: s.port });
        }
        if s.priority == 0 {
          return Err(IntraxError::InvalidData(
            "client: server priority must be > 0".into(),
          ));
        }
      }
      if self.token.is_empty()
        && self
          .servers
          .iter()
          .any(|s| s.token.as_deref().is_none_or(str::is_empty))
      {
        return Err(IntraxError::InvalidData(
          "client: token required (set top-level token or per-server token)".into(),
        ));
      }
    }
    if self.client_cert_path.is_empty() {
      return Err(IntraxError::InvalidData(
        "client: client_cert_path required".into(),
      ));
    }
    if self.client_key_path.is_empty() {
      return Err(IntraxError::InvalidData(
        "client: client_key_path required".into(),
      ));
    }
    if self.ca_cert_path.is_empty() {
      return Err(IntraxError::InvalidData(
        "client: ca_cert_path required".into(),
      ));
    }
    self.rotation.validate()?;
    if self.rotation.enabled {
      if self.client_id.is_none() {
        return Err(IntraxError::InvalidData(
          "client: rotation.enabled requires client_id".into(),
        ));
      }
      if self.rotation.port.is_none() {
        return Err(IntraxError::InvalidData(
          "client: rotation.enabled requires rotation.port".into(),
        ));
      }
    }
    let mut domains: Vec<String> = Vec::new();
    for t in &self.tunnels {
      t.validate()?;
      if let Some(d) = &t.domain {
        let lower = crate::tunnel::normalize_route_domain(d)?;
        if domains.contains(&lower) {
          return Err(IntraxError::DomainConflict { domain: d.clone() });
        }
        domains.push(lower);
      }
    }
    if let Some(bind) = &self.dashboard_bind {
      let is_loopback = bind == "127.0.0.1" || bind == "::1" || bind == "localhost";
      if !is_loopback && !has_admin_token(self.dashboard_token.as_deref(), &self.dashboard_tokens) {
        return Err(IntraxError::InvalidData(
          "client: dashboard admin token required when dashboard_bind is non-loopback".into(),
        ));
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  /// 平台绝对路径的 dns_hook：Windows 的 `Path::is_absolute()` 不接受 Unix 路径。
  fn abs_dns_hook() -> String {
    if cfg!(windows) {
      r"C:\Program Files\intrax\hook.exe".to_string()
    } else {
      "/usr/local/bin/hook".to_string()
    }
  }

  use super::*;
  use crate::capability::TunnelType;

  fn server() -> ServerConfig {
    ServerConfig {
      tls_cert_path: "c.pem".into(),
      tls_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      token: "secret".into(),
      ..ServerConfig::default()
    }
  }

  fn tcp_spec() -> TunnelSpec {
    TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }
  }

  #[test]
  fn limits_reject_values_that_cannot_round_trip_through_toml() {
    let mut config = LimitsConfig::default();
    config.default.daily_egress_bytes = i64::MAX as u64;
    assert!(config.validate().is_ok());
    config.default.daily_egress_bytes += 1;
    assert!(config.validate().is_err());
    config.default = LimitSpec::default();
    for field in 0..3 {
      let mut limit = LimitSpec::default();
      match field {
        0 => limit.daily_egress_bytes = u64::MAX,
        1 => limit.egress_bps = u64::MAX,
        _ => limit.burst_bytes = u64::MAX,
      }
      config.tunnels.insert("tcp:2222".into(), limit);
      assert!(config.validate().is_err());
    }
  }

  #[test]
  fn server_valid_config_passes() {
    assert!(server().validate().is_ok());
  }

  #[test]
  fn server_bind_overrides_defaults_and_reject_empty() {
    let mut c = server();
    assert_eq!(c.effective_control_bind(), "0.0.0.0");
    assert_eq!(c.effective_http_bind(), "0.0.0.0");
    assert_eq!(c.effective_https_bind(), "0.0.0.0");
    assert_eq!(c.effective_tunnel_bind(), "0.0.0.0");

    c.bind = "127.0.0.1".into();
    assert_eq!(c.effective_control_bind(), "127.0.0.1");
    assert_eq!(c.effective_http_bind(), "127.0.0.1");
    assert_eq!(c.effective_https_bind(), "127.0.0.1");
    // tunnel_bind 缺省保持旧版本 0.0.0.0 语义。
    assert_eq!(c.effective_tunnel_bind(), "0.0.0.0");

    c.control_bind = Some("192.0.2.1".into());
    c.http_bind = Some("127.0.0.1".into());
    c.https_bind = Some("127.0.0.2".into());
    c.tunnel_bind = Some("127.0.0.3".into());
    assert!(c.validate().is_ok());
    assert_eq!(c.effective_control_bind(), "192.0.2.1");
    assert_eq!(c.effective_http_bind(), "127.0.0.1");
    assert_eq!(c.effective_https_bind(), "127.0.0.2");
    assert_eq!(c.effective_tunnel_bind(), "127.0.0.3");

    for field in 0..4 {
      let mut bad = c.clone();
      match field {
        0 => bad.control_bind = Some("  ".into()),
        1 => bad.http_bind = Some(String::new()),
        2 => bad.https_bind = Some("\t".into()),
        _ => bad.tunnel_bind = Some("".into()),
      }
      assert!(bad.validate().is_err(), "field {field}");
    }
  }

  #[test]
  fn access_proxy_protocol_requires_trusted_proxies() {
    let mut c = AccessConfig::default();
    assert!(!c.proxy_protocol);
    c.proxy_protocol = true;
    assert!(c.validate().is_err());
    c.trusted_proxies = vec!["127.0.0.1/32".into()];
    assert!(c.validate().is_ok());
    c.trusted_proxies = vec!["not-a-cidr".into()];
    assert!(c.validate().is_err());
  }

  #[test]
  fn access_tunnel_proxy_protocol_override_validation_and_resolution() {
    let mut c = AccessConfig::default();
    let rule = TunnelAccessRule {
      proxy_protocol: Some(true),
      ..Default::default()
    };
    c.tunnels.insert("tcp:2222".into(), rule.clone());
    assert!(
      c.validate().is_err(),
      "trusted_proxies required for tcp override"
    );
    c.trusted_proxies = vec!["127.0.0.1/32".into()];
    assert!(c.validate().is_ok());
    c.tunnels
      .insert("http:app.example.com".into(), rule.clone());
    assert!(c.validate().is_err(), "override only allowed for tcp rules");
    c.tunnels.remove("http:app.example.com");

    assert!(rule.proxy_protocol_enabled(false));
    assert!(rule.proxy_protocol_enabled(true));
    let off = TunnelAccessRule {
      proxy_protocol: Some(false),
      ..Default::default()
    };
    assert!(!off.proxy_protocol_enabled(true));
    let inherit = TunnelAccessRule::default();
    assert!(inherit.proxy_protocol_enabled(true));
    assert!(!inherit.proxy_protocol_enabled(false));
  }

  #[test]
  fn validate_client_id_rules() {
    for good in ["a", "office-nas_1.2", &"A".repeat(64)] {
      assert!(super::validate_client_id(good).is_ok(), "good={good:?}");
    }
    for bad in [
      "",
      "-leading",
      ".dot",
      "has space",
      "a/b",
      "中文",
      &"a".repeat(65),
    ] {
      assert!(super::validate_client_id(bad).is_err(), "bad={bad:?}");
    }
  }

  #[test]
  fn server_missing_cert_fails() {
    let c = ServerConfig::default();
    assert!(c.validate().is_err());
  }

  #[test]
  fn server_zero_http_port_fails() {
    let c = ServerConfig {
      http_port: Some(0),
      ..server()
    };
    assert!(c.validate().is_err());
  }

  #[test]
  fn client_valid_config_passes() {
    let c = ClientConfig {
      server_addr: "s.example.com".into(),
      server_port: 7000,
      token: "secret".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      tunnels: vec![tcp_spec()],
      ..Default::default()
    };
    assert!(c.validate().is_ok());
  }

  #[test]
  fn client_missing_server_addr_fails() {
    let c = ClientConfig {
      server_addr: String::new(),
      server_port: 7000,
      token: "secret".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      tunnels: vec![tcp_spec()],
      ..Default::default()
    };
    assert!(c.validate().is_err());
  }

  fn multi_client() -> ClientConfig {
    ClientConfig {
      token: "secret".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      servers: vec![
        ServerEndpoint {
          name: "backup".into(),
          addr: "b.example.com".into(),
          port: 7000,
          priority: 2,
          transport: None,
          token: None,
        },
        ServerEndpoint {
          name: "primary".into(),
          addr: "p.example.com".into(),
          port: 7001,
          priority: 1,
          transport: Some(Transport::Quic),
          token: Some("per-server".into()),
        },
      ],
      ..Default::default()
    }
  }

  #[test]
  fn multi_server_config_validates_and_sorts_by_priority() {
    let c = multi_client();
    assert!(c.validate().is_ok());
    let servers = c.effective_servers();
    assert_eq!(servers[0].name, "primary");
    assert_eq!(servers[1].name, "backup");
    assert_eq!(c.transport_for(&servers[0]), Transport::Quic);
    assert_eq!(c.transport_for(&servers[1]), Transport::Tcp);
  }

  #[test]
  fn multi_server_rejects_legacy_mix_duplicates_and_bad_policy() {
    let mut c = multi_client();
    c.server_addr = "legacy.example.com".into();
    assert!(c.validate().is_err());
    let mut c = multi_client();
    c.servers[1].name = "backup".into();
    assert!(c.validate().is_err());
    let mut c = multi_client();
    c.servers[0].priority = 0;
    assert!(c.validate().is_err());
    let mut c = multi_client();
    c.servers[0].port = 0;
    assert!(c.validate().is_err());
    let mut c = multi_client();
    c.failover_after_failures = 0;
    assert!(c.validate().is_err());
    let mut c = multi_client();
    c.failover_after_failures = 11;
    assert!(c.validate().is_err());
    let mut c = multi_client();
    c.failover_backoff_max_secs = 0;
    assert!(c.validate().is_err());
  }

  #[test]
  fn multi_server_requires_effective_token() {
    let mut c = multi_client();
    c.token.clear();
    // backup 没有 per-server token，应校验失败
    assert!(c.validate().is_err());
    c.servers[0].token = Some("backup-token".into());
    assert!(c.validate().is_ok());
  }

  #[test]
  fn client_duplicate_domain_fails() {
    let make = |domain: &str| TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port: None,
      domain: Some(domain.into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    let c = ClientConfig {
      server_addr: "s.example.com".into(),
      server_port: 7000,
      token: "secret".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      tunnels: vec![make("A.example.com"), make("a.example.com")],
      ..Default::default()
    };
    assert_eq!(
      c.validate(),
      Err(IntraxError::DomainConflict {
        domain: "a.example.com".into()
      })
    );
  }

  #[test]
  fn v011_defaults_and_feature_validation() {
    assert_eq!(TraceContextMode::default(), TraceContextMode::Off);
    assert_eq!(LbStrategy::default(), LbStrategy::RoundRobin);
    let http2 = Http2Config::default();
    assert!(http2.enabled);
    assert!(!http2.enable_h2c);
    assert_eq!(http2.max_concurrent_streams, 128);
    assert_eq!(http2.max_header_list_size, 32768);
    let lb = LbConfig::default();
    assert_eq!(lb.max_members, 16);
    assert_eq!(lb.failure_threshold, 3);
    assert_eq!(lb.health_interval_secs, 0);
    assert!(lb.tunnels.is_empty());
    let acme = AcmeConfig::default();
    assert_eq!(acme.challenge, AcmeChallengeType::Http01);
    assert!(acme.dns_hook.is_none());
    assert!(acme.validate().is_ok());

    let h = Http2Config {
      enabled: false,
      ..Default::default()
    };
    h.validate().unwrap();
    let bad = Http2Config {
      max_concurrent_streams: 0,
      ..Default::default()
    };
    assert!(bad.validate().is_err());
    let bad = Http2Config {
      max_header_list_size: 1024,
      ..Default::default()
    };
    assert!(bad.validate().is_err());
    let bad = Http2Config {
      upstream_handshake_timeout_secs: 31,
      ..Default::default()
    };
    assert!(bad.validate().is_err());

    let lb = LbConfig {
      max_members: 0,
      ..Default::default()
    };
    assert!(lb.validate().is_err());
    let lb = LbConfig {
      failure_threshold: 0,
      ..Default::default()
    };
    assert!(lb.validate().is_err());
    let lb = LbConfig {
      cooldown_secs: 0,
      ..Default::default()
    };
    assert!(lb.validate().is_err());
    let lb = LbConfig {
      health_interval_secs: 3601,
      ..Default::default()
    };
    assert!(lb.validate().is_err());
    let lb = LbConfig {
      health_timeout_secs: 31,
      ..Default::default()
    };
    assert!(lb.validate().is_err());
    let mut lb = LbConfig::default();
    lb.tunnels.insert(
      "udp:53".into(),
      LbTunnelHealthConfig {
        health_path: None,
        ..Default::default()
      },
    );
    assert!(lb.validate().is_err());
    let mut lb = LbConfig::default();
    lb.tunnels.insert(
      "http:app.example.com".into(),
      LbTunnelHealthConfig {
        health_path: Some("/healthz".into()),
        health_expected_status_min: 200,
        health_expected_status_max: 299,
        ..Default::default()
      },
    );
    assert!(lb.validate().is_ok());
    let mut lb = LbConfig::default();
    lb.tunnels.insert(
      "tcp:2222".into(),
      LbTunnelHealthConfig {
        health_path: Some("/healthz".into()),
        ..Default::default()
      },
    );
    assert!(lb.validate().is_err());
    let mut lb = LbConfig::default();
    lb.tunnels.insert(
      "http:app.example.com".into(),
      LbTunnelHealthConfig {
        health_path: Some("/h".into()),
        health_expected_status_min: 300,
        health_expected_status_max: 299,
        ..Default::default()
      },
    );
    assert!(lb.validate().is_err());

    let dns = AcmeConfig {
      enabled: true,
      domains: vec!["example.com".into(), "*.example.com".into()],
      challenge: AcmeChallengeType::Dns01,
      dns_hook: Some(abs_dns_hook()),
      dns_propagation_secs: 10,
      dns_hook_timeout_secs: 30,
      ..Default::default()
    };
    dns.validate().unwrap();
    let mut http_wild = AcmeConfig {
      enabled: true,
      domains: vec!["*.example.com".into()],
      ..Default::default()
    };
    assert!(http_wild.validate().is_err());
    http_wild.domains = vec!["example.com".into()];
    http_wild.validate().unwrap();
    let mut no_hook = dns.clone();
    no_hook.dns_hook = None;
    assert!(no_hook.validate().is_err());
    let mut rel_hook = dns.clone();
    rel_hook.dns_hook = Some("hook".into());
    assert!(rel_hook.validate().is_err());
    let mut http_hook = AcmeConfig {
      enabled: true,
      domains: vec!["example.com".into()],
      dns_hook: Some(abs_dns_hook()),
      ..Default::default()
    };
    assert!(http_hook.validate().is_err());
    http_hook.dns_hook = None;
    let mut bad_prop = dns.clone();
    bad_prop.dns_propagation_secs = 601;
    assert!(bad_prop.validate().is_err());
    let mut bad_timeout = dns.clone();
    bad_timeout.dns_hook_timeout_secs = 0;
    assert!(bad_timeout.validate().is_err());
    let mut bad_step = dns.clone();
    bad_step.domains = vec!["a.*.example.com".into()];
    assert!(bad_step.validate().is_err());
  }

  #[test]
  fn v012_upstream_tls_and_dial_timeout_validation() {
    // 默认保持旧行为：http 上游、无 SNI/CA 覆盖、不算 HTTP 策略
    let rule = TunnelAccessRule::default();
    assert_eq!(rule.upstream_scheme, UpstreamScheme::Http);
    assert!(rule.upstream_sni.is_none());
    assert!(rule.upstream_ca_cert_path.is_none());
    assert!(!rule.has_http_policy());
    assert!(rule.validate("http:a.example.com").is_ok());

    let https_rule = TunnelAccessRule {
      upstream_scheme: UpstreamScheme::Https,
      upstream_sni: Some("api.internal".into()),
      upstream_ca_cert_path: Some("/etc/intrax/upstream-ca.pem".into()),
      ..Default::default()
    };
    assert!(https_rule.validate("https:a.example.com").is_ok());
    assert!(https_rule.has_http_policy());
    // 仅 HTTP/HTTPS 隧道允许 upstream_* 字段
    assert!(https_rule.validate("tcp:443").is_err());
    // sni/ca 仅在 upstream_scheme = https 下有效
    let mut bad = https_rule.clone();
    bad.upstream_scheme = UpstreamScheme::Http;
    assert!(bad.validate("https:a.example.com").is_err());
    // 非法 SNI
    for sni in [
      "",
      "bad host",
      "*.example.com",
      "-x.example.com",
      "a_b.example.com",
    ] {
      let r = TunnelAccessRule {
        upstream_scheme: UpstreamScheme::Https,
        upstream_sni: Some(sni.into()),
        ..Default::default()
      };
      assert!(r.validate("https:a.example.com").is_err(), "sni={sni}");
    }
    // 合法 SNI：IP 字面量也可
    let ip_rule = TunnelAccessRule {
      upstream_scheme: UpstreamScheme::Https,
      upstream_sni: Some("127.0.0.1".into()),
      ..Default::default()
    };
    assert!(ip_rule.validate("https:a.example.com").is_ok());
    // 空 CA 路径非法
    let bad_ca = TunnelAccessRule {
      upstream_scheme: UpstreamScheme::Https,
      upstream_ca_cert_path: Some(String::new()),
      ..Default::default()
    };
    assert!(bad_ca.validate("https:a.example.com").is_err());

    // 客户端本地拨号超时：默认 10，范围 1..=60
    assert_eq!(DEFAULT_LOCAL_DIAL_TIMEOUT_SECS, 10);
    let cfg = ClientConfig::default();
    assert_eq!(cfg.local_dial_timeout_secs, 10);
    let mut c = ClientConfig {
      server_addr: "127.0.0.1".into(),
      server_port: 7000,
      token: "t".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      ..Default::default()
    };
    c.local_dial_timeout_secs = 0;
    assert!(c.validate().is_err());
    c.local_dial_timeout_secs = 61;
    assert!(c.validate().is_err());
    c.local_dial_timeout_secs = 1;
    assert!(c.validate().is_ok());
    c.local_dial_timeout_secs = 60;
    assert!(c.validate().is_ok());
  }

  #[test]
  fn v012_lb_probe_and_alert_config_validation() {
    let lb = LbConfig::default();
    assert_eq!(lb.health_success_threshold, 1);
    let alerts = AlertsConfig::default();
    assert!(alerts.lb_transitions);
    assert_eq!(alerts.lb_min_interval_secs, 60);
    assert!(alerts.validate().is_ok());
    let bad_alerts = AlertsConfig {
      lb_min_interval_secs: 0,
      ..Default::default()
    };
    assert!(bad_alerts.validate().is_err());
    let bad_alerts = AlertsConfig {
      lb_min_interval_secs: 3601,
      ..Default::default()
    };
    assert!(bad_alerts.validate().is_err());

    for bad in [0u32, 11] {
      let lb = LbConfig {
        health_success_threshold: bad,
        ..Default::default()
      };
      assert!(lb.validate().is_err());
    }

    let mut lb = LbConfig::default();
    lb.tunnels.insert(
      "https:grpc.example.com".into(),
      LbTunnelHealthConfig {
        health_path: Some("/healthz".into()),
        health_http_version: HealthHttpVersion::H2,
        health_scheme: HealthScheme::Https,
        health_host: Some("grpc.internal".into()),
        health_method: HealthMethod::Head,
        health_grpc_service: Some("svc".into()),
        ..Default::default()
      },
    );
    assert!(lb.validate().is_ok());

    // 非 HTTP 隧道不允许探测扩展
    let mut tcp = LbConfig::default();
    tcp.tunnels.insert(
      "tcp:2222".into(),
      LbTunnelHealthConfig {
        health_http_version: HealthHttpVersion::H2,
        ..Default::default()
      },
    );
    assert!(tcp.validate().is_err());
    let mut tcp = LbConfig::default();
    tcp.tunnels.insert(
      "tcp:2222".into(),
      LbTunnelHealthConfig {
        health_scheme: HealthScheme::Https,
        ..Default::default()
      },
    );
    assert!(tcp.validate().is_err());

    // 非法 health_host / 空 grpc 服务名 / grpc + http1
    let base = LbTunnelHealthConfig {
      health_path: Some("/healthz".into()),
      ..Default::default()
    };
    for (host, svc, ver) in [
      (Some("bad host".to_string()), None, HealthHttpVersion::Auto),
      (None, Some(String::new()), HealthHttpVersion::Auto),
      (None, Some("a b".to_string()), HealthHttpVersion::Auto),
      (None, Some("svc".to_string()), HealthHttpVersion::Http1),
    ] {
      let mut lb = LbConfig::default();
      lb.tunnels.insert(
        "http:app.example.com".into(),
        LbTunnelHealthConfig {
          health_host: host,
          health_grpc_service: svc,
          health_http_version: ver,
          ..base.clone()
        },
      );
      assert!(lb.validate().is_err());
    }
  }

  #[test]
  fn v013_http3_config_defaults_ranges_and_https_port_dependency() {
    let h3 = Http3Config::default();
    assert!(!h3.enabled);
    assert_eq!(h3.port, 443);
    assert_eq!(h3.max_concurrent_streams, 128);
    assert_eq!(h3.max_connections, 1024);
    assert_eq!(h3.idle_timeout_secs, 30);
    assert!(h3.advertise_alt_svc);
    assert!(h3.validate().is_ok());
    for bad in [
      Http3Config {
        port: 0,
        ..h3.clone()
      },
      Http3Config {
        max_concurrent_streams: 0,
        ..h3.clone()
      },
      Http3Config {
        max_concurrent_streams: 1025,
        ..h3.clone()
      },
      Http3Config {
        max_connections: 0,
        ..h3.clone()
      },
      Http3Config {
        idle_timeout_secs: 4,
        ..h3.clone()
      },
      Http3Config {
        idle_timeout_secs: 301,
        ..h3.clone()
      },
    ] {
      assert!(bad.validate().is_err(), "{bad:?}");
    }
    let mut cfg = server();
    cfg.http3 = Http3Config {
      enabled: true,
      ..h3.clone()
    };
    assert!(cfg.validate().is_err(), "enabled without https_port");
    cfg.https_port = Some(8443);
    assert!(cfg.validate().is_err(), "port mismatch");
    cfg.http3.port = 8443;
    assert!(cfg.validate().is_ok());
    cfg.http3.enabled = false;
    cfg.http3.port = 443;
    assert!(cfg.validate().is_ok());
  }

  #[test]
  fn v013_rfc2136_config_validation() {
    let base = || AcmeConfig {
      enabled: true,
      domains: vec!["example.com".into()],
      challenge: AcmeChallengeType::Dns01,
      dns_provider: DnsProviderKind::Rfc2136,
      dns_zone: Some("example.com".into()),
      rfc2136: Some(Rfc2136Config {
        server: "127.0.0.1:53".into(),
        tsig_key_name: "acme-key".into(),
        tsig_algorithm: Rfc2136TsigAlgorithm::HmacSha256,
        tsig_secret_env: "INTRAX_ACME_RFC2136_SECRET".into(),
        ttl: 60,
      }),
      ..Default::default()
    };
    assert!(base().validate().is_ok());
    let mut c = base();
    c.rfc2136 = None;
    assert!(c.validate().is_err());
    let mut c = base();
    c.dns_zone = None;
    assert!(c.validate().is_err());
    let mut c = base();
    c.rfc2136.as_mut().unwrap().server = "bad host".into();
    assert!(c.validate().is_err());
    let mut c = base();
    c.rfc2136.as_mut().unwrap().server = "[::1]:5353".into();
    assert!(c.validate().is_ok());
    let mut c = base();
    c.rfc2136.as_mut().unwrap().ttl = 0;
    assert!(c.validate().is_err());
    let mut c = base();
    c.rfc2136.as_mut().unwrap().tsig_secret_env = "BAD-NAME".into();
    assert!(c.validate().is_err());
    let mut c = base();
    c.dns_provider = DnsProviderKind::Cloudflare;
    assert!(c.validate().is_err(), "rfc2136 section with other provider");
    let mut c = ServerConfig { ..server() };
    c.alerts.webhook_secret_env = Some("BAD-NAME".into());
    assert!(c.validate().is_err());
    c.alerts.webhook_secret_env = Some("INTRAX_ALERT_WEBHOOK_SECRET".into());
    assert!(c.validate().is_ok());
  }

  #[test]
  fn v012_connect_protocol_and_connect_hosts_config_validation() {
    let h = Http2Config::default();
    assert!(!h.enable_connect_protocol);
    assert!(!h.enable_connect_tunnel);
    assert_eq!(h.websocket_idle_timeout_secs, 3600);
    assert!(h.validate().is_ok());
    for bad in [
      Http2Config {
        websocket_idle_timeout_secs: 9,
        ..h.clone()
      },
      Http2Config {
        websocket_idle_timeout_secs: 86_401,
        ..h.clone()
      },
      Http2Config {
        enabled: false,
        enable_connect_protocol: true,
        ..h.clone()
      },
      Http2Config {
        enabled: false,
        enable_connect_tunnel: true,
        ..h.clone()
      },
    ] {
      assert!(bad.validate().is_err(), "{bad:?}");
    }
    let tcp_rule = |hosts: Vec<&str>| TunnelAccessRule {
      connect_hosts: hosts.into_iter().map(str::to_string).collect(),
      ..Default::default()
    };
    assert!(
      tcp_rule(vec!["ssh.example.com", "*.svc.example.com"])
        .validate("tcp:2222")
        .is_ok()
    );
    assert!(
      tcp_rule(vec!["ssh.example.com"])
        .validate("http:a.example.com")
        .is_err()
    );
    assert!(tcp_rule(vec![]).validate("tcp:2222").is_ok());
    for bad in ["", "a b", "ssh.example.com:22", "*.", "Upper.example.com"] {
      assert!(
        tcp_rule(vec![bad]).validate("tcp:2222").is_err(),
        "host={bad:?}"
      );
    }
    // upstream_pool 仅 HTTP/HTTPS 隧道
    let pool_rule = TunnelAccessRule {
      upstream_pool: UpstreamPoolToggle::On,
      ..Default::default()
    };
    assert!(pool_rule.validate("http:a.example.com").is_ok());
    assert!(pool_rule.validate("tcp:2222").is_err());
  }

  #[test]
  fn v012_upstream_pool_config_validation() {
    let d = UpstreamPoolConfig::default();
    assert_eq!(d.max_idle_per_tunnel, 8);
    assert_eq!(d.max_conns_per_tunnel, 64);
    assert_eq!(d.max_streams_per_conn, 100);
    assert_eq!(d.idle_timeout_secs, 60);
    assert_eq!(d.max_lifetime_secs, 600);
    assert_eq!(d.drain_timeout_secs, 5);
    assert!(d.validate().is_ok());
    assert_eq!(UpstreamPoolToggle::default(), UpstreamPoolToggle::Off);
    assert_eq!(
      UpstreamPoolToggle::parse("on"),
      Some(UpstreamPoolToggle::On)
    );
    assert_eq!(
      UpstreamPoolToggle::parse("off"),
      Some(UpstreamPoolToggle::Off)
    );
    assert_eq!(UpstreamPoolToggle::parse("ON"), None);
    for (field, bad) in [
      (
        "max_idle_per_tunnel",
        UpstreamPoolConfig {
          max_idle_per_tunnel: 0,
          ..d.clone()
        },
      ),
      (
        "max_conns_per_tunnel",
        UpstreamPoolConfig {
          max_conns_per_tunnel: 0,
          ..d.clone()
        },
      ),
      (
        "max_streams_per_conn",
        UpstreamPoolConfig {
          max_streams_per_conn: 1001,
          ..d.clone()
        },
      ),
      (
        "idle_timeout_secs",
        UpstreamPoolConfig {
          idle_timeout_secs: 0,
          ..d.clone()
        },
      ),
      (
        "max_lifetime_secs",
        UpstreamPoolConfig {
          max_lifetime_secs: 0,
          ..d.clone()
        },
      ),
      (
        "drain_timeout_secs",
        UpstreamPoolConfig {
          drain_timeout_secs: 61,
          ..d.clone()
        },
      ),
    ] {
      assert!(bad.validate().is_err(), "{field} accepted {bad:?}");
    }
    assert!(
      UpstreamPoolConfig {
        drain_timeout_secs: 0,
        ..d
      }
      .validate()
      .is_ok()
    );
  }

  #[test]
  fn v012_acme_dns_provider_config_validation() {
    let d = AcmeConfig::default();
    assert_eq!(d.dns_provider, DnsProviderKind::Hook);
    assert_eq!(d.dns_timeout_secs, 30);
    assert!(d.dns_zone.is_none());

    let base = AcmeConfig {
      enabled: true,
      domains: vec!["example.com".into()],
      challenge: AcmeChallengeType::Dns01,
      ..Default::default()
    };
    // hook 需要 dns_hook
    assert!(base.validate().is_err());
    let mut hook_cfg = base.clone();
    hook_cfg.dns_hook = Some(abs_dns_hook());
    assert!(hook_cfg.validate().is_ok());

    // 内置 provider 忽略 dns_hook，不需要它
    let cf = AcmeConfig {
      dns_provider: DnsProviderKind::Cloudflare,
      dns_zone: Some("example.com".into()),
      ..base.clone()
    };
    assert!(cf.validate().is_ok());
    // 内置 provider 仅限 dns-01
    let bad_http = AcmeConfig {
      challenge: AcmeChallengeType::Http01,
      dns_provider: DnsProviderKind::Alidns,
      ..base.clone()
    };
    assert!(bad_http.validate().is_err());
    // zone 仅在 dns-01 + 内置 provider 下有效
    let bad_zone_hook = AcmeConfig {
      dns_zone: Some("example.com".into()),
      ..hook_cfg.clone()
    };
    assert!(bad_zone_hook.validate().is_err());
    let bad_zone = AcmeConfig {
      dns_provider: DnsProviderKind::Dnspod,
      dns_zone: Some("bad zone".into()),
      ..base.clone()
    };
    assert!(bad_zone.validate().is_err());
    // dns_timeout_secs 范围 1..=300
    for bad in [0u64, 301] {
      let c = AcmeConfig {
        dns_provider: DnsProviderKind::Cloudflare,
        dns_timeout_secs: bad,
        ..base.clone()
      };
      assert!(c.validate().is_err());
    }
  }

  #[test]
  fn v011_group_and_trace_config_rules() {
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      group: Some("pool-a".into()),
      extra: vec![],
    };
    assert!(spec.validate().is_ok());
    let mut bad = spec.clone();
    bad.group = Some("bad group".into());
    assert!(bad.validate().is_err());
    let mut udp = spec.clone();
    udp.tunnel_type = TunnelType::Udp;
    assert!(udp.validate().is_err());

    let mut cfg = server();
    cfg.access.tunnels.insert(
      "http:app.example.com".into(),
      TunnelAccessRule {
        upstream_http2: true,
        ..Default::default()
      },
    );
    cfg.validate().unwrap();
    cfg.http2.enabled = false;
    assert!(cfg.validate().is_err());

    let mut cfg = server();
    cfg.telemetry.trace_context = TraceContextMode::Propagate;
    cfg.validate().unwrap();
    cfg.telemetry.trace_context = TraceContextMode::Generate;
    cfg.validate().unwrap();
    assert_eq!(TraceContextMode::parse("off"), Some(TraceContextMode::Off));
    assert_eq!(TraceContextMode::parse("bogus"), None);

    let header_cfg = TunnelAccessRule {
      set_request_headers: [("X-Intrax-Oidc-Subject".to_string(), "x".to_string())]
        .into_iter()
        .collect(),
      ..Default::default()
    };
    cfg
      .access
      .tunnels
      .insert("http:a.example.com".into(), header_cfg);
    assert!(cfg.validate().is_err());
  }

  #[test]
  fn v015_enrollment_and_rotation_config_validation() {
    let e = EnrollmentConfig::default();
    assert!(!e.enabled);
    assert_eq!(e.cert_validity_days, 90);
    assert_eq!(e.token_default_ttl_secs, 1800);
    assert_eq!(e.max_tokens, 1000);
    assert_eq!(e.max_connections, 64);
    assert_eq!(e.handshake_timeout_secs, 10);
    assert!(e.validate().is_ok());
    for bad in [
      EnrollmentConfig {
        cert_validity_days: 0,
        ..e.clone()
      },
      EnrollmentConfig {
        cert_validity_days: 3651,
        ..e.clone()
      },
      EnrollmentConfig {
        token_default_ttl_secs: 59,
        ..e.clone()
      },
      EnrollmentConfig {
        token_default_ttl_secs: 604_801,
        ..e.clone()
      },
      EnrollmentConfig {
        max_tokens: 0,
        ..e.clone()
      },
      EnrollmentConfig {
        max_tokens: 10_001,
        ..e.clone()
      },
      EnrollmentConfig {
        max_connections: 0,
        ..e.clone()
      },
      EnrollmentConfig {
        max_connections: 513,
        ..e.clone()
      },
      EnrollmentConfig {
        handshake_timeout_secs: 0,
        ..e.clone()
      },
      EnrollmentConfig {
        handshake_timeout_secs: 61,
        ..e.clone()
      },
      EnrollmentConfig {
        port: Some(0),
        ..e.clone()
      },
      EnrollmentConfig {
        bind: Some(" ".into()),
        ..e.clone()
      },
    ] {
      assert!(bad.validate().is_err(), "{bad:?}");
    }

    let mut s = server();
    s.auth.mode = AuthMode::Registry;
    s.auth.registry_file = Some("clients.json".into());
    s.enrollment = EnrollmentConfig {
      enabled: true,
      port: Some(7000),
      token_file: Some("enrollment.json".into()),
      ca_key_path: Some("ca.key".into()),
      ..Default::default()
    };
    assert!(s.validate().is_err(), "control port conflict");
    s.enrollment.port = Some(7443);
    assert!(s.validate().is_ok());
    s.auth.mode = AuthMode::Legacy;
    assert!(s.validate().is_err(), "requires registry auth");
    s.auth.mode = AuthMode::Registry;
    s.enrollment.token_file = None;
    assert!(s.validate().is_err());
    s.enrollment.token_file = Some("clients.json".into());
    assert!(
      s.validate().is_err(),
      "token file must differ from registry"
    );
    s.enrollment.token_file = Some(s.ca_cert_path.clone());
    s.enrollment.ca_key_path = Some("ca.key".into());
    assert!(s.validate().is_err(), "token file must differ from CA cert");
    s.enrollment.token_file = Some("enrollment.json".into());
    assert!(s.validate().is_ok());
    s.enrollment.ca_key_path = Some("enrollment.json".into());
    assert!(s.validate().is_err(), "token file must differ from CA key");
    s.enrollment.ca_key_path = Some("ca.key".into());
    s.audit_log = Some("enrollment.json".into());
    assert!(
      s.validate().is_err(),
      "token file must differ from audit log"
    );
    s.audit_log = None;
    s.enrollment.enabled = false;
    s.enrollment.port = None;
    s.enrollment.token_file = None;
    s.enrollment.ca_key_path = None;
    s.auth = AuthConfig::default();
    assert!(s.validate().is_ok());

    let r = RotationConfig::default();
    assert!(!r.enabled);
    assert_eq!(r.renew_before_days, 14);
    assert_eq!(r.check_interval_secs, 3600);
    assert!(r.validate().is_ok());
    for bad in [
      RotationConfig {
        port: Some(0),
        ..r.clone()
      },
      RotationConfig {
        renew_before_days: 0,
        ..r.clone()
      },
      RotationConfig {
        renew_before_days: 3651,
        ..r.clone()
      },
      RotationConfig {
        check_interval_secs: 59,
        ..r.clone()
      },
      RotationConfig {
        check_interval_secs: 86_401,
        ..r.clone()
      },
      RotationConfig {
        server_name: Some("bad name".into()),
        ..r.clone()
      },
      RotationConfig {
        server_name: Some(String::new()),
        ..r.clone()
      },
    ] {
      assert!(bad.validate().is_err(), "{bad:?}");
    }
    let mut c = ClientConfig {
      client_id: None,
      server_addr: "127.0.0.1".into(),
      server_port: 7000,
      token: "secret".into(),
      client_cert_path: "client.crt".into(),
      client_key_path: "client.key".into(),
      ca_cert_path: "ca.crt".into(),
      ..Default::default()
    };
    c.rotation.enabled = true;
    c.rotation.port = Some(7443);
    assert!(c.validate().is_err(), "enabled requires client_id");
    c.client_id = Some("edge-a".into());
    assert!(c.validate().is_ok());
    c.rotation.port = None;
    assert!(c.validate().is_err(), "enabled requires rotation.port");
    c.rotation.enabled = false;
    assert!(c.validate().is_ok());
  }
}
