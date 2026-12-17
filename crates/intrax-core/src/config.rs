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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DashboardRole {
  #[default]
  Viewer,
  Admin,
}

impl DashboardRole {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "viewer" => Some(Self::Viewer),
      "admin" => Some(Self::Admin),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Viewer => "viewer",
      Self::Admin => "admin",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardTokenConfig {
  pub name: String,
  pub role: DashboardRole,
  pub token: String,
}

fn validate_dashboard_tokens(tokens: &[DashboardTokenConfig]) -> Result<(), IntraxError> {
  let mut names = std::collections::BTreeSet::new();
  let mut values = std::collections::BTreeSet::new();
  for t in tokens {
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
    || tokens.iter().any(|t| t.role == DashboardRole::Admin)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
  pub bind: String,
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
  /// 审计日志路径（可选；缺省关闭审计）。
  pub audit_log: Option<String>,
  /// 审计日志轮转阈值（字节；0=不轮转）。
  pub audit_max_bytes: u64,
  /// 审计日志保留文件总数（含当前文件；1..=100）。
  pub audit_max_files: u32,
  /// Linux 平台加速开关。
  pub linux: LinuxConfig,
}

impl Default for ServerConfig {
  fn default() -> Self {
    Self {
      bind: "0.0.0.0".into(),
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
      audit_log: None,
      audit_max_bytes: DEFAULT_AUDIT_MAX_BYTES,
      audit_max_files: DEFAULT_AUDIT_MAX_FILES,
      linux: LinuxConfig::default(),
    }
  }
}

impl ServerConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    self.limits.validate()?;
    self.identity.validate()?;
    validate_dashboard_tokens(&self.dashboard_tokens)?;
    if self.audit_max_files == 0 || self.audit_max_files > 100 {
      return Err(IntraxError::InvalidData(
        "server: audit_max_files must be 1..=100".into(),
      ));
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
  /// 稳定客户端身份（可选）；未配置则服务端按 `session-N` 计量。
  pub client_id: Option<String>,
  pub server_addr: String,
  pub server_port: u16,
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
  /// Linux 平台加速开关。
  pub linux: LinuxConfig,
}

impl Default for ClientConfig {
  fn default() -> Self {
    Self {
      client_id: None,
      server_addr: String::new(),
      server_port: 0,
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
      linux: LinuxConfig::default(),
    }
  }
}

impl ClientConfig {
  pub fn validate(&self) -> Result<(), IntraxError> {
    validate_dashboard_tokens(&self.dashboard_tokens)?;
    if let Some(id) = &self.client_id {
      validate_client_id(id)?;
    }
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
    let mut domains: Vec<String> = Vec::new();
    for t in &self.tunnels {
      t.validate()?;
      if let Some(d) = &t.domain {
        let lower = d.to_ascii_lowercase();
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

  #[test]
  fn client_duplicate_domain_fails() {
    let make = |domain: &str| TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port: None,
      domain: Some(domain.into()),
      tls_terminate: false,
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
}
