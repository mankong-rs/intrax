use std::fmt;

/// HelloResponse 错误码（稳定，对客户端可见）。
pub const ERR_INVALID_CLIENT_ID: u16 = 8;
pub const ERR_CLIENT_TAKEOVER_TIMEOUT: u16 = 9;
pub const ERR_AUTH_RATE_LIMITED: u16 = 10;
pub const ERR_IDENTITY_MISMATCH: u16 = 11;
pub const ERR_CLIENT_UNKNOWN: u16 = 12;
pub const ERR_CLIENT_REVOKED: u16 = 13;
pub const ERR_TUNNEL_ACL: u16 = 14;
/// v0.11：隧道分组冲突/能力不支持/成员已满（协议 v1.4）。
pub const ERR_TUNNEL_GROUP: u16 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntraxError {
  AuthFailed,
  VersionMismatch { server_version: u8 },
  UnsupportedFramingVersion { version: u8 },
  UnsupportedMessage { mtype: u16 },
  UnsupportedField { tag: u16 },
  TunnelNotFound,
  PortConflict { port: u16 },
  DomainConflict { domain: String },
  StreamClosed { stream_id: u32 },
  MissingDomain,
  InvalidPort { port: u16 },
  TunnelGroup(String),
  InvalidData(String),
  Truncated,
}

impl IntraxError {
  pub fn code(&self) -> u16 {
    match self {
      IntraxError::AuthFailed => 1,
      IntraxError::VersionMismatch { .. } => 2,
      IntraxError::TunnelNotFound => 3,
      IntraxError::PortConflict { .. } => 4,
      IntraxError::DomainConflict { .. } => 5,
      IntraxError::UnsupportedMessage { .. } => 6,
      IntraxError::UnsupportedField { .. } => 7,
      IntraxError::TunnelGroup(_) => ERR_TUNNEL_GROUP,
      _ => 100,
    }
  }
}

impl fmt::Display for IntraxError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let s = match self {
      IntraxError::AuthFailed => "authentication failed".to_string(),
      IntraxError::VersionMismatch { server_version } => {
        format!("version mismatch, server={server_version}")
      }
      IntraxError::UnsupportedFramingVersion { version } => {
        format!("unsupported framing version {version}")
      }
      IntraxError::UnsupportedMessage { mtype } => format!("unsupported message type {mtype:#06x}"),
      IntraxError::UnsupportedField { tag } => format!("unsupported critical field tag {tag}"),
      IntraxError::TunnelNotFound => "tunnel not found".to_string(),
      IntraxError::PortConflict { port } => format!("port {port} already in use"),
      IntraxError::DomainConflict { domain } => format!("domain {domain} already registered"),
      IntraxError::StreamClosed { stream_id } => format!("stream {stream_id} closed"),
      IntraxError::MissingDomain => "http/https tunnel requires a domain".to_string(),
      IntraxError::InvalidPort { port } => format!("invalid port {port}"),
      IntraxError::TunnelGroup(msg) => msg.clone(),
      IntraxError::InvalidData(msg) => format!("invalid data: {msg}"),
      IntraxError::Truncated => "truncated input".to_string(),
    };
    write!(f, "{s}")
  }
}

impl std::error::Error for IntraxError {}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn error_codes_are_stable() {
    assert_eq!(IntraxError::AuthFailed.code(), 1);
    assert_eq!(IntraxError::TunnelNotFound.code(), 3);
    assert_eq!(IntraxError::UnsupportedField { tag: 1 }.code(), 7);
    assert_eq!(IntraxError::Truncated.code(), 100);
  }

  #[test]
  fn display_is_nonempty_and_impls_error() {
    let e = IntraxError::PortConflict { port: 8080 };
    assert!(!e.to_string().is_empty());
    let _: &dyn std::error::Error = &e;
  }
}
