use intrax_core::capability::{Capabilities, Transport, TunnelType, negotiate};
use intrax_core::msg::Hello;
use intrax_core::{IntraxError, ProtocolVersion, constant_time_eq};

pub fn server_capabilities() -> Capabilities {
  let mut caps = Capabilities::default();
  caps.transports.insert(Transport::Tcp);
  caps.transports.insert(Transport::Quic);
  for t in [
    TunnelType::Tcp,
    TunnelType::Udp,
    TunnelType::Http,
    TunnelType::Https,
  ] {
    caps.tunnel_types.insert(t);
  }
  caps
}

pub fn client_capabilities() -> Capabilities {
  server_capabilities()
}

pub struct HandshakeResult {
  pub version: ProtocolVersion,
  pub capabilities: Capabilities,
}

/// 校验 Token、协商版本与能力交集。
pub fn negotiate_hello(server_token: &str, hello: &Hello) -> Result<HandshakeResult, IntraxError> {
  if !constant_time_eq(hello.token.as_bytes(), server_token.as_bytes()) {
    return Err(IntraxError::AuthFailed);
  }
  let negotiation = negotiate(
    ProtocolVersion::CURRENT,
    hello.version,
    &server_capabilities(),
    &hello.capabilities,
  )?;
  Ok(HandshakeResult {
    version: negotiation.version,
    capabilities: negotiation.capabilities,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn hello_with(token: &str, version: ProtocolVersion) -> Hello {
    Hello {
      version,
      token: token.into(),
      capabilities: client_capabilities(),
      client_id: None,
      client_version: None,
      client_platform: None,
      client_transport: None,
    }
  }

  #[test]
  fn valid_token_and_version_ok() {
    let h = hello_with("secret", ProtocolVersion { major: 1, minor: 0 });
    let r = negotiate_hello("secret", &h).unwrap();
    assert_eq!(r.version, ProtocolVersion { major: 1, minor: 0 });
    assert!(r.capabilities.supports_transport(Transport::Tcp));
    assert!(r.capabilities.supports_tunnel(TunnelType::Tcp));
  }

  #[test]
  fn wrong_token_is_auth_failed() {
    let h = hello_with("bad", ProtocolVersion::CURRENT);
    assert!(matches!(
      negotiate_hello("secret", &h),
      Err(IntraxError::AuthFailed)
    ));
  }

  #[test]
  fn major_mismatch_is_version_error() {
    let h = hello_with("secret", ProtocolVersion { major: 2, minor: 0 });
    assert!(matches!(
      negotiate_hello("secret", &h),
      Err(IntraxError::VersionMismatch { .. })
    ));
  }
}
