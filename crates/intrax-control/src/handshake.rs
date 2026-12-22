use intrax_core::capability::{
  Capabilities, EXT_DATA_MUX, EXT_FLOW_ROUTING, EXT_REMOTE_CONFIG, EXT_TUNNEL_GROUP, Transport,
  TunnelType, negotiate,
};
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
  caps.extensions.insert(EXT_DATA_MUX);
  caps.extensions.insert(EXT_TUNNEL_GROUP);
  caps.extensions.insert(EXT_REMOTE_CONFIG);
  caps.extensions.insert(EXT_FLOW_ROUTING);
  caps
}

pub fn client_capabilities() -> Capabilities {
  server_capabilities()
}

pub struct HandshakeResult {
  pub version: ProtocolVersion,
  pub capabilities: Capabilities,
}

/// 协商版本与能力交集（不校验共享 token；供 registry 每客户端凭据模式使用）。
pub fn negotiate_hello_no_token(hello: &Hello) -> Result<HandshakeResult, IntraxError> {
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
  use intrax_core::{FromTlvs, ToTlvs};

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
  fn legacy_v1_1_hello_negotiates_and_has_no_v12_metadata() {
    let h = hello_with("secret", ProtocolVersion { major: 1, minor: 1 });
    let tlvs = h.to_tlvs();
    assert!(!tlvs.iter().any(|t| matches!(t.tag, 5..=7)));
    let decoded = Hello::from_tlvs(&tlvs).unwrap();
    assert_eq!(decoded.version, ProtocolVersion { major: 1, minor: 1 });
    assert_eq!(decoded.client_version, None);
    assert_eq!(decoded.client_platform, None);
    assert_eq!(decoded.client_transport, None);
    let r = negotiate_hello("secret", &decoded).unwrap();
    assert_eq!(r.version, ProtocolVersion { major: 1, minor: 1 });
  }

  #[test]
  fn remote_config_extension_is_negotiated_only_when_peer_advertises_it() {
    let modern = hello_with("secret", ProtocolVersion::CURRENT);
    let negotiated = negotiate_hello("secret", &modern).unwrap();
    assert!(
      negotiated
        .capabilities
        .supports_extension(EXT_REMOTE_CONFIG)
    );

    let mut legacy = hello_with("secret", ProtocolVersion::CURRENT);
    legacy.capabilities.extensions.remove(&EXT_REMOTE_CONFIG);
    let negotiated = negotiate_hello("secret", &legacy).unwrap();
    assert!(
      !negotiated
        .capabilities
        .supports_extension(EXT_REMOTE_CONFIG)
    );
    assert!(negotiated.capabilities.supports_extension(EXT_DATA_MUX));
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
