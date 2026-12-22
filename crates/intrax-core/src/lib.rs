//! intrax-core：intrax 协议层（帧 / TLV / 消息 / 协商 / 配置），零 I/O 依赖。

pub mod build_info;
pub mod capability;
pub mod codec;
pub mod config;
pub mod error;
pub mod frame;
pub mod governance;
pub mod msg;
pub mod mux;
pub mod publication;
pub mod routing;
pub mod tags;
pub mod tlv;
pub mod tunnel;
pub mod version;
pub mod wire;

pub use build_info::{BuildInfo, build_info};
pub use capability::{Capabilities, Negotiation, Transport, TunnelType};
pub use codec::{Codec, FrameEnvelope, StreamDecoder};
pub use config::{ClientConfig, ServerConfig, validate_client_id};
pub use error::{
  ERR_AUTH_RATE_LIMITED, ERR_CLIENT_REVOKED, ERR_CLIENT_TAKEOVER_TIMEOUT, ERR_CLIENT_UNKNOWN,
  ERR_IDENTITY_MISMATCH, ERR_INVALID_CLIENT_ID, ERR_TUNNEL_ACL, ERR_TUNNEL_GROUP, IntraxError,
};
pub use frame::FrameHeader;
pub use msg::{FromTlvs, Message, ToTlvs};
pub use mux::{MuxBind, MuxBindAck, MuxFrame, MuxFrameType, MuxStreamDecoder};
pub use routing::{DataTransport, FlowRoutingPolicy, FlowTransportHint, TrafficClass};
pub use tlv::Tlv;
pub use tunnel::{TunnelKey, TunnelSelector, TunnelSpec};
pub use version::ProtocolVersion;

/// 常量时间字节比较（避免 token 计时侧信道）。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut diff = 0u8;
  for (x, y) in a.iter().zip(b.iter()) {
    diff |= x ^ y;
  }
  diff == 0
}

#[cfg(test)]
mod ct_tests {
  use super::*;

  #[test]
  fn constant_time_eq_basic() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
    assert!(!constant_time_eq(b"", b"x"));
  }
}
