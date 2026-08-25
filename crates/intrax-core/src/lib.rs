//! intrax-core：intrax 协议层（帧 / TLV / 消息 / 协商 / 配置），零 I/O 依赖。

pub mod capability;
pub mod codec;
pub mod config;
pub mod error;
pub mod frame;
pub mod msg;
pub mod tags;
pub mod tlv;
pub mod tunnel;
pub mod version;
pub mod wire;

pub use capability::{Capabilities, Negotiation, Transport, TunnelType};
pub use codec::{Codec, FrameEnvelope, StreamDecoder};
pub use config::{ClientConfig, ServerConfig};
pub use error::IntraxError;
pub use frame::FrameHeader;
pub use msg::{FromTlvs, Message, ToTlvs};
pub use tlv::Tlv;
pub use tunnel::{TunnelKey, TunnelSelector, TunnelSpec};
pub use version::ProtocolVersion;
