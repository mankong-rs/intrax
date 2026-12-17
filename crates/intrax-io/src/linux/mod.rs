//! Linux 平台专用加速模块（kTLS / splice）。
//!
//! M0 阶段先提供可独立验证的 kTLS 密钥移交与握手驱动；生产接入在后续里程碑完成。

pub mod handshake;
pub mod ktls;
pub mod probe;
pub mod record;
pub mod splice_relay;
pub mod split;
pub mod stream;
pub mod userspace;
