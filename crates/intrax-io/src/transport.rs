use std::net::SocketAddr;

use async_trait::async_trait;
use intrax_core::{Message, TunnelKey, TunnelType};

use crate::error::IoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportName {
  Tcp,
  Quic,
}

/// 长期控制通道：双向消息流。客户端侧可打开数据流。
#[async_trait]
pub trait ControlChannel: Send {
  async fn send(&mut self, msg: &Message) -> Result<(), IoError>;
  async fn recv(&mut self) -> Result<Message, IoError>;
  async fn open_data(
    &mut self,
    stream_id: u32,
    key: &TunnelKey,
    tunnel_type: TunnelType,
  ) -> Result<Box<dyn DataStream>, IoError>;
  async fn close(&mut self) -> Result<(), IoError>;

  /// 服务端接受的连接对端地址（用于握手失败限速等）；客户端侧/测试通道可返回 None。
  fn peer_addr(&self) -> Option<SocketAddr> {
    None
  }

  /// 对端客户端叶子证书 SHA-256 指纹（mTLS 服务端；测试/客户端侧可为 None）。
  fn peer_cert_fingerprint(&self) -> Option<String> {
    None
  }
}

/// 数据流读半部分。
#[async_trait]
pub trait DataRead: Send {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError>;
}

/// 数据流写半部分。
#[async_trait]
pub trait DataWrite: Send {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError>;
  async fn shutdown(&mut self) -> Result<(), IoError>;
}

/// 数据流：双向字节流，对应一条外部连接。可拆分为独立的读/写半部分以便并发转发。
#[async_trait]
pub trait DataStream: Send {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError>;
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError>;
  async fn shutdown(&mut self) -> Result<(), IoError>;
  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>);

  /// Linux kTLS 数据流能力借用；非 kTLS/QUIC 返回 None。
  #[cfg(target_os = "linux")]
  fn ktls_stream(&mut self) -> Option<&mut crate::linux::stream::KtlsTcpStream> {
    None
  }
}

/// 客户端入口：建立控制连接。
#[async_trait]
pub trait Dialer: Send + Sync {
  async fn connect_control(&self) -> Result<Box<dyn ControlChannel>, IoError>;
}

/// 服务端入口：接受控制连接。
#[async_trait]
pub trait ControlAcceptor: Send {
  async fn accept_control(&mut self) -> Result<Box<dyn ControlChannel>, IoError>;
}

/// 服务端入口：接受数据流。
#[async_trait]
pub trait DataAcceptor: Send {
  async fn accept_data(&mut self) -> Result<(u32, TunnelKey, Box<dyn DataStream>), IoError>;
}
