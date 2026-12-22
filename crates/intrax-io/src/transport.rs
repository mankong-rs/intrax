use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use intrax_core::config::ServerEndpoint;
use intrax_core::{FlowTransportHint, Message, TunnelKey, TunnelType};

use crate::error::IoError;
use crate::mux::MuxServerHandshake;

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

  /// 控制握手成功后启用数据面多路复用（仅支持 mux 的 TCP 通道实现）。
  async fn enable_data_mux(
    &mut self,
    _session_id: u64,
    _token: [u8; 16],
    _connections: u32,
    _max_streams: u32,
  ) -> Result<(), IoError> {
    Ok(())
  }

  /// 并发打开数据流的句柄（v0.12）；None 表示该通道只能经 `open_data(&mut self)` 串行打开。
  ///
  /// `open_data` 借用整个控制通道：会话循环逐个 `await` 它时，每条新 flow 都要排在前一条的
  /// TLS 握手之后，建流速率被串行化。支持并发打开的通道返回可克隆的句柄，由独立任务并发调用。
  fn data_opener(&self) -> Option<Arc<dyn DataOpener>> {
    None
  }

  /// 多路复用客户端运行态快照（测试/面板用）。
  fn mux_snapshot(&self) -> Option<MuxClientSnapshot> {
    None
  }
}

/// 数据流打开句柄：与控制通道的收发循环解耦，可从多个任务并发调用。
#[async_trait]
pub trait DataOpener: Send + Sync {
  async fn open(
    &self,
    stream_id: u32,
    key: &TunnelKey,
    tunnel_type: TunnelType,
    transport_hint: Option<FlowTransportHint>,
  ) -> Result<Box<dyn DataStream>, IoError>;
}

/// 客户端 mux 池统计快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MuxClientSnapshot {
  pub enabled: bool,
  pub connections: usize,
  pub streams_opened: u64,
  pub fallback_total: u64,
  pub open_timeouts_total: u64,
  pub queued_frames: u64,
  pub queued_bytes: u64,
  pub control_frames_total: u64,
  pub flow_control_stalls_total: u64,
  pub ping_timeouts_total: u64,
  pub connections_evicted_total: u64,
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

  /// 多服务端：连接指定 server 条目；默认回退单服务端 connect_control（兼容现有实现/测试）。
  async fn connect_server(
    &self,
    server: &ServerEndpoint,
  ) -> Result<Box<dyn ControlChannel>, IoError> {
    let _ = server;
    self.connect_control().await
  }
}

/// 服务端入口：接受控制连接。
#[async_trait]
pub trait ControlAcceptor: Send {
  async fn accept_control(&mut self) -> Result<Box<dyn ControlChannel>, IoError>;
}

/// 服务端数据面收到的连接：传统逐流 DataOpen，或已读出 Bind 首帧的 mux 连接握手。
pub enum DataIncoming {
  Stream {
    stream_id: u32,
    tunnel_key: TunnelKey,
    stream: Box<dyn DataStream>,
  },
  Mux(MuxServerHandshake),
}

/// 服务端入口：接受数据流（及可选 mux 数据连接）。
#[async_trait]
pub trait DataAcceptor: Send {
  async fn accept_data(&mut self) -> Result<(u32, TunnelKey, Box<dyn DataStream>), IoError>;

  /// 统一接入原语：支持 mux 的 acceptor 覆盖此方法；默认退化为逐流 DataOpen。
  async fn accept_incoming(&mut self) -> Result<DataIncoming, IoError> {
    let (stream_id, tunnel_key, stream) = self.accept_data().await?;
    Ok(DataIncoming::Stream {
      stream_id,
      tunnel_key,
      stream,
    })
  }
}
