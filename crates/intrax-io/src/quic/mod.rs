use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use intrax_core::msg::DataOpen;
use intrax_core::{Codec, Message, StreamDecoder, TunnelKey, TunnelType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::error::IoError;
use crate::framed::{FramedReader, FramedWriter, PrefixReader};
use crate::transport::{
  ControlAcceptor, ControlChannel, DataAcceptor, DataOpener, DataRead, DataStream, DataWrite,
  Dialer,
};

pub struct QuicDataStream {
  read: PrefixReader<quinn::RecvStream>,
  send: quinn::SendStream,
}

struct QuicRead {
  r: PrefixReader<quinn::RecvStream>,
}

#[async_trait]
impl DataRead for QuicRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    Ok(self.r.read(buf).await?)
  }
}

struct QuicWrite {
  w: quinn::SendStream,
}

#[async_trait]
impl DataWrite for QuicWrite {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self
      .w
      .write_all(buf)
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    self
      .w
      .flush()
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self
      .w
      .finish()
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    Ok(())
  }
}

#[async_trait]
impl DataStream for QuicDataStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    Ok(self.read.read(buf).await?)
  }

  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self
      .send
      .write_all(buf)
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    self
      .send
      .flush()
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self
      .send
      .finish()
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    Ok(())
  }

  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    (
      Box::new(QuicRead { r: self.read }),
      Box::new(QuicWrite { w: self.send }),
    )
  }
}

impl QuicDataStream {
  /// 服务端：从刚接受的流上读取首帧 DataOpen，返回字段、over-read余量，以及原始流（供按需选择承载方式）。
  async fn read_open(
    mut recv: quinn::RecvStream,
  ) -> Result<(DataOpen, Vec<u8>, quinn::RecvStream), IoError> {
    let mut dec = StreamDecoder::new();
    let mut buf = [0u8; 4096];
    let open = loop {
      if let Some(env) = dec.try_next()? {
        let msg = Message::from_envelope(env)?;
        match msg {
          Message::DataOpen(o) => break o,
          other => {
            return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
              format!("expected DataOpen, got mtype {}", other.mtype()),
            )));
          }
        }
      }
      let n = match recv.read(&mut buf).await {
        Ok(Some(n)) => n,
        Ok(None) => return Err(IoError::Closed),
        Err(e) => return Err(IoError::Quic(format!("{e:?}"))),
      };
      dec.push(&buf[..n]);
    };
    let leftover = dec.drain_buffered();
    Ok((open, leftover, recv))
  }
}

/// UDP 隧道承载：QUIC 原生 datagram。读端从连接读取 datagram，写端以 datagram 发送。
/// 每个 UDP 数据报对应一个 QUIC datagram（保留数据报边界，契合 UDP 语义）。
pub struct QuicDatagramDataStream {
  conn: quinn::Connection,
  buf: Vec<u8>,
  pos: usize,
}

impl QuicDatagramDataStream {
  pub fn new(conn: quinn::Connection) -> Self {
    Self {
      conn,
      buf: Vec::new(),
      pos: 0,
    }
  }
}

#[async_trait]
impl DataStream for QuicDatagramDataStream {
  async fn read(&mut self, out: &mut [u8]) -> Result<usize, IoError> {
    if self.pos >= self.buf.len() {
      let dgram = self
        .conn
        .read_datagram()
        .await
        .map_err(|e| IoError::Quic(format!("{e:?}")))?;
      self.buf = dgram.to_vec();
      self.pos = 0;
    }
    let n = std::cmp::min(out.len(), self.buf.len() - self.pos);
    out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
    self.pos += n;
    Ok(n)
  }

  async fn write(&mut self, data: &[u8]) -> Result<(), IoError> {
    self
      .conn
      .send_datagram(bytes::Bytes::copy_from_slice(data))
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    Ok(())
  }

  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    // datagram 流读/写共享同一连接：读端取 datagram，写端发 datagram。
    let conn = self.conn.clone();
    (
      Box::new(DatagramRead { s: self }),
      Box::new(DatagramWrite { conn }),
    )
  }
}

struct DatagramRead {
  s: Box<QuicDatagramDataStream>,
}

#[async_trait]
impl DataRead for DatagramRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    self.s.read(buf).await
  }
}

struct DatagramWrite {
  conn: quinn::Connection,
}

#[async_trait]
impl DataWrite for DatagramWrite {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self
      .conn
      .send_datagram(bytes::Bytes::copy_from_slice(buf))
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    Ok(())
  }
  async fn shutdown(&mut self) -> Result<(), IoError> {
    Ok(())
  }
}

pub struct QuicControlChannel {
  reader: FramedReader<quinn::RecvStream>,
  writer: FramedWriter<quinn::SendStream>,
  conn: quinn::Connection,
  peer_addr: Option<SocketAddr>,
  peer_fingerprint: Option<String>,
  _endpoint: Option<quinn::Endpoint>,
}

/// 并发打开数据流的句柄（见 `ControlChannel::data_opener`）：QUIC 在同一条连接上开流，
/// `open_bi` 只需 `&self`。
struct QuicDataOpener {
  conn: quinn::Connection,
}

#[async_trait]
impl DataOpener for QuicDataOpener {
  async fn open(
    &self,
    stream_id: u32,
    key: &TunnelKey,
    tunnel_type: TunnelType,
    _transport_hint: Option<intrax_core::FlowTransportHint>,
  ) -> Result<Box<dyn DataStream>, IoError> {
    let (send, recv) = self
      .conn
      .open_bi()
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    let mut send = send;
    let open = Message::DataOpen(DataOpen {
      stream_id,
      tunnel_key: key.clone(),
      tunnel_type,
    });
    let bytes = Codec::encode(&open)?;
    send
      .write_all(&bytes)
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    send
      .flush()
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    if tunnel_type == TunnelType::Udp {
      // UDP 隧道走 QUIC 原生 datagram：握手用可靠流，数据用 datagram。
      drop(send);
      drop(recv);
      Ok(Box::new(QuicDatagramDataStream::new(self.conn.clone())))
    } else {
      Ok(Box::new(QuicDataStream {
        read: PrefixReader::new(recv),
        send,
      }))
    }
  }
}

#[async_trait]
impl ControlChannel for QuicControlChannel {
  fn peer_addr(&self) -> Option<SocketAddr> {
    self.peer_addr
  }

  fn peer_cert_fingerprint(&self) -> Option<String> {
    self.peer_fingerprint.clone()
  }

  fn data_opener(&self) -> Option<Arc<dyn DataOpener>> {
    Some(Arc::new(QuicDataOpener {
      conn: self.conn.clone(),
    }))
  }

  async fn send(&mut self, msg: &Message) -> Result<(), IoError> {
    self.writer.send(msg).await
  }

  async fn recv(&mut self) -> Result<Message, IoError> {
    self.reader.recv().await
  }

  async fn open_data(
    &mut self,
    stream_id: u32,
    key: &TunnelKey,
    tunnel_type: TunnelType,
  ) -> Result<Box<dyn DataStream>, IoError> {
    QuicDataOpener {
      conn: self.conn.clone(),
    }
    .open(stream_id, key, tunnel_type, None)
    .await
  }

  async fn close(&mut self) -> Result<(), IoError> {
    self.conn.close(0u32.into(), b"bye");
    let _ = self.writer.shutdown().await;
    Ok(())
  }
}

pub struct QuicDialer {
  pub server_addr: SocketAddr,
  pub client_config: quinn::ClientConfig,
}

#[async_trait]
impl Dialer for QuicDialer {
  async fn connect_control(&self) -> Result<Box<dyn ControlChannel>, IoError> {
    let mut endpoint = quinn::Endpoint::client(
      "0.0.0.0:0"
        .parse()
        .map_err(|e| IoError::Quic(format!("{e:?}")))?,
    )
    .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    endpoint.set_default_client_config(self.client_config.clone());
    let connecting = endpoint
      .connect(self.server_addr, "localhost")
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    let conn = connecting
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    let (send, recv) = conn
      .open_bi()
      .await
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    Ok(Box::new(QuicControlChannel {
      reader: FramedReader::new(recv),
      writer: FramedWriter::new(send),
      conn: conn.clone(),
      peer_addr: None,
      peer_fingerprint: None,
      _endpoint: Some(endpoint),
    }))
  }
}

type ControlResult = Result<Box<dyn ControlChannel>, IoError>;
type DataOffer = (u32, TunnelKey, Box<dyn DataStream>);
type DataResult = Result<DataOffer, IoError>;

pub struct QuicControlAcceptor {
  rx: mpsc::UnboundedReceiver<ControlResult>,
}

#[async_trait]
impl ControlAcceptor for QuicControlAcceptor {
  async fn accept_control(&mut self) -> Result<Box<dyn ControlChannel>, IoError> {
    self.rx.recv().await.ok_or(IoError::Closed)?
  }
}

pub struct QuicDataAcceptor {
  rx: mpsc::UnboundedReceiver<DataResult>,
}

#[async_trait]
impl DataAcceptor for QuicDataAcceptor {
  async fn accept_data(&mut self) -> Result<(u32, TunnelKey, Box<dyn DataStream>), IoError> {
    self.rx.recv().await.ok_or(IoError::Closed)?
  }
}

/// QUIC TLS 配置热替换句柄（新连接生效，已有连接保持）。
#[derive(Clone)]
pub struct ReloadableQuicConfig {
  endpoint: quinn::Endpoint,
}

impl ReloadableQuicConfig {
  pub fn set_server_config(&self, config: quinn::ServerConfig) {
    self.endpoint.set_server_config(Some(config));
  }
}

/// v0.13：HTTP/3 QUIC endpoint 的 TLS 配置热替换句柄（新连接生效，已有连接继续使用旧配置）。
#[derive(Clone)]
pub struct ReloadableHttp3Config {
  endpoint: quinn::Endpoint,
}

impl ReloadableHttp3Config {
  pub fn new(endpoint: quinn::Endpoint) -> Self {
    Self { endpoint }
  }

  pub fn set_server_config(&self, config: quinn::ServerConfig) {
    self.endpoint.set_server_config(Some(config));
  }
}

pub struct QuicAcceptor;

impl QuicAcceptor {
  pub async fn bind(
    addr: SocketAddr,
    server_config: quinn::ServerConfig,
  ) -> Result<(QuicControlAcceptor, QuicDataAcceptor, SocketAddr), IoError> {
    let (c, d, a, _reload) = Self::bind_with_reload(addr, server_config).await?;
    Ok((c, d, a))
  }

  pub async fn bind_with_reload(
    addr: SocketAddr,
    server_config: quinn::ServerConfig,
  ) -> Result<
    (
      QuicControlAcceptor,
      QuicDataAcceptor,
      SocketAddr,
      ReloadableQuicConfig,
    ),
    IoError,
  > {
    let endpoint =
      quinn::Endpoint::server(server_config, addr).map_err(|e| IoError::Quic(format!("{e:?}")))?;
    let local = endpoint
      .local_addr()
      .map_err(|e| IoError::Quic(format!("{e:?}")))?;
    let reload = ReloadableQuicConfig {
      endpoint: endpoint.clone(),
    };
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (data_tx, data_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      while let Some(incoming) = endpoint.accept().await {
        let control_tx = control_tx.clone();
        let data_tx = data_tx.clone();
        tokio::spawn(async move {
          let conn = match incoming.await {
            Ok(c) => c,
            Err(e) => {
              let _ = control_tx.send(Err(IoError::Quic(format!("{e:?}"))));
              return;
            }
          };
          let (cs, cr) = match conn.accept_bi().await {
            Ok(v) => v,
            Err(e) => {
              let _ = control_tx.send(Err(IoError::Quic(format!("{e:?}"))));
              return;
            }
          };
          let peer_fingerprint = conn.peer_identity().and_then(|id| {
            id.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
              .ok()
              .and_then(|certs| crate::cert::fingerprint_sha256_certs(Some(&certs)))
          });
          let ch = QuicControlChannel {
            reader: FramedReader::new(cr),
            writer: FramedWriter::new(cs),
            conn: conn.clone(),
            peer_addr: Some(conn.remote_address()),
            peer_fingerprint,
            _endpoint: None,
          };
          let _ = control_tx.send(Ok(Box::new(ch) as Box<dyn ControlChannel>));
          loop {
            let (ds, dr) = match conn.accept_bi().await {
              Ok(v) => v,
              Err(_) => break,
            };
            match QuicDataStream::read_open(dr).await {
              Ok((open, leftover, dr)) => {
                let data: Box<dyn DataStream> = if open.tunnel_type == TunnelType::Udp {
                  // UDP 隧道：丢弃握手流，改用 QUIC 原生 datagram 承载数据
                  drop(dr);
                  drop(ds);
                  Box::new(QuicDatagramDataStream::new(conn.clone()))
                } else {
                  Box::new(QuicDataStream {
                    read: PrefixReader::with_prefix(leftover, dr),
                    send: ds,
                  })
                };
                let _ = data_tx.send(Ok((open.stream_id, open.tunnel_key, data)));
              }
              Err(e) => {
                let _ = data_tx.send(Err(e));
              }
            }
          }
        });
      }
    });
    Ok((
      QuicControlAcceptor { rx: control_rx },
      QuicDataAcceptor { rx: data_rx },
      local,
      reload,
    ))
  }
}
