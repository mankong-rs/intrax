use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use intrax_core::msg::DataOpen;
use intrax_core::{Codec, Message, TunnelKey, TunnelType};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::cert::{ALPN_CONTROL, ALPN_DATA};
use crate::error::IoError;
use crate::framed::{FramedReader, FramedWriter, PrefixReader};
use crate::tcp::handshake::read_data_open;
use crate::transport::{
  ControlAcceptor, ControlChannel, DataAcceptor, DataRead, DataStream, DataWrite, Dialer,
};

pub mod handshake;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn timeout_err(what: &str) -> IoError {
  IoError::Io(std::io::Error::new(
    std::io::ErrorKind::TimedOut,
    format!("{what} timeout"),
  ))
}

/// 数据面/控制面 socket 统一调优：小包低延迟优先（隧道场景默认收益）。
pub fn tune_socket(sock: &TcpStream) {
  let _ = sock.set_nodelay(true);
}

type ReadHalf = Pin<Box<dyn AsyncRead + Send + Unpin>>;
type WriteHalf = Pin<Box<dyn AsyncWrite + Send + Unpin>>;

type ControlResult = Result<Box<dyn ControlChannel>, IoError>;
type DataOffer = (u32, TunnelKey, Box<dyn DataStream>);
type DataResult = Result<DataOffer, IoError>;

fn split_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(s: S) -> (ReadHalf, WriteHalf) {
  let (r, w) = tokio::io::split(s);
  (Box::pin(r), Box::pin(w))
}

pub struct TcpDataStream {
  read: PrefixReader<ReadHalf>,
  write: WriteHalf,
}

struct TcpRead {
  r: PrefixReader<ReadHalf>,
}

#[async_trait]
impl DataRead for TcpRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    Ok(self.r.read(buf).await?)
  }
}

struct TcpWrite {
  w: WriteHalf,
}

#[async_trait]
impl DataWrite for TcpWrite {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.w.write_all(buf).await?;
    self.w.flush().await?;
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.w.shutdown().await?;
    Ok(())
  }
}

#[async_trait]
impl DataStream for TcpDataStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    Ok(self.read.read(buf).await?)
  }

  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.write.write_all(buf).await?;
    self.write.flush().await?;
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.write.shutdown().await?;
    Ok(())
  }

  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    (
      Box::new(TcpRead { r: self.read }),
      Box::new(TcpWrite { w: self.write }),
    )
  }
}

pub struct TcpControlChannel {
  reader: FramedReader<ReadHalf>,
  writer: FramedWriter<WriteHalf>,
  server_addr: Option<SocketAddr>,
  data_config: Option<Arc<rustls::ClientConfig>>,
}

impl TcpControlChannel {
  fn client(
    tls: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    server_addr: SocketAddr,
    data_config: Arc<rustls::ClientConfig>,
  ) -> Self {
    let (r, w) = split_stream(tls);
    Self {
      reader: FramedReader::new(r),
      writer: FramedWriter::new(w),
      server_addr: Some(server_addr),
      data_config: Some(data_config),
    }
  }

  fn server(tls: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
    let (r, w) = split_stream(tls);
    Self {
      reader: FramedReader::new(r),
      writer: FramedWriter::new(w),
      server_addr: None,
      data_config: None,
    }
  }
}

#[async_trait]
impl ControlChannel for TcpControlChannel {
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
    _tunnel_type: TunnelType,
  ) -> Result<Box<dyn DataStream>, IoError> {
    let addr = self.server_addr.ok_or(IoError::Unsupported)?;
    let config = self.data_config.clone().ok_or(IoError::Unsupported)?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
      .await
      .map_err(|_| timeout_err("connect"))??;
    tune_socket(&tcp);
    let connector = TlsConnector::from(config);
    let name = ServerName::try_from("localhost").map_err(|e| IoError::Tls(e.to_string()))?;
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
      .await
      .map_err(|_| IoError::Tls("handshake timeout".into()))?
      .map_err(|e| IoError::Tls(e.to_string()))?;
    let open = Message::DataOpen(DataOpen {
      stream_id,
      tunnel_key: key.clone(),
      tunnel_type: _tunnel_type,
    });
    let bytes = Codec::encode(&open)?;
    tls.write_all(&bytes).await?;
    tls.flush().await?;
    let (r, w) = split_stream(tls);
    Ok(Box::new(TcpDataStream {
      read: PrefixReader::new(r),
      write: w,
    }))
  }

  async fn close(&mut self) -> Result<(), IoError> {
    self.writer.shutdown().await
  }
}

pub struct TcpDialer {
  pub server_addr: SocketAddr,
  pub control_config: Arc<rustls::ClientConfig>,
  pub data_config: Arc<rustls::ClientConfig>,
}

#[async_trait]
impl Dialer for TcpDialer {
  async fn connect_control(&self) -> Result<Box<dyn ControlChannel>, IoError> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(self.server_addr))
      .await
      .map_err(|_| timeout_err("connect"))??;
    tune_socket(&tcp);
    let connector = TlsConnector::from(self.control_config.clone());
    let name = ServerName::try_from("localhost").map_err(|e| IoError::Tls(e.to_string()))?;
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
      .await
      .map_err(|_| IoError::Tls("handshake timeout".into()))?
      .map_err(|e| IoError::Tls(e.to_string()))?;
    Ok(Box::new(TcpControlChannel::client(
      tls,
      self.server_addr,
      self.data_config.clone(),
    )))
  }
}

pub struct TcpControlAcceptor {
  rx: mpsc::UnboundedReceiver<ControlResult>,
}

#[async_trait]
impl ControlAcceptor for TcpControlAcceptor {
  async fn accept_control(&mut self) -> Result<Box<dyn ControlChannel>, IoError> {
    self.rx.recv().await.ok_or(IoError::Closed)?
  }
}

pub struct TcpDataAcceptor {
  rx: mpsc::UnboundedReceiver<DataResult>,
}

#[async_trait]
impl DataAcceptor for TcpDataAcceptor {
  async fn accept_data(&mut self) -> Result<(u32, TunnelKey, Box<dyn DataStream>), IoError> {
    self.rx.recv().await.ok_or(IoError::Closed)?
  }
}

pub struct TcpAcceptor;

impl TcpAcceptor {
  pub async fn bind(
    addr: SocketAddr,
    server_config: Arc<rustls::ServerConfig>,
  ) -> Result<(TcpControlAcceptor, TcpDataAcceptor, SocketAddr), IoError> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (data_tx, data_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      loop {
        let (tcp, _) = match listener.accept().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        tune_socket(&tcp);
        let config = server_config.clone();
        let control_tx = control_tx.clone();
        let data_tx = data_tx.clone();
        tokio::spawn(async move {
          let tls =
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(tcp))
              .await
            {
              Ok(Ok(s)) => s,
              Ok(Err(e)) => {
                let _ = control_tx.send(Err(IoError::Tls(e.to_string())));
                return;
              }
              Err(_) => {
                let _ = control_tx.send(Err(IoError::Tls("handshake timeout".into())));
                return;
              }
            };
          let alpn = tls.get_ref().1.alpn_protocol();
          match alpn {
            Some(a) if a == ALPN_CONTROL => {
              let ch = TcpControlChannel::server(tls);
              let _ = control_tx.send(Ok(Box::new(ch) as Box<dyn ControlChannel>));
            }
            Some(a) if a == ALPN_DATA => {
              let mut tls = tls;
              match read_data_open(&mut tls).await {
                Ok((open, leftover)) => {
                  let (r, w) = split_stream(tls);
                  let ds = TcpDataStream {
                    read: PrefixReader::with_prefix(leftover, r),
                    write: w,
                  };
                  let _ = data_tx.send(Ok((
                    open.stream_id,
                    open.tunnel_key,
                    Box::new(ds) as Box<dyn DataStream>,
                  )));
                }
                Err(e) => {
                  let _ = data_tx.send(Err(e));
                }
              }
            }
            _ => {}
          }
        });
      }
    });
    Ok((
      TcpControlAcceptor { rx: control_rx },
      TcpDataAcceptor { rx: data_rx },
      local,
    ))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn tune_socket_enables_nodelay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (_server, _) = listener.accept().await.unwrap();
    assert!(!client.nodelay().unwrap_or(false));
    tune_socket(&client);
    assert!(client.nodelay().unwrap());
  }
}
