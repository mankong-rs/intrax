use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use intrax_core::config::{LinuxConfig, LinuxToggle};
use intrax_core::msg::DataOpen;
use intrax_core::{Codec, FlowTransportHint, Message, TunnelKey, TunnelType};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
#[cfg(target_os = "linux")]
use tokio::time::Instant;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::cert::{ALPN_CONTROL, ALPN_DATA, ALPN_MUX};
use crate::error::IoError;
use crate::framed::{FramedReader, FramedWriter, PrefixReader};
#[cfg(target_os = "linux")]
use crate::linux::split::PrefixedStream;
#[cfg(target_os = "linux")]
use crate::linux::stream::{KtlsRead, KtlsTcpStream, KtlsWrite};
use crate::mux::{MuxServerHandshake, read_mux_bind};
use crate::tcp::handshake::read_data_open;
use crate::transport::{
  ControlAcceptor, ControlChannel, DataAcceptor, DataIncoming, DataOpener, DataRead, DataStream,
  DataWrite, Dialer, MuxClientSnapshot,
};

pub mod handshake;
mod mux_client;
use mux_client::MuxClientPool;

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
type DataResult = Result<DataIncoming, IoError>;

fn split_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(s: S) -> (ReadHalf, WriteHalf) {
  let (r, w) = tokio::io::split(s);
  (Box::pin(r), Box::pin(w))
}

enum TcpDataInner {
  Userspace {
    read: PrefixReader<ReadHalf>,
    write: WriteHalf,
  },
  #[cfg(target_os = "linux")]
  Ktls(KtlsTcpStream),
  #[cfg(target_os = "linux")]
  Unbuffered(Box<dyn DataStream>),
}

pub struct TcpDataStream {
  inner: TcpDataInner,
}

impl TcpDataStream {
  fn userspace(read: PrefixReader<ReadHalf>, write: WriteHalf) -> Self {
    Self {
      inner: TcpDataInner::Userspace { read, write },
    }
  }

  #[cfg(target_os = "linux")]
  fn ktls(stream: KtlsTcpStream) -> Self {
    Self {
      inner: TcpDataInner::Ktls(stream),
    }
  }

  #[cfg(target_os = "linux")]
  fn unbuffered(stream: Box<dyn DataStream>) -> Self {
    Self {
      inner: TcpDataInner::Unbuffered(stream),
    }
  }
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

#[cfg(target_os = "linux")]
struct KtlsReadAdapter(KtlsRead);

#[cfg(target_os = "linux")]
#[async_trait]
impl DataRead for KtlsReadAdapter {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    self.0.read(buf).await
  }
}

#[cfg(target_os = "linux")]
struct KtlsWriteAdapter(KtlsWrite);

#[cfg(target_os = "linux")]
#[async_trait]
impl DataWrite for KtlsWriteAdapter {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.0.write_all(buf).await
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.0.shutdown().await
  }
}

#[async_trait]
impl DataStream for TcpDataStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    match &mut self.inner {
      TcpDataInner::Userspace { read, .. } => Ok(read.read(buf).await?),
      #[cfg(target_os = "linux")]
      TcpDataInner::Ktls(stream) => stream.read(buf).await,
      #[cfg(target_os = "linux")]
      TcpDataInner::Unbuffered(stream) => stream.read(buf).await,
    }
  }

  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    match &mut self.inner {
      TcpDataInner::Userspace { write, .. } => {
        write.write_all(buf).await?;
        write.flush().await?;
        Ok(())
      }
      #[cfg(target_os = "linux")]
      TcpDataInner::Ktls(stream) => stream.write_all(buf).await,
      #[cfg(target_os = "linux")]
      TcpDataInner::Unbuffered(stream) => stream.write(buf).await,
    }
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    match &mut self.inner {
      TcpDataInner::Userspace { write, .. } => {
        write.shutdown().await?;
        Ok(())
      }
      #[cfg(target_os = "linux")]
      TcpDataInner::Ktls(stream) => stream.shutdown().await,
      #[cfg(target_os = "linux")]
      TcpDataInner::Unbuffered(stream) => stream.shutdown().await,
    }
  }

  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    match self.inner {
      TcpDataInner::Userspace { read, write } => (
        Box::new(TcpRead { r: read }),
        Box::new(TcpWrite { w: write }),
      ),
      #[cfg(target_os = "linux")]
      TcpDataInner::Ktls(stream) => {
        let (r, w) = stream.split();
        (Box::new(KtlsReadAdapter(r)), Box::new(KtlsWriteAdapter(w)))
      }
      #[cfg(target_os = "linux")]
      TcpDataInner::Unbuffered(stream) => stream.split(),
    }
  }

  #[cfg(target_os = "linux")]
  fn ktls_stream(&mut self) -> Option<&mut KtlsTcpStream> {
    match &mut self.inner {
      TcpDataInner::Ktls(stream) => Some(stream),
      _ => None,
    }
  }
}

#[cfg(target_os = "linux")]
struct PrefixDataRead {
  prefix: Vec<u8>,
  pos: usize,
  inner: Box<dyn DataRead>,
}

#[cfg(target_os = "linux")]
#[async_trait]
impl DataRead for PrefixDataRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    if self.pos < self.prefix.len() {
      let n = (self.prefix.len() - self.pos).min(buf.len());
      buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
      self.pos += n;
      if self.pos == self.prefix.len() {
        self.prefix.clear();
        self.pos = 0;
      }
      return Ok(n);
    }
    self.inner.read(buf).await
  }
}

/// 将已读出的明文余量（例如 DataOpen 后同包的业务数据）放回读取前端。
#[cfg(target_os = "linux")]
struct PrefixedDataStream {
  prefix: Vec<u8>,
  inner: Box<dyn DataStream>,
}

#[cfg(target_os = "linux")]
#[async_trait]
impl DataStream for PrefixedDataStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    if !self.prefix.is_empty() {
      let n = self.prefix.len().min(buf.len());
      buf[..n].copy_from_slice(&self.prefix[..n]);
      self.prefix.drain(..n);
      return Ok(n);
    }
    self.inner.read(buf).await
  }

  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.inner.write(buf).await
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.inner.shutdown().await
  }

  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    let (r, w) = self.inner.split();
    (
      Box::new(PrefixDataRead {
        prefix: self.prefix,
        pos: 0,
        inner: r,
      }),
      w,
    )
  }
}

#[cfg(target_os = "linux")]
async fn read_data_open_from_stream(
  stream: &mut dyn DataStream,
) -> Result<(DataOpen, Vec<u8>), IoError> {
  use intrax_core::{Message, StreamDecoder};
  let mut dec = StreamDecoder::new();
  let mut buf = [0u8; 4096];
  loop {
    if let Some(env) = dec.try_next()? {
      let msg = Message::from_envelope(env)?;
      match msg {
        Message::DataOpen(open) => return Ok((open, dec.drain_buffered())),
        other => {
          return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
            format!("expected DataOpen, got mtype {}", other.mtype()),
          )));
        }
      }
    }
    let n = stream.read(&mut buf).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    dec.push(&buf[..n]);
  }
}

pub struct TcpControlChannel {
  reader: FramedReader<ReadHalf>,
  writer: FramedWriter<WriteHalf>,
  peer_addr: Option<SocketAddr>,
  peer_fingerprint: Option<String>,
  /// 客户端侧为 Some；服务端侧的控制连接不打开数据流。
  data: Option<Arc<TcpDataShared>>,
}

/// 打开数据连接所需的共享状态（v0.12）：`Arc` 交给并发打开任务，不借用控制通道本身。
struct TcpDataShared {
  server_addr: SocketAddr,
  data_config: Arc<rustls::ClientConfig>,
  /// 控制握手后启用数据面多路复用时写入。
  mux: Mutex<Option<Arc<MuxClientPool>>>,
  /// 显式 `traffic_class=bulk` + `data_transport=mux` 使用的独立连接池。
  bulk_mux: Mutex<Option<Arc<MuxClientPool>>>,
  #[cfg(target_os = "linux")]
  ktls_backoff: Mutex<KtlsBackoff>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct KtlsBackoff {
  failures: u32,
  retry_at: Option<std::time::Instant>,
}

#[cfg(target_os = "linux")]
fn ktls_backoff_delay(failures: u32) -> Duration {
  let shift = failures.saturating_sub(1).min(6);
  Duration::from_secs((1u64 << shift).min(60))
}

/// 并发打开数据流的句柄（见 `ControlChannel::data_opener`）。
struct TcpDataOpener(Arc<TcpDataShared>);

#[async_trait]
impl DataOpener for TcpDataOpener {
  async fn open(
    &self,
    stream_id: u32,
    key: &TunnelKey,
    tunnel_type: TunnelType,
    transport_hint: Option<FlowTransportHint>,
  ) -> Result<Box<dyn DataStream>, IoError> {
    self
      .0
      .open(stream_id, key, tunnel_type, transport_hint)
      .await
  }
}

impl TcpDataShared {
  async fn open(
    &self,
    stream_id: u32,
    key: &TunnelKey,
    _tunnel_type: TunnelType,
    transport_hint: Option<FlowTransportHint>,
  ) -> Result<Box<dyn DataStream>, IoError> {
    let addr = self.server_addr;
    let config = self.data_config.clone();

    if transport_hint != Some(FlowTransportHint::Direct) {
      let normal = self.mux.lock().unwrap_or_else(|e| e.into_inner()).clone();
      let bulk = self
        .bulk_mux
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
      let pool = match transport_hint {
        Some(FlowTransportHint::MuxBulk) => bulk.or(normal),
        _ => normal,
      };
      if let Some(pool) = pool {
        match pool.open_stream(stream_id, key).await {
          Ok(stream) => return Ok(Box::new(stream)),
          Err(e) => {
            tracing::warn!(
              "mux stream {stream_id} open failed ({e}); falling back to per-flow data connection"
            );
          }
        }
      }
    }

    #[cfg(target_os = "linux")]
    if config.enable_secret_extraction {
      let now = std::time::Instant::now();
      let in_backoff = {
        let backoff = self.ktls_backoff.lock().unwrap_or_else(|e| e.into_inner());
        backoff.retry_at.is_some_and(|at| now < at)
      };
      if in_backoff {
        tracing::debug!("kTLS data connection skipped during failure backoff");
      } else {
        match Self::open_data_ktls(addr, config.clone(), stream_id, key, _tunnel_type).await {
          Ok(stream) => {
            let mut backoff = self.ktls_backoff.lock().unwrap_or_else(|e| e.into_inner());
            backoff.failures = 0;
            backoff.retry_at = None;
            return Ok(stream);
          }
          Err(e) => {
            let mut backoff = self.ktls_backoff.lock().unwrap_or_else(|e| e.into_inner());
            backoff.failures = backoff.failures.saturating_add(1);
            let delay = ktls_backoff_delay(backoff.failures);
            backoff.retry_at = Some(now + delay);
            tracing::warn!(
              "kTLS data connection failed (consecutive={}, backoff={}s); falling back to userspace TLS: {e}",
              backoff.failures,
              delay.as_secs()
            );
          }
        }
      }
    }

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
    Ok(Box::new(TcpDataStream::userspace(PrefixReader::new(r), w)))
  }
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
      peer_addr: None,
      peer_fingerprint: None,
      data: Some(Arc::new(TcpDataShared {
        server_addr,
        data_config,
        mux: Mutex::new(None),
        bulk_mux: Mutex::new(None),
        #[cfg(target_os = "linux")]
        ktls_backoff: Mutex::new(KtlsBackoff::default()),
      })),
    }
  }

  fn server(
    tls: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer_addr: Option<SocketAddr>,
    peer_fingerprint: Option<String>,
  ) -> Self {
    let (r, w) = split_stream(tls);
    Self {
      reader: FramedReader::new(r),
      writer: FramedWriter::new(w),
      peer_addr,
      peer_fingerprint,
      data: None,
    }
  }
}

#[cfg(target_os = "linux")]
async fn connect_data_tcp(addr: SocketAddr) -> Result<TcpStream, IoError> {
  let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
    .await
    .map_err(|_| timeout_err("connect"))??;
  tune_socket(&tcp);
  Ok(tcp)
}

#[async_trait]
impl ControlChannel for TcpControlChannel {
  fn peer_addr(&self) -> Option<SocketAddr> {
    self.peer_addr
  }

  fn peer_cert_fingerprint(&self) -> Option<String> {
    self.peer_fingerprint.clone()
  }

  async fn enable_data_mux(
    &mut self,
    session_id: u64,
    token: [u8; 16],
    connections: u32,
    max_streams: u32,
  ) -> Result<(), IoError> {
    let data = self.data.as_ref().ok_or(IoError::Unsupported)?;
    let mut cfg = (*data.data_config).clone();
    cfg.alpn_protocols = vec![ALPN_MUX.to_vec()];
    let normal_connections = if connections > 1 {
      connections - 1
    } else {
      connections
    };
    let pool = Arc::new(MuxClientPool::new(
      data.server_addr,
      Arc::new(cfg.clone()),
      session_id,
      token,
      normal_connections,
      max_streams,
    ));
    *data.mux.lock().unwrap_or_else(|e| e.into_inner()) = Some(pool);
    *data.bulk_mux.lock().unwrap_or_else(|e| e.into_inner()) = if connections > 1 {
      Some(Arc::new(MuxClientPool::new(
        data.server_addr,
        Arc::new(cfg),
        session_id,
        token,
        1,
        max_streams,
      )))
    } else {
      None
    };
    Ok(())
  }

  fn mux_snapshot(&self) -> Option<MuxClientSnapshot> {
    let data = self.data.as_ref()?;
    let mux = data.mux.lock().unwrap_or_else(|e| e.into_inner());
    let mut snapshot = mux.as_ref()?.snapshot();
    drop(mux);
    let bulk = data.bulk_mux.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pool) = bulk.as_ref() {
      let b = pool.snapshot();
      snapshot.connections += b.connections;
      snapshot.streams_opened += b.streams_opened;
      snapshot.fallback_total += b.fallback_total;
      snapshot.open_timeouts_total += b.open_timeouts_total;
    }
    Some(snapshot)
  }

  fn data_opener(&self) -> Option<Arc<dyn DataOpener>> {
    self
      .data
      .clone()
      .map(|data| Arc::new(TcpDataOpener(data)) as Arc<dyn DataOpener>)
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
    _tunnel_type: TunnelType,
  ) -> Result<Box<dyn DataStream>, IoError> {
    self
      .data
      .as_ref()
      .ok_or(IoError::Unsupported)?
      .open(stream_id, key, _tunnel_type, None)
      .await
  }

  async fn close(&mut self) -> Result<(), IoError> {
    self.writer.shutdown().await
  }
}

#[cfg(target_os = "linux")]
impl TcpDataShared {
  async fn open_data_ktls(
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    stream_id: u32,
    key: &TunnelKey,
    tunnel_type: TunnelType,
  ) -> Result<Box<dyn DataStream>, IoError> {
    let tcp = connect_data_tcp(addr).await?;
    let setup = tokio::time::timeout(
      HANDSHAKE_TIMEOUT,
      crate::linux::handshake::client_tls(tcp, config),
    )
    .await
    .map_err(|_| IoError::Tls("handshake timeout".into()))??;
    let open = Message::DataOpen(DataOpen {
      stream_id,
      tunnel_key: key.clone(),
      tunnel_type,
    });
    let bytes = Codec::encode(&open)?;
    match setup {
      crate::linux::handshake::ClientTls::Ktls(handoff) => {
        let ktls = KtlsTcpStream::from_client(*handoff)?;
        ktls.write_all(&bytes).await?;
        Ok(Box::new(TcpDataStream::ktls(ktls)))
      }
      crate::linux::handshake::ClientTls::Userspace(mut stream) => {
        stream.write(&bytes).await?;
        Ok(Box::new(TcpDataStream::unbuffered(stream)))
      }
    }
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
    match self.accept_incoming().await? {
      DataIncoming::Stream {
        stream_id,
        tunnel_key,
        stream,
      } => Ok((stream_id, tunnel_key, stream)),
      DataIncoming::Mux(_) => Err(IoError::Unsupported),
    }
  }

  async fn accept_incoming(&mut self) -> Result<DataIncoming, IoError> {
    self.rx.recv().await.ok_or(IoError::Closed)?
  }
}

/// 可热替换的 TCP 数据面/控制面 TLS 配置（新连接读取最新快照，旧连接不受影响）。
type ServerTlsPair = (Arc<rustls::ServerConfig>, Option<Arc<rustls::ServerConfig>>);

#[derive(Clone)]
pub struct ReloadableTls {
  inner: Arc<RwLock<ServerTlsPair>>,
}

impl ReloadableTls {
  pub fn new(control: Arc<rustls::ServerConfig>, data: Option<Arc<rustls::ServerConfig>>) -> Self {
    Self {
      inner: Arc::new(RwLock::new((control, data))),
    }
  }

  pub fn replace(
    &self,
    control: Arc<rustls::ServerConfig>,
    data: Option<Arc<rustls::ServerConfig>>,
  ) {
    *self.inner.write().unwrap_or_else(|e| e.into_inner()) = (control, data);
  }

  fn snapshot(&self) -> (Arc<rustls::ServerConfig>, Option<Arc<rustls::ServerConfig>>) {
    self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
  }
}

pub struct TcpAcceptor;

#[cfg(target_os = "linux")]
async fn handle_linux_connection(
  mut tcp: TcpStream,
  peer_addr: Option<SocketAddr>,
  control_config: Arc<rustls::ServerConfig>,
  data_config: Arc<rustls::ServerConfig>,
  control_tx: mpsc::UnboundedSender<ControlResult>,
  data_tx: mpsc::UnboundedSender<DataResult>,
) {
  let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
  let sniff =
    match tokio::time::timeout_at(deadline, crate::linux::split::peek_client_hello(&mut tcp)).await
    {
      Ok(Ok(s)) => s,
      Ok(Err(e)) => {
        let _ = control_tx.send(Err(e));
        return;
      }
      Err(_) => {
        let _ = control_tx.send(Err(IoError::Tls("handshake timeout".into())));
        return;
      }
    };

  let choose_control = sniff.offers(crate::cert::ALPN_CONTROL);
  let choose_data = sniff.offers(crate::cert::ALPN_DATA);
  if choose_data && !choose_control {
    let setup = match tokio::time::timeout_at(
      deadline,
      crate::linux::handshake::server_tls_prefixed(tcp, data_config, sniff.prefix),
    )
    .await
    {
      Ok(Ok(s)) => s,
      Ok(Err(e)) => {
        let _ = data_tx.send(Err(e));
        return;
      }
      Err(_) => {
        let _ = data_tx.send(Err(IoError::Tls("handshake timeout".into())));
        return;
      }
    };
    match setup {
      crate::linux::handshake::ServerTls::Ktls(handoff) => {
        let ktls = match KtlsTcpStream::from_server(*handoff) {
          Ok(s) => s,
          Err(e) => {
            let _ = data_tx.send(Err(e));
            return;
          }
        };
        let (open, leftover) = match tokio::time::timeout_at(deadline, ktls.read_data_open()).await
        {
          Ok(Ok(v)) => v,
          Ok(Err(e)) => {
            let _ = data_tx.send(Err(e));
            return;
          }
          Err(_) => {
            let _ = data_tx.send(Err(IoError::Tls("DataOpen timeout".into())));
            return;
          }
        };
        if let Err(e) = ktls.prepend_plaintext(leftover).await {
          let _ = data_tx.send(Err(e));
          return;
        }
        let ds = TcpDataStream::ktls(ktls);
        let _ = data_tx.send(Ok(DataIncoming::Stream {
          stream_id: open.stream_id,
          tunnel_key: open.tunnel_key,
          stream: Box::new(ds) as Box<dyn DataStream>,
        }));
      }
      crate::linux::handshake::ServerTls::Userspace(mut stream) => {
        let (open, leftover) =
          match tokio::time::timeout_at(deadline, read_data_open_from_stream(&mut *stream)).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
              let _ = data_tx.send(Err(e));
              return;
            }
            Err(_) => {
              let _ = data_tx.send(Err(IoError::Tls("DataOpen timeout".into())));
              return;
            }
          };
        let stream = if leftover.is_empty() {
          stream
        } else {
          Box::new(PrefixedDataStream {
            prefix: leftover,
            inner: stream,
          })
        };
        let ds = TcpDataStream::unbuffered(stream);
        let _ = data_tx.send(Ok(DataIncoming::Stream {
          stream_id: open.stream_id,
          tunnel_key: open.tunnel_key,
          stream: Box::new(ds) as Box<dyn DataStream>,
        }));
      }
    }
    return;
  }

  // 控制连接（或未知 ALPN）：把 ClientHello 原始字节通过前缀重放交给 tokio-rustls。
  let prefixed = PrefixedStream::new(sniff.prefix, tcp);
  let tls =
    match tokio::time::timeout_at(deadline, TlsAcceptor::from(control_config).accept(prefixed))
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
  let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
  match alpn.as_deref() {
    Some(a) if a == ALPN_CONTROL => {
      let fp = crate::cert::fingerprint_sha256_certs(tls.get_ref().1.peer_certificates());
      let ch = TcpControlChannel::server(tls, peer_addr, fp);
      let _ = control_tx.send(Ok(Box::new(ch) as Box<dyn ControlChannel>));
    }
    Some(a) if a == ALPN_DATA => {
      let _ = data_tx.send(Err(IoError::Tls(
        "data connection fell through to control handshake".into(),
      )));
    }
    Some(a) if a == ALPN_MUX => {
      let mut tls = tls;
      match read_mux_bind(&mut tls).await {
        Ok((bind, leftover)) => {
          let _ = data_tx.send(Ok(DataIncoming::Mux(MuxServerHandshake {
            bind,
            transport: Box::new(tls),
            leftover,
          })));
        }
        Err(e) => {
          let _ = data_tx.send(Err(e));
        }
      }
    }
    _ => {}
  }
}

impl TcpAcceptor {
  pub async fn bind(
    addr: SocketAddr,
    server_config: Arc<rustls::ServerConfig>,
  ) -> Result<(TcpControlAcceptor, TcpDataAcceptor, SocketAddr), IoError> {
    Self::bind_with_linux(addr, server_config, None, LinuxConfig::default()).await
  }

  pub async fn bind_with_linux(
    addr: SocketAddr,
    server_config: Arc<rustls::ServerConfig>,
    data_config: Option<Arc<rustls::ServerConfig>>,
    linux: LinuxConfig,
  ) -> Result<(TcpControlAcceptor, TcpDataAcceptor, SocketAddr), IoError> {
    let tls = ReloadableTls::new(server_config, data_config);
    Self::bind_with_reloadable_tls(addr, tls, linux).await
  }

  pub async fn bind_with_reloadable_tls(
    addr: SocketAddr,
    tls: ReloadableTls,
    linux: LinuxConfig,
  ) -> Result<(TcpControlAcceptor, TcpDataAcceptor, SocketAddr), IoError> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (data_tx, data_rx) = mpsc::unbounded_channel();
    let data_available = tls.snapshot().1.is_some();
    let use_ktls = cfg!(target_os = "linux") && linux.ktls == LinuxToggle::Auto && data_available;
    #[cfg(not(target_os = "linux"))]
    let _ = use_ktls;

    tokio::spawn(async move {
      loop {
        let (tcp, peer) = match listener.accept().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        tune_socket(&tcp);
        let (control_config, data_config) = tls.snapshot();
        let control_tx = control_tx.clone();
        let data_tx = data_tx.clone();
        tokio::spawn(async move {
          #[cfg(target_os = "linux")]
          if use_ktls {
            let Some(data_config) = data_config else {
              let _ = control_tx.send(Err(IoError::Tls(
                "missing data TLS config after reload".into(),
              )));
              return;
            };
            handle_linux_connection(
              tcp,
              Some(peer),
              control_config,
              data_config,
              control_tx,
              data_tx,
            )
            .await;
            return;
          }
          let _ = data_config;
          let tls = match tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TlsAcceptor::from(control_config).accept(tcp),
          )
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
              let fp = crate::cert::fingerprint_sha256_certs(tls.get_ref().1.peer_certificates());
              let ch = TcpControlChannel::server(tls, Some(peer), fp);
              let _ = control_tx.send(Ok(Box::new(ch) as Box<dyn ControlChannel>));
            }
            Some(a) if a == ALPN_DATA => {
              let mut tls = tls;
              match read_data_open(&mut tls).await {
                Ok((open, leftover)) => {
                  let (r, w) = split_stream(tls);
                  let ds = TcpDataStream::userspace(PrefixReader::with_prefix(leftover, r), w);
                  let _ = data_tx.send(Ok(DataIncoming::Stream {
                    stream_id: open.stream_id,
                    tunnel_key: open.tunnel_key,
                    stream: Box::new(ds) as Box<dyn DataStream>,
                  }));
                }
                Err(e) => {
                  let _ = data_tx.send(Err(e));
                }
              }
            }
            Some(a) if a == ALPN_MUX => {
              let mut tls = tls;
              match read_mux_bind(&mut tls).await {
                Ok((bind, leftover)) => {
                  let _ = data_tx.send(Ok(DataIncoming::Mux(MuxServerHandshake {
                    bind,
                    transport: Box::new(tls),
                    leftover,
                  })));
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

  #[cfg(target_os = "linux")]
  #[test]
  fn ktls_backoff_is_bounded() {
    assert_eq!(ktls_backoff_delay(1), Duration::from_secs(1));
    assert_eq!(ktls_backoff_delay(2), Duration::from_secs(2));
    assert_eq!(ktls_backoff_delay(6), Duration::from_secs(32));
    assert_eq!(ktls_backoff_delay(7), Duration::from_secs(60));
    assert_eq!(ktls_backoff_delay(100), Duration::from_secs(60));
  }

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
