//! 数据面多路复用连接引擎（协议 v1.3）。
//!
//! 在单条长期数据流上承载多个逻辑流，提供有界流表、每流/连接级窗口流控、
//! 半关闭、取消/重置与增量帧解码。传输层仅要求 `AsyncRead + AsyncWrite`；
//! 控制面的 session/mux_token 绑定由上层在建立连接前完成。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use intrax_core::TunnelKey;
use intrax_core::mux::{
  MUX_ERR_CANCELLED, MUX_ERR_FLOW_CONTROL, MUX_ERR_INTERNAL, MUX_ERR_PROTOCOL,
  MUX_ERR_STREAM_LIMIT, MUX_FLAG_ERR, MUX_FLAG_FIN, MUX_HEADER_LEN, MUX_INITIAL_CONNECTION_WINDOW,
  MUX_INITIAL_STREAM_WINDOW, MUX_MAX_FRAME_PAYLOAD, MUX_MAX_STREAMS_PER_CONNECTION, MuxBind,
  MuxBindAck, MuxFrame, MuxFrameType, MuxStreamDecoder, decode_open_payload, decode_u32,
  encode_open_payload, encode_u32,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

use crate::error::IoError;
use crate::transport::{DataRead, DataStream, DataWrite};

const FRAME_QUEUE_CAPACITY: usize = 256;
const INCOMING_QUEUE_CAPACITY: usize = 64;
/// 单次 write 拆分的目标大小（字节），同时受窗口与 64 KiB 帧上限约束。
const WRITE_CHUNK_TARGET: usize = 64 * 1024;
/// writer 批量写上限（减少 TLS/TCP 小写入与 flush 次数）。
const WRITE_BATCH_MAX_BYTES: usize = 512 * 1024;
const STREAM_UPDATE_THRESHOLD_CAP: u32 = 64 * 1024;
const CONN_UPDATE_THRESHOLD_CAP: u32 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxOptions {
  pub max_streams: u32,
  pub initial_stream_window: u32,
  pub initial_connection_window: u32,
  /// 收到 OPEN 是否立即回 OPEN_ACK；服务端置 false，由接管 pending 校验后显式 accept/reject。
  pub auto_ack_open: bool,
}

impl Default for MuxOptions {
  fn default() -> Self {
    Self {
      max_streams: MUX_MAX_STREAMS_PER_CONNECTION.min(512),
      initial_stream_window: MUX_INITIAL_STREAM_WINDOW,
      initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
      auto_ack_open: true,
    }
  }
}

#[derive(Default)]
struct Inbound {
  /// 按 DATA 帧分块保存，避免逐字节搬运；读端直接 slice copy 到目标缓冲。
  chunks: VecDeque<Vec<u8>>,
  front_off: usize,
  queued: usize,
  eof: bool,
  reset: Option<u32>,
}

impl Inbound {
  fn push_chunk(&mut self, data: Vec<u8>) {
    if !data.is_empty() {
      self.queued += data.len();
      self.chunks.push_back(data);
    }
  }

  fn read_into(&mut self, buf: &mut [u8]) -> usize {
    let mut total = 0usize;
    while total < buf.len() {
      let Some(front) = self.chunks.front() else {
        break;
      };
      if self.front_off >= front.len() {
        self.chunks.pop_front();
        self.front_off = 0;
        continue;
      }
      let n = (buf.len() - total).min(front.len() - self.front_off);
      buf[total..total + n].copy_from_slice(&front[self.front_off..self.front_off + n]);
      total += n;
      self.front_off += n;
    }
    self.queued -= total;
    total
  }
}

struct StreamShared {
  id: u32,
  shared: Weak<MuxShared>,
  send: Arc<Semaphore>,
  recv_available: AtomicU32,
  pending_window_update: AtomicU32,
  update_threshold: u32,
  inbound: Mutex<Inbound>,
  events: watch::Sender<u64>,
  local_fin: AtomicBool,
  remote_fin: AtomicBool,
  reset: AtomicBool,
  max_chunk: usize,
}

fn try_consume_window(counter: &AtomicU32, amount: u32) -> bool {
  let mut cur = counter.load(Ordering::Acquire);
  loop {
    if amount > cur {
      return false;
    }
    match counter.compare_exchange_weak(cur, cur - amount, Ordering::AcqRel, Ordering::Acquire) {
      Ok(_) => return true,
      Err(actual) => cur = actual,
    }
  }
}

impl StreamShared {
  fn notify_event(&self) {
    let next = self.events.borrow().wrapping_add(1);
    self.events.send_replace(next);
  }

  fn mark_remote_eof(&self) {
    self.remote_fin.store(true, Ordering::Release);
    self.inbound.lock().unwrap_or_else(|e| e.into_inner()).eof = true;
    self.notify_event();
    self.maybe_cleanup();
  }

  fn mark_reset(&self, code: u32) {
    if self.reset.swap(true, Ordering::AcqRel) {
      return;
    }
    let discarded = {
      let mut q = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
      q.eof = true;
      q.reset = Some(code);
      let discarded = q.queued as u32;
      q.chunks.clear();
      q.front_off = 0;
      q.queued = 0;
      discarded
    };
    self.remote_fin.store(true, Ordering::Release);
    self.local_fin.store(true, Ordering::Release);
    if discarded > 0
      && let Some(shared) = self.shared.upgrade()
    {
      // 未读数据已被丢弃，归还连接级接收窗口，避免共享连接窗口随 RESET 泄漏。
      shared
        .conn_recv_available
        .fetch_add(discarded, Ordering::AcqRel);
      if !shared.closed.load(Ordering::Acquire) {
        shared.send_frame_nonblocking(MuxFrame::new(
          0,
          MuxFrameType::WindowUpdate,
          0,
          encode_u32(discarded),
        ));
      }
    }
    self.notify_event();
    self.maybe_cleanup();
  }

  fn maybe_cleanup(&self) {
    if self.local_fin.load(Ordering::Acquire)
      && self.remote_fin.load(Ordering::Acquire)
      && let Some(shared) = self.shared.upgrade()
    {
      shared
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&self.id);
    }
  }

  async fn send_frame(&self, frame: MuxFrame) -> Result<(), IoError> {
    let Some(shared) = self.shared.upgrade() else {
      return Err(IoError::Closed);
    };
    shared.send_frame(frame).await
  }
}

struct MuxShared {
  frame_tx: mpsc::Sender<MuxFrame>,
  streams: Mutex<HashMap<u32, Arc<StreamShared>>>,
  pending_opens: Mutex<HashMap<u32, oneshot::Sender<Result<(), u32>>>>,
  conn_send: Arc<Semaphore>,
  conn_recv_available: AtomicU32,
  pending_conn_update: AtomicU32,
  conn_update_threshold: u32,
  options: MuxOptions,
  closed: AtomicBool,
}

impl MuxShared {
  async fn send_frame(&self, frame: MuxFrame) -> Result<(), IoError> {
    if self.closed.load(Ordering::Acquire) {
      return Err(IoError::Closed);
    }
    self.frame_tx.send(frame).await.map_err(|_| IoError::Closed)
  }

  /// 从同步上下文/ Drop 中非阻塞补发控制帧（队列满时异步等待）。
  fn send_frame_nonblocking(self: &Arc<Self>, frame: MuxFrame) {
    if self.closed.load(Ordering::Acquire) {
      return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      let shared = self.clone();
      handle.spawn(async move {
        let _ = shared.send_frame(frame).await;
      });
    } else {
      let _ = self.frame_tx.try_send(frame);
    }
  }

  fn close_all(&self) {
    if self.closed.swap(true, Ordering::AcqRel) {
      return;
    }
    let streams: Vec<Arc<StreamShared>> = self
      .streams
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .values()
      .cloned()
      .collect();
    for s in streams {
      s.mark_reset(MUX_ERR_INTERNAL);
    }
    let mut pending = self.pending_opens.lock().unwrap_or_else(|e| e.into_inner());
    for (_, tx) in pending.drain() {
      let _ = tx.send(Err(MUX_ERR_INTERNAL));
    }
  }

  fn create_stream(self: &Arc<Self>, id: u32) -> Arc<StreamShared> {
    let opts = self.options;
    let max_chunk = WRITE_CHUNK_TARGET
      .min(opts.initial_stream_window.max(1) as usize)
      .min(opts.initial_connection_window.max(1) as usize)
      .clamp(1, MUX_MAX_FRAME_PAYLOAD);
    let update_threshold = (opts.initial_stream_window / 4)
      .clamp(1, STREAM_UPDATE_THRESHOLD_CAP)
      .max(1);
    Arc::new(StreamShared {
      id,
      shared: Arc::downgrade(self),
      send: Arc::new(Semaphore::new(opts.initial_stream_window as usize)),
      recv_available: AtomicU32::new(opts.initial_stream_window),
      pending_window_update: AtomicU32::new(0),
      update_threshold,
      inbound: Mutex::new(Inbound::default()),
      events: watch::channel(0u64).0,
      local_fin: AtomicBool::new(false),
      remote_fin: AtomicBool::new(false),
      reset: AtomicBool::new(false),
      max_chunk,
    })
  }
}

/// 多路复用数据连接传输抽象（TLS 流或测试 duplex）。
pub trait MuxIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> MuxIo for T {}

/// 服务端已读出首帧 `MuxBind`、等待上层校验会话/token 的握手对象。
pub struct MuxServerHandshake {
  pub bind: MuxBind,
  pub transport: Box<dyn MuxIo>,
  pub leftover: Vec<u8>,
}

impl MuxServerHandshake {
  /// 校验通过后回 `BindAck` 并启动连接引擎。
  pub async fn accept(
    mut self,
    connection_id: u32,
    options: MuxOptions,
  ) -> Result<MuxConnection, IoError> {
    let max_streams = options.max_streams.min(self.bind.max_streams).max(1);
    let ack = MuxBindAck {
      connection_id,
      max_streams,
      initial_connection_window: options.initial_connection_window,
    };
    let frame = MuxFrame::new(0, MuxFrameType::BindAck, 0, ack.encode());
    let bytes = frame.encode().map_err(IoError::Protocol)?;
    self.transport.write_all(&bytes).await?;
    self.transport.flush().await?;
    let opts = MuxOptions {
      max_streams,
      ..options
    };
    Ok(MuxConnection::start_with_leftover(
      self.transport,
      true,
      opts,
      self.leftover,
    ))
  }

  /// 校验失败时尽力发送 `Goaway(code)` 并关闭底层连接。
  pub async fn reject(mut self, code: u32) {
    let frame = MuxFrame::new(0, MuxFrameType::Goaway, MUX_FLAG_ERR, encode_u32(code));
    if let Ok(bytes) = frame.encode() {
      let _ = self.transport.write_all(&bytes).await;
      let _ = self.transport.flush().await;
    }
    let _ = self.transport.shutdown().await;
  }
}

/// 客户端发起 `MuxBind`/`MuxBindAck` 握手并返回已绑定的连接引擎。
pub async fn connect_mux<S>(
  mut transport: S,
  bind: MuxBind,
  options: MuxOptions,
) -> Result<(MuxConnection, MuxBindAck), IoError>
where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let frame = MuxFrame::new(0, MuxFrameType::Bind, 0, bind.encode());
  let bytes = frame.encode().map_err(IoError::Protocol)?;
  transport.write_all(&bytes).await?;
  transport.flush().await?;
  let mut decoder = MuxStreamDecoder::new();
  let mut buf = [0u8; 4096];
  let first = loop {
    if let Some(frame) = decoder.try_next().map_err(IoError::Protocol)? {
      break frame;
    }
    let n = transport.read(&mut buf).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    decoder.push(&buf[..n]);
  };
  if first.kind != MuxFrameType::BindAck || first.stream_id != 0 {
    return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
      format!("expected MuxBindAck, got {:?}", first.kind),
    )));
  }
  let ack = MuxBindAck::decode(&first.payload).map_err(IoError::Protocol)?;
  if ack.max_streams == 0 || ack.max_streams > MUX_MAX_STREAMS_PER_CONNECTION {
    return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
      "mux bind_ack invalid max_streams".into(),
    )));
  }
  let max_streams = options.max_streams.min(ack.max_streams).max(1);
  let opts = MuxOptions {
    max_streams,
    ..options
  };
  let leftover = decoder.drain_buffered();
  Ok((
    MuxConnection::start_with_leftover(transport, false, opts, leftover),
    ack,
  ))
}

/// 服务端读取 mux 数据连接首帧（必须是 `MuxBind`），返回解析结果与预读余量。
pub async fn read_mux_bind<S>(transport: &mut S) -> Result<(MuxBind, Vec<u8>), IoError>
where
  S: AsyncRead + Unpin,
{
  let mut decoder = MuxStreamDecoder::new();
  let mut buf = [0u8; 4096];
  let first = loop {
    if let Some(frame) = decoder.try_next().map_err(IoError::Protocol)? {
      break frame;
    }
    let n = transport.read(&mut buf).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    decoder.push(&buf[..n]);
  };
  if first.kind != MuxFrameType::Bind || first.stream_id != 0 {
    return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
      "mux data connection first frame must be Bind".into(),
    )));
  }
  let bind = MuxBind::decode(&first.payload).map_err(IoError::Protocol)?;
  Ok((bind, decoder.drain_buffered()))
}

/// 服务端 accept 到的入站逻辑流。
pub struct MuxIncoming {
  pub stream_id: u32,
  pub tunnel_key: TunnelKey,
  pub stream: MuxStream,
}

pub struct MuxConnection {
  shared: Arc<MuxShared>,
  incoming_rx: mpsc::Receiver<MuxIncoming>,
  is_server: bool,
  tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for MuxConnection {
  fn drop(&mut self) {
    self.shared.close_all();
    for t in &self.tasks {
      t.abort();
    }
  }
}

impl MuxConnection {
  /// 启动多路复用连接（reader/writer 任务）。绑定握手（MuxBind）由调用方在握手阶段完成。
  pub fn start<S>(io: S, is_server: bool, options: MuxOptions) -> Self
  where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
  {
    Self::start_with_leftover(io, is_server, options, Vec::new())
  }

  /// 同 [`Self::start`]，但允许把握手阶段已预读的字节交给 reader 先处理。
  pub fn start_with_leftover<S>(
    io: S,
    is_server: bool,
    options: MuxOptions,
    leftover: Vec<u8>,
  ) -> Self
  where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
  {
    let (frame_tx, frame_rx) = mpsc::channel(FRAME_QUEUE_CAPACITY);
    let (incoming_tx, incoming_rx) = mpsc::channel(INCOMING_QUEUE_CAPACITY);
    let shared = Arc::new(MuxShared {
      frame_tx,
      streams: Mutex::new(HashMap::new()),
      pending_opens: Mutex::new(HashMap::new()),
      conn_send: Arc::new(Semaphore::new(options.initial_connection_window as usize)),
      conn_recv_available: AtomicU32::new(options.initial_connection_window),
      pending_conn_update: AtomicU32::new(0),
      conn_update_threshold: (options.initial_connection_window / 4)
        .clamp(1, CONN_UPDATE_THRESHOLD_CAP),
      options,
      closed: AtomicBool::new(false),
    });
    let (read_half, write_half) = tokio::io::split(io);
    let shared_r = shared.clone();
    let reader = tokio::spawn(async move {
      run_reader(read_half, shared_r, incoming_tx, leftover).await;
    });
    let shared_w = shared.clone();
    let writer = tokio::spawn(async move {
      run_writer(write_half, frame_rx, shared_w).await;
    });
    Self {
      shared,
      incoming_rx,
      is_server,
      tasks: vec![reader, writer],
    }
  }

  pub fn is_server(&self) -> bool {
    self.is_server
  }

  pub fn active_streams(&self) -> usize {
    self
      .shared
      .streams
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .len()
  }

  pub fn is_closed(&self) -> bool {
    self.shared.closed.load(Ordering::Acquire)
  }

  /// 服务端接收下一个入站流（由对端 MUX_OPEN 创建）。
  pub async fn accept(&mut self) -> Option<MuxIncoming> {
    self.incoming_rx.recv().await
  }

  /// 客户端打开一个逻辑流（必须使用服务端分配且尚未占用的 stream_id）。
  pub async fn open_stream(
    &self,
    stream_id: u32,
    tunnel_key: TunnelKey,
  ) -> Result<MuxStream, IoError> {
    if stream_id == 0 {
      return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
        "mux stream_id must be non-zero".into(),
      )));
    }
    let stream = {
      let mut streams = self
        .shared
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      if streams.contains_key(&stream_id) {
        return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
          "duplicate mux stream_id".into(),
        )));
      }
      if streams.len() >= self.shared.options.max_streams as usize {
        return Err(IoError::Unsupported);
      }
      let s = self.shared.create_stream(stream_id);
      streams.insert(stream_id, s.clone());
      s
    };
    let (tx, rx) = oneshot::channel();
    self
      .shared
      .pending_opens
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .insert(stream_id, tx);
    let open = MuxFrame::new(
      stream_id,
      MuxFrameType::Open,
      0,
      encode_open_payload(&tunnel_key),
    );
    if let Err(e) = self.shared.send_frame(open).await {
      self
        .shared
        .pending_opens
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&stream_id);
      self
        .shared
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&stream_id);
      return Err(e);
    }
    match rx.await {
      Ok(Ok(())) => Ok(MuxStream { shared: stream }),
      Ok(Err(code)) => {
        self
          .shared
          .streams
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .remove(&stream_id);
        Err(IoError::Protocol(intrax_core::IntraxError::StreamClosed {
          stream_id: code,
        }))
      }
      Err(_) => {
        self
          .shared
          .streams
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .remove(&stream_id);
        Err(IoError::Closed)
      }
    }
  }

  /// 主动关闭连接（发送 GOAWAY 后关闭底层任务）。
  pub async fn shutdown(&self, code: u32) {
    if !self.shared.closed.swap(true, Ordering::AcqRel) {
      let _ = self
        .shared
        .frame_tx
        .send(MuxFrame::new(
          0,
          MuxFrameType::Goaway,
          intrax_core::mux::MUX_FLAG_ERR,
          encode_u32(code),
        ))
        .await;
    }
    let streams: Vec<Arc<StreamShared>> = self
      .shared
      .streams
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .values()
      .cloned()
      .collect();
    for s in streams {
      s.mark_reset(code);
    }
  }
}

async fn run_writer<S: AsyncWrite + Unpin>(
  mut write: S,
  mut rx: mpsc::Receiver<MuxFrame>,
  shared: Arc<MuxShared>,
) {
  let mut batch = Vec::with_capacity(WRITE_BATCH_MAX_BYTES.min(128 * 1024));
  loop {
    let Some(frame) = rx.recv().await else {
      break;
    };
    batch.clear();
    let mut current = Some(frame);
    let mut disconnected = false;
    while let Some(frame) = current.take() {
      let frame_len = MUX_HEADER_LEN + frame.payload.len();
      if !batch.is_empty() && batch.len() + frame_len > WRITE_BATCH_MAX_BYTES {
        if write.write_all(&batch).await.is_err() {
          shared.close_all();
          return;
        }
        batch.clear();
      }
      if frame.encode_into(&mut batch).is_err() {
        shared.close_all();
        return;
      }
      if batch.len() < WRITE_BATCH_MAX_BYTES {
        match rx.try_recv() {
          Ok(next) => current = Some(next),
          Err(mpsc::error::TryRecvError::Empty) => break,
          Err(mpsc::error::TryRecvError::Disconnected) => {
            disconnected = true;
            break;
          }
        }
      }
    }
    if write.write_all(&batch).await.is_err() {
      shared.close_all();
      return;
    }
    if write.flush().await.is_err() {
      shared.close_all();
      return;
    }
    if disconnected {
      break;
    }
  }
}

async fn process_decoder(
  decoder: &mut MuxStreamDecoder,
  shared: &Arc<MuxShared>,
  incoming_tx: &mpsc::Sender<MuxIncoming>,
) -> bool {
  loop {
    match decoder.try_next() {
      Ok(Some(frame)) => {
        if !handle_frame(shared, incoming_tx, frame).await {
          return false;
        }
      }
      Ok(None) => return true,
      Err(e) => {
        tracing::debug!("mux decode error: {e}");
        return false;
      }
    }
  }
}

async fn run_reader<S: AsyncRead + Unpin>(
  mut read: S,
  shared: Arc<MuxShared>,
  incoming_tx: mpsc::Sender<MuxIncoming>,
  leftover: Vec<u8>,
) {
  let mut decoder = MuxStreamDecoder::new();
  if !leftover.is_empty() {
    decoder.push(&leftover);
    if !process_decoder(&mut decoder, &shared, &incoming_tx).await {
      shared.close_all();
      return;
    }
  }
  // 每次最多读 64 KiB 帧 + 帧头，减少 TLS/任务唤醒次数。
  let mut buf = vec![0u8; MUX_MAX_FRAME_PAYLOAD + MUX_HEADER_LEN];
  loop {
    let n = match read.read(&mut buf).await {
      Ok(0) | Err(_) => break,
      Ok(n) => n,
    };
    decoder.push(&buf[..n]);
    if !process_decoder(&mut decoder, &shared, &incoming_tx).await {
      shared.close_all();
      return;
    }
    if decoder.buffered_len() > MUX_MAX_FRAME_PAYLOAD * 2 {
      shared.close_all();
      return;
    }
  }
  shared.close_all();
}

async fn handle_frame(
  shared: &Arc<MuxShared>,
  incoming_tx: &mpsc::Sender<MuxIncoming>,
  frame: MuxFrame,
) -> bool {
  match frame.kind {
    MuxFrameType::Open => {
      let sid = frame.stream_id;
      let key = match decode_open_payload(&frame.payload) {
        Ok(k) => k,
        Err(_) => {
          let _ = shared
            .send_frame(MuxFrame::new(
              sid,
              MuxFrameType::Reset,
              0,
              encode_u32(MUX_ERR_PROTOCOL),
            ))
            .await;
          return true;
        }
      };
      let stream = {
        let mut streams = shared.streams.lock().unwrap_or_else(|e| e.into_inner());
        if sid == 0
          || streams.contains_key(&sid)
          || streams.len() >= shared.options.max_streams as usize
        {
          None
        } else {
          let s = shared.create_stream(sid);
          streams.insert(sid, s.clone());
          Some(s)
        }
      };
      let Some(stream_shared) = stream else {
        let code = if sid == 0 {
          MUX_ERR_PROTOCOL
        } else {
          MUX_ERR_STREAM_LIMIT
        };
        let _ = shared
          .send_frame(MuxFrame::new(sid, MuxFrameType::Reset, 0, encode_u32(code)))
          .await;
        return true;
      };
      if shared.options.auto_ack_open {
        let ack = MuxFrame::new(
          sid,
          MuxFrameType::OpenAck,
          0,
          encode_u32(shared.options.initial_stream_window),
        );
        if shared.send_frame(ack).await.is_err() {
          return false;
        }
      }
      let incoming = MuxIncoming {
        stream_id: sid,
        tunnel_key: key,
        stream: MuxStream {
          shared: stream_shared,
        },
      };
      if incoming_tx.send(incoming).await.is_err() {
        return false;
      }
    }
    MuxFrameType::OpenAck => {
      if let Some(tx) = shared
        .pending_opens
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&frame.stream_id)
      {
        let _ = tx.send(Ok(()));
      }
    }
    MuxFrameType::Data => {
      let sid = frame.stream_id;
      let payload = frame.payload;
      let len = payload.len() as u32;
      if len == 0 {
        return true;
      }
      let Some(stream) = shared
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&sid)
        .cloned()
      else {
        let _ = shared
          .send_frame(MuxFrame::new(
            sid,
            MuxFrameType::Reset,
            0,
            encode_u32(MUX_ERR_CANCELLED),
          ))
          .await;
        return true;
      };
      // 流级 + 连接级接收窗口校验：CAS 扣减，避免与读任务 fetch_add 归还窗口竞态丢额度。
      let ok = if try_consume_window(&stream.recv_available, len) {
        if try_consume_window(&shared.conn_recv_available, len) {
          let mut q = stream.inbound.lock().unwrap_or_else(|e| e.into_inner());
          q.push_chunk(payload);
          true
        } else {
          stream.recv_available.fetch_add(len, Ordering::AcqRel);
          false
        }
      } else {
        false
      };
      if !ok {
        stream.mark_reset(MUX_ERR_FLOW_CONTROL);
        let _ = shared
          .send_frame(MuxFrame::new(
            sid,
            MuxFrameType::Reset,
            0,
            encode_u32(MUX_ERR_FLOW_CONTROL),
          ))
          .await;
        return true;
      }
      stream.notify_event();
    }
    MuxFrameType::WindowUpdate => {
      let inc = match decode_u32(&frame.payload) {
        Ok(v) if v > 0 => v,
        _ => return false,
      };
      if frame.stream_id == 0 {
        let allowed = shared
          .options
          .initial_connection_window
          .saturating_sub(shared.conn_send.available_permits() as u32);
        let add = inc.min(allowed);
        if add > 0 {
          shared.conn_send.add_permits(add as usize);
        }
      } else {
        let stream = shared
          .streams
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .get(&frame.stream_id)
          .cloned();
        if let Some(stream) = stream {
          let allowed = shared
            .options
            .initial_stream_window
            .saturating_sub(stream.send.available_permits() as u32);
          let add = inc.min(allowed);
          if add > 0 {
            stream.send.add_permits(add as usize);
          }
        }
      }
    }
    MuxFrameType::Fin => {
      let stream = shared
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&frame.stream_id)
        .cloned();
      if let Some(stream) = stream {
        stream.mark_remote_eof();
      }
    }
    MuxFrameType::Reset => {
      let code = decode_u32(&frame.payload).unwrap_or(MUX_ERR_CANCELLED);
      let stream = shared
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&frame.stream_id)
        .cloned();
      if let Some(stream) = stream {
        stream.mark_reset(code);
      }
      if let Some(tx) = shared
        .pending_opens
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&frame.stream_id)
      {
        let _ = tx.send(Err(code));
      }
    }
    MuxFrameType::Goaway => {
      return false;
    }
    MuxFrameType::Ping => {
      let _ = shared
        .send_frame(MuxFrame::new(
          0,
          MuxFrameType::Ping,
          intrax_core::mux::MUX_FLAG_ACK,
          frame.payload,
        ))
        .await;
    }
    MuxFrameType::Bind | MuxFrameType::BindAck => {
      // 绑定握手由上层处理；连接建立后不再接受绑定帧。
      return false;
    }
  }
  true
}

impl StreamShared {
  async fn read_bytes(&self, buf: &mut [u8]) -> Result<usize, IoError> {
    if buf.is_empty() {
      return Ok(0);
    }
    let mut events = self.events.subscribe();
    loop {
      let (chunk_len, eof) = {
        let mut q = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(code) = q.reset {
          return Err(IoError::Protocol(intrax_core::IntraxError::StreamClosed {
            stream_id: code,
          }));
        }
        if q.queued > 0 {
          let n = q.read_into(buf);
          (Some(n), false)
        } else {
          (None, q.eof)
        }
      };
      if let Some(n) = chunk_len {
        let n32 = n as u32;
        // 归还本地接收窗口；合并 WINDOW_UPDATE，避免每次 16K 读发送两帧。
        self.recv_available.fetch_add(n32, Ordering::AcqRel);
        let pending = self.pending_window_update.fetch_add(n32, Ordering::AcqRel) + n32;
        let stream_update = if pending >= self.update_threshold {
          let inc = self.pending_window_update.swap(0, Ordering::AcqRel);
          (inc > 0).then_some(inc)
        } else {
          None
        };
        if let Some(shared) = self.shared.upgrade() {
          shared.conn_recv_available.fetch_add(n32, Ordering::AcqRel);
          let conn_pending = shared.pending_conn_update.fetch_add(n32, Ordering::AcqRel) + n32;
          let conn_update = if conn_pending >= shared.conn_update_threshold {
            let inc = shared.pending_conn_update.swap(0, Ordering::AcqRel);
            (inc > 0).then_some(inc)
          } else {
            None
          };
          if let Some(inc) = stream_update {
            let _ = self
              .send_frame(MuxFrame::new(
                self.id,
                MuxFrameType::WindowUpdate,
                0,
                encode_u32(inc),
              ))
              .await;
          }
          if let Some(inc) = conn_update {
            let _ = shared
              .send_frame(MuxFrame::new(
                0,
                MuxFrameType::WindowUpdate,
                0,
                encode_u32(inc),
              ))
              .await;
          }
        }
        return Ok(n);
      }
      if eof {
        return Ok(0);
      }
      if events.changed().await.is_err() {
        return Err(IoError::Closed);
      }
    }
  }

  async fn write_bytes(&self, buf: &[u8]) -> Result<(), IoError> {
    let Some(shared) = self.shared.upgrade() else {
      return Err(IoError::Closed);
    };
    let mut off = 0usize;
    while off < buf.len() {
      if self.reset.load(Ordering::Acquire) || shared.closed.load(Ordering::Acquire) {
        return Err(IoError::Closed);
      }
      if self.local_fin.load(Ordering::Acquire) {
        return Err(IoError::Closed);
      }
      let want = (buf.len() - off).min(self.max_chunk);
      let stream_perm = self
        .send
        .clone()
        .acquire_many_owned(want as u32)
        .await
        .map_err(|_| IoError::Closed)?;
      let conn_perm = match shared
        .conn_send
        .clone()
        .acquire_many_owned(want as u32)
        .await
      {
        Ok(p) => p,
        Err(_) => return Err(IoError::Closed),
      };
      if self.reset.load(Ordering::Acquire)
        || shared.closed.load(Ordering::Acquire)
        || self.local_fin.load(Ordering::Acquire)
      {
        drop(stream_perm);
        drop(conn_perm);
        return Err(IoError::Closed);
      }
      let frame = MuxFrame::new(
        self.id,
        MuxFrameType::Data,
        0,
        buf[off..off + want].to_vec(),
      );
      if let Err(e) = shared.send_frame(frame).await {
        drop(stream_perm);
        drop(conn_perm);
        return Err(e);
      }
      // permit 在帧成功写入前已经扣减窗口；接收方通过 WINDOW_UPDATE 补充。
      stream_perm.forget();
      conn_perm.forget();
      off += want;
    }
    Ok(())
  }

  async fn shutdown_write(&self) -> Result<(), IoError> {
    if self.local_fin.swap(true, Ordering::AcqRel) {
      return Ok(());
    }
    let res = self
      .send_frame(MuxFrame::new(
        self.id,
        MuxFrameType::Fin,
        MUX_FLAG_FIN,
        vec![],
      ))
      .await;
    self.maybe_cleanup();
    res
  }

  fn reset_stream(&self, code: u32) {
    self.mark_reset(code);
    if let Some(shared) = self.shared.upgrade() {
      shared.send_frame_nonblocking(MuxFrame::new(
        self.id,
        MuxFrameType::Reset,
        0,
        encode_u32(code),
      ));
    }
  }
}

/// 多路复用逻辑流（实现 `DataStream`）。
pub struct MuxStream {
  shared: Arc<StreamShared>,
}

impl MuxStream {
  pub fn stream_id(&self) -> u32 {
    self.shared.id
  }

  pub fn reset(&self, code: u32) {
    self.shared.reset_stream(code);
  }

  /// 服务端 pending 校验通过后回 OPEN_ACK（仅 auto_ack_open=false 时使用）。
  pub async fn accept_open(&self) -> Result<(), IoError> {
    let Some(shared) = self.shared.shared.upgrade() else {
      return Err(IoError::Closed);
    };
    shared
      .send_frame(MuxFrame::new(
        self.shared.id,
        MuxFrameType::OpenAck,
        0,
        encode_u32(shared.options.initial_stream_window),
      ))
      .await
  }

  /// 服务端 pending 校验失败：标记本地 RESET 并回 RESET(code)，不发送 OPEN_ACK。
  pub async fn reject_open(&self, code: u32) {
    self.shared.mark_reset(code);
    if let Some(shared) = self.shared.shared.upgrade() {
      let _ = shared
        .send_frame(MuxFrame::new(
          self.shared.id,
          MuxFrameType::Reset,
          0,
          encode_u32(code),
        ))
        .await;
    }
  }

  pub fn inbound_queued(&self) -> usize {
    self
      .shared
      .inbound
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .queued
  }
}

pub struct MuxRead {
  shared: Arc<StreamShared>,
}

pub struct MuxWrite {
  shared: Arc<StreamShared>,
}

impl Drop for MuxRead {
  fn drop(&mut self) {
    // 读半部在未收到对端 FIN 时被丢弃，说明调用方已放弃该流（如 relay 错误/取消）；
    // 主动 RESET 以释放对端写窗口与流表资源。
    if !self.shared.remote_fin.load(Ordering::Acquire) && !self.shared.reset.load(Ordering::Acquire)
    {
      self.shared.reset_stream(MUX_ERR_CANCELLED);
    }
  }
}

impl Drop for MuxWrite {
  fn drop(&mut self) {
    // 未显式 shutdown（FIN）即丢弃写半部，视为取消整条流。
    if !self.shared.local_fin.load(Ordering::Acquire) && !self.shared.reset.load(Ordering::Acquire)
    {
      self.shared.reset_stream(MUX_ERR_CANCELLED);
    }
  }
}

#[async_trait]
impl DataRead for MuxRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    self.shared.read_bytes(buf).await
  }
}

#[async_trait]
impl DataWrite for MuxWrite {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.shared.write_bytes(buf).await
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.shared.shutdown_write().await
  }
}

#[async_trait]
impl DataStream for MuxStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    self.shared.read_bytes(buf).await
  }

  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.shared.write_bytes(buf).await
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.shared.shutdown_write().await
  }

  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    let shared = self.shared;
    (
      Box::new(MuxRead {
        shared: shared.clone(),
      }),
      Box::new(MuxWrite { shared }),
    )
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::TunnelSelector;
  use intrax_core::TunnelType;
  use intrax_core::mux::MUX_ERR_UNKNOWN_STREAM;
  use std::time::Duration;

  fn key(port: u16) -> TunnelKey {
    TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(port),
    }
  }

  fn small_opts() -> MuxOptions {
    MuxOptions {
      max_streams: 8,
      initial_stream_window: 4096,
      initial_connection_window: 16384,
      auto_ack_open: true,
    }
  }

  #[tokio::test]
  async fn open_accept_echo_with_flow_control() {
    let (a, b) = tokio::io::duplex(4096);
    let client = MuxConnection::start(a, false, small_opts());
    let mut server = MuxConnection::start(b, true, small_opts());
    let k = key(2222);
    let k_client = k.clone();
    let client_task = tokio::spawn(async move {
      let s = client.open_stream(1, k_client).await.unwrap();
      assert_eq!(s.stream_id(), 1);
      let payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
      let expected = payload.clone();
      let (mut r, mut w) = Box::new(s).split();
      let (w_res, r_res) = tokio::join!(
        async {
          w.write(&payload).await.unwrap();
          w.shutdown().await.unwrap();
        },
        async {
          let mut got = vec![0u8; expected.len()];
          let mut off = 0;
          while off < got.len() {
            let n = r.read(&mut got[off..]).await.unwrap();
            assert!(n > 0);
            off += n;
          }
          assert_eq!(got, expected);
          assert_eq!(r.read(&mut [0u8; 8]).await.unwrap(), 0);
        }
      );
      let _ = (w_res, r_res);
    });
    let inc = tokio::time::timeout(Duration::from_secs(5), server.accept())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(inc.stream_id, 1);
    assert_eq!(inc.tunnel_key, k);
    let mut stream = inc.stream;
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
      let n = stream.read(&mut buf).await.unwrap();
      if n == 0 {
        break;
      }
      got.extend_from_slice(&buf[..n]);
      stream.write(&buf[..n]).await.unwrap();
    }
    stream.shutdown().await.unwrap();
    assert_eq!(got.len(), 100_000);
    assert_eq!(
      got,
      (0..100_000).map(|i| (i % 251) as u8).collect::<Vec<_>>()
    );
    tokio::time::timeout(Duration::from_secs(5), client_task)
      .await
      .unwrap()
      .unwrap();
  }

  #[tokio::test]
  async fn multiple_streams_and_stream_limit() {
    let (a, b) = tokio::io::duplex(8192);
    let client = MuxConnection::start(a, false, small_opts());
    let mut server = MuxConnection::start(b, true, small_opts());
    let mut client_streams = Vec::new();
    for id in 1..=4u32 {
      client_streams.push(client.open_stream(id, key(2000 + id as u16)).await.unwrap());
    }
    let mut server_streams = Vec::new();
    for _ in 1..=4 {
      server_streams.push(server.accept().await.unwrap().stream);
    }
    // 交错读写多个流
    for (ci, si) in client_streams.iter_mut().zip(server_streams.iter_mut()) {
      ci.write(b"ping").await.unwrap();
      let mut b1 = [0u8; 4];
      assert_eq!(si.read(&mut b1).await.unwrap(), 4);
      assert_eq!(&b1, b"ping");
      si.write(b"pong").await.unwrap();
      let mut b2 = [0u8; 4];
      assert_eq!(ci.read(&mut b2).await.unwrap(), 4);
      assert_eq!(&b2, b"pong");
    }
  }

  #[tokio::test]
  async fn additional_streams_rejected_beyond_limit() {
    let (a, b) = tokio::io::duplex(4096);
    let client = MuxConnection::start(a, false, small_opts());
    let mut server = MuxConnection::start(b, true, small_opts());
    let mut streams = Vec::new();
    for id in 1..=8u32 {
      streams.push(client.open_stream(id, key(2000 + id as u16)).await.unwrap());
    }
    // 前 8 个已接受，第 9 个受客户端 max_streams 限制直接拒绝
    assert!(matches!(
      client.open_stream(9, key(2009)).await,
      Err(IoError::Unsupported)
    ));
    // 服务端也收到 8 个流
    let mut accepted = 0;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(50), server.accept()).await {
      accepted += 1;
    }
    assert_eq!(accepted, 8);
  }

  #[tokio::test]
  async fn dropping_stream_halves_resets_peer_and_releases_streams() {
    let (a, b) = tokio::io::duplex(4096);
    let client = MuxConnection::start(a, false, small_opts());
    let mut server = MuxConnection::start(b, true, small_opts());
    let stream = client.open_stream(1, key(2222)).await.unwrap();
    let inc = tokio::time::timeout(Duration::from_secs(2), server.accept())
      .await
      .unwrap()
      .unwrap();
    let (_r, w) = Box::new(inc.stream).split();
    drop(w);
    drop(_r);
    let mut client_stream = stream;
    // RESET 到达后客户端读写都应失败，且两端流表回收
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(Duration::from_secs(2), client_stream.read(&mut buf))
      .await
      .unwrap();
    assert!(err.is_err());
    let mut released = false;
    for _ in 0..50 {
      if client.active_streams() == 0 && server.active_streams() == 0 {
        released = true;
        break;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(released, "streams not released after reset");
  }

  #[tokio::test]
  async fn deferred_open_ack_validates_pending_before_opening_stream() {
    let (a, b) = tokio::io::duplex(4096);
    let client = MuxConnection::start(a, false, small_opts());
    let server_opts = MuxOptions {
      auto_ack_open: false,
      ..small_opts()
    };
    let mut server = MuxConnection::start(b, true, server_opts);

    let open1 = tokio::spawn(async move { client.open_stream(1, key(2222)).await });
    let inc1 = tokio::time::timeout(Duration::from_secs(2), server.accept())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(inc1.stream_id, 1);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
      !open1.is_finished(),
      "client should wait for explicit OpenAck before validation"
    );
    inc1.stream.accept_open().await.unwrap();
    let s1 = tokio::time::timeout(Duration::from_secs(2), open1)
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    assert_eq!(s1.stream_id(), 1);

    // 独立的拒绝路径
    let (a2, b2) = tokio::io::duplex(4096);
    let client2 = MuxConnection::start(a2, false, small_opts());
    let server2_opts = MuxOptions {
      auto_ack_open: false,
      ..small_opts()
    };
    let mut server2 = MuxConnection::start(b2, true, server2_opts);
    let open2 = tokio::spawn(async move { client2.open_stream(2, key(2223)).await });
    let inc2 = tokio::time::timeout(Duration::from_secs(2), server2.accept())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(inc2.stream_id, 2);
    inc2.stream.reject_open(MUX_ERR_UNKNOWN_STREAM).await;
    let err = match tokio::time::timeout(Duration::from_secs(2), open2)
      .await
      .unwrap()
      .unwrap()
    {
      Ok(_) => panic!("rejected open must not succeed"),
      Err(e) => e,
    };
    assert!(matches!(err, IoError::Protocol(_)));
  }

  #[tokio::test]
  async fn large_stream_does_not_starve_small_stream() {
    let (a, b) = tokio::io::duplex(8192);
    let client = MuxConnection::start(a, false, small_opts());
    let mut server = MuxConnection::start(b, true, small_opts());
    let large = client.open_stream(1, key(2222)).await.unwrap();
    let small = client.open_stream(2, key(2223)).await.unwrap();
    let inc1 = server.accept().await.unwrap();
    let inc2 = server.accept().await.unwrap();
    let mut s1 = inc1.stream;
    let mut s2 = inc2.stream;
    let (mut lr, mut lw) = Box::new(large).split();
    let (mut sr, mut sw) = Box::new(small).split();
    let large_echo = tokio::spawn(async move {
      let mut buf = vec![0u8; 8192];
      loop {
        let n = s1.read(&mut buf).await.unwrap();
        if n == 0 {
          break;
        }
        s1.write(&buf[..n]).await.unwrap();
      }
      s1.shutdown().await.unwrap();
    });
    let small_echo = tokio::spawn(async move {
      let mut buf = [0u8; 16];
      for _ in 0..8 {
        let n = s2.read(&mut buf).await.unwrap();
        if n == 0 {
          break;
        }
        s2.write(&buf[..n]).await.unwrap();
      }
    });
    let payload = vec![7u8; 256 * 1024];
    let writer = tokio::spawn(async move {
      lw.write(&payload).await.unwrap();
      lw.shutdown().await.unwrap();
    });
    let reader = tokio::spawn(async move {
      let mut got = vec![0u8; 256 * 1024];
      let mut off = 0;
      while off < got.len() {
        let n = lr.read(&mut got[off..]).await.unwrap();
        assert!(n > 0);
        off += n;
      }
      let _ = lr.read(&mut [0u8; 8]).await;
    });
    // 在大流传输过程中，小流请求应在 2s 内完成（共享连接不被大流独占）
    let small_task = tokio::spawn(async move {
      let mut got = [0u8; 16];
      let mut off = 0;
      let payload = [9u8; 16];
      for _ in 0..8 {
        sw.write(&payload).await.unwrap();
        while off < 16 {
          let n = sr.read(&mut got[off..]).await.unwrap();
          if n == 0 {
            break;
          }
          off += n;
        }
        assert_eq!(off, 16);
        off = 0;
      }
    });
    tokio::time::timeout(Duration::from_secs(2), small_task)
      .await
      .expect("small stream starved by large stream")
      .unwrap();
    writer.await.unwrap();
    reader.await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), large_echo).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), small_echo).await;
  }

  #[tokio::test]
  async fn reset_stream_restores_connection_window_for_discarded_inbound_bytes() {
    let (a, b) = tokio::io::duplex(4096);
    let client = MuxConnection::start(a, false, small_opts());
    let mut server = MuxConnection::start(b, true, small_opts());
    // 连接窗口 16 KiB：若 RESET 丢弃未读数据不归还连接窗口，第 5 个流写入会卡死。
    for sid in 1..=6u32 {
      let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        client.open_stream(sid, key(2222 + sid as u16)),
      )
      .await
      .expect("open timeout")
      .unwrap();
      stream.write(&vec![1u8; 4096]).await.unwrap();
      let inc = tokio::time::timeout(Duration::from_secs(2), server.accept())
        .await
        .expect("accept timeout")
        .unwrap();
      let inc_ready = tokio::time::timeout(Duration::from_secs(2), async {
        while inc.stream.inbound_queued() < 4096 {
          tokio::time::sleep(Duration::from_millis(5)).await;
        }
      })
      .await;
      assert!(inc_ready.is_ok(), "server inbound data timeout");
      let (r, w) = Box::new(inc.stream).split();
      drop(r);
      drop(w);
      drop(stream);
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
  }

  #[test]
  fn try_consume_window_preserves_concurrent_credits() {
    let shared = Arc::new(AtomicU32::new(1024));
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..6 {
      let shared = shared.clone();
      let stop = stop.clone();
      handles.push(std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
          if try_consume_window(&shared, 16) {
            shared.fetch_add(16, Ordering::AcqRel);
          }
        }
      }));
    }
    std::thread::sleep(Duration::from_millis(20));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
      h.join().unwrap();
    }
    assert_eq!(shared.load(Ordering::Acquire), 1024);
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn concurrent_streams_stress_with_small_windows() {
    let opts = MuxOptions {
      max_streams: 16,
      initial_stream_window: 16 * 1024,
      initial_connection_window: 64 * 1024,
      auto_ack_open: true,
    };
    let (a, b) = tokio::io::duplex(64 * 1024);
    let client = MuxConnection::start(a, false, opts);
    let mut server = MuxConnection::start(b, true, opts);
    let mut client_streams = Vec::new();
    for sid in 1..=8u32 {
      client_streams.push(
        client
          .open_stream(sid, key(2200 + sid as u16))
          .await
          .unwrap(),
      );
    }
    let mut server_streams = Vec::new();
    for _ in 0..8 {
      server_streams.push(
        tokio::time::timeout(Duration::from_secs(5), server.accept())
          .await
          .expect("accept timeout")
          .expect("connection closed")
          .stream,
      );
    }
    let mut server_tasks = Vec::new();
    for mut s in server_streams {
      server_tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 1024];
        loop {
          let n = s.read(&mut buf).await?;
          if n == 0 {
            break;
          }
          s.write(&buf[..n]).await?;
        }
        s.shutdown().await?;
        Ok::<(), IoError>(())
      }));
    }
    let mut client_tasks = Vec::new();
    for (idx, cs) in client_streams.into_iter().enumerate() {
      let payload: Vec<u8> = (0..(48 * 1024 + idx * 137))
        .map(|j| ((j * 13 + idx * 7) % 251) as u8)
        .collect();
      let expected = payload.clone();
      client_tasks.push(tokio::spawn(async move {
        let (mut r, mut w) = Box::new(cs).split();
        let (wr, rr) = tokio::join!(
          async {
            w.write(&payload).await.unwrap();
            w.shutdown().await.unwrap();
          },
          async {
            let mut got = vec![0u8; expected.len()];
            let mut off = 0usize;
            while off < got.len() {
              let n = r.read(&mut got[off..]).await.unwrap();
              assert!(n > 0);
              off += n;
            }
            assert_eq!(got, expected);
            assert_eq!(r.read(&mut [0u8; 8]).await.unwrap(), 0);
          }
        );
        let _ = (wr, rr);
      }));
    }
    for t in client_tasks {
      tokio::time::timeout(Duration::from_secs(10), t)
        .await
        .expect("client stress timeout")
        .unwrap();
    }
    for t in server_tasks {
      tokio::time::timeout(Duration::from_secs(10), t)
        .await
        .expect("server stress timeout")
        .unwrap()
        .unwrap();
    }
    let mut released = false;
    for _ in 0..100 {
      if client.active_streams() == 0 && server.active_streams() == 0 {
        released = true;
        break;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
      released,
      "streams not released: client={} server={}",
      client.active_streams(),
      server.active_streams()
    );
  }
}
