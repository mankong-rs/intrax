//! kTLS 数据流：内核 TLS record 层 + 控制记录/KeyUpdate/安全使用上限处理。
//!
//! M1 先提供可拆分的异步读写流；后续 M2 在同一 shared state 上接入 splice 调度。

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rustls::client::ClientConnectionData;
use rustls::kernel::KernelConnection;
use rustls::server::ServerConnectionData;
use rustls::{CipherSuite, ConnectionTrafficSecrets};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;

use crate::error::IoError;
use crate::linux::handshake::{ClientHandoff, ServerHandoff};
use crate::linux::ktls::{
  get_rec_seq, install_keys_after_ulp, install_ktls, install_rx, install_tx,
};
use crate::linux::record::{
  RECORD_TYPE_ALERT, RECORD_TYPE_HANDSHAKE, RawRecord, ReceivedRecord, key_update_message,
  parse_alert, try_recv_record, try_recv_record_into, try_send_control_record,
};

const MAX_HANDSHAKE_BUF: usize = 16 * 1024;
const MAX_CONTROL_MESSAGES_PER_RECORD: usize = 32;
const MAX_CONTROL_RECORDS_PER_READ: usize = 64;
const READ_BUF_SIZE: usize = 18 * 1024;
const TX_REKEY_NUMERATOR: u64 = 1;
const TX_REKEY_DENOMINATOR: u64 = 2;
/// 每累计约 256 KiB 明文才查询一次内核 rec_seq，避免每个 TLS record/chunk 都 getsockopt；
/// 相对 TLS1.3 机密性限额（~~2^24.5 records）该检查间隔 << 1/1000，保留足够安全余量。
const LIMIT_CHECK_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpliceRead {
  Data(usize),
  Eof,
}

fn splice_raw(fd_in: RawFd, fd_out: RawFd, max: usize) -> io::Result<usize> {
  let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
  // SAFETY: fd_in/fd_out 由调用方保证有效；偏移指针为空表示使用当前文件位置。
  let rc = unsafe {
    libc::splice(
      fd_in,
      std::ptr::null_mut(),
      fd_out,
      std::ptr::null_mut(),
      max,
      flags,
    )
  };
  if rc < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(rc as usize)
  }
}

pub enum KtlsKernel {
  Client(KernelConnection<ClientConnectionData>),
  Server(KernelConnection<ServerConnectionData>),
}

impl KtlsKernel {
  fn update_tx_secret(&mut self) -> Result<(u64, ConnectionTrafficSecrets), IoError> {
    match self {
      Self::Client(k) => k
        .update_tx_secret()
        .map_err(|e| IoError::Tls(e.to_string())),
      Self::Server(k) => k
        .update_tx_secret()
        .map_err(|e| IoError::Tls(e.to_string())),
    }
  }

  fn update_rx_secret(&mut self) -> Result<(u64, ConnectionTrafficSecrets), IoError> {
    match self {
      Self::Client(k) => k
        .update_rx_secret()
        .map_err(|e| IoError::Tls(e.to_string())),
      Self::Server(k) => k
        .update_rx_secret()
        .map_err(|e| IoError::Tls(e.to_string())),
    }
  }

  fn handle_new_session_ticket(&mut self, payload: &[u8]) -> Result<(), IoError> {
    match self {
      Self::Client(k) => k
        .handle_new_session_ticket(payload)
        .map_err(|e| IoError::Tls(e.to_string())),
      Self::Server(_) => Ok(()),
    }
  }

  fn suite(&self) -> CipherSuite {
    match self {
      Self::Client(k) => k.negotiated_cipher_suite().suite(),
      Self::Server(k) => k.negotiated_cipher_suite().suite(),
    }
  }

  fn confidentiality_limit(&self) -> u64 {
    match self {
      Self::Client(k) => k
        .negotiated_cipher_suite()
        .tls13()
        .map(|s| s.common.confidentiality_limit)
        .unwrap_or(0),
      Self::Server(k) => k
        .negotiated_cipher_suite()
        .tls13()
        .map(|s| s.common.confidentiality_limit)
        .unwrap_or(0),
    }
  }
}

struct RxState {
  pending: Vec<u8>,
  pending_pos: usize,
  hs_buf: Vec<u8>,
  peer_closed: bool,
  recv_buf: Vec<u8>,
}

struct Shared {
  io: AsyncFd<OwnedFd>,
  kernel: Mutex<KtlsKernel>,
  rx: AsyncMutex<RxState>,
  tx_lock: AsyncMutex<()>,
  tx_closed: AtomicBool,
  need_tx_key_update: AtomicBool,
  tx_bytes_since_check: AtomicU64,
  rx_bytes_since_check: AtomicU64,
  suite: CipherSuite,
  confidentiality_limit: u64,
}

fn into_async_fd(stream: TcpStream) -> Result<AsyncFd<OwnedFd>, IoError> {
  let std = stream.into_std().map_err(IoError::Io)?;
  std.set_nonblocking(true).map_err(IoError::Io)?;
  let raw = std.into_raw_fd();
  // SAFETY: into_raw_fd 移交所有权，后续只由 OwnedFd/AsyncFd 关闭。
  let owned = unsafe { OwnedFd::from_raw_fd(raw) };
  // SAFETY: OwnedFd 拥有并保持同一 fd 直到 AsyncFd drop。
  unsafe { AsyncFd::register(owned) }.map_err(|e| IoError::Io(e.into()))
}

impl Shared {
  fn fd(&self) -> RawFd {
    self.io.get_ref().as_raw_fd()
  }

  async fn send_control(&self, record_type: u8, payload: &[u8]) -> Result<(), IoError> {
    let mut sent = 0usize;
    while sent < payload.len() {
      let rest = &payload[sent..];
      let n = self
        .io
        .async_io(Interest::WRITABLE, |inner| {
          try_send_control_record(inner.as_raw_fd(), record_type, rest)
        })
        .await
        .map_err(IoError::Io)?;
      if n == 0 {
        return Err(IoError::Closed);
      }
      sent += n;
    }
    Ok(())
  }

  async fn send_app(&self, data: &[u8]) -> Result<usize, IoError> {
    self
      .io
      .async_io(Interest::WRITABLE, |inner| {
        let fd = inner.as_raw_fd();
        // SAFETY: data 在本次 async_io 调用期间有效。
        let rc = unsafe {
          libc::send(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            libc::MSG_NOSIGNAL,
          )
        };
        if rc < 0 {
          Err(io::Error::last_os_error())
        } else {
          Ok(rc as usize)
        }
      })
      .await
      .map_err(IoError::Io)
  }

  async fn send_key_update(&self, request_update: bool) -> Result<(), IoError> {
    let (seq, secret) = {
      let mut kernel = self.kernel.lock().unwrap_or_else(|e| e.into_inner());
      kernel.update_tx_secret()?
    };
    let msg = key_update_message(request_update);
    // KeyUpdate 在旧 TX 密钥下发送，随后再安装新密钥。
    self
      .send_control(RECORD_TYPE_HANDSHAKE, &msg)
      .await
      .map_err(|e| IoError::Tls(format!("failed to send KeyUpdate: {e}")))?;
    install_tx(self.fd(), &secret, seq)
  }

  fn has_limit(&self) -> bool {
    self.confidentiality_limit != 0 && self.confidentiality_limit != u64::MAX
  }

  fn rx_check_due(&self, n: usize) -> bool {
    if !self.has_limit() {
      return false;
    }
    let cur = self
      .rx_bytes_since_check
      .fetch_add(n as u64, Ordering::Relaxed)
      + n as u64;
    cur >= LIMIT_CHECK_BYTES
  }

  fn rx_check_limit(&self) -> Result<(), IoError> {
    if !self.has_limit() {
      return Ok(());
    }
    self.rx_bytes_since_check.store(0, Ordering::Release);
    let seq = get_rec_seq(self.fd(), false)?;
    if seq >= self.confidentiality_limit {
      return Err(IoError::Tls("RX confidentiality limit reached".into()));
    }
    Ok(())
  }

  async fn maybe_rekey_tx(&self) -> Result<(), IoError> {
    if !self.has_limit() {
      return Ok(());
    }
    let pending = self.tx_bytes_since_check.load(Ordering::Acquire);
    if pending < LIMIT_CHECK_BYTES {
      return Ok(());
    }
    let threshold = self
      .confidentiality_limit
      .saturating_mul(TX_REKEY_NUMERATOR)
      / TX_REKEY_DENOMINATOR;
    let seq = get_rec_seq(self.fd(), true)?;
    self.tx_bytes_since_check.store(0, Ordering::Release);
    if seq >= threshold {
      self.send_key_update(false).await?;
    }
    Ok(())
  }

  async fn handle_control(
    &self,
    rx: &mut RxState,
    record_type: u8,
    payload: Vec<u8>,
  ) -> Result<(), IoError> {
    match record_type {
      RECORD_TYPE_HANDSHAKE => {
        rx.hs_buf.extend_from_slice(&payload);
        if rx.hs_buf.len() > MAX_HANDSHAKE_BUF {
          return Err(IoError::Tls(
            "post-handshake control buffer exceeded".into(),
          ));
        }
        let mut messages = 0usize;
        loop {
          if rx.hs_buf.len() < 4 {
            break;
          }
          let msg_type = rx.hs_buf[0];
          let len = ((rx.hs_buf[1] as usize) << 16)
            | ((rx.hs_buf[2] as usize) << 8)
            | rx.hs_buf[3] as usize;
          if len > MAX_HANDSHAKE_BUF {
            return Err(IoError::Tls("post-handshake message too large".into()));
          }
          if rx.hs_buf.len() < 4 + len {
            break;
          }
          messages += 1;
          if messages > MAX_CONTROL_MESSAGES_PER_RECORD {
            return Err(IoError::Tls(
              "too many post-handshake messages in one record".into(),
            ));
          }
          let body: Vec<u8> = rx.hs_buf.drain(..4 + len).skip(4).collect();
          match msg_type {
            24 => {
              // KeyUpdate: body = [request_update]
              if body.len() != 1 || body[0] > 1 {
                return Err(IoError::Tls("malformed KeyUpdate".into()));
              }
              let request_update = body[0] == 1;
              let (seq, secret) = {
                let mut kernel = self.kernel.lock().unwrap_or_else(|e| e.into_inner());
                kernel.update_rx_secret()?
              };
              install_rx(self.fd(), &secret, seq)?;
              if request_update {
                self.need_tx_key_update.store(true, Ordering::Release);
              }
            }
            4 => {
              // NewSessionTicket：兼容旧端票据；校验后交给 rustls（或丢弃）。
              if body.is_empty() {
                return Err(IoError::Tls("empty NewSessionTicket".into()));
              }
              let mut kernel = self.kernel.lock().unwrap_or_else(|e| e.into_inner());
              kernel.handle_new_session_ticket(&body)?;
            }
            other => {
              return Err(IoError::Tls(format!(
                "unexpected post-handshake message type {other}"
              )));
            }
          }
        }
        Ok(())
      }
      RECORD_TYPE_ALERT => {
        let (level, desc) =
          parse_alert(&payload).ok_or_else(|| IoError::Tls("malformed TLS alert".into()))?;
        if desc == 0 {
          rx.peer_closed = true;
          Ok(())
        } else {
          Err(IoError::Tls(format!(
            "peer TLS alert level={level} desc={desc}"
          )))
        }
      }
      other => Err(IoError::Tls(format!("unexpected TLS control type {other}"))),
    }
  }

  fn force_rx_key_update(&self) -> Result<(), IoError> {
    let (seq, secret) = {
      let mut kernel = self.kernel.lock().unwrap_or_else(|e| e.into_inner());
      kernel.update_rx_secret()?
    };
    install_rx(self.fd(), &secret, seq)?;
    // 未拿到原始 KeyUpdate 记录时保守回应一次更新，保证对端 request_update 得到响应。
    self.need_tx_key_update.store(true, Ordering::Release);
    Ok(())
  }

  /// 内核返回 EKEYEXPIRED 时：优先取 rx_list 中待交付的 KeyUpdate 控制记录；
  /// 若无记录可读则主动派生并安装下一 RX 密钥以解除内核 key_update_pending。
  async fn recover_ekeyexpired(&self, rx: &mut RxState) -> Result<(), IoError> {
    let rec = try_recv_record(self.fd(), &mut rx.recv_buf);
    match rec {
      Ok(ReceivedRecord::Control {
        record_type,
        payload,
      }) => self.handle_control(rx, record_type, payload).await,
      Ok(ReceivedRecord::Application(payload)) => {
        rx.pending = payload;
        rx.pending_pos = 0;
        self.force_rx_key_update()
      }
      Err(e)
        if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EKEYEXPIRED) =>
      {
        self.force_rx_key_update()
      }
      Err(e) => Err(IoError::Io(e)),
    }
  }

  async fn read_app(&self, buf: &mut [u8]) -> Result<usize, IoError> {
    let mut rx = self.rx.lock().await;
    let mut control_records = 0usize;
    loop {
      if rx.pending_pos < rx.pending.len() {
        let n = (rx.pending.len() - rx.pending_pos).min(buf.len());
        buf[..n].copy_from_slice(&rx.pending[rx.pending_pos..rx.pending_pos + n]);
        rx.pending_pos += n;
        if rx.pending_pos == rx.pending.len() {
          rx.pending.clear();
          rx.pending_pos = 0;
        }
        return Ok(n);
      }
      if rx.peer_closed {
        return Ok(0);
      }
      let fd = self.fd();
      // 大缓冲热路径（relay 64 KiB）：recvmsg 直接写入调用方缓冲，避免每 record 分配/二次拷贝。
      if buf.len() >= READ_BUF_SIZE {
        let raw = match try_recv_record_into(fd, &mut buf[..READ_BUF_SIZE]) {
          Ok(r) => r,
          Err(e) if e.raw_os_error() == Some(libc::EKEYEXPIRED) => {
            self.recover_ekeyexpired(&mut rx).await?;
            continue;
          }
          Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            let res = self
              .io
              .async_io(Interest::READABLE, |inner| {
                try_recv_record_into(inner.as_raw_fd(), &mut buf[..READ_BUF_SIZE])
              })
              .await;
            match res {
              Ok(r) => r,
              Err(e) if e.raw_os_error() == Some(libc::EKEYEXPIRED) => {
                self.recover_ekeyexpired(&mut rx).await?;
                continue;
              }
              Err(e) => return Err(IoError::Io(e)),
            }
          }
          Err(e) => return Err(IoError::Io(e)),
        };
        match raw {
          RawRecord::Application(n) => {
            if self.rx_check_due(n) {
              self.rx_check_limit()?;
            }
            return Ok(n);
          }
          RawRecord::Control { record_type, len } => {
            control_records += 1;
            if control_records > MAX_CONTROL_RECORDS_PER_READ {
              return Err(IoError::Tls(
                "too many TLS control records without application data".into(),
              ));
            }
            let payload = buf[..len].to_vec();
            self.handle_control(&mut rx, record_type, payload).await?;
            continue;
          }
        }
      }
      // 小缓冲/握手阶段路径：使用共享 recv_buf 分阶段读取（兼容任意小 buf）。
      let rec = match try_recv_record(fd, &mut rx.recv_buf) {
        Ok(rec) => rec,
        Err(e) if e.raw_os_error() == Some(libc::EKEYEXPIRED) => {
          self.recover_ekeyexpired(&mut rx).await?;
          continue;
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
          let recv_buf = &mut rx.recv_buf;
          let res = self
            .io
            .async_io(Interest::READABLE, |inner| {
              try_recv_record(inner.as_raw_fd(), recv_buf)
            })
            .await;
          match res {
            Ok(rec) => rec,
            Err(e) if e.raw_os_error() == Some(libc::EKEYEXPIRED) => {
              self.recover_ekeyexpired(&mut rx).await?;
              continue;
            }
            Err(e) => return Err(IoError::Io(e)),
          }
        }
        Err(e) => return Err(IoError::Io(e)),
      };
      match rec {
        ReceivedRecord::Application(payload) => {
          if self.rx_check_due(payload.len()) {
            self.rx_check_limit()?;
          }
          rx.pending = payload;
          rx.pending_pos = 0;
        }
        ReceivedRecord::Control {
          record_type,
          payload,
        } => {
          control_records += 1;
          if control_records > MAX_CONTROL_RECORDS_PER_READ {
            return Err(IoError::Tls(
              "too many TLS control records without application data".into(),
            ));
          }
          self.handle_control(&mut rx, record_type, payload).await?;
        }
      }
    }
  }

  async fn write_all(&self, mut data: &[u8]) -> Result<(), IoError> {
    let _guard = self.tx_lock.lock().await;
    if self.tx_closed.load(Ordering::Acquire) {
      return Err(IoError::Closed);
    }
    if self.need_tx_key_update.swap(false, Ordering::AcqRel) {
      self.send_key_update(false).await?;
    }
    self.maybe_rekey_tx().await?;
    let mut written = 0u64;
    while !data.is_empty() {
      let n = self.send_app(data).await?;
      if n == 0 {
        return Err(IoError::Closed);
      }
      data = &data[n..];
      written += n as u64;
    }
    self
      .tx_bytes_since_check
      .fetch_add(written, Ordering::Relaxed);
    self.maybe_rekey_tx().await?;
    Ok(())
  }

  async fn shutdown(&self) -> Result<(), IoError> {
    let _guard = self.tx_lock.lock().await;
    if self.tx_closed.swap(true, Ordering::AcqRel) {
      return Ok(());
    }
    // TLS close_notify (warning level = 1, desc = 0)。
    self.send_control(RECORD_TYPE_ALERT, &[1, 0]).await?;
    let fd = self.fd();
    // SAFETY: fd 有效；shutdown 只关闭写方向。
    let rc = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
    if rc != 0 {
      let e = io::Error::last_os_error();
      if e.raw_os_error() != Some(libc::ENOTCONN) {
        return Err(IoError::Io(e));
      }
    }
    Ok(())
  }

  fn identity_info(&self) -> (CipherSuite, u64) {
    (self.suite, self.confidentiality_limit)
  }
}

pub struct KtlsTcpStream {
  shared: Arc<Shared>,
}

pub struct KtlsRead {
  shared: Arc<Shared>,
}

pub struct KtlsWrite {
  shared: Arc<Shared>,
}

impl KtlsTcpStream {
  fn new(
    stream: TcpStream,
    secrets: &rustls::ExtractedSecrets,
    kernel: KtlsKernel,
    ulp_enabled: bool,
  ) -> Result<Self, IoError> {
    let fd = stream.as_raw_fd();
    let result = if ulp_enabled {
      install_keys_after_ulp(fd, secrets)
    } else {
      install_ktls(fd, secrets)
    };
    result.map_err(|e| IoError::Tls(e.to_string()))?;
    let suite = kernel.suite();
    let confidentiality_limit = kernel.confidentiality_limit();
    let io = into_async_fd(stream)?;
    Ok(Self {
      shared: Arc::new(Shared {
        io,
        kernel: Mutex::new(kernel),
        rx: AsyncMutex::new(RxState {
          pending: Vec::new(),
          pending_pos: 0,
          hs_buf: Vec::new(),
          peer_closed: false,
          recv_buf: vec![0u8; READ_BUF_SIZE],
        }),
        tx_lock: AsyncMutex::new(()),
        tx_closed: AtomicBool::new(false),
        need_tx_key_update: AtomicBool::new(false),
        tx_bytes_since_check: AtomicU64::new(0),
        rx_bytes_since_check: AtomicU64::new(0),
        suite,
        confidentiality_limit,
      }),
    })
  }

  pub fn from_client(handoff: ClientHandoff) -> Result<Self, IoError> {
    if handoff.leftover != 0 {
      return Err(IoError::Tls(format!(
        "buffered input not supported: {}",
        handoff.leftover
      )));
    }
    Self::new(
      handoff.stream,
      &handoff.secrets,
      KtlsKernel::Client(handoff.kernel),
      handoff.ulp_enabled,
    )
  }

  pub fn from_server(handoff: ServerHandoff) -> Result<Self, IoError> {
    if handoff.leftover != 0 {
      return Err(IoError::Tls(format!(
        "buffered input not supported: {}",
        handoff.leftover
      )));
    }
    Self::new(
      handoff.stream,
      &handoff.secrets,
      KtlsKernel::Server(handoff.kernel),
      handoff.ulp_enabled,
    )
  }

  pub fn split(self) -> (KtlsRead, KtlsWrite) {
    let shared = self.shared;
    (
      KtlsRead {
        shared: shared.clone(),
      },
      KtlsWrite { shared },
    )
  }

  pub async fn read(&self, buf: &mut [u8]) -> Result<usize, IoError> {
    self.shared.read_app(buf).await
  }

  pub async fn write_all(&self, data: &[u8]) -> Result<(), IoError> {
    self.shared.write_all(data).await
  }

  pub async fn shutdown(&self) -> Result<(), IoError> {
    self.shared.shutdown().await
  }

  /// 探针使用：验证内核是否支持在已有连接上更新 TX/RX 流量密钥。
  /// 旧内核会对重复 setsockopt(TLS_TX/TLS_RX) 返回 EBUSY（不支持 KeyUpdate）。
  #[doc(hidden)]
  pub fn probe_key_update_support(&self) -> bool {
    let fd = self.shared.fd();
    let mut kernel = self.shared.kernel.lock().unwrap_or_else(|e| e.into_inner());
    let Ok((seq, secret)) = kernel.update_tx_secret() else {
      return false;
    };
    if install_tx(fd, &secret, seq).is_err() {
      return false;
    }
    let Ok((seq, secret)) = kernel.update_rx_secret() else {
      return false;
    };
    install_rx(fd, &secret, seq).is_ok()
  }

  pub fn negotiated_suite(&self) -> (CipherSuite, u64) {
    self.shared.identity_info()
  }

  pub fn raw_fd(&self) -> RawFd {
    self.shared.fd()
  }

  /// 取出已解密但尚未交付的明文（例如 DataOpen 解析余量），用于 splice 首块交付。
  pub async fn take_pending_plaintext(&self) -> Vec<u8> {
    let mut rx = self.shared.rx.lock().await;
    let out = rx.pending[rx.pending_pos..].to_vec();
    rx.pending.clear();
    rx.pending_pos = 0;
    out
  }

  /// 从 kTLS RX 零拷贝搬运到 pipe。遇到控制记录时按内核 `EINVAL` + requeue 语义恢复。
  pub async fn splice_read_to_pipe(
    &self,
    pipe_w: RawFd,
    max: usize,
  ) -> Result<SpliceRead, IoError> {
    let mut rx = self.shared.rx.lock().await;
    let mut control_records = 0usize;
    loop {
      if rx.peer_closed {
        return Ok(SpliceRead::Eof);
      }
      // 先直接做一次非阻塞 splice，避免 kTLS rekey/控制记录场景下仅依赖 readable 事件。
      let res = match splice_raw(self.shared.fd(), pipe_w, max) {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
          self
            .shared
            .io
            .async_io(Interest::READABLE, |inner| {
              splice_raw(inner.as_raw_fd(), pipe_w, max)
            })
            .await
        }
        Err(e) => Err(e),
      };
      match res {
        Ok(0) => {
          return Err(IoError::Tls("peer closed without TLS close_notify".into()));
        }
        Ok(n) => {
          if self.shared.rx_check_due(n) {
            self.shared.rx_check_limit()?;
          }
          return Ok(SpliceRead::Data(n));
        }
        Err(e) if e.raw_os_error() == Some(libc::EKEYEXPIRED) => {
          self.shared.recover_ekeyexpired(&mut rx).await?;
          continue;
        }
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
          // 内核 tls_sw_splice_read 遇到非应用记录会返回 EINVAL 并 requeue；
          // 用 recvmsg 取出控制记录、更新状态后再继续。
          let rec = match try_recv_record(self.shared.fd(), &mut rx.recv_buf) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
              return Err(IoError::Unsupported);
            }
            Err(e) => return Err(IoError::Io(e)),
          };
          match rec {
            ReceivedRecord::Control {
              record_type,
              payload,
            } => {
              control_records += 1;
              if control_records > MAX_CONTROL_RECORDS_PER_READ {
                return Err(IoError::Tls(
                  "too many TLS control records during splice read".into(),
                ));
              }
              self
                .shared
                .handle_control(&mut rx, record_type, payload)
                .await?;
              continue;
            }
            ReceivedRecord::Application(payload) => {
              rx.pending = payload;
              rx.pending_pos = 0;
              return Err(IoError::Unsupported);
            }
          }
        }
        Err(e) => return Err(IoError::Io(e)),
      }
    }
  }

  /// 从 pipe 零拷贝写入 kTLS TX；处理待回应的 KeyUpdate 与 TX 安全预算。
  pub async fn splice_write_from_pipe(&self, pipe_r: RawFd, max: usize) -> Result<usize, IoError> {
    let _guard = self.shared.tx_lock.lock().await;
    if self.shared.tx_closed.load(Ordering::Acquire) {
      return Err(IoError::Closed);
    }
    if self.shared.need_tx_key_update.swap(false, Ordering::AcqRel) {
      self.shared.send_key_update(false).await?;
    }
    self.shared.maybe_rekey_tx().await?;
    let n = self
      .shared
      .io
      .async_io(Interest::WRITABLE, |inner| {
        splice_raw(pipe_r, inner.as_raw_fd(), max)
      })
      .await
      .map_err(|e| match e.raw_os_error() {
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP) => IoError::Unsupported,
        _ => IoError::Io(e),
      })?;
    self
      .shared
      .tx_bytes_since_check
      .fetch_add(n as u64, Ordering::Relaxed);
    self.shared.maybe_rekey_tx().await?;
    Ok(n)
  }

  /// 将已解密但尚未交给业务层的明文放回读取队列（例如 DataOpen 解析时多读的字节）。
  pub async fn prepend_plaintext(&self, bytes: Vec<u8>) -> Result<(), IoError> {
    if bytes.is_empty() {
      return Ok(());
    }
    let mut rx = self.shared.rx.lock().await;
    if rx.pending_pos < rx.pending.len() {
      let mut combined = bytes;
      combined.extend_from_slice(&rx.pending[rx.pending_pos..]);
      rx.pending = combined;
      rx.pending_pos = 0;
    } else {
      rx.pending = bytes;
      rx.pending_pos = 0;
    }
    Ok(())
  }

  /// 从 kTLS 数据连接读取首帧 `DataOpen`，返回字段与多读出的业务明文余量。
  pub async fn read_data_open(&self) -> Result<(intrax_core::msg::DataOpen, Vec<u8>), IoError> {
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
      let n = self.shared.read_app(&mut buf).await?;
      if n == 0 {
        return Err(IoError::Closed);
      }
      dec.push(&buf[..n]);
    }
  }
}

impl KtlsRead {
  pub async fn read(&self, buf: &mut [u8]) -> Result<usize, IoError> {
    self.shared.read_app(buf).await
  }
}

impl KtlsWrite {
  pub async fn write_all(&self, data: &[u8]) -> Result<(), IoError> {
    self.shared.write_all(data).await
  }

  pub async fn shutdown(&self) -> Result<(), IoError> {
    self.shared.shutdown().await
  }
}
