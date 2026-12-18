//! Linux kTLS + splice(2) 零拷贝双向 relay。
//!
//! 隧道侧为 `KtlsTcpStream`（内核 TLS record 层），业务侧为普通 TCP socket。
//! 单向管道 + 非阻塞 splice；控制记录通过 kTLS stream 的 record driver 恢复处理。
//! 运行期遇到已分类的“不支持 splice”错误时，排空 pipe 后在同一连接降级到 kTLS copy。

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::error::IoError;
use crate::limiter::{EgressReservation, TunnelHandle, now_unix, pace_egress};
use crate::linux::stream::{KtlsTcpStream, SpliceRead};

const CHUNK: usize = 128 * 1024;
/// 每方向 pipe 容量目标（内核允许时；失败保持默认 64 KiB）。128 并发约 64 MiB 上限。
const PIPE_SIZE: usize = 256 * 1024;

#[cfg(debug_assertions)]
mod fault {
  use std::sync::atomic::{AtomicBool, Ordering};

  pub static T2S_FALLBACK_ONCE: AtomicBool = AtomicBool::new(false);
  pub static S2T_FALLBACK_ONCE: AtomicBool = AtomicBool::new(false);

  pub fn take(flag: &AtomicBool) -> bool {
    flag.swap(false, Ordering::AcqRel)
  }
}

/// 测试辅助：让下一次 tunnel→socket splice 在 pipe 有待排空数据时降级为 kTLS copy。
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn testing_force_t2s_fallback_once() {
  fault::T2S_FALLBACK_ONCE.store(true, Ordering::Release);
}

/// 测试辅助：让下一次 socket→tunnel splice 在 pipe 有待排空数据时降级为 kTLS copy。
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn testing_force_s2t_fallback_once() {
  fault::S2T_FALLBACK_ONCE.store(true, Ordering::Release);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpliceOutcome {
  /// 运行期是否从 splice 降级到 kTls copy（已保留 pipe 数据）。
  pub fell_back: bool,
}

pub struct SpliceMeters {
  /// 隧道→业务 socket（服务端 egress / 客户端 ingress）。
  pub tunnel_to_socket: Vec<Arc<AtomicU64>>,
  /// 业务 socket→隧道（服务端 ingress / 客户端 egress）。
  pub socket_to_tunnel: Vec<Arc<AtomicU64>>,
  /// 服务端 egress 配额句柄。
  pub egress_handles: Vec<Arc<TunnelHandle>>,
}

fn add_targets(targets: &[Arc<AtomicU64>], n: u64) {
  for t in targets {
    t.fetch_add(n, Ordering::Relaxed);
  }
}

fn classify_splice_error(e: io::Error) -> IoError {
  match e.raw_os_error() {
    Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP) => IoError::Unsupported,
    _ => IoError::Io(e),
  }
}

fn make_pipe() -> Result<(OwnedFd, OwnedFd), IoError> {
  let mut fds = [0 as RawFd; 2];
  // SAFETY: fds 是长度 2 的有效数组。
  let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
  if rc != 0 {
    return Err(IoError::Io(std::io::Error::last_os_error()));
  }
  // SAFETY: pipe2 成功返回两个新 fd，转交 OwnedFd 管理生命周期。
  let pair = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
  // 尝试扩大 pipe 容量以减少 splice/唤醒次数；无权限或内核限制时忽略并保持默认容量。
  // SAFETY: fds[0] 是有效 pipe fd；F_SETPIPE_SZ 失败只影响容量提示。
  let _ = unsafe {
    libc::fcntl(
      pair.0.as_raw_fd(),
      libc::F_SETPIPE_SZ,
      PIPE_SIZE as libc::c_int,
    )
  };
  Ok(pair)
}

fn splice_once(fd_in: RawFd, fd_out: RawFd, max: usize) -> io::Result<usize> {
  let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
  // SAFETY: 调用方保证 fd 有效；偏移参数为 null。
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
    Err(std::io::Error::last_os_error())
  } else {
    Ok(rc as usize)
  }
}

fn shutdown_write(fd: RawFd) {
  // SAFETY: fd 在 socket 生命周期内有效；只关闭写方向以保留反向读取。
  unsafe {
    libc::shutdown(fd, libc::SHUT_WR);
  }
}

async fn socket_write_all(socket: &TcpStream, data: &[u8]) -> Result<(), IoError> {
  let fd = socket.as_raw_fd();
  let mut off = 0usize;
  while off < data.len() {
    let rest = &data[off..];
    let n = socket
      .async_io(Interest::WRITABLE, || {
        // SAFETY: rest 在本次调用期间有效。
        let rc = unsafe {
          libc::send(
            fd,
            rest.as_ptr() as *const libc::c_void,
            rest.len(),
            libc::MSG_NOSIGNAL,
          )
        };
        if rc < 0 {
          Err(std::io::Error::last_os_error())
        } else {
          Ok(rc as usize)
        }
      })
      .await
      .map_err(IoError::Io)?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    off += n;
  }
  Ok(())
}

async fn socket_read_some(socket: &TcpStream, buf: &mut [u8]) -> Result<usize, IoError> {
  loop {
    socket.readable().await.map_err(IoError::Io)?;
    match socket.try_read(buf) {
      Ok(n) => return Ok(n),
      Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
      Err(e) => return Err(IoError::Io(e)),
    }
  }
}

struct PipeState {
  pr: OwnedFd,
  pw: OwnedFd,
  pending: usize,
}

impl PipeState {
  fn new() -> Result<Self, IoError> {
    let (pr, pw) = make_pipe()?;
    Ok(Self { pr, pw, pending: 0 })
  }

  fn drain_pending(&mut self) -> Result<Vec<u8>, IoError> {
    let mut out = vec![0u8; self.pending];
    let mut off = 0usize;
    while off < out.len() {
      // SAFETY: out[off..] 有效，pr 是管道读端。
      let rc = unsafe {
        libc::read(
          self.pr.as_raw_fd(),
          out[off..].as_mut_ptr() as *mut libc::c_void,
          out.len() - off,
        )
      };
      if rc > 0 {
        off += rc as usize;
        continue;
      }
      if rc == 0 {
        return Err(IoError::Closed);
      }
      let e = io::Error::last_os_error();
      if e.kind() == io::ErrorKind::Interrupted {
        continue;
      }
      if e.kind() == io::ErrorKind::WouldBlock {
        return Err(IoError::Io(e));
      }
      return Err(IoError::Io(e));
    }
    self.pending = 0;
    Ok(out)
  }
}

struct T2SState {
  pipe: PipeState,
  eof: bool,
  done: bool,
}

struct S2TState {
  pipe: PipeState,
  eof: bool,
  done: bool,
}

enum Step {
  Continue,
  Done,
  Fallback,
}

async fn step_tunnel_to_socket(
  st: &mut T2SState,
  tunnel: &KtlsTcpStream,
  socket: &TcpStream,
  ext_fd: RawFd,
  meters: &SpliceMeters,
) -> Result<Step, IoError> {
  if st.done {
    return Ok(Step::Done);
  }
  if st.pipe.pending == 0 {
    if st.eof {
      shutdown_write(ext_fd);
      st.done = true;
      return Ok(Step::Done);
    }
    if meters.egress_handles.iter().any(|h| h.has_rate_limit()) {
      return Ok(Step::Fallback);
    }
    let now = now_unix();
    let reservation = EgressReservation::acquire(&meters.egress_handles, CHUNK, now);
    let cap = reservation.amount();
    if cap == 0 {
      return Err(IoError::Closed);
    }
    match tunnel
      .splice_read_to_pipe(st.pipe.pw.as_raw_fd(), cap)
      .await
    {
      Ok(SpliceRead::Eof) => {
        st.eof = true;
        Ok(Step::Continue)
      }
      Ok(SpliceRead::Data(n)) => {
        reservation.commit(n);
        add_targets(&meters.tunnel_to_socket, n as u64);
        st.pipe.pending = st.pipe.pending.saturating_add(n);
        Ok(Step::Continue)
      }
      Err(IoError::Unsupported) => Ok(Step::Fallback),
      Err(e) => Err(e),
    }
  } else {
    #[cfg(debug_assertions)]
    if fault::take(&fault::T2S_FALLBACK_ONCE) {
      return Ok(Step::Fallback);
    }
    let moved = socket
      .async_io(Interest::WRITABLE, || {
        splice_once(st.pipe.pr.as_raw_fd(), ext_fd, st.pipe.pending)
      })
      .await
      .map_err(classify_splice_error)?;
    if moved == 0 {
      return Err(IoError::Closed);
    }
    st.pipe.pending -= moved;
    Ok(Step::Continue)
  }
}

async fn step_socket_to_tunnel(
  st: &mut S2TState,
  tunnel: &KtlsTcpStream,
  socket: &TcpStream,
  ext_fd: RawFd,
  meters: &SpliceMeters,
) -> Result<Step, IoError> {
  if st.done {
    return Ok(Step::Done);
  }
  if st.pipe.pending == 0 {
    if st.eof {
      st.done = true;
      tunnel.shutdown().await?;
      return Ok(Step::Done);
    }
    let n = socket
      .async_io(Interest::READABLE, || {
        splice_once(ext_fd, st.pipe.pw.as_raw_fd(), CHUNK)
      })
      .await
      .map_err(classify_splice_error)?;
    if n == 0 {
      st.eof = true;
      return Ok(Step::Continue);
    }
    add_targets(&meters.socket_to_tunnel, n as u64);
    st.pipe.pending = st.pipe.pending.saturating_add(n);
    Ok(Step::Continue)
  } else {
    #[cfg(debug_assertions)]
    if fault::take(&fault::S2T_FALLBACK_ONCE) {
      return Ok(Step::Fallback);
    }
    let written = tunnel
      .splice_write_from_pipe(st.pipe.pr.as_raw_fd(), st.pipe.pending)
      .await?;
    if written == 0 {
      return Err(IoError::Closed);
    }
    st.pipe.pending -= written;
    Ok(Step::Continue)
  }
}

async fn copy_tunnel_to_socket(
  tunnel: &KtlsTcpStream,
  socket: &TcpStream,
  ext_fd: RawFd,
  meters: &SpliceMeters,
) -> Result<(), IoError> {
  let mut buf = vec![0u8; CHUNK];
  loop {
    let now = now_unix();
    let reservation = EgressReservation::acquire(&meters.egress_handles, buf.len(), now);
    let cap = reservation.amount();
    if cap == 0 {
      return Err(IoError::Closed);
    }
    let n = tunnel.read(&mut buf[..cap]).await?;
    if n == 0 {
      shutdown_write(ext_fd);
      return Ok(());
    }
    reservation.commit(n);
    add_targets(&meters.tunnel_to_socket, n as u64);
    pace_egress(&meters.egress_handles, n as u64).await;
    socket_write_all(socket, &buf[..n]).await?;
  }
}

async fn copy_socket_to_tunnel(
  tunnel: &KtlsTcpStream,
  socket: &TcpStream,
  meters: &SpliceMeters,
) -> Result<(), IoError> {
  let mut buf = vec![0u8; CHUNK];
  loop {
    let n = socket_read_some(socket, &mut buf).await?;
    if n == 0 {
      tunnel.shutdown().await?;
      return Ok(());
    }
    add_targets(&meters.socket_to_tunnel, n as u64);
    tunnel.write_all(&buf[..n]).await?;
  }
}

async fn relay_copy_fallback(
  tunnel: &KtlsTcpStream,
  socket: &TcpStream,
  ext_fd: RawFd,
  meters: &SpliceMeters,
  mut t2s: T2SState,
  mut s2t: S2TState,
) -> Result<(), IoError> {
  let t2s_eof = t2s.eof;
  let s2t_eof = s2t.eof;
  let t2s_pending = t2s.pipe.drain_pending()?;
  let s2t_pending = s2t.pipe.drain_pending()?;
  // pipe 中已计量的字节按原顺序排空，不再重复计数或扣额度；若限额热更新启用了
  // 速率限制，先按新 pacer 施加背压再送达。
  if !t2s_pending.is_empty() {
    pace_egress(&meters.egress_handles, t2s_pending.len() as u64).await;
    socket_write_all(socket, &t2s_pending).await?;
  }
  if !s2t_pending.is_empty() {
    tunnel.write_all(&s2t_pending).await?;
  }
  if t2s_eof {
    shutdown_write(ext_fd);
  }
  if s2t_eof {
    tunnel.shutdown().await?;
  }
  match (t2s_eof, s2t_eof) {
    (true, true) => Ok(()),
    (false, true) => copy_tunnel_to_socket(tunnel, socket, ext_fd, meters).await,
    (true, false) => copy_socket_to_tunnel(tunnel, socket, meters).await,
    (false, false) => tokio::try_join!(
      copy_tunnel_to_socket(tunnel, socket, ext_fd, meters),
      copy_socket_to_tunnel(tunnel, socket, meters)
    )
    .map(|_| ()),
  }
}

/// 在 kTLS 隧道流与普通 TCP socket 之间做双向零拷贝转发。
pub async fn relay_splice(
  tunnel: &KtlsTcpStream,
  socket: TcpStream,
  prefix: Vec<u8>,
  meters: SpliceMeters,
) -> Result<SpliceOutcome, IoError> {
  // socket→tunnel 方向已由路由层读取的前缀（例如 HTTP Host 重写首包）先按序写入。
  if !prefix.is_empty() {
    tunnel.write_all(&prefix).await?;
    add_targets(&meters.socket_to_tunnel, prefix.len() as u64);
  }

  // DataOpen 解析可能多读出少量业务明文，先按 tunnel→socket 方向交付并计量。
  let pending = tunnel.take_pending_plaintext().await;
  if !pending.is_empty() {
    let now = now_unix();
    let reservation = EgressReservation::acquire(&meters.egress_handles, pending.len(), now);
    if reservation.amount() < pending.len() {
      return Err(IoError::Closed);
    }
    reservation.commit(pending.len());
    add_targets(&meters.tunnel_to_socket, pending.len() as u64);
    pace_egress(&meters.egress_handles, pending.len() as u64).await;
    socket_write_all(&socket, &pending).await?;
  }

  let ext_fd = socket.as_raw_fd();
  let mut t2s = T2SState {
    pipe: PipeState::new()?,
    eof: false,
    done: false,
  };
  let mut s2t = S2TState {
    pipe: PipeState::new()?,
    eof: false,
    done: false,
  };

  let mut fallback = false;
  loop {
    if t2s.done && s2t.done {
      break;
    }
    let step = if !t2s.done && !s2t.done {
      tokio::select! {
        r = step_tunnel_to_socket(&mut t2s, tunnel, &socket, ext_fd, &meters) => r,
        r = step_socket_to_tunnel(&mut s2t, tunnel, &socket, ext_fd, &meters) => r,
      }
    } else if !t2s.done {
      step_tunnel_to_socket(&mut t2s, tunnel, &socket, ext_fd, &meters).await
    } else {
      step_socket_to_tunnel(&mut s2t, tunnel, &socket, ext_fd, &meters).await
    };
    match step? {
      Step::Continue => {}
      Step::Done => {}
      Step::Fallback => {
        fallback = true;
        break;
      }
    }
  }

  if fallback {
    relay_copy_fallback(tunnel, &socket, ext_fd, &meters, t2s, s2t).await?;
    return Ok(SpliceOutcome { fell_back: true });
  }
  Ok(SpliceOutcome { fell_back: false })
}
