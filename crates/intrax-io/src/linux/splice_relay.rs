//! Linux kTLS + splice(2) 零拷贝双向 relay。
//!
//! 隧道侧为 `KtlsTcpStream`（内核 TLS record 层），业务侧为普通 TCP socket。
//! 单向管道 + 非阻塞 splice；控制记录通过 kTLS stream 的 record driver 恢复处理。

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::error::IoError;
use crate::limiter::{TunnelHandle, now_unix};
use crate::linux::stream::{KtlsTcpStream, SpliceRead};

const CHUNK: usize = 32 * 1024;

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

fn make_pipe() -> Result<(OwnedFd, OwnedFd), IoError> {
  let mut fds = [0 as RawFd; 2];
  // SAFETY: fds 是长度 2 的有效数组。
  let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
  if rc != 0 {
    return Err(IoError::Io(std::io::Error::last_os_error()));
  }
  // SAFETY: pipe2 成功返回两个新 fd，转交 OwnedFd 管理生命周期。
  unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn splice_once(fd_in: RawFd, fd_out: RawFd, max: usize) -> std::io::Result<usize> {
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

async fn send_external_all(socket: &TcpStream, data: &[u8]) -> Result<(), IoError> {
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

/// 在 kTLS 隧道流与普通 TCP socket 之间做双向零拷贝转发。
pub async fn relay_splice(
  tunnel: &KtlsTcpStream,
  socket: TcpStream,
  prefix: Vec<u8>,
  meters: SpliceMeters,
) -> Result<(), IoError> {
  let SpliceMeters {
    tunnel_to_socket,
    socket_to_tunnel,
    egress_handles,
  } = meters;

  // socket→tunnel 方向已由路由层读取的前缀（例如 HTTP Host 重写首包）先按序写入。
  if !prefix.is_empty() {
    tunnel.write_all(&prefix).await?;
    add_targets(&socket_to_tunnel, prefix.len() as u64);
  }

  // DataOpen 解析可能多读出少量业务明文，先按 tunnel→socket 方向交付并计量。
  let pending = tunnel.take_pending_plaintext().await;
  if !pending.is_empty() {
    if !egress_handles.is_empty() {
      let now = now_unix();
      if egress_handles.iter().any(|h| h.over_quota(now)) {
        return Err(IoError::Closed);
      }
    }
    send_external_all(&socket, &pending).await?;
    add_targets(&tunnel_to_socket, pending.len() as u64);
    if !egress_handles.is_empty() {
      let now = now_unix();
      for h in &egress_handles {
        h.record_egress(pending.len() as u64, now);
      }
    }
  }

  let ext_fd = socket.as_raw_fd();

  let tunnel_to_socket_fut = async {
    let (pr, pw) = make_pipe()?;
    loop {
      if !egress_handles.is_empty() {
        let now = now_unix();
        if egress_handles.iter().any(|h| h.over_quota(now)) {
          return Err(IoError::Closed);
        }
      }
      match tunnel.splice_read_to_pipe(pw.as_raw_fd(), CHUNK).await? {
        SpliceRead::Eof => {
          // SAFETY: ext_fd 在 socket 生命周期内有效；只关闭写方向以保留反向读取。
          unsafe {
            libc::shutdown(ext_fd, libc::SHUT_WR);
          }
          break;
        }
        SpliceRead::Data(n) => {
          add_targets(&tunnel_to_socket, n as u64);
          if !egress_handles.is_empty() {
            let now = now_unix();
            for h in &egress_handles {
              h.record_egress(n as u64, now);
            }
          }
          let mut remaining = n;
          while remaining > 0 {
            let written = socket
              .async_io(Interest::WRITABLE, || {
                splice_once(pr.as_raw_fd(), ext_fd, remaining)
              })
              .await
              .map_err(IoError::Io)?;
            if written == 0 {
              return Err(IoError::Closed);
            }
            remaining -= written;
          }
        }
      }
    }
    Ok::<(), IoError>(())
  };

  let socket_to_tunnel_fut = async {
    let (pr, pw) = make_pipe()?;
    loop {
      let n = socket
        .async_io(Interest::READABLE, || {
          splice_once(ext_fd, pw.as_raw_fd(), CHUNK)
        })
        .await
        .map_err(IoError::Io)?;
      if n == 0 {
        // 业务侧 EOF：通过 kTLS close_notify 半关闭隧道写方向。
        tunnel.shutdown().await?;
        break;
      }
      add_targets(&socket_to_tunnel, n as u64);
      let mut remaining = n;
      while remaining > 0 {
        let written = tunnel
          .splice_write_from_pipe(pr.as_raw_fd(), remaining)
          .await?;
        if written == 0 {
          return Err(IoError::Closed);
        }
        remaining -= written;
      }
    }
    Ok::<(), IoError>(())
  };

  tokio::try_join!(tunnel_to_socket_fut, socket_to_tunnel_fut)?;
  Ok(())
}
