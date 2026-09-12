//! io_uring 零拷贝转发（仅 Linux，且需 `io-uring` feature）。
//!
//! 通过 `io_uring` 的 `splice` 在两个 socket fd 之间做内核态零拷贝搬运，避免用户态
//! 字节拷贝。非 Linux 或未启用 feature 时 [`try_io_uring_splice`] 返回 `Unsupported`，
//! 调用方应回退到进程内 relay。

#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod sys {
  use io_uring::{IoUring, opcode, types::Fd};
  use std::io;
  use std::os::fd::OwnedFd;
  use std::os::unix::io::{AsRawFd, RawFd};

  const BUF: u32 = 64 * 1024;
  const SPLICE_FLAGS: u32 = (libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) as u32;

  /// 在两个 fd 之间用 io_uring splice 循环搬运，直到对端关闭。返回搬运字节数。
  pub fn splice_relay(rfd: RawFd, wfd: RawFd) -> io::Result<u64> {
    // 需要一个 pipe 作为 splice 中转（splice 要求一端是 pipe）；OwnedFd 存活到函数结束，避免悬空。
    let pipe = make_pipe()?;
    let (pr, pw) = (pipe.0.as_raw_fd(), pipe.1.as_raw_fd());
    let mut ring = IoUring::new(16).map_err(|e| io::Error::other(e))?;
    let mut total: u64 = 0;
    let mut eof = false;
    while !eof {
      // rfd -> pipe 写端
      let read_entry = opcode::Splice::new(Fd(rfd), -1, Fd(pw), -1, BUF)
        .flags(SPLICE_FLAGS)
        .build();
      // pipe 读端 -> wfd
      let write_entry = opcode::Splice::new(Fd(pr), -1, Fd(wfd), -1, BUF)
        .flags(SPLICE_FLAGS)
        .build();
      let mut sq = ring.submission();
      unsafe {
        sq.push(&read_entry).map_err(|e| io::Error::other(e))?;
        sq.push(&write_entry).map_err(|e| io::Error::other(e))?;
      }
      drop(sq);
      ring.submit_and_wait(2).map_err(|e| io::Error::other(e))?;
      let mut cq = ring.completion();
      let mut moved_this_round = 0u64;
      for cqe in cq.by_ref() {
        let res = cqe.result();
        if res < 0 {
          let err = io::Error::from_raw_os_error(-res);
          if matches!(err.kind(), io::ErrorKind::WouldBlock) {
            continue;
          }
          return Err(err);
        }
        moved_this_round += res as u64;
        if res == 0 {
          eof = true;
        }
      }
      total += moved_this_round;
    }
    Ok(total)
  }

  fn make_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as RawFd; 2];
    let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) };
    if ret != 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
  }
}

/// 尝试用 io_uring 在两个 fd 间零拷贝转发。不支持时返回 `Unsupported`。
pub fn try_io_uring_splice(
  rfd: std::os::fd::RawFd,
  wfd: std::os::fd::RawFd,
) -> Result<u64, crate::error::IoError> {
  #[cfg(all(target_os = "linux", feature = "io-uring"))]
  {
    sys::splice_relay(rfd, wfd).map_err(crate::error::IoError::Io)
  }
  #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
  {
    let _ = (rfd, wfd);
    Err(crate::error::IoError::Unsupported)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn splice_returns_unsupported_off_target() {
    // 非 Linux 或未启用 feature：必须返回 Unsupported，供调用方回退。
    let r = try_io_uring_splice(0, 1);
    assert!(matches!(r, Err(crate::error::IoError::Unsupported)));
  }
}
