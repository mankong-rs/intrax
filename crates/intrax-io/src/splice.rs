//! io_uring 零拷贝转发（仅 Linux，且需 `io-uring` feature）。
//!
//! 通过 `io_uring` 的 `splice` 在两个 socket fd 之间做内核态零拷贝搬运，避免用户态
//! 字节拷贝。非 Linux、未启用 feature 或运行环境不支持 io_uring 时
//! [`try_io_uring_splice`] 返回 `Unsupported`，调用方应回退到进程内 relay。

#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod sys {
  use io_uring::{IoUring, opcode, types::Fd};
  use std::io;
  use std::os::fd::OwnedFd;
  use std::os::unix::io::{AsRawFd, RawFd};

  use crate::error::IoError;

  const BUF: u32 = 64 * 1024;
  const SPLICE_FLAGS: u32 = (libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) as u32;

  fn submit_one(ring: &mut IoUring, entry: &io_uring::squeue::Entry) -> Result<i32, IoError> {
    {
      let mut sq = ring.submission();
      unsafe {
        sq.push(entry)
          .map_err(|_| IoError::Io(io::Error::other("io_uring submission queue full")))?;
      }
    }
    ring.submit_and_wait(1).map_err(IoError::Io)?;
    let mut cq = ring.completion();
    let cqe = cq
      .next()
      .ok_or_else(|| IoError::Io(io::Error::other("io_uring completion missing")))?;
    Ok(cqe.result())
  }

  fn wait_fd(fd: RawFd, events: i16) -> io::Result<()> {
    let mut pfd = libc::pollfd {
      fd,
      events,
      revents: 0,
    };
    loop {
      let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
      if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
          continue;
        }
        return Err(err);
      }
      return Ok(());
    }
  }

  /// 在两个 fd 之间用 io_uring splice 单向搬运，直到 rfd 关闭。返回搬运字节数。
  pub fn splice_relay(rfd: RawFd, wfd: RawFd) -> Result<u64, IoError> {
    // 需要一个 pipe 作为 splice 中转（splice 要求一端是 pipe）；OwnedFd 存活到函数结束，避免悬空。
    let pipe = make_pipe().map_err(IoError::Io)?;
    let (pr, pw) = (pipe.0.as_raw_fd(), pipe.1.as_raw_fd());
    let mut ring = match IoUring::new(16) {
      Ok(r) => r,
      Err(e)
        if matches!(
          e.raw_os_error(),
          Some(libc::ENOSYS) | Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::EINVAL)
        ) =>
      {
        return Err(IoError::Unsupported);
      }
      Err(e) => return Err(IoError::Io(e)),
    };
    let mut total: u64 = 0;
    loop {
      // 1) rfd -> pipe 写端
      let moved = loop {
        let entry = opcode::Splice::new(Fd(rfd), -1, Fd(pw), -1, BUF)
          .flags(SPLICE_FLAGS)
          .build();
        let res = submit_one(&mut ring, &entry)?;
        if res < 0 {
          let err = io::Error::from_raw_os_error(-res);
          if err.kind() == io::ErrorKind::WouldBlock {
            wait_fd(rfd, libc::POLLIN).map_err(IoError::Io)?;
            continue;
          }
          return Err(IoError::Io(err));
        }
        break res as u32;
      };
      if moved == 0 {
        break; // rfd EOF
      }
      total += moved as u64;
      // 2) pipe 读端 -> wfd，直到本轮字节全部写出
      let mut remaining = moved;
      while remaining > 0 {
        let entry = opcode::Splice::new(Fd(pr), -1, Fd(wfd), -1, remaining.min(BUF))
          .flags(SPLICE_FLAGS)
          .build();
        let res = submit_one(&mut ring, &entry)?;
        if res < 0 {
          let err = io::Error::from_raw_os_error(-res);
          if err.kind() == io::ErrorKind::WouldBlock {
            wait_fd(wfd, libc::POLLOUT).map_err(IoError::Io)?;
            continue;
          }
          return Err(IoError::Io(err));
        }
        if res == 0 {
          return Err(IoError::Closed);
        }
        remaining -= res as u32;
      }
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
  rfd: std::os::raw::c_int,
  wfd: std::os::raw::c_int,
) -> Result<u64, crate::error::IoError> {
  #[cfg(all(target_os = "linux", feature = "io-uring"))]
  {
    sys::splice_relay(rfd, wfd)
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

  #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
  #[test]
  fn splice_returns_unsupported_off_target() {
    // 非 Linux 或未启用 feature：必须返回 Unsupported，供调用方回退。
    let r = try_io_uring_splice(0, 1);
    assert!(matches!(r, Err(crate::error::IoError::Unsupported)));
  }

  #[cfg(all(target_os = "linux", feature = "io-uring"))]
  #[test]
  fn splice_moves_bytes_between_tcp_sockets() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let src_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let src_addr = src_l.local_addr().unwrap();
    let src_write = TcpStream::connect(src_addr).unwrap();
    let (src_read, _) = src_l.accept().unwrap();
    let dst_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst_addr = dst_l.local_addr().unwrap();
    let dst_read = TcpStream::connect(dst_addr).unwrap();
    let (dst_write, _) = dst_l.accept().unwrap();

    let expected = payload.clone();
    let writer = std::thread::spawn(move || {
      let mut s = src_write;
      s.write_all(&payload).unwrap();
      s.shutdown(Shutdown::Write).unwrap();
    });
    let reader = std::thread::spawn(move || {
      let mut s = dst_read;
      let mut got = Vec::new();
      s.read_to_end(&mut got).unwrap();
      got
    });

    let res = try_io_uring_splice(src_read.as_raw_fd(), dst_write.as_raw_fd());
    drop(src_read);
    drop(dst_write);
    let got = reader.join().unwrap();
    writer.join().unwrap();
    let moved = res.unwrap();
    assert_eq!(moved, expected.len() as u64);
    assert_eq!(got, expected);
  }
}
