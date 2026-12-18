//! kTLS 控制记录收发原语。
//!
//! Linux kTLS 使用 `SOL_TLS` 控制消息区分应用数据与 handshake/alert 记录：
//! - 发送：`sendmsg` + `TLS_SET_RECORD_TYPE`（数据为未加密明文，由内核加密）；
//! - 接收：`recvmsg` + `TLS_GET_RECORD_TYPE` 读取记录类型，内核会暂停 RX 直到 KeyUpdate
//!   安装新密钥。
//!
//! `try_*` 路径只执行一次 syscall，遇到 `WouldBlock` 直接返回，供 Tokio `AsyncFd` 使用；
//! 阻塞版本用于 M0 测试与不依赖 async runtime 的场景。

use std::io;
use std::mem::{align_of, size_of};
use std::os::fd::RawFd;

const SOL_TLS: libc::c_int = 282;
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
const TLS_GET_RECORD_TYPE: libc::c_int = 2;

pub const RECORD_TYPE_ALERT: u8 = 21;
pub const RECORD_TYPE_HANDSHAKE: u8 = 22;
pub const RECORD_TYPE_APPLICATION_DATA: u8 = 23;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceivedRecord {
  Application(Vec<u8>),
  Control { record_type: u8, payload: Vec<u8> },
}

#[repr(C, align(8))]
struct AlignedCmsg([u8; 64]);

fn cmsg_align(len: usize) -> usize {
  let align = align_of::<libc::cmsghdr>();
  (len + align - 1) & !(align - 1)
}

fn cmsg_len(data_len: usize) -> usize {
  cmsg_align(size_of::<libc::cmsghdr>()) + data_len
}

fn cmsg_space(data_len: usize) -> usize {
  cmsg_len(data_len) + cmsg_align(data_len) - data_len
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
      let e = io::Error::last_os_error();
      if e.kind() == io::ErrorKind::Interrupted {
        continue;
      }
      return Err(e);
    }
    return Ok(());
  }
}

/// 单次 `sendmsg` 发送控制记录；返回 `WouldBlock` 时由调用方等待可写。
pub fn try_send_control_record(fd: RawFd, record_type: u8, payload: &[u8]) -> io::Result<usize> {
  let mut cmsg_buf = AlignedCmsg([0u8; 64]);
  let space = cmsg_space(1);
  assert!(space <= cmsg_buf.0.len());

  let mut iov = libc::iovec {
    iov_base: payload.as_ptr() as *mut libc::c_void,
    iov_len: payload.len(),
  };
  let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
  msg.msg_iov = &mut iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
  msg.msg_controllen = cmsg_len(1) as _;

  unsafe {
    let cmsg = libc::CMSG_FIRSTHDR(&msg);
    if cmsg.is_null() {
      return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
    }
    (*cmsg).cmsg_level = SOL_TLS;
    (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
    (*cmsg).cmsg_len = cmsg_len(1) as _;
    let data = libc::CMSG_DATA(cmsg);
    *data = record_type;
  }

  loop {
    let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
    if rc >= 0 {
      return Ok(rc as usize);
    }
    let e = io::Error::last_os_error();
    if e.kind() == io::ErrorKind::Interrupted {
      continue;
    }
    return Err(e);
  }
}

/// 阻塞发送一条指定 TLS record type 的控制记录（明文 payload，内核负责加密）。
pub fn send_control_record(fd: RawFd, record_type: u8, payload: &[u8]) -> io::Result<usize> {
  loop {
    match try_send_control_record(fd, record_type, payload) {
      Ok(n) => return Ok(n),
      Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait_fd(fd, libc::POLLOUT)?,
      Err(e) => return Err(e),
    }
  }
}

/// 单次 `recvmsg` 的结果（数据保留在调用方缓冲中，避免热路径 Vec 分配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawRecord {
  Application(usize),
  Control { record_type: u8, len: usize },
}

/// 单次 `recvmsg` 接收一条记录到调用方缓冲；返回 `WouldBlock` 时由调用方等待可读。
pub fn try_recv_record_into(fd: RawFd, buf: &mut [u8]) -> io::Result<RawRecord> {
  let mut cmsg_buf = AlignedCmsg([0u8; 64]);
  let mut iov = libc::iovec {
    iov_base: buf.as_mut_ptr() as *mut libc::c_void,
    iov_len: buf.len(),
  };
  let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
  msg.msg_iov = &mut iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
  msg.msg_controllen = cmsg_buf.0.len() as _;

  loop {
    let rc = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if rc >= 0 {
      let n = rc as usize;
      if n == 0 {
        return Err(io::Error::new(
          io::ErrorKind::UnexpectedEof,
          "peer closed without TLS close_notify",
        ));
      }
      if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::other("kTLS control message truncated"));
      }
      if msg.msg_flags & libc::MSG_TRUNC != 0 {
        return Err(io::Error::other("kTLS record truncated by caller buffer"));
      }
      if msg.msg_controllen as usize >= size_of::<libc::cmsghdr>() {
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if !cmsg.is_null()
          && unsafe { (*cmsg).cmsg_level } == SOL_TLS
          && unsafe { (*cmsg).cmsg_type } == TLS_GET_RECORD_TYPE
        {
          let rtype = unsafe { *libc::CMSG_DATA(cmsg) };
          if rtype != RECORD_TYPE_APPLICATION_DATA {
            return Ok(RawRecord::Control {
              record_type: rtype,
              len: n,
            });
          }
        }
      }
      return Ok(RawRecord::Application(n));
    }
    let e = io::Error::last_os_error();
    if e.kind() == io::ErrorKind::Interrupted {
      continue;
    }
    return Err(e);
  }
}

/// 组合旧接口：接收一条记录并复制为 owned payload（非热路径/测试使用）。
pub fn try_recv_record(fd: RawFd, buf: &mut [u8]) -> io::Result<ReceivedRecord> {
  match try_recv_record_into(fd, buf)? {
    RawRecord::Application(n) => Ok(ReceivedRecord::Application(buf[..n].to_vec())),
    RawRecord::Control { record_type, len } => Ok(ReceivedRecord::Control {
      record_type,
      payload: buf[..len].to_vec(),
    }),
  }
}

/// 阻塞接收一条记录。`buf` 为应用/控制记录 payload 的接收缓冲。
pub fn recv_record(fd: RawFd, buf: &mut [u8]) -> io::Result<ReceivedRecord> {
  loop {
    match try_recv_record(fd, buf) {
      Ok(rec) => return Ok(rec),
      Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait_fd(fd, libc::POLLIN)?,
      Err(e) => return Err(e),
    }
  }
}

/// 构造 TLS 1.3 KeyUpdate handshake 消息正文（含 handshake header）。
/// `request_update=true` 表示要求对端也更新其 TX 密钥。
pub fn key_update_message(request_update: bool) -> [u8; 5] {
  // handshake type 24 (key_update), length 1, request_update u8
  [24, 0, 0, 1, u8::from(request_update)]
}

/// 解析 key_update handshake 消息正文（含 handshake header），返回 request_update。
/// 若消息不是 KeyUpdate 返回 None。
pub fn parse_key_update(message: &[u8]) -> Option<bool> {
  if message.len() >= 5 && message[0] == 24 && message[1..4] == [0, 0, 1] {
    Some(message[4] != 0)
  } else {
    None
  }
}

/// TLS alert 记录正文解析：返回 (level, description)。
pub fn parse_alert(payload: &[u8]) -> Option<(u8, u8)> {
  if payload.len() == 2 {
    Some((payload[0], payload[1]))
  } else {
    None
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cmsg_sizes_are_aligned() {
    assert_eq!(cmsg_space(1), cmsg_align(size_of::<libc::cmsghdr>()) + 8);
    assert_eq!(cmsg_len(1), cmsg_align(size_of::<libc::cmsghdr>()) + 1);
  }

  #[test]
  fn key_update_roundtrip() {
    assert_eq!(parse_key_update(&key_update_message(false)), Some(false));
    assert_eq!(parse_key_update(&key_update_message(true)), Some(true));
  }

  #[test]
  fn alert_parse() {
    assert_eq!(parse_alert(&[1, 0]), Some((1, 0)));
    assert_eq!(parse_alert(&[2, 40]), Some((2, 40)));
    assert_eq!(parse_alert(&[1]), None);
  }
}
