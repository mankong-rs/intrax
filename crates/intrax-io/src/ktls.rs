//! kTLS Phase A：内核 TLS 卸载（仅 Linux）。
//!
//! 当前实现完成 Phase A 的"内核能力激活"：在底层 TCP socket 上启用 `tls` 上层协议（ULP），
//! 使内核具备 kTLS 能力。真正的逐会话流量密钥安装（TLS_TX/TLS_RX crypto_info）依赖从 TLS
//! 实现导出记录层密钥，属 Phase B 的扩展点（见 [`try_install_tx_keys`] 的说明）。
//! 非 Linux 平台提供安全回退：返回 `Ok(false)`，上层继续走用户态 TLS。

#[cfg(target_os = "linux")]
mod sys {
  pub use libc::{SOL_TCP, TCP_ULP, c_void, socklen_t};
  use std::io;
  use std::os::fd::{AsRawFd, RawFd};

  /// 在 socket 上启用 `tls` ULP。成功返回 true，内核不支持时返回 false（非致命）。
  pub fn enable_tls_ulp(fd: RawFd) -> io::Result<bool> {
    // "tls\0" 作为 TCP_ULP 名称
    let name = b"tls\0";
    let ret = unsafe {
      libc::setsockopt(
        fd,
        SOL_TCP,
        TCP_ULP,
        name.as_ptr() as *const c_void,
        name.len() as socklen_t,
      )
    };
    if ret == 0 {
      Ok(true)
    } else {
      let e = io::Error::last_os_error();
      // EEXIST：已启用；ENOENT（模块加载失败）、ENOPROTOOPT/EPROTONOSUPPORT：内核无 kTLS 模块
      match e.raw_os_error() {
        Some(libc::EEXIST) => Ok(true),
        Some(libc::ENOENT) | Some(libc::ENOPROTOOPT) | Some(libc::EPROTONOSUPPORT) => Ok(false),
        _ => Err(e),
      }
    }
  }

  #[allow(dead_code)]
  pub fn _assert_rawfd<T: AsRawFd>(_: &T) {}
}

/// 是否在内核支持 kTLS 的平台上（编译期决定）。
pub const KTLS_COMPILE_SUPPORTED: bool = cfg!(target_os = "linux");

/// 在给定 socket 上尝试启用内核 TLS ULP。
///
/// - Linux：调用 `setsockopt(SOL_TCP, TCP_ULP, "tls")`，返回内核是否具备 kTLS 能力。
/// - 其他平台：返回 `Ok(false)`（无操作，上层继续用户态 TLS）。
pub fn try_enable_ktls_ulp(fd: std::os::raw::c_int) -> Result<bool, crate::error::IoError> {
  #[cfg(target_os = "linux")]
  {
    sys::enable_tls_ulp(fd).map_err(crate::error::IoError::Io)
  }
  #[cfg(not(target_os = "linux"))]
  {
    let _ = fd;
    Ok(false)
  }
}

/// Phase B 扩展点：安装发送方向（TLS_TX）流量密钥。
///
/// 完整 kTLS 卸载需要 rustls 导出记录层写密钥/IV/序列号。rustls 0.23 未稳定暴露
/// 原始流量密钥，故此处为占位，待接入 `rustls` 私有 API 或 `key_log`/导出接口后补全。
/// 返回 `Ok(false)` 表示尚未安装（继续用户态 TLS）。
#[allow(dead_code)]
pub fn try_install_tx_keys(
  _fd: std::os::raw::c_int,
  _key: &[u8],
  _iv: &[u8],
  _seq: u64,
) -> Result<bool, crate::error::IoError> {
  Ok(false)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[cfg(not(target_os = "linux"))]
  #[test]
  fn enable_ulp_is_safe_on_non_linux() {
    // 非 Linux 平台必须安全回退，不应 panic 或错误。
    let r = try_enable_ktls_ulp(-1);
    assert!(r.is_ok());
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn enable_ulp_is_safe_on_linux() {
    // Linux 上用已连接的真实 TCP socket；监听 socket 上调用 TCP_ULP 会返回 ENOTCONN。
    // 内核支持 kTLS 时返回 Ok(true)，无模块时安全回落 Ok(false)，两者都算成功。
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || TcpStream::connect(addr).unwrap());
    let (accepted, _) = listener.accept().unwrap();
    let _client = client.join().unwrap();
    let r = try_enable_ktls_ulp(accepted.as_raw_fd());
    eprintln!("ktls_ulp_probe={r:?}");
    assert!(
      r.is_ok(),
      "try_enable_ktls_ulp 不应在已连接 socket 上返回错误: {r:?}"
    );
  }
}
