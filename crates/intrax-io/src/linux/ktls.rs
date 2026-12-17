//! Linux kTLS 密钥安装原语（TLS 1.3 AES-GCM）。
//!
//! 内核 UAPI 见 `include/uapi/linux/tls.h`。TLS 1.3 的 12 字节 nonce base 按内核布局拆成
//! `salt`（前 4 字节）+ `iv`（后 8 字节），`rec_seq` 使用网络序 8 字节。

use std::fmt;
use std::io;
use std::os::fd::RawFd;

use rustls::{ConnectionTrafficSecrets, ExtractedSecrets};

use crate::error::IoError;

const SOL_TLS: libc::c_int = 282;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;

const TLS_1_3_VERSION: u16 = 0x0304;
const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[repr(C)]
#[derive(Clone, Copy)]
struct TlsCryptoInfo {
  version: u16,
  cipher_type: u16,
}

#[repr(C)]
struct Tls12CryptoInfoAesGcm128 {
  info: TlsCryptoInfo,
  iv: [u8; 8],
  key: [u8; 16],
  salt: [u8; 4],
  rec_seq: [u8; 8],
}

#[repr(C)]
struct Tls12CryptoInfoAesGcm256 {
  info: TlsCryptoInfo,
  iv: [u8; 8],
  key: [u8; 32],
  salt: [u8; 4],
  rec_seq: [u8; 8],
}

#[repr(C)]
struct Tls12CryptoInfoChacha20Poly1305 {
  info: TlsCryptoInfo,
  iv: [u8; 12],
  key: [u8; 32],
  rec_seq: [u8; 8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffStage {
  Ulp,
  Extract,
  Tx,
  Rx,
}

#[cfg(debug_assertions)]
mod fault {
  use super::HandoffStage;
  use std::sync::atomic::{AtomicU8, Ordering};

  static STAGE: AtomicU8 = AtomicU8::new(0);

  fn code(stage: HandoffStage) -> u8 {
    match stage {
      HandoffStage::Ulp => 1,
      HandoffStage::Extract => 2,
      HandoffStage::Tx => 3,
      HandoffStage::Rx => 4,
    }
  }

  pub fn inject(stage: HandoffStage) {
    STAGE.store(code(stage), Ordering::Release);
  }

  pub fn take(stage: HandoffStage) -> bool {
    let want = code(stage);
    STAGE
      .compare_exchange(want, 0, Ordering::AcqRel, Ordering::Relaxed)
      .is_ok()
  }
}

/// 测试辅助：在指定移交阶段注入一次失败。
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn testing_inject_handoff_fault(stage: HandoffStage) {
  fault::inject(stage);
}

#[cfg(debug_assertions)]
pub(crate) fn take_handoff_fault(stage: HandoffStage) -> bool {
  fault::take(stage)
}

#[derive(Debug)]
pub struct HandoffError {
  pub stage: HandoffStage,
  pub source: IoError,
}

impl fmt::Display for HandoffError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "ktls handoff failed at {:?}: {}",
      self.stage, self.source
    )
  }
}

impl std::error::Error for HandoffError {}

fn setsockopt_tls(fd: RawFd, opt: libc::c_int, value: &[u8]) -> io::Result<()> {
  // SAFETY: fd 由调用方保证有效；value 是 repr(C) 的栈上结构体字节视图。
  let rc = unsafe {
    libc::setsockopt(
      fd,
      SOL_TLS,
      opt,
      value.as_ptr() as *const libc::c_void,
      value.len() as libc::socklen_t,
    )
  };
  if rc == 0 {
    Ok(())
  } else {
    Err(io::Error::last_os_error())
  }
}

fn split_nonce12(iv: &[u8]) -> Result<([u8; 4], [u8; 8]), IoError> {
  if iv.len() != 12 {
    return Err(IoError::Tls(format!(
      "unexpected kTLS nonce length {}",
      iv.len()
    )));
  }
  let mut salt = [0u8; 4];
  let mut explicit = [0u8; 8];
  salt.copy_from_slice(&iv[..4]);
  explicit.copy_from_slice(&iv[4..]);
  Ok((salt, explicit))
}

fn install_one(
  fd: RawFd,
  opt: libc::c_int,
  secrets: &ConnectionTrafficSecrets,
  seq: u64,
) -> Result<(), IoError> {
  let version = TLS_1_3_VERSION;
  let rec_seq = seq.to_be_bytes();
  match secrets {
    ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
      let key = key.as_ref();
      let iv = iv.as_ref();
      let (salt, explicit) = split_nonce12(iv)?;
      if key.len() != 16 {
        return Err(IoError::Tls(format!(
          "unexpected AES-128 key len {}",
          key.len()
        )));
      }
      let mut key_arr = [0u8; 16];
      key_arr.copy_from_slice(key);
      let info = Tls12CryptoInfoAesGcm128 {
        info: TlsCryptoInfo {
          version,
          cipher_type: TLS_CIPHER_AES_GCM_128,
        },
        iv: explicit,
        key: key_arr,
        salt,
        rec_seq,
      };
      // SAFETY: info 是 repr(C) 结构，按字节视图传给内核。
      let bytes = unsafe {
        std::slice::from_raw_parts(
          (&info as *const Tls12CryptoInfoAesGcm128).cast::<u8>(),
          std::mem::size_of::<Tls12CryptoInfoAesGcm128>(),
        )
      };
      setsockopt_tls(fd, opt, bytes).map_err(IoError::Io)
    }
    ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
      let key = key.as_ref();
      let iv = iv.as_ref();
      let (salt, explicit) = split_nonce12(iv)?;
      if key.len() != 32 {
        return Err(IoError::Tls(format!(
          "unexpected AES-256 key len {}",
          key.len()
        )));
      }
      let mut key_arr = [0u8; 32];
      key_arr.copy_from_slice(key);
      let info = Tls12CryptoInfoAesGcm256 {
        info: TlsCryptoInfo {
          version,
          cipher_type: TLS_CIPHER_AES_GCM_256,
        },
        iv: explicit,
        key: key_arr,
        salt,
        rec_seq,
      };
      let bytes = unsafe {
        std::slice::from_raw_parts(
          (&info as *const Tls12CryptoInfoAesGcm256).cast::<u8>(),
          std::mem::size_of::<Tls12CryptoInfoAesGcm256>(),
        )
      };
      setsockopt_tls(fd, opt, bytes).map_err(IoError::Io)
    }
    ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
      let key = key.as_ref();
      let iv = iv.as_ref();
      if key.len() != 32 {
        return Err(IoError::Tls(format!(
          "unexpected ChaCha20 key len {}",
          key.len()
        )));
      }
      if iv.len() != 12 {
        return Err(IoError::Tls(format!(
          "unexpected ChaCha20 nonce len {}",
          iv.len()
        )));
      }
      let mut key_arr = [0u8; 32];
      key_arr.copy_from_slice(key);
      let mut iv_arr = [0u8; 12];
      iv_arr.copy_from_slice(iv);
      let info = Tls12CryptoInfoChacha20Poly1305 {
        info: TlsCryptoInfo {
          version,
          cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
        },
        iv: iv_arr,
        key: key_arr,
        rec_seq,
      };
      let bytes = unsafe {
        std::slice::from_raw_parts(
          (&info as *const Tls12CryptoInfoChacha20Poly1305).cast::<u8>(),
          std::mem::size_of::<Tls12CryptoInfoChacha20Poly1305>(),
        )
      };
      setsockopt_tls(fd, opt, bytes).map_err(IoError::Io)
    }
    _ => Err(IoError::Unsupported),
  }
}

/// 在已连接的 TCP socket 上开启 tls ULP。返回 `Ok(false)` 表示内核不支持（安全回落）。
pub fn enable_ulp(fd: RawFd) -> Result<bool, IoError> {
  #[cfg(debug_assertions)]
  if take_handoff_fault(HandoffStage::Ulp) {
    return Err(IoError::Io(io::Error::other("injected kTLS ULP failure")));
  }
  crate::ktls::try_enable_ktls_ulp(fd)
}

/// 安装 TX 方向密钥（TLS 1.3 AES-GCM / ChaCha20）。
pub fn install_tx(fd: RawFd, secrets: &ConnectionTrafficSecrets, seq: u64) -> Result<(), IoError> {
  #[cfg(debug_assertions)]
  if take_handoff_fault(HandoffStage::Tx) {
    return Err(IoError::Io(io::Error::other(
      "injected kTLS TX install failure",
    )));
  }
  install_one(fd, TLS_TX, secrets, seq)
}

/// 安装 RX 方向密钥（TLS 1.3 AES-GCM / ChaCha20）。
pub fn install_rx(fd: RawFd, secrets: &ConnectionTrafficSecrets, seq: u64) -> Result<(), IoError> {
  #[cfg(debug_assertions)]
  if take_handoff_fault(HandoffStage::Rx) {
    return Err(IoError::Io(io::Error::other(
      "injected kTLS RX install failure",
    )));
  }
  install_one(fd, TLS_RX, secrets, seq)
}

/// 查询内核维护的当前 TLS record 序列号（`getsockopt(SOL_TLS, TLS_TX/TLS_RX)`）。
///
/// 内核在每次发送/接收 TLS record 后递增 `rec_seq`，可用于执行 `confidentiality_limit`
/// 安全预算，而不必从 splice 字节数猜测 record 数。
pub fn get_rec_seq(fd: RawFd, tx: bool) -> Result<u64, IoError> {
  let opt = if tx { TLS_TX } else { TLS_RX };
  let mut info = [0u8; 4];
  let mut info_len = info.len() as libc::socklen_t;
  // SAFETY: fd 由调用方保证有效；info_len 与缓冲区长度一致。
  let rc = unsafe {
    libc::getsockopt(
      fd,
      SOL_TLS,
      opt,
      info.as_mut_ptr() as *mut libc::c_void,
      &mut info_len,
    )
  };
  if rc != 0 {
    return Err(IoError::Io(io::Error::last_os_error()));
  }
  let version = u16::from_ne_bytes([info[0], info[1]]);
  if version != TLS_1_3_VERSION {
    return Err(IoError::Tls(format!(
      "unsupported kTLS version {version:#06x}"
    )));
  }
  let cipher = u16::from_ne_bytes([info[2], info[3]]);
  let size = match cipher {
    TLS_CIPHER_AES_GCM_128 => std::mem::size_of::<Tls12CryptoInfoAesGcm128>(),
    TLS_CIPHER_AES_GCM_256 => std::mem::size_of::<Tls12CryptoInfoAesGcm256>(),
    TLS_CIPHER_CHACHA20_POLY1305 => std::mem::size_of::<Tls12CryptoInfoChacha20Poly1305>(),
    _ => return Err(IoError::Unsupported),
  };
  let mut buf = [0u8; 64];
  let mut len = size as libc::socklen_t;
  // SAFETY: buf 足够容纳所有支持套件的 crypto_info；len 精确等于 UAPI 结构大小。
  let rc = unsafe {
    libc::getsockopt(
      fd,
      SOL_TLS,
      opt,
      buf.as_mut_ptr() as *mut libc::c_void,
      &mut len,
    )
  };
  if rc != 0 {
    return Err(IoError::Io(io::Error::last_os_error()));
  }
  if (len as usize) < size || size < 8 {
    return Err(IoError::Tls("short kTLS crypto_info".into()));
  }
  let seq: [u8; 8] = buf[size - 8..size].try_into().expect("8 bytes");
  Ok(u64::from_be_bytes(seq))
}

/// 在已成功开启 tls ULP 的 socket 上安装 TX/RX 密钥。
pub fn install_keys_after_ulp(fd: RawFd, secrets: &ExtractedSecrets) -> Result<(), HandoffError> {
  install_tx(fd, &secrets.tx.1, secrets.tx.0).map_err(|e| HandoffError {
    stage: HandoffStage::Tx,
    source: e,
  })?;
  install_rx(fd, &secrets.rx.1, secrets.rx.0).map_err(|e| HandoffError {
    stage: HandoffStage::Rx,
    source: e,
  })?;
  Ok(())
}

/// 完成一次完整 kTLS 移交：ULP + TX + RX。失败时通过 stage 标明阶段。
pub fn install_ktls(fd: RawFd, secrets: &ExtractedSecrets) -> Result<(), HandoffError> {
  match enable_ulp(fd) {
    Ok(true) => {}
    Ok(false) => {
      return Err(HandoffError {
        stage: HandoffStage::Ulp,
        source: IoError::Unsupported,
      });
    }
    Err(e) => {
      return Err(HandoffError {
        stage: HandoffStage::Ulp,
        source: e,
      });
    }
  }
  install_keys_after_ulp(fd, secrets)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn crypto_info_sizes_match_uapi() {
    assert_eq!(std::mem::size_of::<TlsCryptoInfo>(), 4);
    assert_eq!(std::mem::size_of::<Tls12CryptoInfoAesGcm128>(), 40);
    assert_eq!(std::mem::size_of::<Tls12CryptoInfoAesGcm256>(), 56);
    assert_eq!(std::mem::size_of::<Tls12CryptoInfoChacha20Poly1305>(), 56);
  }
}
