use crate::error::IntraxError;
use crate::wire::{Reader, put_u16, put_u32};

pub const FRAMING_VERSION: u8 = 1;
pub const FRAME_HEADER_LEN: usize = 8;
/// 帧体最大长度（防内存放大 DoS）。UDP 最大帧体 65513 < 64KiB。
pub const MAX_FRAME_BODY: usize = 64 * 1024;

pub const FLAG_ACK_REQUIRED: u8 = 1 << 0;
pub const FLAG_ERROR: u8 = 1 << 1;
pub const FLAG_EXTENSION: u8 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
  pub len: u32,
  pub version: u8,
  pub mtype: u16,
  pub flags: u8,
}

impl FrameHeader {
  pub fn new(mtype: u16, body_len: usize) -> Self {
    debug_assert!(
      body_len <= MAX_FRAME_BODY,
      "frame body exceeds MAX_FRAME_BODY"
    );
    Self {
      len: body_len as u32,
      version: FRAMING_VERSION,
      mtype,
      flags: 0,
    }
  }

  pub fn encode(&self, out: &mut Vec<u8>) {
    put_u32(out, self.len);
    out.push(self.version);
    put_u16(out, self.mtype);
    out.push(self.flags);
  }

  pub fn decode(buf: &[u8]) -> Result<FrameHeader, IntraxError> {
    if buf.len() < FRAME_HEADER_LEN {
      return Err(IntraxError::Truncated);
    }
    let mut r = Reader::new(buf);
    let len = r.read_u32()?;
    let version = r.read_u8()?;
    let mtype = r.read_u16()?;
    let flags = r.read_u8()?;
    if version != FRAMING_VERSION {
      return Err(IntraxError::UnsupportedFramingVersion { version });
    }
    if len as usize > MAX_FRAME_BODY {
      return Err(IntraxError::InvalidData("frame body too large".into()));
    }
    Ok(FrameHeader {
      len,
      version,
      mtype,
      flags,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn encode_decode_round_trip() {
    let h = FrameHeader {
      len: 100,
      version: FRAMING_VERSION,
      mtype: 0x0001,
      flags: FLAG_ACK_REQUIRED,
    };
    let mut out = Vec::new();
    h.encode(&mut out);
    assert_eq!(FrameHeader::decode(&out).unwrap(), h);
  }

  #[test]
  fn truncated_header_is_error() {
    assert_eq!(FrameHeader::decode(&[0; 7]), Err(IntraxError::Truncated));
  }

  #[test]
  fn wrong_framing_version_is_error() {
    let h = FrameHeader {
      len: 0,
      version: 0xFF,
      mtype: 1,
      flags: 0,
    };
    let mut out = Vec::new();
    h.encode(&mut out);
    assert_eq!(
      FrameHeader::decode(&out),
      Err(IntraxError::UnsupportedFramingVersion { version: 0xFF })
    );
  }

  #[test]
  fn header_len_is_8() {
    assert_eq!(FRAME_HEADER_LEN, 8);
  }
}
