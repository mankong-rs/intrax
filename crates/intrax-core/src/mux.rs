//! 数据面多路复用（协议 v1.3 `EXT_DATA_MUX`）帧格式与编解码。
//!
//! 10 字节帧头：`stream_id u32(BE) | type u8 | flags u8 | len u32(BE)`，payload 最长 64 KiB。

use crate::error::IntraxError;
use crate::tunnel::TunnelKey;
use crate::wire::{Reader, put_u32, put_u64};

pub const MUX_MAX_FRAME_PAYLOAD: usize = 64 * 1024;
pub const MUX_HEADER_LEN: usize = 10;
pub const MUX_TOKEN_LEN: usize = 16;
pub const MUX_INITIAL_STREAM_WINDOW: u32 = 256 * 1024;
pub const MUX_INITIAL_CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;
pub const MUX_MAX_STREAMS_PER_CONNECTION: u32 = 4096;
pub const MUX_BIND_PAYLOAD_LEN: usize = 8 + MUX_TOKEN_LEN + 4 + 4;
pub const MUX_BIND_ACK_PAYLOAD_LEN: usize = 4 + 4 + 4;

pub const MUX_FLAG_FIN: u8 = 0x01;
pub const MUX_FLAG_ACK: u8 = 0x02;
pub const MUX_FLAG_ERR: u8 = 0x04;

/// MUX_RESET / MUX_GOAWAY 错误码（稳定，用于日志/指标分类）。
pub const MUX_ERR_PROTOCOL: u32 = 1;
pub const MUX_ERR_FLOW_CONTROL: u32 = 2;
pub const MUX_ERR_STREAM_LIMIT: u32 = 3;
pub const MUX_ERR_UNKNOWN_STREAM: u32 = 4;
pub const MUX_ERR_CANCELLED: u32 = 5;
pub const MUX_ERR_AUTH: u32 = 6;
pub const MUX_ERR_INTERNAL: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxFrameType {
  Bind = 1,
  BindAck = 2,
  Open = 3,
  OpenAck = 4,
  Data = 5,
  WindowUpdate = 6,
  Fin = 7,
  Reset = 8,
  Goaway = 9,
  Ping = 10,
}

impl MuxFrameType {
  pub fn from_u8(v: u8) -> Option<Self> {
    match v {
      1 => Some(Self::Bind),
      2 => Some(Self::BindAck),
      3 => Some(Self::Open),
      4 => Some(Self::OpenAck),
      5 => Some(Self::Data),
      6 => Some(Self::WindowUpdate),
      7 => Some(Self::Fin),
      8 => Some(Self::Reset),
      9 => Some(Self::Goaway),
      10 => Some(Self::Ping),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Bind => "bind",
      Self::BindAck => "bind_ack",
      Self::Open => "open",
      Self::OpenAck => "open_ack",
      Self::Data => "data",
      Self::WindowUpdate => "window_update",
      Self::Fin => "fin",
      Self::Reset => "reset",
      Self::Goaway => "goaway",
      Self::Ping => "ping",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
  pub stream_id: u32,
  pub kind: MuxFrameType,
  pub flags: u8,
  pub payload: Vec<u8>,
}

impl MuxFrame {
  pub fn new(stream_id: u32, kind: MuxFrameType, flags: u8, payload: Vec<u8>) -> Self {
    Self {
      stream_id,
      kind,
      flags,
      payload,
    }
  }

  pub fn encode(&self) -> Result<Vec<u8>, IntraxError> {
    let mut out = Vec::with_capacity(MUX_HEADER_LEN + self.payload.len());
    self.encode_into(&mut out)?;
    Ok(out)
  }

  /// 直接编码追加到既有缓冲，避免 writer 批量路径的中间分配与二次拷贝。
  pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), IntraxError> {
    if self.payload.len() > MUX_MAX_FRAME_PAYLOAD {
      return Err(IntraxError::InvalidData(format!(
        "mux frame payload too large: {} > {MUX_MAX_FRAME_PAYLOAD}",
        self.payload.len()
      )));
    }
    out.reserve(MUX_HEADER_LEN + self.payload.len());
    put_u32(out, self.stream_id);
    out.push(self.kind as u8);
    out.push(self.flags);
    put_u32(out, self.payload.len() as u32);
    out.extend_from_slice(&self.payload);
    Ok(())
  }

  pub fn decode(buf: &[u8]) -> Result<(Self, usize), IntraxError> {
    if buf.len() < MUX_HEADER_LEN {
      return Err(IntraxError::Truncated);
    }
    let mut r = Reader::new(&buf[..MUX_HEADER_LEN]);
    let stream_id = r.read_u32()?;
    let kind_raw = r.read_u8()?;
    let flags = r.read_u8()?;
    let len = r.read_u32()? as usize;
    if len > MUX_MAX_FRAME_PAYLOAD {
      return Err(IntraxError::InvalidData(format!(
        "mux frame payload too large: {len} > {MUX_MAX_FRAME_PAYLOAD}"
      )));
    }
    let kind = MuxFrameType::from_u8(kind_raw)
      .ok_or_else(|| IntraxError::InvalidData(format!("unknown mux frame type {kind_raw}")))?;
    let total = MUX_HEADER_LEN + len;
    if buf.len() < total {
      return Err(IntraxError::Truncated);
    }
    let payload = buf[MUX_HEADER_LEN..total].to_vec();
    Ok((
      Self {
        stream_id,
        kind,
        flags,
        payload,
      },
      total,
    ))
  }
}

/// 增量帧解码器（用于 TLS/QUIC 字节流）。
pub struct MuxStreamDecoder {
  buf: Vec<u8>,
  start: usize,
}

impl Default for MuxStreamDecoder {
  fn default() -> Self {
    Self::new()
  }
}

impl MuxStreamDecoder {
  pub fn new() -> Self {
    Self {
      buf: Vec::new(),
      start: 0,
    }
  }

  pub fn push(&mut self, chunk: &[u8]) {
    if self.start > 0 && self.start == self.buf.len() {
      self.buf.clear();
      self.start = 0;
    }
    self.buf.extend_from_slice(chunk);
  }

  pub fn try_next(&mut self) -> Result<Option<MuxFrame>, IntraxError> {
    let avail = &self.buf[self.start..];
    if avail.len() < MUX_HEADER_LEN {
      return Ok(None);
    }
    let len = u32::from_be_bytes([avail[6], avail[7], avail[8], avail[9]]) as usize;
    if len > MUX_MAX_FRAME_PAYLOAD {
      return Err(IntraxError::InvalidData(format!(
        "mux frame payload too large: {len} > {MUX_MAX_FRAME_PAYLOAD}"
      )));
    }
    let total = MUX_HEADER_LEN + len;
    if avail.len() < total {
      return Ok(None);
    }
    let (frame, consumed) = MuxFrame::decode(&avail[..total])?;
    self.start += consumed;
    if self.start >= self.buf.len() {
      self.buf.clear();
      self.start = 0;
    } else if self.start >= 32 * 1024 {
      self.buf.drain(..self.start);
      self.start = 0;
    }
    Ok(Some(frame))
  }

  pub fn drain_buffered(&mut self) -> Vec<u8> {
    let out = self.buf[self.start..].to_vec();
    self.buf.clear();
    self.start = 0;
    out
  }

  pub fn buffered_len(&self) -> usize {
    self.buf.len() - self.start
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxBind {
  pub session_id: u64,
  pub token: [u8; MUX_TOKEN_LEN],
  pub max_streams: u32,
  pub initial_connection_window: u32,
}

impl MuxBind {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(MUX_BIND_PAYLOAD_LEN);
    put_u64(&mut out, self.session_id);
    out.extend_from_slice(&self.token);
    put_u32(&mut out, self.max_streams);
    put_u32(&mut out, self.initial_connection_window);
    out
  }

  pub fn decode(payload: &[u8]) -> Result<Self, IntraxError> {
    if payload.len() != MUX_BIND_PAYLOAD_LEN {
      return Err(IntraxError::InvalidData(format!(
        "mux bind payload length {} != {MUX_BIND_PAYLOAD_LEN}",
        payload.len()
      )));
    }
    let mut r = Reader::new(payload);
    let session_id = r.read_u64()?;
    let bytes = r.read_bytes(MUX_TOKEN_LEN)?;
    let mut token = [0u8; MUX_TOKEN_LEN];
    token.copy_from_slice(bytes);
    let max_streams = r.read_u32()?;
    let initial_connection_window = r.read_u32()?;
    if max_streams == 0 || max_streams > MUX_MAX_STREAMS_PER_CONNECTION {
      return Err(IntraxError::InvalidData(
        "mux bind invalid max_streams".into(),
      ));
    }
    Ok(Self {
      session_id,
      token,
      max_streams,
      initial_connection_window,
    })
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxBindAck {
  pub connection_id: u32,
  pub max_streams: u32,
  pub initial_connection_window: u32,
}

impl MuxBindAck {
  pub fn encode(&self) -> Vec<u8> {
    let mut out = Vec::with_capacity(MUX_BIND_ACK_PAYLOAD_LEN);
    put_u32(&mut out, self.connection_id);
    put_u32(&mut out, self.max_streams);
    put_u32(&mut out, self.initial_connection_window);
    out
  }

  pub fn decode(payload: &[u8]) -> Result<Self, IntraxError> {
    if payload.len() != MUX_BIND_ACK_PAYLOAD_LEN {
      return Err(IntraxError::InvalidData(
        "mux bind_ack payload length".into(),
      ));
    }
    let mut r = Reader::new(payload);
    Ok(Self {
      connection_id: r.read_u32()?,
      max_streams: r.read_u32()?,
      initial_connection_window: r.read_u32()?,
    })
  }
}

pub fn encode_open_payload(key: &TunnelKey) -> Vec<u8> {
  let mut out = Vec::new();
  crate::tlv::encode_tlvs(&key.to_tlvs(), &mut out);
  out
}

pub fn decode_open_payload(payload: &[u8]) -> Result<TunnelKey, IntraxError> {
  let mut r = Reader::new(payload);
  let tlvs = crate::tlv::decode_tlvs(&mut r)?;
  if r.remaining() != 0 {
    return Err(IntraxError::InvalidData(
      "trailing bytes in mux open".into(),
    ));
  }
  TunnelKey::from_tlvs(&tlvs)
}

pub fn encode_u32(v: u32) -> Vec<u8> {
  v.to_be_bytes().to_vec()
}

pub fn decode_u32(payload: &[u8]) -> Result<u32, IntraxError> {
  if payload.len() != 4 {
    return Err(IntraxError::InvalidData("mux u32 payload length".into()));
  }
  Ok(u32::from_be_bytes([
    payload[0], payload[1], payload[2], payload[3],
  ]))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::capability::TunnelType;
  use crate::tunnel::TunnelSelector;

  #[test]
  fn frame_round_trip_and_stream_decoder() {
    let frames = vec![
      MuxFrame::new(0, MuxFrameType::Bind, 0, vec![1, 2, 3]),
      MuxFrame::new(7, MuxFrameType::Data, MUX_FLAG_FIN, b"hello".to_vec()),
      MuxFrame::new(7, MuxFrameType::WindowUpdate, 0, encode_u32(1024)),
      MuxFrame::new(
        0,
        MuxFrameType::Goaway,
        MUX_FLAG_ERR,
        encode_u32(MUX_ERR_INTERNAL),
      ),
    ];
    let mut wire = Vec::new();
    for f in &frames {
      wire.extend_from_slice(&f.encode().unwrap());
    }
    // 逐字节喂入也必须还原
    let mut dec = MuxStreamDecoder::new();
    let mut got = Vec::new();
    for b in wire {
      dec.push(&[b]);
      while let Some(f) = dec.try_next().unwrap() {
        got.push(f);
      }
    }
    assert_eq!(got, frames);
    assert_eq!(dec.buffered_len(), 0);
  }

  #[test]
  fn bind_and_ack_round_trip() {
    let bind = MuxBind {
      session_id: 42,
      token: [7u8; 16],
      max_streams: 512,
      initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
    };
    assert_eq!(MuxBind::decode(&bind.encode()).unwrap(), bind);
    let ack = MuxBindAck {
      connection_id: 3,
      max_streams: 256,
      initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
    };
    assert_eq!(MuxBindAck::decode(&ack.encode()).unwrap(), ack);
    assert!(MuxBind::decode(&[0u8; 4]).is_err());
  }

  #[test]
  fn open_payload_round_trip() {
    let key = TunnelKey {
      tunnel_type: TunnelType::Http,
      selector: TunnelSelector::Domain("app.example.com".into()),
    };
    let payload = encode_open_payload(&key);
    assert_eq!(decode_open_payload(&payload).unwrap(), key);
  }

  #[test]
  fn rejects_oversized_unknown_and_truncated_frames() {
    let mut hdr = Vec::new();
    put_u32(&mut hdr, 1);
    hdr.push(99);
    hdr.push(0);
    put_u32(&mut hdr, 0);
    assert!(MuxFrame::decode(&hdr).is_err());

    let mut hdr = Vec::new();
    put_u32(&mut hdr, 1);
    hdr.push(MuxFrameType::Data as u8);
    hdr.push(0);
    put_u32(&mut hdr, (MUX_MAX_FRAME_PAYLOAD + 1) as u32);
    assert!(MuxFrame::decode(&hdr).is_err());
    let mut dec = MuxStreamDecoder::new();
    dec.push(&hdr);
    assert!(dec.try_next().is_err());

    let frame = MuxFrame::new(1, MuxFrameType::Data, 0, vec![1; 10]);
    let bytes = frame.encode().unwrap();
    assert!(MuxFrame::decode(&bytes[..bytes.len() - 1]).is_err());
    let huge = MuxFrame::new(1, MuxFrameType::Data, 0, vec![0; MUX_MAX_FRAME_PAYLOAD + 1]);
    assert!(huge.encode().is_err());
  }
}
