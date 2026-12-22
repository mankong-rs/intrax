use crate::error::IntraxError;
use crate::frame::{FLAG_ERROR, FRAME_HEADER_LEN, FrameHeader, MAX_FRAME_BODY};
use crate::msg::Message;
use crate::tlv::{Tlv, decode_tlvs, encode_tlvs};
use crate::wire::Reader;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameEnvelope {
  pub mtype: u16,
  pub flags: u8,
  pub tlvs: Vec<Tlv>,
}

pub struct Codec;

impl Codec {
  pub fn encode(msg: &Message) -> Result<Vec<u8>, IntraxError> {
    let mut body = Vec::new();
    encode_tlvs(&msg.to_tlvs(), &mut body);
    if body.len() > MAX_FRAME_BODY {
      return Err(IntraxError::InvalidData("frame body too large".into()));
    }
    let mut hdr = FrameHeader::new(msg.mtype(), body.len());
    if matches!(msg, Message::Error(_)) {
      hdr.flags |= FLAG_ERROR;
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    hdr.encode(&mut out);
    out.extend_from_slice(&body);
    Ok(out)
  }

  pub fn decode(buf: &[u8]) -> Result<(FrameEnvelope, usize), IntraxError> {
    let hdr = FrameHeader::decode(buf)?;
    let total = FRAME_HEADER_LEN + hdr.len as usize;
    if buf.len() < total {
      return Err(IntraxError::Truncated);
    }
    let mut r = Reader::new(&buf[FRAME_HEADER_LEN..total]);
    let tlvs = decode_tlvs(&mut r)?;
    Ok((
      FrameEnvelope {
        mtype: hdr.mtype,
        flags: hdr.flags,
        tlvs,
      },
      total,
    ))
  }
}

pub struct StreamDecoder {
  buf: Vec<u8>,
}

impl StreamDecoder {
  pub fn new() -> Self {
    Self { buf: Vec::new() }
  }

  pub fn push(&mut self, chunk: &[u8]) {
    self.buf.extend_from_slice(chunk);
  }

  pub fn try_next(&mut self) -> Result<Option<FrameEnvelope>, IntraxError> {
    if self.buf.len() < FRAME_HEADER_LEN {
      return Ok(None);
    }
    let hdr = FrameHeader::decode(&self.buf)?;
    let total = FRAME_HEADER_LEN + hdr.len as usize;
    if self.buf.len() < total {
      return Ok(None);
    }
    let mut r = Reader::new(&self.buf[FRAME_HEADER_LEN..total]);
    let tlvs = decode_tlvs(&mut r)?;
    let env = FrameEnvelope {
      mtype: hdr.mtype,
      flags: hdr.flags,
      tlvs,
    };
    self.buf.drain(..total);
    Ok(Some(env))
  }

  pub fn drain_buffered(&mut self) -> Vec<u8> {
    std::mem::take(&mut self.buf)
  }
}

impl Default for StreamDecoder {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::capability::{Capabilities, Transport, TunnelType};
  use crate::msg::{FlowClosed, Hello, OpenFlow, Ping, Pong, TunnelOpened};
  use crate::routing::FlowTransportHint;
  use crate::tunnel::{TunnelKey, TunnelSelector};
  use crate::version::ProtocolVersion;
  use std::collections::BTreeSet;

  fn hello() -> Message {
    let mut caps = Capabilities {
      transports: BTreeSet::new(),
      tunnel_types: BTreeSet::new(),
      extensions: BTreeSet::new(),
    };
    caps.transports.insert(Transport::Tcp);
    caps.tunnel_types.insert(TunnelType::Tcp);
    Message::Hello(Hello {
      version: ProtocolVersion::CURRENT,
      token: "t".into(),
      capabilities: caps,
      client_id: None,
      client_version: None,
      client_platform: None,
      client_transport: None,
    })
  }

  #[test]
  fn all_messages_round_trip_through_codec() {
    let key = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(1),
    };
    let msgs = vec![
      hello(),
      Message::Ping(Ping { seq: 1 }),
      Message::Pong(Pong { seq: 1 }),
      Message::OpenFlow(OpenFlow {
        stream_id: 3,
        tunnel_key: key.clone(),
        transport_hint: Some(FlowTransportHint::Direct),
      }),
      Message::FlowClosed(FlowClosed { stream_id: 3 }),
      Message::TunnelOpened(TunnelOpened {
        tunnel_key: Some(key),
        error: None,
      }),
    ];
    for m in msgs {
      let bytes = Codec::encode(&m).unwrap();
      let (env, n) = Codec::decode(&bytes).unwrap();
      assert_eq!(n, bytes.len());
      assert_eq!(Message::from_envelope(env).unwrap(), m);
    }
  }

  #[test]
  fn error_message_sets_error_flag() {
    let m = Message::Error(crate::msg::OpError {
      code: 1,
      message: "x".into(),
    });
    let bytes = Codec::encode(&m).unwrap();
    let (env, _) = Codec::decode(&bytes).unwrap();
    assert_ne!(env.flags & FLAG_ERROR, 0);
  }

  #[test]
  fn stream_decoder_assembles_byte_by_byte() {
    let bytes = Codec::encode(&hello()).unwrap();
    let mut dec = StreamDecoder::new();
    for &b in &bytes[..bytes.len() - 1] {
      dec.push(&[b]);
      assert!(dec.try_next().unwrap().is_none());
    }
    dec.push(&[bytes[bytes.len() - 1]]);
    let env = dec.try_next().unwrap().expect("message");
    assert_eq!(Message::from_envelope(env).unwrap(), hello());
    assert!(dec.try_next().unwrap().is_none());
  }

  #[test]
  fn stream_decoder_multiple_frames_in_one_chunk() {
    let a = Codec::encode(&hello()).unwrap();
    let b = Codec::encode(&Message::Ping(Ping { seq: 9 })).unwrap();
    let mut dec = StreamDecoder::new();
    dec.push(&a);
    dec.push(&b);
    let m1 = Message::from_envelope(dec.try_next().unwrap().unwrap()).unwrap();
    let m2 = Message::from_envelope(dec.try_next().unwrap().unwrap()).unwrap();
    assert_eq!(m1, hello());
    assert_eq!(m2, Message::Ping(Ping { seq: 9 }));
    assert!(dec.try_next().unwrap().is_none());
  }

  #[test]
  fn decode_unknown_mtype_yields_unsupported_message() {
    let mut bytes = Codec::encode(&hello()).unwrap();
    bytes[5] = 0x01;
    bytes[6] = 0xFF;
    let (env, _) = Codec::decode(&bytes).unwrap();
    assert_eq!(
      Message::from_envelope(env),
      Err(IntraxError::UnsupportedMessage { mtype: 0x01FF })
    );
  }

  #[test]
  fn decode_truncated_body_is_error() {
    let bytes = Codec::encode(&hello()).unwrap();
    assert_eq!(
      Codec::decode(&bytes[..bytes.len() - 1]),
      Err(IntraxError::Truncated)
    );
  }

  #[test]
  fn drain_buffered_takes_leftover() {
    let bytes = Codec::encode(&hello()).unwrap();
    let mut dec = StreamDecoder::new();
    dec.push(&bytes);
    assert!(dec.try_next().unwrap().is_some());
    assert!(dec.drain_buffered().is_empty());
    dec.push(b"junk");
    assert_eq!(dec.drain_buffered(), b"junk");
  }

  #[test]
  fn decode_rejects_oversized_frame() {
    use crate::frame::{FRAME_HEADER_LEN, MAX_FRAME_BODY};
    let mut bytes = vec![0u8; FRAME_HEADER_LEN];
    let oversize = (MAX_FRAME_BODY as u32) + 1;
    bytes[0..4].copy_from_slice(&oversize.to_be_bytes());
    bytes[4] = 1; // framing version
    assert!(Codec::decode(&bytes).is_err());
  }
}
