use proptest::prelude::*;

use intrax_core::codec::Codec;
use intrax_core::frame::FrameHeader;
use intrax_core::mux::{MUX_MAX_FRAME_PAYLOAD, MuxFrame, MuxFrameType, MuxStreamDecoder};
use intrax_core::tlv::Tlv;
use intrax_core::wire::Reader;

prop_compose! {
    fn mux_frame_strategy()
        (stream_id in any::<u32>(),
         kind_raw in 1u8..=10,
         flags in any::<u8>(),
         payload in proptest::collection::vec(any::<u8>(), 0..1024)) -> MuxFrame {
        MuxFrame::new(
            stream_id,
            MuxFrameType::from_u8(kind_raw).expect("valid frame type"),
            flags,
            payload,
        )
    }
}

proptest! {
    #[test]
    fn frame_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Codec::decode(&bytes);
    }

    #[test]
    fn header_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = FrameHeader::decode(&bytes);
    }

    #[test]
    fn tlv_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut r = Reader::new(&bytes);
        let _ = Tlv::decode(&mut r);
    }

    #[test]
    fn tlv_round_trip(value in proptest::collection::vec(any::<u8>(), 0..128)) {
        let t = Tlv::new(0x0023, value);
        let mut out = Vec::new();
        t.encode(&mut out);
        let mut r = Reader::new(&out);
        assert_eq!(Tlv::decode(&mut r).unwrap(), t);
    }

    #[test]
    fn mux_frame_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = MuxFrame::decode(&bytes);
        let mut dec = MuxStreamDecoder::new();
        dec.push(&bytes);
        let _ = dec.try_next();
        prop_assert!(dec.buffered_len() <= bytes.len());
    }

    #[test]
    fn mux_decoder_chunked_round_trip(
        frames in proptest::collection::vec(mux_frame_strategy(), 1..8),
        cuts in proptest::collection::vec(0usize..4096, 0..16),
    ) {
        let mut wire = Vec::new();
        for frame in &frames {
            frame.encode_into(&mut wire).unwrap();
        }
        prop_assert!(!wire.is_empty());
        let mut dec = MuxStreamDecoder::new();
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        let mut cut_idx = 0usize;
        while pos < wire.len() {
            let mut end = wire.len();
            if cut_idx < cuts.len() {
                end = (pos + 1 + cuts[cut_idx]).min(wire.len());
            }
            cut_idx += 1;
            dec.push(&wire[pos..end]);
            while let Some(frame) = dec.try_next().unwrap() {
                decoded.push(frame);
            }
            pos = end;
        }
        prop_assert_eq!(decoded, frames);
        prop_assert_eq!(dec.buffered_len(), 0);
    }
}

#[test]
fn mux_decoder_rejects_oversized_payload_length() {
  let mut dec = MuxStreamDecoder::new();
  let mut header = vec![0u8; 10];
  header[4] = MuxFrameType::Data as u8;
  header[6..10].copy_from_slice(&((MUX_MAX_FRAME_PAYLOAD as u32) + 1).to_be_bytes());
  dec.push(&header);
  assert!(dec.try_next().is_err());
  assert_eq!(dec.buffered_len(), 10);
}
