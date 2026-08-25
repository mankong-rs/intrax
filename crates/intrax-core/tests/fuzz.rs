use proptest::prelude::*;

use intrax_core::codec::Codec;
use intrax_core::frame::FrameHeader;
use intrax_core::tlv::Tlv;
use intrax_core::wire::Reader;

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
}
