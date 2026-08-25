use crate::error::IntraxError;
use crate::wire::{put_u16, Reader};

pub const TLV_HEADER_LEN: usize = 5;
pub const CRITICAL_FLAG: u8 = 1 << 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub tag: u16,
    pub critical: bool,
    pub value: Vec<u8>,
}

impl Tlv {
    pub fn new(tag: u16, value: Vec<u8>) -> Self {
        Self { tag, critical: false, value }
    }

    pub fn critical(tag: u16, value: Vec<u8>) -> Self {
        Self { tag, critical: true, value }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        put_u16(out, self.tag);
        let mut flags = 0u8;
        if self.critical {
            flags |= CRITICAL_FLAG;
        }
        out.push(flags);
        put_u16(out, self.value.len() as u16);
        out.extend_from_slice(&self.value);
    }

    pub fn decode(r: &mut Reader) -> Result<Tlv, IntraxError> {
        let tag = r.read_u16()?;
        let flags = r.read_u8()?;
        let len = r.read_u16()? as usize;
        let value = r.read_bytes(len)?.to_vec();
        Ok(Tlv { tag, critical: flags & CRITICAL_FLAG != 0, value })
    }
}

pub fn encode_tlvs(tlvs: &[Tlv], out: &mut Vec<u8>) {
    for t in tlvs {
        t.encode(out);
    }
}

pub fn decode_tlvs(r: &mut Reader) -> Result<Vec<Tlv>, IntraxError> {
    let mut out = Vec::new();
    while r.remaining() > 0 {
        out.push(Tlv::decode(r)?);
    }
    Ok(out)
}

pub fn find_tlv(tlvs: &[Tlv], tag: u16) -> Result<Option<&Tlv>, IntraxError> {
    let mut found: Option<&Tlv> = None;
    for t in tlvs {
        if t.tag == tag {
            if found.is_some() {
                return Err(IntraxError::InvalidData(format!("duplicate tag {tag}")));
            }
            found = Some(t);
        } else if t.critical {
            return Err(IntraxError::UnsupportedField { tag: t.tag });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_round_trip() {
        let t = Tlv::critical(0x0100, vec![1, 2, 3, 255]);
        let mut out = Vec::new();
        t.encode(&mut out);
        let mut r = Reader::new(&out);
        let d = Tlv::decode(&mut r).unwrap();
        assert_eq!(d, t);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn tlv_truncated_header_or_body_is_error() {
        let mut r = Reader::new(&[0, 1, 0x80]);
        assert!(Tlv::decode(&mut r).is_err());
        let mut out = Vec::new();
        Tlv::new(1, vec![1, 2, 3]).encode(&mut out);
        let mut r2 = Reader::new(&out[..out.len() - 1]);
        assert!(Tlv::decode(&mut r2).is_err());
    }

    #[test]
    fn decode_tlvs_multiple_and_empty() {
        let tlvs = vec![Tlv::new(1, vec![1]), Tlv::new(2, vec![2, 2])];
        let mut out = Vec::new();
        encode_tlvs(&tlvs, &mut out);
        let mut r = Reader::new(&out);
        assert_eq!(decode_tlvs(&mut r).unwrap(), tlvs);

        let mut r2 = Reader::new(&[]);
        assert_eq!(decode_tlvs(&mut r2).unwrap(), vec![]);
    }

    #[test]
    fn find_tlv_skips_unknown_and_flags_critical() {
        let tlvs = vec![Tlv::new(1, vec![9]), Tlv::new(2, vec![7])];
        assert_eq!(find_tlv(&tlvs, 1).unwrap(), Some(&tlvs[0]));
        assert_eq!(find_tlv(&tlvs, 99).unwrap(), None);

        let crit = vec![Tlv::critical(99, vec![])];
        assert_eq!(find_tlv(&crit, 1), Err(IntraxError::UnsupportedField { tag: 99 }));
    }

    #[test]
    fn find_tlv_duplicate_tag_is_error() {
        let tlvs = vec![Tlv::new(1, vec![]), Tlv::new(1, vec![])];
        assert!(find_tlv(&tlvs, 1).is_err());
    }
}