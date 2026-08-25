use crate::error::IntraxError;

pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    put_u16(out, b.len() as u16);
    out.extend_from_slice(b);
}

pub fn vec_u8(v: u8) -> Vec<u8> {
    vec![v]
}

pub fn vec_u16(v: u16) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn vec_u32(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn vec_u64(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn vec_bool(b: bool) -> Vec<u8> {
    vec![b as u8]
}

pub fn vec_str(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    put_str(&mut v, s);
    v
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn read_u8(&mut self) -> Result<u8, IntraxError> {
        Ok(self.read_bytes(1)?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, IntraxError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32, IntraxError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, IntraxError> {
        let b = self.read_bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    pub fn read_bool(&mut self) -> Result<bool, IntraxError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(IntraxError::InvalidData(format!("invalid bool {v}"))),
        }
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], IntraxError> {
        if self.remaining() < len {
            return Err(IntraxError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    pub fn read_str(&mut self) -> Result<&'a str, IntraxError> {
        let len = self.read_u16()? as usize;
        let b = self.read_bytes(len)?;
        std::str::from_utf8(b).map_err(|e| IntraxError::InvalidData(format!("invalid utf8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_round_trip() {
        let mut v = Vec::new();
        put_u16(&mut v, 0x1234);
        put_u32(&mut v, 0xDEAD_BEEF);
        put_u64(&mut v, 0x0102_0304_0506_0708);
        put_str(&mut v, "hello");
        let mut r = Reader::new(&v);
        assert_eq!(r.read_u16().unwrap(), 0x1234);
        assert_eq!(r.read_u32().unwrap(), 0xDEAD_BEEF);
        assert_eq!(r.read_u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.read_str().unwrap(), "hello");
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn reader_truncated_returns_error() {
        let mut r = Reader::new(&[0x12]);
        assert_eq!(r.read_u16(), Err(IntraxError::Truncated));
        assert_eq!(r.read_u64(), Err(IntraxError::Truncated));
    }

    #[test]
    fn read_bool_rejects_other_bytes() {
        let mut r = Reader::new(&[2]);
        assert!(r.read_bool().is_err());
    }

    #[test]
    fn vec_helpers_produce_expected_bytes() {
        assert_eq!(vec_u8(7), vec![7]);
        assert_eq!(vec_u16(0x1234), vec![0x12, 0x34]);
        assert_eq!(vec_bool(true), vec![1]);
        assert_eq!(vec_bool(false), vec![0]);
        assert_eq!(vec_str("hi"), vec![0, 2, b'h', b'i']);
    }
}