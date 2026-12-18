pub const PROTO_MAJOR: u8 = 1;
pub const PROTO_MINOR: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion {
  pub major: u8,
  pub minor: u8,
}

impl ProtocolVersion {
  pub const CURRENT: Self = Self {
    major: PROTO_MAJOR,
    minor: PROTO_MINOR,
  };

  pub fn to_byte(self) -> u8 {
    (self.major << 4) | (self.minor & 0x0F)
  }

  pub fn from_byte(b: u8) -> Self {
    Self {
      major: b >> 4,
      minor: b & 0x0F,
    }
  }

  pub fn negotiated(self, other: Self) -> Option<Self> {
    if self.major != other.major {
      return None;
    }
    Some(Self {
      major: self.major,
      minor: self.minor.min(other.minor),
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn byte_round_trip_all_nibbles() {
    for major in 0..=15 {
      for minor in 0..=15 {
        let v = ProtocolVersion { major, minor };
        assert_eq!(ProtocolVersion::from_byte(v.to_byte()), v);
      }
    }
  }

  #[test]
  fn negotiated_takes_min_minor() {
    let a = ProtocolVersion { major: 1, minor: 2 };
    let b = ProtocolVersion { major: 1, minor: 0 };
    assert_eq!(
      a.negotiated(b),
      Some(ProtocolVersion { major: 1, minor: 0 })
    );
    assert_eq!(
      b.negotiated(a),
      Some(ProtocolVersion { major: 1, minor: 0 })
    );
  }

  #[test]
  fn current_is_v1_4_and_negotiates_down_to_v1_0() {
    assert_eq!(
      ProtocolVersion::CURRENT,
      ProtocolVersion { major: 1, minor: 4 }
    );
    let old = ProtocolVersion { major: 1, minor: 0 };
    assert_eq!(ProtocolVersion::CURRENT.negotiated(old), Some(old));
    assert_eq!(old.negotiated(ProtocolVersion::CURRENT), Some(old));
  }

  #[test]
  fn negotiated_major_mismatch_is_none() {
    let a = ProtocolVersion { major: 1, minor: 0 };
    let b = ProtocolVersion { major: 2, minor: 0 };
    assert_eq!(a.negotiated(b), None);
  }
}
