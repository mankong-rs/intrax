use std::collections::BTreeSet;

use crate::error::IntraxError;
use crate::tlv::{decode_tlvs, encode_tlvs, find_tlv, Tlv};
use crate::version::ProtocolVersion;
use crate::wire::{put_u16, Reader};

pub const TAG_CAP_TRANSPORTS: u16 = 1;
pub const TAG_CAP_TUNNEL_TYPES: u16 = 2;
pub const TAG_CAP_EXTENSIONS: u16 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TunnelType {
    Tcp = 1,
    Udp = 2,
    Http = 3,
    Https = 4,
    Ext(u16),
}

impl TunnelType {
    pub fn to_u16(self) -> u16 {
        match self {
            TunnelType::Tcp => 1,
            TunnelType::Udp => 2,
            TunnelType::Http => 3,
            TunnelType::Https => 4,
            TunnelType::Ext(v) => v,
        }
    }

    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => TunnelType::Tcp,
            2 => TunnelType::Udp,
            3 => TunnelType::Http,
            4 => TunnelType::Https,
            _ => TunnelType::Ext(v),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    Tcp,
    Quic,
}

impl Transport {
    pub fn to_u8(self) -> u8 {
        match self {
            Transport::Tcp => 0,
            Transport::Quic => 1,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, IntraxError> {
        match v {
            0 => Ok(Transport::Tcp),
            1 => Ok(Transport::Quic),
            _ => Err(IntraxError::InvalidData(format!("unknown transport {v}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capabilities {
    pub transports: BTreeSet<Transport>,
    pub tunnel_types: BTreeSet<TunnelType>,
    pub extensions: BTreeSet<u16>,
}

impl Capabilities {
    pub fn intersect(&self, other: &Capabilities) -> Capabilities {
        Capabilities {
            transports: self.transports.intersection(&other.transports).copied().collect(),
            tunnel_types: self.tunnel_types.intersection(&other.tunnel_types).copied().collect(),
            extensions: self.extensions.intersection(&other.extensions).copied().collect(),
        }
    }

    pub fn supports_transport(&self, t: Transport) -> bool {
        self.transports.contains(&t)
    }

    pub fn supports_tunnel(&self, t: TunnelType) -> bool {
        self.tunnel_types.contains(&t)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let mut transports = Vec::new();
        for t in &self.transports {
            transports.push(t.to_u8());
        }
        body.push(Tlv::new(TAG_CAP_TRANSPORTS, transports));
        let mut tunnels = Vec::new();
        for t in &self.tunnel_types {
            put_u16(&mut tunnels, t.to_u16());
        }
        body.push(Tlv::new(TAG_CAP_TUNNEL_TYPES, tunnels));
        let mut exts = Vec::new();
        for e in &self.extensions {
            put_u16(&mut exts, *e);
        }
        body.push(Tlv::new(TAG_CAP_EXTENSIONS, exts));
        let mut out = Vec::new();
        encode_tlvs(&body, &mut out);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, IntraxError> {
        let mut r = Reader::new(buf);
        let tlvs = decode_tlvs(&mut r)?;
        let mut caps = Capabilities::default();
        if let Some(t) = find_tlv(&tlvs, TAG_CAP_TRANSPORTS)? {
            let mut r = Reader::new(&t.value);
            while r.remaining() > 0 {
                caps.transports.insert(Transport::from_u8(r.read_u8()?)?);
            }
        }
        if let Some(t) = find_tlv(&tlvs, TAG_CAP_TUNNEL_TYPES)? {
            let mut r = Reader::new(&t.value);
            while r.remaining() > 0 {
                caps.tunnel_types.insert(TunnelType::from_u16(r.read_u16()?));
            }
        }
        if let Some(t) = find_tlv(&tlvs, TAG_CAP_EXTENSIONS)? {
            let mut r = Reader::new(&t.value);
            while r.remaining() > 0 {
                caps.extensions.insert(r.read_u16()?);
            }
        }
        Ok(caps)
    }
}

pub struct Negotiation {
    pub version: ProtocolVersion,
    pub capabilities: Capabilities,
}

pub fn negotiate(
    our_version: ProtocolVersion,
    their_version: ProtocolVersion,
    our_caps: &Capabilities,
    their_caps: &Capabilities,
) -> Result<Negotiation, IntraxError> {
    let version = our_version.negotiated(their_version).ok_or(IntraxError::VersionMismatch {
        server_version: our_version.to_byte(),
    })?;
    Ok(Negotiation { version, capabilities: our_caps.intersect(their_caps) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(transports: &[Transport], tunnels: &[TunnelType]) -> Capabilities {
        Capabilities {
            transports: transports.iter().copied().collect(),
            tunnel_types: tunnels.iter().copied().collect(),
            extensions: BTreeSet::new(),
        }
    }

    #[test]
    fn tunnel_type_mapping() {
        let pairs = [
            (TunnelType::Tcp, 1u16),
            (TunnelType::Udp, 2),
            (TunnelType::Http, 3),
            (TunnelType::Https, 4),
        ];
        for (e, v) in pairs {
            assert_eq!(e.to_u16(), v);
            assert_eq!(TunnelType::from_u16(v), e);
        }
        assert_eq!(TunnelType::from_u16(0x8000), TunnelType::Ext(0x8000));
        assert_eq!(TunnelType::Ext(0x8000).to_u16(), 0x8000);
    }

    #[test]
    fn transport_mapping() {
        assert_eq!(Transport::from_u8(0).unwrap(), Transport::Tcp);
        assert_eq!(Transport::from_u8(1).unwrap(), Transport::Quic);
        assert!(Transport::from_u8(9).is_err());
    }

    #[test]
    fn intersect_keeps_only_common() {
        let a = caps(&[Transport::Tcp, Transport::Quic], &[TunnelType::Tcp, TunnelType::Udp]);
        let b = caps(&[Transport::Tcp], &[TunnelType::Http, TunnelType::Https]);
        let c = a.intersect(&b);
        assert!(c.supports_transport(Transport::Tcp));
        assert!(!c.supports_transport(Transport::Quic));
        assert!(c.tunnel_types.is_empty());
    }

    #[test]
    fn capabilities_bytes_round_trip() {
        let mut c = caps(&[Transport::Tcp, Transport::Quic], &[TunnelType::Udp, TunnelType::Http]);
        c.extensions.insert(0x0100);
        assert_eq!(Capabilities::from_bytes(&c.to_bytes()).unwrap(), c);
    }

    #[test]
    fn negotiate_intersects_and_takes_min_minor() {
        let v1 = ProtocolVersion { major: 1, minor: 0 };
        let v2 = ProtocolVersion { major: 1, minor: 2 };
        let a = caps(&[Transport::Tcp, Transport::Quic], &[TunnelType::Tcp]);
        let b = caps(&[Transport::Tcp], &[TunnelType::Tcp]);
        let n = negotiate(v1, v2, &a, &b).unwrap();
        assert_eq!(n.version, v1);
        assert!(n.capabilities.supports_transport(Transport::Tcp));
        assert!(!n.capabilities.supports_transport(Transport::Quic));
    }

    #[test]
    fn negotiate_major_mismatch_is_version_error() {
        let v1 = ProtocolVersion { major: 1, minor: 0 };
        let v2 = ProtocolVersion { major: 2, minor: 0 };
        let r = negotiate(v1, v2, &Capabilities::default(), &Capabilities::default());
        assert!(matches!(r, Err(IntraxError::VersionMismatch { .. })));
    }
}