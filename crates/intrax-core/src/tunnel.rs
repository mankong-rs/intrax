use crate::capability::TunnelType;
use crate::error::IntraxError;
use crate::tags::{
    KEY_DOMAIN, KEY_PORT, KEY_TYPE, SPEC_DOMAIN, SPEC_LOCAL_HOST, SPEC_LOCAL_PORT, SPEC_PUBLIC_PORT,
    SPEC_TLS_TERMINATE, SPEC_TYPE,
};
use crate::tlv::{decode_tlvs, encode_tlvs, find_tlv, Tlv};
use crate::wire::{vec_bool, vec_str, vec_u16, Reader};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TunnelSelector {
    Port(u16),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TunnelKey {
    pub tunnel_type: TunnelType,
    pub selector: TunnelSelector,
}

impl TunnelKey {
    pub fn to_tlvs(&self) -> Vec<Tlv> {
        let mut out = vec![Tlv::new(KEY_TYPE, vec_u16(self.tunnel_type.to_u16()))];
        match &self.selector {
            TunnelSelector::Port(p) => out.push(Tlv::new(KEY_PORT, vec_u16(*p))),
            TunnelSelector::Domain(d) => out.push(Tlv::new(KEY_DOMAIN, vec_str(d))),
        }
        out
    }

    pub fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let tunnel_type = match find_tlv(tlvs, KEY_TYPE)? {
            Some(t) => TunnelType::from_u16(Reader::new(&t.value).read_u16()?),
            None => return Err(IntraxError::InvalidData("tunnel key missing type".into())),
        };
        let selector = if let Some(t) = find_tlv(tlvs, KEY_PORT)? {
            TunnelSelector::Port(Reader::new(&t.value).read_u16()?)
        } else if let Some(t) = find_tlv(tlvs, KEY_DOMAIN)? {
            TunnelSelector::Domain(Reader::new(&t.value).read_str()?.to_string())
        } else {
            return Err(IntraxError::InvalidData("tunnel key missing selector".into()));
        };
        Ok(TunnelKey { tunnel_type, selector })
    }

    pub fn to_tlv(&self, tag: u16) -> Tlv {
        let mut v = Vec::new();
        encode_tlvs(&self.to_tlvs(), &mut v);
        Tlv::new(tag, v)
    }

    pub fn from_tlv(t: &Tlv) -> Result<Self, IntraxError> {
        let mut r = Reader::new(&t.value);
        let tlvs = decode_tlvs(&mut r)?;
        Self::from_tlvs(&tlvs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSpec {
    pub tunnel_type: TunnelType,
    pub local_host: String,
    pub local_port: u16,
    pub public_port: Option<u16>,
    pub domain: Option<String>,
    pub tls_terminate: bool,
    pub extra: Vec<Tlv>,
}

impl TunnelSpec {
    pub fn validate(&self) -> Result<(), IntraxError> {
        if self.local_host.is_empty() {
            return Err(IntraxError::InvalidData("local_host required".into()));
        }
        if self.local_port == 0 {
            return Err(IntraxError::InvalidPort { port: self.local_port });
        }
        match self.tunnel_type {
            TunnelType::Http | TunnelType::Https => {
                if self.domain.is_none() {
                    return Err(IntraxError::MissingDomain);
                }
                if self.public_port.is_some() {
                    return Err(IntraxError::InvalidData("http/https tunnel must not set public_port".into()));
                }
            }
            TunnelType::Tcp | TunnelType::Udp => {
                if self.domain.is_some() {
                    return Err(IntraxError::InvalidData("tcp/udp tunnel must not set domain".into()));
                }
            }
            TunnelType::Ext(_) => {}
        }
        Ok(())
    }

    pub fn to_tlv(&self, tag: u16) -> Tlv {
        let mut out = vec![
            Tlv::new(SPEC_TYPE, vec_u16(self.tunnel_type.to_u16())),
            Tlv::new(SPEC_LOCAL_HOST, vec_str(&self.local_host)),
            Tlv::new(SPEC_LOCAL_PORT, vec_u16(self.local_port)),
        ];
        if let Some(p) = self.public_port {
            out.push(Tlv::new(SPEC_PUBLIC_PORT, vec_u16(p)));
        }
        if let Some(d) = &self.domain {
            out.push(Tlv::new(SPEC_DOMAIN, vec_str(d)));
        }
        out.push(Tlv::new(SPEC_TLS_TERMINATE, vec_bool(self.tls_terminate)));
        out.extend(self.extra.iter().cloned());
        let mut v = Vec::new();
        encode_tlvs(&out, &mut v);
        Tlv::new(tag, v)
    }

    pub fn from_tlv(t: &Tlv) -> Result<Self, IntraxError> {
        let mut r = Reader::new(&t.value);
        let tlvs = decode_tlvs(&mut r)?;
        let mut spec = TunnelSpec {
            tunnel_type: TunnelType::Tcp,
            local_host: String::new(),
            local_port: 0,
            public_port: None,
            domain: None,
            tls_terminate: false,
            extra: Vec::new(),
        };
        for tlv in &tlvs {
            match tlv.tag {
                SPEC_TYPE => spec.tunnel_type = TunnelType::from_u16(Reader::new(&tlv.value).read_u16()?),
                SPEC_LOCAL_HOST => spec.local_host = Reader::new(&tlv.value).read_str()?.to_string(),
                SPEC_LOCAL_PORT => spec.local_port = Reader::new(&tlv.value).read_u16()?,
                SPEC_PUBLIC_PORT => spec.public_port = Some(Reader::new(&tlv.value).read_u16()?),
                SPEC_DOMAIN => spec.domain = Some(Reader::new(&tlv.value).read_str()?.to_string()),
                SPEC_TLS_TERMINATE => spec.tls_terminate = Reader::new(&tlv.value).read_bool()?,
                _ if tlv.critical => return Err(IntraxError::UnsupportedField { tag: tlv.tag }),
                _ => spec.extra.push(tlv.clone()),
            }
        }
        spec.validate()?;
        Ok(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_key_port_round_trip() {
        let k = TunnelKey { tunnel_type: TunnelType::Tcp, selector: TunnelSelector::Port(8080) };
        let t = k.to_tlv(1);
        assert_eq!(TunnelKey::from_tlv(&t).unwrap(), k);
    }

    #[test]
    fn tunnel_key_domain_round_trip() {
        let k = TunnelKey { tunnel_type: TunnelType::Http, selector: TunnelSelector::Domain("a.example.com".into()) };
        let t = k.to_tlv(1);
        assert_eq!(TunnelKey::from_tlv(&t).unwrap(), k);
    }

    #[test]
    fn spec_round_trip_with_extra() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Http,
            local_host: "127.0.0.1".into(),
            local_port: 8080,
            public_port: None,
            domain: Some("a.example.com".into()),
            tls_terminate: false,
            extra: vec![Tlv::new(0x0100, vec![1])],
        };
        let t = s.to_tlv(1);
        assert_eq!(TunnelSpec::from_tlv(&t).unwrap(), s);
    }

    #[test]
    fn spec_requires_domain_for_http() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Http,
            local_host: "127.0.0.1".into(),
            local_port: 8080,
            public_port: None,
            domain: None,
            tls_terminate: false,
            extra: vec![],
        };
        assert_eq!(s.validate(), Err(IntraxError::MissingDomain));
    }

    #[test]
    fn spec_forbids_public_port_on_http() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Https,
            local_host: "127.0.0.1".into(),
            local_port: 8443,
            public_port: Some(443),
            domain: Some("a.example.com".into()),
            tls_terminate: false,
            extra: vec![],
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_tcp_valid_with_public_port() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Tcp,
            local_host: "127.0.0.1".into(),
            local_port: 22,
            public_port: Some(2222),
            domain: None,
            tls_terminate: false,
            extra: vec![],
        };
        assert!(s.validate().is_ok());
    }
}