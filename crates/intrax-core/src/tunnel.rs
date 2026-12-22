use crate::capability::TunnelType;
use crate::error::IntraxError;
use crate::routing::{DataTransport, FlowRoutingPolicy, TrafficClass};
use crate::tags::{
  KEY_DOMAIN, KEY_PORT, KEY_TYPE, SPEC_DATA_TRANSPORT, SPEC_DOMAIN, SPEC_GROUP, SPEC_LOCAL_HOST,
  SPEC_LOCAL_PORT, SPEC_PUBLIC_PORT, SPEC_TLS_TERMINATE, SPEC_TRAFFIC_CLASS, SPEC_TYPE,
};
use crate::tlv::{Tlv, decode_tlvs, encode_tlvs, find_tlv};
use crate::wire::{Reader, vec_bool, vec_str, vec_u16};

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
      return Err(IntraxError::InvalidData(
        "tunnel key missing selector".into(),
      ));
    };
    Ok(TunnelKey {
      tunnel_type,
      selector,
    })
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

/// v0.10：HTTP/HTTPS 域名路由（精确 host 或 `*.suffix` 通配符 + 可选路径前缀）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainRoute {
  /// 小写 host；通配符为 `*.suffix`。
  pub host: String,
  /// 规范化路径前缀（`/docs`，无尾斜杠）；None 表示匹配所有路径。
  pub path_prefix: Option<String>,
}

impl DomainRoute {
  /// 隧道键中的域名字符串（`host` 或 `host/path`）。
  pub fn route_domain(&self) -> String {
    match &self.path_prefix {
      Some(prefix) => format!("{}{}", self.host, prefix),
      None => self.host.clone(),
    }
  }

  pub fn is_wildcard(&self) -> bool {
    self.host.starts_with("*.")
  }

  /// 该路由的 host 是否匹配给定 host（精确或通配符）。
  pub fn matches_host(&self, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    if let Some(suffix) = self.host.strip_prefix("*.") {
      let dot_suffix = format!(".{suffix}");
      host.len() > dot_suffix.len() && host.ends_with(&dot_suffix)
    } else {
      host == self.host
    }
  }

  pub fn matches_path(&self, path: &str) -> bool {
    match &self.path_prefix {
      None => true,
      Some(prefix) => {
        path == prefix
          || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
      }
    }
  }

  pub fn matches(&self, host: &str, path: &str) -> bool {
    self.matches_host(host) && self.matches_path(path)
  }
}

fn invalid_route(msg: impl Into<String>) -> IntraxError {
  IntraxError::InvalidData(msg.into())
}

fn validate_route_host(raw: &str) -> Result<String, IntraxError> {
  if raw.is_empty() || raw.len() > 253 {
    return Err(invalid_route("tunnel domain host must be 1..=253 chars"));
  }
  if !raw.is_ascii() {
    return Err(invalid_route("tunnel domain host must be ASCII"));
  }
  let lower = raw.to_ascii_lowercase();
  let (wildcard, base) = if let Some(rest) = lower.strip_prefix("*.") {
    (true, rest)
  } else {
    (false, lower.as_str())
  };
  if base.contains('*') {
    return Err(invalid_route(
      "wildcard only allowed as leading '*.' label in tunnel domain",
    ));
  }
  if base.is_empty() {
    return Err(invalid_route("tunnel domain host must not be empty"));
  }
  let labels: Vec<&str> = base.split('.').collect();
  for label in &labels {
    if label.is_empty() || label.len() > 63 {
      return Err(invalid_route("tunnel domain has invalid host label"));
    }
    let bytes = label.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
      return Err(invalid_route(
        "tunnel domain labels must not start/end with '-'",
      ));
    }
    if !bytes
      .iter()
      .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
      return Err(invalid_route(
        "tunnel domain host contains invalid characters",
      ));
    }
  }
  if wildcard && labels.is_empty() {
    return Err(invalid_route("tunnel wildcard domain requires a suffix"));
  }
  Ok(lower)
}

fn normalize_route_path(raw: &str) -> Result<Option<String>, IntraxError> {
  if raw.is_empty() {
    return Ok(None);
  }
  if raw.len() > 256 {
    return Err(invalid_route("tunnel path prefix must be <=256 chars"));
  }
  let full = format!("/{raw}");
  if full
    .chars()
    .any(|c| !c.is_ascii_graphic() || c == '?' || c == '#' || c == '\\')
  {
    return Err(invalid_route(
      "tunnel path prefix contains invalid characters (query/fragment/backslash/control disallowed)",
    ));
  }
  let segments: Vec<&str> = full.split('/').collect();
  // 允许末尾一个或多个 '/' 作为规范化尾斜杠。
  let mut end = segments.len();
  while end > 1 && segments[end - 1].is_empty() {
    end -= 1;
  }
  if end == 1 {
    return Ok(None);
  }
  for seg in &segments[1..end] {
    if seg.is_empty()
      || *seg == "."
      || *seg == ".."
      || seg.eq_ignore_ascii_case("%2e")
      || seg.eq_ignore_ascii_case("%2e%2e")
    {
      return Err(invalid_route(
        "tunnel path prefix must not contain empty/traversal segments",
      ));
    }
  }
  Ok(Some(format!("/{}", segments[1..end].join("/"))))
}

/// 解析并规范化 HTTP/HTTPS 隧道域名语法：`host`、`*.suffix` 或 `host/path`。
pub fn parse_domain_route(raw: &str) -> Result<DomainRoute, IntraxError> {
  if raw.is_empty() || raw.len() > 512 {
    return Err(invalid_route("tunnel domain must be 1..=512 chars"));
  }
  if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
    return Err(invalid_route(
      "tunnel domain must not contain whitespace/control chars",
    ));
  }
  let (host_raw, path_raw) = match raw.split_once('/') {
    Some((h, p)) => (h, Some(p)),
    None => (raw, None),
  };
  let host = validate_route_host(host_raw)?;
  let path_prefix = match path_raw {
    Some(p) => normalize_route_path(p)?,
    None => None,
  };
  Ok(DomainRoute { host, path_prefix })
}

/// 规范化后的隧道键域名字符串（`host[/path]`，host 小写）。
pub fn normalize_route_domain(raw: &str) -> Result<String, IntraxError> {
  Ok(parse_domain_route(raw)?.route_domain())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSpec {
  pub tunnel_type: TunnelType,
  pub local_host: String,
  pub local_port: u16,
  pub public_port: Option<u16>,
  pub domain: Option<String>,
  pub tls_terminate: bool,
  /// v0.11（协议 v1.4）：隧道组名；同键多成员加入同一组时启用负载均衡（UDP 不支持）。
  pub group: Option<String>,
  pub extra: Vec<Tlv>,
}

impl TunnelSpec {
  pub fn validate(&self) -> Result<(), IntraxError> {
    if self.local_host.is_empty() {
      return Err(IntraxError::InvalidData("local_host required".into()));
    }
    if self.local_port == 0 {
      return Err(IntraxError::InvalidPort {
        port: self.local_port,
      });
    }
    if let Some(group) = &self.group {
      if group.is_empty()
        || group.len() > 64
        || !group
          .bytes()
          .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
      {
        return Err(IntraxError::InvalidData(
          "tunnel group must be 1..=64 [A-Za-z0-9._-]".into(),
        ));
      }
      if self.tunnel_type == TunnelType::Udp {
        return Err(IntraxError::InvalidData(
          "udp tunnel does not support group load balancing".into(),
        ));
      }
    }
    match self.tunnel_type {
      TunnelType::Http | TunnelType::Https => {
        let Some(domain) = &self.domain else {
          return Err(IntraxError::MissingDomain);
        };
        let route = parse_domain_route(domain)?;
        if self.tunnel_type == TunnelType::Https
          && !self.tls_terminate
          && route.path_prefix.is_some()
        {
          return Err(IntraxError::InvalidData(
            "https passthrough tunnel cannot use path prefix (enable tls_terminate=true)".into(),
          ));
        }
        if self.public_port.is_some() {
          return Err(IntraxError::InvalidData(
            "http/https tunnel must not set public_port".into(),
          ));
        }
      }
      TunnelType::Tcp | TunnelType::Udp => {
        if self.domain.is_some() {
          return Err(IntraxError::InvalidData(
            "tcp/udp tunnel must not set domain".into(),
          ));
        }
      }
      TunnelType::Ext(_) => {}
    }
    let mut data_transport = None;
    let mut traffic_class = None;
    for tlv in &self.extra {
      match tlv.tag {
        SPEC_DATA_TRANSPORT => {
          if data_transport.is_some() {
            return Err(IntraxError::InvalidData(
              "duplicate tunnel data_transport".into(),
            ));
          }
          data_transport = Some(parse_extra_str(tlv)?);
          if DataTransport::parse(data_transport.as_deref().unwrap_or_default()).is_none() {
            return Err(IntraxError::InvalidData(
              "tunnel data_transport must be auto|mux|direct".into(),
            ));
          }
        }
        SPEC_TRAFFIC_CLASS => {
          if traffic_class.is_some() {
            return Err(IntraxError::InvalidData(
              "duplicate tunnel traffic_class".into(),
            ));
          }
          traffic_class = Some(parse_extra_str(tlv)?);
          if TrafficClass::parse(traffic_class.as_deref().unwrap_or_default()).is_none() {
            return Err(IntraxError::InvalidData(
              "tunnel traffic_class must be standard|interactive|bulk".into(),
            ));
          }
        }
        _ => {}
      }
    }
    Ok(())
  }

  pub fn flow_policy(&self) -> FlowRoutingPolicy {
    let data_transport = self
      .extra
      .iter()
      .find(|t| t.tag == SPEC_DATA_TRANSPORT)
      .and_then(|t| extra_str(t).ok())
      .and_then(DataTransport::parse)
      .unwrap_or_default();
    let traffic_class = self
      .extra
      .iter()
      .find(|t| t.tag == SPEC_TRAFFIC_CLASS)
      .and_then(|t| extra_str(t).ok())
      .and_then(TrafficClass::parse)
      .unwrap_or_default();
    FlowRoutingPolicy {
      data_transport,
      traffic_class,
    }
  }

  pub fn with_flow_policy(mut self, policy: FlowRoutingPolicy) -> Self {
    self.set_flow_policy(policy);
    self
  }

  pub fn set_flow_policy(&mut self, policy: FlowRoutingPolicy) {
    self
      .extra
      .retain(|t| !matches!(t.tag, SPEC_DATA_TRANSPORT | SPEC_TRAFFIC_CLASS));
    if policy.data_transport != DataTransport::Auto {
      self.extra.push(Tlv::new(
        SPEC_DATA_TRANSPORT,
        vec_str(policy.data_transport.as_str()),
      ));
    }
    if policy.traffic_class != TrafficClass::Standard {
      self.extra.push(Tlv::new(
        SPEC_TRAFFIC_CLASS,
        vec_str(policy.traffic_class.as_str()),
      ));
    }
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
    if let Some(group) = &self.group {
      out.push(Tlv::new(SPEC_GROUP, vec_str(group)));
    }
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
      group: None,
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
        SPEC_GROUP => spec.group = Some(Reader::new(&tlv.value).read_str()?.to_string()),
        _ if tlv.critical => return Err(IntraxError::UnsupportedField { tag: tlv.tag }),
        _ => spec.extra.push(tlv.clone()),
      }
    }
    spec.validate()?;
    Ok(spec)
  }
}

fn extra_str(tlv: &Tlv) -> Result<&str, IntraxError> {
  let mut r = Reader::new(&tlv.value);
  let value = r.read_str()?;
  if r.remaining() != 0 {
    return Err(IntraxError::InvalidData(
      "trailing bytes in string TLV".into(),
    ));
  }
  Ok(value)
}

fn parse_extra_str(tlv: &Tlv) -> Result<String, IntraxError> {
  extra_str(tlv).map(str::to_string)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn tunnel_key_port_round_trip() {
    let k = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(8080),
    };
    let t = k.to_tlv(1);
    assert_eq!(TunnelKey::from_tlv(&t).unwrap(), k);
  }

  #[test]
  fn tunnel_key_domain_round_trip() {
    let k = TunnelKey {
      tunnel_type: TunnelType::Http,
      selector: TunnelSelector::Domain("a.example.com".into()),
    };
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
      group: None,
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
      group: None,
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
      group: None,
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
      group: None,
      extra: vec![],
    };
    assert!(s.validate().is_ok());
  }

  #[test]
  fn domain_route_parses_host_wildcard_and_path() {
    let r = parse_domain_route("App.Example.com/docs/").unwrap();
    assert_eq!(r.host, "app.example.com");
    assert_eq!(r.path_prefix.as_deref(), Some("/docs"));
    assert_eq!(r.route_domain(), "app.example.com/docs");

    let root = parse_domain_route("app.example.com/").unwrap();
    assert_eq!(root.path_prefix, None);

    let w = parse_domain_route("*.Example.com").unwrap();
    assert_eq!(w.host, "*.example.com");
    assert!(w.matches_host("a.example.com"));
    assert!(w.matches_host("x.y.example.com"));
    assert!(!w.matches_host("example.com"));
    assert!(!w.matches_host("badexample.com"));

    let p = parse_domain_route("app.example.com/docs").unwrap();
    assert!(p.matches("app.example.com", "/docs"));
    assert!(p.matches("app.example.com", "/docs/a"));
    assert!(!p.matches("app.example.com", "/docs2"));
  }

  #[test]
  fn domain_route_rejects_bad_syntax() {
    for bad in [
      "",
      " ",
      "a..b.com",
      "-a.example.com",
      "a-.example.com",
      "*.*.example.com",
      "a.*.example.com",
      "*",
      "app.example.com/../x",
      "app.example.com/a/./b",
      "app.example.com//x",
      "app.example.com/a?x=1",
      "app.example.com/a#frag",
      "app.example.com/a\\b",
      "app.example.com/a b",
      "app.example.com:8080",
    ] {
      assert!(parse_domain_route(bad).is_err(), "bad={bad:?}");
    }
  }

  #[test]
  fn spec_rejects_path_on_https_passthrough() {
    let s = TunnelSpec {
      tunnel_type: TunnelType::Https,
      local_host: "127.0.0.1".into(),
      local_port: 8443,
      public_port: None,
      domain: Some("app.example.com/docs".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    assert!(s.validate().is_err());
    let term = TunnelSpec {
      tunnel_type: TunnelType::Https,
      tls_terminate: true,
      group: None,
      ..s
    };
    assert!(term.validate().is_ok());
  }
  #[test]
  fn tunnel_group_tlv_round_trip_and_validation() {
    let s = TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      group: Some("web-prod".into()),
      extra: vec![],
    };
    let t = s.to_tlv(1);
    assert_eq!(TunnelSpec::from_tlv(&t).unwrap(), s);
    for bad in ["", "has space", "a/b", &"a".repeat(65)] {
      let mut b = s.clone();
      b.group = Some(bad.into());
      assert!(b.validate().is_err(), "bad group {bad:?}");
    }
    let mut udp = s.clone();
    udp.tunnel_type = TunnelType::Udp;
    udp.public_port = Some(5353);
    assert!(udp.validate().is_err());
  }

  #[test]
  fn flow_routing_policy_round_trips_in_optional_tlvs() {
    let policy = FlowRoutingPolicy {
      data_transport: DataTransport::Direct,
      traffic_class: TrafficClass::Bulk,
    };
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 9000,
      public_port: None,
      domain: Some("media.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }
    .with_flow_policy(policy);
    assert_eq!(spec.flow_policy(), policy);
    let encoded = spec.to_tlv(1);
    let decoded = TunnelSpec::from_tlv(&encoded).unwrap();
    assert_eq!(decoded.flow_policy(), policy);

    let mut invalid = spec;
    invalid.extra.push(Tlv::new(
      SPEC_DATA_TRANSPORT,
      vec_str("definitely-not-a-mode"),
    ));
    assert!(invalid.validate().is_err());
  }
}
