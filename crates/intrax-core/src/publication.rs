//! Explicit public ingress allowlists. This module performs no I/O.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Provider {
  Cloudflare { zone_id: String },
  Alidns,
  Dnspod,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", deny_unknown_fields)]
#[serde(rename_all = "UPPERCASE")]
pub enum Target {
  A(std::net::Ipv4Addr),
  Aaaa(std::net::Ipv6Addr),
  Cname(String),
}

impl Target {
  pub fn parts(&self) -> (&'static str, String) {
    match self {
      Self::A(ip) => ("A", ip.to_string()),
      Self::Aaaa(ip) => ("AAAA", ip.to_string()),
      Self::Cname(name) => ("CNAME", name.clone()),
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
  pub provider: Provider,
  pub zone: String,
  pub target: Target,
  pub ttl: u32,
}

impl Policy {
  pub fn validate(&self) -> Result<(), &'static str> {
    let valid_target = match &self.target {
      Target::A(ip) => usable((*ip).into()),
      Target::Aaaa(ip) => usable((*ip).into()) && ip.to_ipv4_mapped().is_none(),
      Target::Cname(name) => valid_domain(name) && name.contains('.'),
    };
    if !valid_target
      || !valid_domain(&self.zone)
      || !self.zone.contains('.')
      || !(60..=86400).contains(&self.ttl)
      || matches!(&self.provider, Provider::Cloudflare { zone_id } if !valid_record_id(zone_id))
    {
      return Err("invalid DNS policy or host");
    }
    Ok(())
  }

  pub fn relative<'a>(&self, host: &'a str) -> Result<&'a str, &'static str> {
    if !valid_domain(host) || matches!(&self.target, Target::Cname(name) if host == name) {
      return Err("invalid DNS policy or host");
    }
    host
      .strip_suffix(&self.zone)
      .and_then(|s| s.strip_suffix('.'))
      .filter(|s| !s.is_empty())
      .ok_or("invalid DNS policy or host")
  }
}

pub fn valid_record_id(id: &str) -> bool {
  !id.is_empty()
    && id.len() <= 128
    && id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn usable(ip: IpAddr) -> bool {
  !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateMode {
  #[default]
  Existing,
  Acme,
}

/// An explicit authorization for one service, client and concrete DNS owner name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedRecord {
  pub service_id: String,
  pub client_id: String,
  pub host: String,
  pub ingress_zone: String,
  pub policy: Policy,
  #[serde(default)]
  pub apply: bool,
  #[serde(default)]
  pub certificate: CertificateMode,
  #[serde(default)]
  pub allow_cleanup: bool,
  #[serde(default)]
  pub preprovision: bool,
}

fn default_port() -> u16 {
  443
}
fn default_interval() -> u64 {
  300
}
fn default_timeout() -> u64 {
  10
}
fn default_concurrency() -> usize {
  2
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPublicationZone {
  pub domain: String,
  pub addresses: Vec<IpAddr>,
  #[serde(default)]
  pub include_apex: bool,
  #[serde(default = "default_port")]
  pub https_port: u16,
  #[serde(default)]
  pub ca_cert_path: Option<String>,
}
impl ExternalPublicationZone {
  pub fn covers(&self, host: &str) -> bool {
    valid_domain(host)
      && ((self.include_apex && host == self.domain)
        || host
          .strip_suffix(&format!(".{}", self.domain))
          .is_some_and(|label| !label.is_empty() && !label.contains('.')))
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServicePublicationConfig {
  pub enabled: bool,
  pub check_interval_secs: u64,
  pub timeout_secs: u64,
  pub max_concurrent: usize,
  pub managed_records: Vec<ManagedRecord>,
  pub external_zones: Vec<ExternalPublicationZone>,
}
impl Default for ServicePublicationConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      check_interval_secs: default_interval(),
      timeout_secs: default_timeout(),
      max_concurrent: default_concurrency(),
      managed_records: vec![],
      external_zones: vec![],
    }
  }
}
impl ServicePublicationConfig {
  pub fn validate(&self) -> Result<(), String> {
    if !(60..=3600).contains(&self.check_interval_secs)
      || !(1..=10).contains(&self.timeout_secs)
      || !(1..=2).contains(&self.max_concurrent)
      || self.external_zones.len() > 64
    {
      return Err("service_publication requires interval 60..=3600, timeout 1..=10, concurrency 1..=2, at most 64 zones".into());
    }
    if self.enabled && self.external_zones.is_empty() {
      return Err("service_publication requires explicit external_zones".into());
    }
    let mut names = std::collections::BTreeSet::new();
    for zone in &self.external_zones {
      if !valid_domain(&zone.domain)
        || !names.insert(&zone.domain)
        || zone.addresses.is_empty()
        || zone.addresses.len() > 16
        || zone.https_port == 0
        || zone
          .addresses
          .iter()
          .any(|ip| ip.is_unspecified() || ip.is_multicast())
        || zone
          .ca_cert_path
          .as_ref()
          .is_some_and(|p| p.is_empty() || p.chars().any(char::is_control))
      {
        return Err("invalid service_publication external zone".into());
      }
    }
    if self.managed_records.len() > 128 {
      return Err("service_publication allows at most 128 managed records".into());
    }
    let mut hosts = std::collections::BTreeSet::new();
    for r in &self.managed_records {
      r.policy.validate()?;
      r.policy.relative(&r.host)?;
      crate::validate_client_id(&r.client_id).map_err(|e| e.to_string())?;
      let zone = self
        .zone(&r.ingress_zone, &r.host)
        .ok_or("managed record outside ingress zone")?;
      let allowed = match &r.policy.target {
        Target::A(ip) => zone.addresses.contains(&IpAddr::V4(*ip)),
        Target::Aaaa(ip) => zone.addresses.contains(&IpAddr::V6(*ip)),
        Target::Cname(_) => true,
      };
      if r.allow_cleanup && !r.apply {
        return Err("allow_cleanup requires apply=true".into());
      }
      if r.preprovision && !r.apply {
        return Err("preprovision requires apply=true".into());
      }
      if !allowed || !crate::msg::valid_remote_service_id(&r.service_id) || !hosts.insert(&r.host) {
        return Err("managed DNS requires unique hosts and an allowed ingress target".into());
      }
    }
    Ok(())
  }
  pub fn record(
    &self,
    service: &str,
    client: &str,
    zone: &str,
    host: &str,
  ) -> Option<&ManagedRecord> {
    self.managed_records.iter().find(|r| {
      r.service_id == service && r.client_id == client && r.ingress_zone == zone && r.host == host
    })
  }
  pub fn zone(&self, domain: &str, host: &str) -> Option<&ExternalPublicationZone> {
    self
      .external_zones
      .iter()
      .find(|zone| zone.domain == domain && zone.covers(host))
  }
}

pub fn valid_domain(s: &str) -> bool {
  !s.is_empty()
    && s.len() <= 253
    && s.parse::<IpAddr>().is_err()
    && s.split('.').all(|label| {
      !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
          .bytes()
          .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn external_certificate_coverage_matches_one_label_only() {
    let mut zone = ExternalPublicationZone {
      domain: "apps.example.com".into(),
      addresses: vec!["192.0.2.1".parse().unwrap()],
      include_apex: false,
      https_port: 443,
      ca_cert_path: None,
    };
    assert!(zone.covers("web.apps.example.com"));
    for host in [
      "apps.example.com",
      "deep.web.apps.example.com",
      "badapps.example.com",
      "*.apps.example.com",
      "WEB.apps.example.com",
    ] {
      assert!(!zone.covers(host), "{host}");
    }
    zone.include_apex = true;
    assert!(zone.covers("apps.example.com"));
    ServicePublicationConfig {
      enabled: true,
      external_zones: vec![zone.clone()],
      ..Default::default()
    }
    .validate()
    .unwrap();
    zone.addresses = vec!["0.0.0.0".parse().unwrap()];
    assert!(
      ServicePublicationConfig {
        external_zones: vec![zone.clone()],
        ..Default::default()
      }
      .validate()
      .is_err()
    );
    assert!(!ServicePublicationConfig::default().enabled);
    let mut grant = ManagedRecord {
      service_id: "web".into(),
      client_id: "connector".into(),
      host: "web.apps.example.com".into(),
      ingress_zone: "apps.example.com".into(),
      policy: Policy {
        provider: Provider::Alidns,
        zone: "example.com".into(),
        target: Target::A("192.0.2.10".parse().unwrap()),
        ttl: 600,
      },
      apply: false,
      certificate: CertificateMode::default(),
      allow_cleanup: true,
      preprovision: false,
    };
    assert_eq!(grant.certificate, CertificateMode::Existing);
    let mut preprovision = grant.clone();
    preprovision.allow_cleanup = false;
    preprovision.preprovision = true;
    assert!(
      ServicePublicationConfig {
        enabled: true,
        external_zones: vec![zone.clone()],
        managed_records: vec![preprovision],
        ..Default::default()
      }
      .validate()
      .is_err()
    );
    assert!(
      ServicePublicationConfig {
        enabled: true,
        external_zones: vec![zone.clone()],
        managed_records: vec![grant.clone()],
        ..Default::default()
      }
      .validate()
      .is_err()
    );
    grant.apply = true;
    let mut replacement = grant.clone();
    replacement.host = "new.apps.example.com".into();
    ServicePublicationConfig {
      enabled: true,
      external_zones: vec![ExternalPublicationZone {
        domain: "apps.example.com".into(),
        addresses: vec!["192.0.2.10".parse().unwrap()],
        include_apex: false,
        https_port: 443,
        ca_cert_path: None,
      }],
      managed_records: vec![grant.clone(), replacement],
      ..Default::default()
    }
    .validate()
    .unwrap();
    let mut duplicate = grant.clone();
    duplicate.client_id = "other".into();
    assert!(
      ServicePublicationConfig {
        enabled: true,
        external_zones: vec![ExternalPublicationZone {
          domain: "apps.example.com".into(),
          addresses: vec!["192.0.2.10".parse().unwrap()],
          include_apex: false,
          https_port: 443,
          ca_cert_path: None,
        }],
        managed_records: vec![grant, duplicate],
        ..Default::default()
      }
      .validate()
      .is_err()
    );
  }
}
