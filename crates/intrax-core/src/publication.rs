//! Explicit public ingress allowlists. This module performs no I/O.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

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
  pub external_zones: Vec<ExternalPublicationZone>,
}
impl Default for ServicePublicationConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      check_interval_secs: default_interval(),
      timeout_secs: default_timeout(),
      max_concurrent: default_concurrency(),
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
    Ok(())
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
        external_zones: vec![zone],
        ..Default::default()
      }
      .validate()
      .is_err()
    );
    assert!(!ServicePublicationConfig::default().enabled);
  }
}
