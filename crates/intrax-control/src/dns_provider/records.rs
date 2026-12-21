//! Business records are independent of the ACME TXT challenge interface.
//! The caller supplies a trusted zone policy. No zone discovery or implicit adoption.
use super::*;
use intrax_core::publication::valid_domain;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

mod api;
mod journal;
pub use journal::{Action, Journal, Outcome};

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
  fn parts(&self) -> (&'static str, String) {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
  Invalid,
  Credentials,
  Conflict,
  Stale,
  Storage,
  Transport,
  Rejected,
  Incomplete,
  RateLimited(Option<Duration>),
  Uncertain,
}

fn valid_id(id: &str) -> bool {
  !id.is_empty()
    && id.len() <= 128
    && id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Policy {
  fn validate(&self) -> Result<(), Error> {
    let valid_target = match &self.target {
      Target::A(ip) => usable((*ip).into()),
      Target::Aaaa(ip) => usable((*ip).into()) && ip.to_ipv4_mapped().is_none(),
      Target::Cname(name) => valid_domain(name) && name.contains('.'),
    };
    if !valid_target
      || !valid_domain(&self.zone)
      || !self.zone.contains('.')
      || !(60..=86400).contains(&self.ttl)
      || matches!(&self.provider, Provider::Cloudflare { zone_id } if !valid_id(zone_id))
    {
      return Err(Error::Invalid);
    }
    Ok(())
  }

  fn relative<'a>(&self, host: &'a str) -> Result<&'a str, Error> {
    if !valid_domain(host) || matches!(&self.target, Target::Cname(name) if host == name) {
      return Err(Error::Invalid);
    }
    host
      .strip_suffix(&self.zone)
      .and_then(|s| s.strip_suffix('.'))
      .filter(|s| !s.is_empty())
      .ok_or(Error::Invalid)
  }
}

fn usable(ip: IpAddr) -> bool {
  !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()
}

enum Client {
  Ali(AlidnsProvider),
  Cloudflare(CloudflareProvider),
  Pod(DnspodProvider),
}

/// A fixed target and zone, selected by the administrator, never by a visitor.
pub struct BusinessDns {
  policy: Policy,
  client: Client,
}

impl BusinessDns {
  pub fn from_env(policy: Policy) -> Result<Self, Error> {
    policy.validate()?;
    let secret = |var: &str| env_required(var, "business DNS").map_err(|_| Error::Credentials);
    let zone = Some(policy.zone.clone());
    let client = match policy.provider {
      Provider::Alidns => Client::Ali(AlidnsProvider {
        key_id: secret(ENV_ALICLOUD_KEY_ID)?,
        key_secret: secret(ENV_ALICLOUD_KEY_SECRET)?,
        base_url: ALIDNS_DEFAULT_BASE.into(),
        zone,
        timeout_secs: 10,
      }),
      Provider::Cloudflare { .. } => Client::Cloudflare(CloudflareProvider {
        token: secret(ENV_CLOUDFLARE_TOKEN)?,
        base_url: CF_DEFAULT_BASE.into(),
        zone,
        timeout_secs: 10,
      }),
      Provider::Dnspod => Client::Pod(DnspodProvider {
        secret_id: secret(ENV_TENCENT_SECRET_ID)?,
        secret_key: secret(ENV_TENCENT_SECRET_KEY)?,
        endpoint: DNSPOD_DEFAULT_ENDPOINT.into(),
        zone,
        timeout_secs: 10,
      }),
    };
    Ok(Self { client, policy })
  }
}

/// Provider lookup alone cannot prove ownership, even for identical content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
  Unchecked,
  Absent,
  Matching,
  Conflict,
}
#[derive(Debug, Serialize)]
pub struct Plan {
  pub service: String,
  pub host: String,
  pub relative_name: String,
  pub zone: String,
  pub provider: &'static str,
  pub target: Target,
  pub ttl: u32,
  pub observation: Observation,
}

impl Policy {
  pub fn plan(&self, service: &crate::services::ManagedService) -> Result<Plan, Error> {
    self.validate()?;
    if service.group.is_some()
      || service.publication.is_some()
      || !(service.tunnel_type == "http" || service.tunnel_type == "https" && service.tls_terminate)
    {
      return Err(Error::Invalid);
    }
    let host =
      intrax_core::tunnel::parse_domain_route(service.domain.as_deref().ok_or(Error::Invalid)?)
        .map_err(|_| Error::Invalid)?
        .host;
    let relative_name = self.relative(&host)?.to_owned();
    Ok(Plan {
      service: service.id.clone(),
      host,
      relative_name,
      zone: self.zone.clone(),
      provider: match self.provider {
        Provider::Alidns => "alidns",
        Provider::Cloudflare { .. } => "cloudflare",
        Provider::Dnspod => "dnspod",
      },
      target: self.target.clone(),
      ttl: self.ttl,
      observation: Observation::Unchecked,
    })
  }
}

impl BusinessDns {
  pub async fn inspect(&self, host: &str) -> Result<Observation, Error> {
    match self.lookup(host).await {
      Ok(None) => Ok(Observation::Absent),
      Ok(Some(_)) => Ok(Observation::Matching),
      Err(Error::Conflict) => Ok(Observation::Conflict),
      Err(e) => Err(e),
    }
  }
}

#[cfg(test)]
mod tests;
