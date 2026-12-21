//! Business records are independent of the ACME TXT challenge interface.
//! The caller supplies a trusted zone policy. No zone discovery or implicit adoption.
use super::*;
use intrax_core::publication::valid_record_id as valid_id;
pub use intrax_core::publication::{Policy, Provider, Target};
use serde::{Deserialize, Serialize};

mod api;
mod journal;
pub use journal::{
  Action, Journal, Outcome, StoredCleanup, prepare_restore_journal, validate_restore_journal,
};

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
    policy.validate().map_err(|_| Error::Invalid)?;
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

pub fn plan(policy: &Policy, service: &crate::services::ManagedService) -> Result<Plan, Error> {
  policy.validate().map_err(|_| Error::Invalid)?;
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
  let relative_name = policy
    .relative(&host)
    .map_err(|_| Error::Invalid)?
    .to_owned();
  Ok(Plan {
    service: service.id.clone(),
    host,
    relative_name,
    zone: policy.zone.clone(),
    provider: match policy.provider {
      Provider::Alidns => "alidns",
      Provider::Cloudflare { .. } => "cloudflare",
      Provider::Dnspod => "dnspod",
    },
    target: policy.target.clone(),
    ttl: policy.ttl,
    observation: Observation::Unchecked,
  })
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
