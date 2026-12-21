//! Publication checks bound to the current remote configuration/session.
use super::*;
use crate::dns_provider::records::{
  Action, BusinessDns, Error as DnsError, Journal, Outcome, StoredCleanup, Target,
};
use crate::service_publication::{PublicationView, ServicePublication};
use intrax_core::publication::{ManagedRecord, Policy};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct DnsCleanupCandidate {
  pub host: String,
  pub service_id: String,
  pub client_id: String,
  pub record_id: String,
  pub entry_generation: u64,
  pub superseded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsCleanupPending {
  pub host: String,
  pub service_id: String,
  pub client_id: String,
  pub record_id: String,
  pub retry_at: u64,
  pub failures: u32,
  pub superseded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsRecordInventory {
  pub host: String,
  pub service_id: String,
  pub client_id: Option<String>,
  pub record_id: String,
  pub state: String,
  pub retry_at: u64,
  pub failures: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsCleanupList {
  pub enabled: bool,
  pub revision: u64,
  pub candidates: Vec<DnsCleanupCandidate>,
  pub pending: Vec<DnsCleanupPending>,
  pub inventory: Vec<DnsRecordInventory>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsCleanupRequest {
  pub host: String,
  pub service_id: String,
  pub client_id: String,
  pub record_id: String,
  pub entry_generation: u64,
  pub catalog_revision: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsCleanupResult {
  pub state: String,
  pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsAdoptionPreview {
  pub service_id: String,
  pub client_id: String,
  pub host: String,
  pub record_id: String,
  pub provider: String,
  pub target: Target,
  pub ttl: u32,
  pub catalog_revision: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsAdoptionRequest {
  pub record_id: String,
  pub catalog_revision: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsAdoptionResult {
  pub state: String,
  pub record_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsPreprovisionRequest {
  pub host: String,
  pub catalog_revision: u64,
}

fn managed_host(service: &crate::services::ManagedService) -> Option<String> {
  let domain = service.domain.as_deref()?;
  intrax_core::tunnel::parse_domain_route(domain)
    .ok()
    .map(|route| route.host)
}

fn host_covered_by(route: &str, host: &str) -> bool {
  route.eq_ignore_ascii_case(host)
    || route.strip_prefix("*.").is_some_and(|suffix| {
      host
        .split_once('.')
        .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix))
    })
}

fn cleanup_grant<'a>(
  config: &'a intrax_core::publication::ServicePublicationConfig,
  service_id: &str,
  host: &str,
  policy: &Policy,
) -> Option<&'a ManagedRecord> {
  config.enabled.then_some(()).and_then(|()| {
    config.managed_records.iter().find(|grant| {
      grant.service_id == service_id
        && grant.host == host
        && grant.apply
        && grant.allow_cleanup
        && grant.policy == *policy
    })
  })
}

/// This snapshot check protects both the confirmation and restart recovery.
/// A catalog revision change invalidates the confirmation, including recreation
/// and deletion of the same service ID while the process was offline.
fn cleanup_state_safe(
  catalog: &crate::services::ServiceCatalog,
  config: &intrax_core::publication::ServicePublicationConfig,
  service_id: &str,
  client_id: &str,
  host: &str,
  policy: &Policy,
  expected_revision: u64,
) -> bool {
  if catalog.revision() != expected_revision || catalog.get(service_id).is_some() {
    return false;
  }
  if catalog_references_host(catalog, host) {
    return false;
  }
  cleanup_grant(config, service_id, host, policy).is_some_and(|grant| grant.client_id == client_id)
}

fn catalog_references_host(catalog: &crate::services::ServiceCatalog, host: &str) -> bool {
  catalog
    .list()
    .iter()
    .filter_map(managed_host)
    .any(|route| host_covered_by(&route, host))
}

fn cleanup_error_reason(error: DnsError) -> &'static str {
  match error {
    DnsError::Invalid => "configuration",
    DnsError::Credentials => "provider_credentials",
    DnsError::Conflict => "remote_conflict",
    DnsError::Stale => "changed",
    DnsError::Storage => "storage",
    DnsError::Transport => "provider_transport",
    DnsError::Rejected => "provider_rejected",
    DnsError::Incomplete => "provider_incomplete",
    DnsError::RateLimited(_) => "provider_limit",
    DnsError::Uncertain => "provider_uncertain",
  }
}

fn cleanup_retry_delay(failures: u32, error: Option<DnsError>) -> u64 {
  let exponent = failures.min(6);
  let base = 15u64.saturating_mul(1u64 << exponent).min(900);
  let mut random = [0u8; 1];
  let jitter = <ring::rand::SystemRandom as ring::rand::SecureRandom>::fill(
    &ring::rand::SystemRandom::new(),
    &mut random,
  )
  .map(|()| base * u64::from(random[0]) / 1024)
  .unwrap_or(0);
  let provider_delay = match error {
    Some(DnsError::RateLimited(Some(delay))) => delay.as_secs(),
    _ => 0,
  };
  (base + jitter)
    .min(900)
    .max(provider_delay)
    .clamp(1, 86_400)
}

impl ServerCore {
  fn publication_journal(&self) -> Result<Journal, &'static str> {
    let catalog = self.services.as_ref().ok_or("disabled")?;
    let directory = catalog.path().parent().ok_or("configuration")?;
    Ok(Journal::new(directory))
  }

  /// Prepare DNS for a configured future hostname without switching the
  /// service route. The Connector must still be serving the current route so
  /// the new public hostname can be probed through the same local target.
  pub async fn preprovision_dns(
    &self,
    id: &str,
    request: DnsPreprovisionRequest,
  ) -> Result<PublicationView, &'static str> {
    let catalog = self.services.as_ref().ok_or("disabled")?;
    let config = catalog.publication.config();
    if !config.enabled {
      return Err("disabled");
    }
    let (service, revision, member) = self.managed_service_target(id).await?;
    if revision != request.catalog_revision || catalog.revision() != revision {
      return Err("changed");
    }
    let Some(ServicePublication::Managed { zone }) = &service.publication else {
      return Err("configuration");
    };
    let current_host = managed_host(&service).ok_or("configuration")?;
    if current_host.eq_ignore_ascii_case(&request.host) {
      return Err("configuration");
    }
    let grant = config
      .record(id, &service.client_id, zone, &request.host)
      .cloned()
      .filter(|grant| grant.apply && grant.preprovision)
      .ok_or("configuration")?;
    crate::service_publication::validate_policy(&config, &service).map_err(|_| "configuration")?;
    let public_zone = config.zone(zone, &request.host).ok_or("configuration")?;
    catalog.publication.throttle_host_attempt(&request.host)?;
    let _permit = catalog.publication.reserve().map_err(|_| "capacity")?;
    let journal = Journal::new(catalog.path().parent().ok_or("configuration")?);
    let route = member.spec.domain.as_deref().ok_or("configuration")?;
    let path = route
      .split_once('/')
      .map(|(_, path)| format!("/{path}"))
      .unwrap_or_else(|| "/".into());
    let timeout = Duration::from_secs(config.timeout_secs);
    let client = BusinessDns::from_env(grant.policy.clone());
    let core = self.clone();
    let service_id = id.to_owned();
    let instance = Arc::clone(&member.instance);
    let expected_host = request.host.clone();
    let check_catalog = Arc::clone(catalog);
    let still_current = async move {
      check_catalog.revision() == revision
        && core
          .managed_service_target(&service_id)
          .await
          .is_ok_and(|(current, rev, member)| {
            rev == revision
              && Arc::ptr_eq(&instance, &member.instance)
              && managed_host(&current)
                .is_some_and(|host| !host.eq_ignore_ascii_case(&expected_host))
          })
    };
    let view = crate::service_publication::ManagedCheck {
      certificate_path: &self.https_cert_path,
      grant: &grant,
      zone: public_zone,
      path: &path,
      timeout,
      journal: &journal,
      revision,
    }
    .run(client, still_current, crate::service_publication::resolve)
    .await;
    self.audit(
      "service.dns.preprovision",
      "system",
      format!("service:{id}"),
      if view.state == "ready" { "ok" } else { "error" },
      Some(serde_json::json!({
        "host": request.host,
        "revision": revision,
        "state": view.state,
        "reason": view.reason,
      })),
    );
    Ok(view)
  }

  /// Cleanup is allowed for an owned record whose service was deleted, or for
  /// the old hostname of a live service only after its replacement route is
  /// verified ready and no live route still references the old hostname.
  async fn cleanup_target_safe(
    &self,
    service_id: &str,
    client_id: &str,
    host: &str,
    policy: &Policy,
    expected_revision: u64,
  ) -> bool {
    let Some(catalog) = &self.services else {
      return false;
    };
    let config = catalog.publication.config();
    if catalog.get(service_id).is_none() {
      return cleanup_state_safe(
        catalog,
        &config,
        service_id,
        client_id,
        host,
        policy,
        expected_revision,
      );
    }
    superseded_target_safe(
      catalog,
      &config,
      service_id,
      client_id,
      host,
      policy,
      expected_revision,
    ) && self.service_publication_view(service_id).await.state == "ready"
  }
}

fn superseded_target_safe(
  catalog: &crate::services::ServiceCatalog,
  config: &intrax_core::publication::ServicePublicationConfig,
  service_id: &str,
  client_id: &str,
  host: &str,
  policy: &Policy,
  expected_revision: u64,
) -> bool {
  if catalog.revision() != expected_revision || catalog_references_host(catalog, host) {
    return false;
  }
  let Some(grant) = cleanup_grant(config, service_id, host, policy) else {
    return false;
  };
  if grant.client_id != client_id {
    return false;
  }
  let Some(service) = catalog.get(service_id) else {
    return false;
  };
  if service.client_id != client_id {
    return false;
  }
  let Some(current_host) = managed_host(&service) else {
    return false;
  };
  if current_host.eq_ignore_ascii_case(host) {
    return false;
  }
  let Some(ServicePublication::Managed { zone }) = &service.publication else {
    return false;
  };
  zone == &grant.ingress_zone
    && config
      .record(service_id, &service.client_id, zone, &current_host)
      .is_some_and(|replacement| replacement.apply)
    && crate::service_publication::validate_policy(config, &service).is_ok()
}

impl ServerCore {
  fn dns_adoption_target(
    &self,
    id: &str,
  ) -> Result<
    (
      Arc<crate::services::ServiceCatalog>,
      ManagedRecord,
      String,
      u64,
    ),
    &'static str,
  > {
    let catalog = self.services.as_ref().ok_or("disabled")?;
    let config = catalog.publication.config();
    if !config.enabled {
      return Err("disabled");
    }
    let (revision, services) = catalog.snapshot();
    let service = services
      .into_iter()
      .find(|service| service.id == id)
      .ok_or("not_found")?;
    let Some(ServicePublication::Managed { zone }) = &service.publication else {
      return Err("configuration");
    };
    crate::service_publication::validate_policy(&config, &service).map_err(|_| "configuration")?;
    let host = managed_host(&service).ok_or("configuration")?;
    let grant = config
      .record(id, &service.client_id, zone, &host)
      .cloned()
      .ok_or("configuration")?;
    if !grant.apply {
      return Err("configuration");
    }
    Ok((Arc::clone(catalog), grant, host, revision))
  }

  pub async fn dns_adoption_preview(&self, id: &str) -> Result<DnsAdoptionPreview, &'static str> {
    self
      .dns_adoption_preview_with(id, |policy| BusinessDns::from_env(policy).map(Arc::new))
      .await
  }

  #[cfg(test)]
  pub(crate) async fn dns_adoption_preview_for_test(
    &self,
    id: &str,
    client: Arc<BusinessDns>,
  ) -> Result<DnsAdoptionPreview, &'static str> {
    self
      .dns_adoption_preview_with(id, move |_| Ok(client))
      .await
  }

  async fn dns_adoption_preview_with<F>(
    &self,
    id: &str,
    make_client: F,
  ) -> Result<DnsAdoptionPreview, &'static str>
  where
    F: FnOnce(Policy) -> Result<Arc<BusinessDns>, DnsError>,
  {
    let (_, grant, host, revision) = self.dns_adoption_target(id)?;
    let journal = self.publication_journal()?;
    let records = journal.records().await.map_err(|_| "storage")?;
    if records.iter().any(|record| record.host == host) {
      return Err("already_owned");
    }
    let client = make_client(grant.policy.clone()).map_err(cleanup_error_reason)?;
    let record_id = journal
      .preview_adoption(&client, &host)
      .await
      .map_err(|error| {
        if error == DnsError::Conflict {
          "adoption_unavailable"
        } else {
          cleanup_error_reason(error)
        }
      })?;
    Ok(DnsAdoptionPreview {
      service_id: id.into(),
      client_id: grant.client_id.clone(),
      host,
      record_id,
      provider: match grant.policy.provider {
        intrax_core::publication::Provider::Alidns => "alidns",
        intrax_core::publication::Provider::Cloudflare { .. } => "cloudflare",
        intrax_core::publication::Provider::Dnspod => "dnspod",
      }
      .into(),
      target: grant.policy.target.clone(),
      ttl: grant.policy.ttl,
      catalog_revision: revision,
    })
  }

  pub async fn confirm_dns_adoption(
    &self,
    id: &str,
    request: DnsAdoptionRequest,
  ) -> Result<DnsAdoptionResult, &'static str> {
    self
      .confirm_dns_adoption_with(id, request, |policy| {
        BusinessDns::from_env(policy).map(Arc::new)
      })
      .await
  }

  #[cfg(test)]
  pub(crate) async fn confirm_dns_adoption_for_test(
    &self,
    id: &str,
    request: DnsAdoptionRequest,
    client: Arc<BusinessDns>,
  ) -> Result<DnsAdoptionResult, &'static str> {
    self
      .confirm_dns_adoption_with(id, request, move |_| Ok(client))
      .await
  }

  async fn confirm_dns_adoption_with<F>(
    &self,
    id: &str,
    request: DnsAdoptionRequest,
    make_client: F,
  ) -> Result<DnsAdoptionResult, &'static str>
  where
    F: FnOnce(Policy) -> Result<Arc<BusinessDns>, DnsError>,
  {
    let (catalog, grant, host, revision) = self.dns_adoption_target(id)?;
    if revision != request.catalog_revision {
      return Err("changed");
    }
    let journal = self.publication_journal()?;
    let _lease = catalog.publication.try_cleanup(&host).ok_or("busy")?;
    let _permit = catalog.publication.reserve().map_err(|_| "capacity")?;
    let client = make_client(grant.policy.clone()).map_err(cleanup_error_reason)?;
    let check_catalog = Arc::clone(&catalog);
    let still_current = async move { check_catalog.revision() == revision };
    let result = journal
      .adopt_guarded(
        client,
        id,
        revision,
        &host,
        &request.record_id,
        still_current,
      )
      .await;
    match result {
      Ok(Outcome::Verified) => {
        self.audit(
          "service.dns.adopt",
          "system",
          format!("service:{id}"),
          "ok",
          Some(serde_json::json!({
            "host": host,
            "record_id": request.record_id,
            "revision": revision,
          })),
        );
        Ok(DnsAdoptionResult {
          state: "adopted".into(),
          record_id: request.record_id,
        })
      }
      Ok(_) => {
        self.adoption_error_audit(id, &host, &request.record_id, "storage");
        Err("storage")
      }
      Err(error) => {
        let reason = match error {
          DnsError::Conflict => "adoption_unavailable",
          DnsError::Stale => "changed",
          other => cleanup_error_reason(other),
        };
        self.adoption_error_audit(id, &host, &request.record_id, reason);
        Err(reason)
      }
    }
  }

  fn adoption_error_audit(&self, id: &str, host: &str, record_id: &str, reason: &str) {
    self.audit(
      "service.dns.adopt",
      "system",
      format!("service:{id}"),
      "error",
      Some(serde_json::json!({
        "host": host,
        "record_id": record_id,
        "reason": reason,
      })),
    );
  }

  pub async fn dns_cleanup_list(&self) -> Result<DnsCleanupList, &'static str> {
    let catalog = self.services.as_ref().ok_or("disabled")?;
    let config = catalog.publication.config();
    let revision = catalog.revision();
    let mut list = DnsCleanupList {
      enabled: config.enabled,
      revision,
      candidates: Vec::new(),
      pending: Vec::new(),
      inventory: Vec::new(),
    };
    let journal = self.publication_journal()?;
    let records = journal.records().await.map_err(|_| "storage")?;
    for record in records {
      let Some(record_id) = record.record_id.clone() else {
        continue;
      };
      let known_grant = config.managed_records.iter().find(|grant| {
        grant.service_id == record.service_id
          && grant.host == record.host
          && grant.policy == record.policy
      });
      let grant = cleanup_grant(&config, &record.service_id, &record.host, &record.policy);
      let superseded = catalog.get(&record.service_id).is_some();
      let state = if record.deleting {
        "deleting"
      } else if catalog_references_host(catalog, &record.host) {
        "active"
      } else {
        "detached"
      };
      list.inventory.push(DnsRecordInventory {
        host: record.host.clone(),
        service_id: record.service_id.clone(),
        client_id: known_grant.map(|value| value.client_id.clone()),
        record_id: record_id.clone(),
        state: state.into(),
        retry_at: record.retry_at,
        failures: record.failures,
      });
      if !config.enabled {
        continue;
      };
      let Some(grant) = grant else {
        continue;
      };
      let safe = self
        .cleanup_target_safe(
          &record.service_id,
          &grant.client_id,
          &record.host,
          &record.policy,
          if record.deleting {
            record.generation
          } else {
            revision
          },
        )
        .await;
      if record.deleting {
        if safe {
          list.pending.push(DnsCleanupPending {
            host: record.host,
            service_id: record.service_id,
            client_id: grant.client_id.clone(),
            record_id,
            retry_at: record.retry_at,
            failures: record.failures,
            superseded,
          });
        }
      } else if safe {
        list.candidates.push(DnsCleanupCandidate {
          host: record.host,
          service_id: record.service_id,
          client_id: grant.client_id.clone(),
          record_id,
          entry_generation: record.generation,
          superseded,
        });
      }
    }
    Ok(list)
  }

  pub async fn confirm_dns_cleanup(
    &self,
    request: DnsCleanupRequest,
  ) -> Result<DnsCleanupResult, &'static str> {
    self
      .confirm_dns_cleanup_with(request, |policy| {
        BusinessDns::from_env(policy).map(Arc::new)
      })
      .await
  }

  #[cfg(test)]
  pub(crate) async fn confirm_dns_cleanup_for_test(
    &self,
    request: DnsCleanupRequest,
    client: Arc<BusinessDns>,
  ) -> Result<DnsCleanupResult, &'static str> {
    self
      .confirm_dns_cleanup_with(request, move |_| Ok(client))
      .await
  }

  async fn confirm_dns_cleanup_with<F>(
    &self,
    request: DnsCleanupRequest,
    make_client: F,
  ) -> Result<DnsCleanupResult, &'static str>
  where
    F: FnOnce(Policy) -> Result<Arc<BusinessDns>, DnsError>,
  {
    let catalog = self.services.as_ref().ok_or("disabled")?;
    let config = catalog.publication.config();
    if !config.enabled {
      return Err("disabled");
    }
    let revision = catalog.revision();
    if revision != request.catalog_revision {
      return Err("changed");
    }
    let journal = self.publication_journal()?;
    let records = journal.records().await.map_err(|_| "storage")?;
    let record = records
      .into_iter()
      .find(|record| record.host == request.host)
      .ok_or("stale")?;
    if record.deleting
      || record.service_id != request.service_id
      || record.record_id.as_deref() != Some(request.record_id.as_str())
      || record.generation != request.entry_generation
    {
      return Err("stale");
    }
    if !self
      .cleanup_target_safe(
        &request.service_id,
        &request.client_id,
        &request.host,
        &record.policy,
        revision,
      )
      .await
    {
      return Err("stale");
    }
    let _lease = catalog
      .publication
      .try_cleanup(&record.host)
      .ok_or("busy")?;
    let _permit = catalog.publication.reserve().map_err(|_| "capacity")?;
    let client = make_client(record.policy.clone()).map_err(cleanup_error_reason)?;
    let core = self.clone();
    let check_service = record.service_id.clone();
    let check_client = request.client_id.clone();
    let check_host = record.host.clone();
    let check_policy = record.policy.clone();
    let still_current = async move {
      core
        .cleanup_target_safe(
          &check_service,
          &check_client,
          &check_host,
          &check_policy,
          revision,
        )
        .await
    };
    let result = journal
      .reconcile_guarded(
        client,
        &record.service_id,
        revision,
        &record.host,
        Action::Cleanup,
        still_current,
      )
      .await;
    Ok(
      self
        .finish_dns_cleanup(&journal, &record, revision, result)
        .await,
    )
  }

  async fn finish_dns_cleanup(
    &self,
    journal: &Journal,
    record: &StoredCleanup,
    generation: u64,
    result: Result<Outcome, DnsError>,
  ) -> DnsCleanupResult {
    let record_id = record.record_id.as_deref().unwrap_or_default();
    match result {
      Ok(Outcome::Absent) => {
        self.cleanup_audit(record, "removed", None);
        DnsCleanupResult {
          state: "removed".into(),
          reason: None,
        }
      }
      Ok(Outcome::Pending) => {
        let delay = cleanup_retry_delay(record.failures, None);
        let _ = journal
          .defer_cleanup(&record.host, generation, record_id, delay)
          .await;
        self.cleanup_audit(record, "pending", Some("provider_pending"));
        DnsCleanupResult {
          state: "pending".into(),
          reason: Some("provider_pending".into()),
        }
      }
      Ok(Outcome::Verified | Outcome::Retained) => DnsCleanupResult {
        state: "error".into(),
        reason: Some("storage".into()),
      },
      Err(error) => {
        let reason = cleanup_error_reason(error);
        let persisted = journal.records().await.ok().is_some_and(|records| {
          records.iter().any(|saved| {
            saved.deleting
              && saved.host == record.host
              && saved.generation == generation
              && saved.record_id.as_deref() == Some(record_id)
          })
        });
        if persisted && !matches!(error, DnsError::Stale | DnsError::Storage) {
          let delay = cleanup_retry_delay(record.failures, Some(error));
          let _ = journal
            .defer_cleanup(&record.host, generation, record_id, delay)
            .await;
          self.cleanup_audit(record, "pending", Some(reason));
          DnsCleanupResult {
            state: "pending".into(),
            reason: Some(reason.into()),
          }
        } else {
          let state = if error == DnsError::Stale {
            "stale"
          } else {
            "error"
          };
          self.cleanup_audit(record, state, Some(reason));
          DnsCleanupResult {
            state: state.into(),
            reason: Some(reason.into()),
          }
        }
      }
    }
  }

  fn cleanup_audit(&self, record: &StoredCleanup, state: &str, reason: Option<&str>) {
    self.audit(
      "service.dns.cleanup",
      "system",
      format!("service:{}", record.service_id),
      if matches!(state, "removed" | "pending") {
        "ok"
      } else {
        "error"
      },
      Some(serde_json::json!({
        "host": record.host,
        "record_id": record.record_id,
        "state": state,
        "reason": reason,
      })),
    );
  }

  async fn retry_pending_dns_cleanup(&self) {
    let Some(catalog) = &self.services else {
      return;
    };
    let config = catalog.publication.config();
    if !config.enabled {
      return;
    }
    let Ok(journal) = self.publication_journal() else {
      return;
    };
    let Ok(records) = journal.records().await else {
      return;
    };
    let now = now_unix();
    for record in records {
      if !record.deleting || record.retry_at > now {
        continue;
      }
      let Some(record_id) = record.record_id.as_deref() else {
        continue;
      };
      let Some(grant) = cleanup_grant(&config, &record.service_id, &record.host, &record.policy)
      else {
        let _ = journal
          .cancel_cleanup(&record.host, record.generation, record_id)
          .await;
        continue;
      };
      if !self
        .cleanup_target_safe(
          &record.service_id,
          &grant.client_id,
          &record.host,
          &record.policy,
          record.generation,
        )
        .await
      {
        if journal
          .cancel_cleanup(&record.host, record.generation, record_id)
          .await
          .is_ok()
        {
          self.cleanup_audit(&record, "cancelled", Some("changed"));
        }
        continue;
      }
      let Some(lease) = catalog.publication.try_cleanup(&record.host) else {
        continue;
      };
      let Ok(permit) = catalog.publication.reserve() else {
        drop(lease);
        continue;
      };
      let client_id = grant.client_id.clone();
      let core = self.clone();
      tokio::spawn(async move {
        core
          .run_pending_dns_cleanup(record, client_id, lease, permit)
          .await;
      });
    }
  }

  async fn run_pending_dns_cleanup(
    &self,
    record: StoredCleanup,
    client_id: String,
    _lease: crate::service_publication::CleanupLease,
    _permit: tokio::sync::OwnedSemaphorePermit,
  ) {
    let Ok(journal) = self.publication_journal() else {
      return;
    };
    let Some(record_id) = record.record_id.as_deref() else {
      return;
    };
    if !self
      .cleanup_target_safe(
        &record.service_id,
        &client_id,
        &record.host,
        &record.policy,
        record.generation,
      )
      .await
    {
      if journal
        .cancel_cleanup(&record.host, record.generation, record_id)
        .await
        .is_ok()
      {
        self.cleanup_audit(&record, "cancelled", Some("changed"));
      }
      return;
    }
    let client = match BusinessDns::from_env(record.policy.clone()) {
      Ok(client) => Arc::new(client),
      Err(error) => {
        let _ = self
          .finish_dns_cleanup(&journal, &record, record.generation, Err(error))
          .await;
        return;
      }
    };
    let core = self.clone();
    let check_service = record.service_id.clone();
    let check_client = client_id;
    let check_host = record.host.clone();
    let check_policy = record.policy.clone();
    let generation = record.generation;
    let still_current = async move {
      core
        .cleanup_target_safe(
          &check_service,
          &check_client,
          &check_host,
          &check_policy,
          generation,
        )
        .await
    };
    let result = journal
      .reconcile_guarded(
        client,
        &record.service_id,
        generation,
        &record.host,
        Action::Cleanup,
        still_current,
      )
      .await;
    let _ = self
      .finish_dns_cleanup(&journal, &record, generation, result)
      .await;
  }
}

impl ServerCore {
  pub fn publication_config(&self) -> intrax_core::publication::ServicePublicationConfig {
    self.publication_config.clone()
  }

  pub fn validate_service_publication(
    &self,
    service: &crate::services::ManagedService,
  ) -> Result<(), String> {
    crate::service_publication::validate_policy(&self.publication_config, service)
  }

  pub async fn service_publication_view(&self, id: &str) -> PublicationView {
    let Some(catalog) = &self.services else {
      return PublicationView::empty("disabled");
    };
    if !self.publication_config.enabled || catalog.get(id).is_none_or(|s| s.publication.is_none()) {
      return PublicationView::empty("disabled");
    }
    match self.managed_service_target(id).await {
      Ok((service, _, member)) => {
        if self.validate_service_publication(&service).is_err() {
          let mut view = PublicationView::empty("degraded");
          view.reason = Some("configuration".into());
          return view;
        }
        catalog.publication.view(
          id,
          &catalog.publication.fingerprint(&service),
          &member.instance,
        )
      }
      Err(_) => {
        let mut view = PublicationView::empty("pending");
        view.reason = Some("configuration_pending".into());
        view
      }
    }
  }

  pub async fn retry_service_publication(&self, id: &str) -> Result<PublicationView, &'static str> {
    self.check_publication(id, false).await
  }

  async fn check_publication(
    &self,
    id: &str,
    periodic: bool,
  ) -> Result<PublicationView, &'static str> {
    let catalog = self.services.as_ref().ok_or("disabled")?;
    if !periodic {
      catalog.publication.prune(
        &catalog
          .list()
          .into_iter()
          .filter(|s| s.publication.is_some())
          .map(|s| s.id)
          .collect(),
      );
    }
    let config = catalog.publication.config();
    if !config.enabled {
      return Err("disabled");
    }
    let permit = catalog.publication.reserve()?;
    let (service, revision, member) = self.managed_service_target(id).await?;
    self
      .validate_service_publication(&service)
      .map_err(|_| "configuration")?;
    let publication = service.publication.as_ref().ok_or("disabled")?;
    let route = member.spec.domain.as_deref().ok_or("configuration")?;
    let (host, path) = match route.split_once('/') {
      Some((host, path)) => (host, format!("/{path}")),
      None => (route, "/".into()),
    };
    let zone = config
      .zone(publication.zone(), host)
      .ok_or("configuration")?;
    let fingerprint = catalog.publication.fingerprint(&service);
    let attempt =
      catalog
        .publication
        .begin(id, fingerprint.clone(), &member.instance, periodic, permit)?;
    let timeout = Duration::from_secs(config.timeout_secs);
    let mut view = match publication {
      ServicePublication::External { .. } => match tokio::time::timeout(
        timeout,
        crate::service_publication::inspect_external(zone, host, &path),
      )
      .await
      {
        Ok(view) => view,
        Err(_) => {
          let mut view = PublicationView::empty("degraded");
          view.reason = Some("timeout".into());
          view
        }
      },
      ServicePublication::Managed { .. } => {
        use crate::dns_provider::records::{BusinessDns, Journal};
        let grant = config
          .record(id, &service.client_id, publication.zone(), host)
          .ok_or("configuration")?;
        let core = self.clone();
        let instance = member.instance.clone();
        let service_id = id.to_owned();
        let check = async move {
          core
            .managed_service_target(&service_id)
            .await
            .is_ok_and(|(_, r, m)| r == revision && Arc::ptr_eq(&instance, &m.instance))
        };
        let journal = Journal::new(catalog.path().parent().ok_or("configuration")?);
        let client = BusinessDns::from_env(grant.policy.clone());
        let result = crate::service_publication::ManagedCheck {
          certificate_path: &self.https_cert_path,
          grant,
          zone,
          path: &path,
          timeout,
          journal: &journal,
          revision,
        }
        .run(client, check, crate::service_publication::resolve)
        .await;
        self.audit(
          "service.dns.reconcile",
          "system",
          format!("service:{id}"),
          if result.state == "degraded" {
            "error"
          } else {
            "ok"
          },
          Some(serde_json::json!({
            "revision": revision,
            "apply": grant.apply,
            "dns_state": result.dns_state,
            "reason": result.reason
          })),
        );
        result
      }
    };
    view.checked_at = Some(now_unix());
    let (current, current_revision, current_member) = self
      .managed_service_target(id)
      .await
      .map_err(|_| "changed")?;
    if revision != current_revision
      || !Arc::ptr_eq(&member.instance, &current_member.instance)
      || fingerprint != catalog.publication.fingerprint(&current)
    {
      return Err("changed");
    }
    let old = catalog.publication.view(id, &fingerprint, &member.instance);
    view.schedule_retry(&old);
    catalog.publication.finish(&attempt, view.clone()).await?;
    if periodic && old.state != view.state {
      self.audit(
        "service.publication.state",
        "system",
        format!("service:{id}"),
        "ok",
        Some(serde_json::json!({"state":view.state,"reason":view.reason})),
      );
    }
    Ok(view)
  }

  pub async fn service_publication_prometheus(&self) -> String {
    let Some(catalog) = &self.services else {
      return String::new();
    };
    let states = ["disabled", "pending", "ready", "degraded", "stale"];
    let mut counts = [0usize; 5];
    for service in catalog.list() {
      let view = self.service_publication_view(&service.id).await;
      if let Some(index) = states.iter().position(|state| *state == view.state) {
        counts[index] += 1;
      }
    }
    states
      .into_iter()
      .zip(counts)
      .map(|(state, count)| {
        format!("intrax_service_publication_services{{state=\"{state}\"}} {count}\n")
      })
      .collect()
  }

  pub(super) async fn managed_publication_tick(&self) {
    if !self.publication_config.enabled {
      return;
    }
    self.retry_pending_dns_cleanup().await;
    let Some(catalog) = &self.services else {
      return;
    };
    let mut services: Vec<_> = catalog
      .list()
      .into_iter()
      .filter(|s| s.publication.is_some())
      .collect();
    catalog
      .publication
      .prune(&services.iter().map(|s| s.id.clone()).collect());
    if !services.is_empty() {
      let offset = now_unix() as usize % services.len();
      services.rotate_left(offset);
    }
    for service in services {
      let core = self.clone();
      tokio::spawn(async move {
        let _ = core.check_publication(&service.id, true).await;
      });
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::publication::ServicePublicationConfig;
  use serde_json::json;
  use std::sync::atomic::{AtomicU64, Ordering};
  static NEXT: AtomicU64 = AtomicU64::new(0);

  fn cleanup_config(allow_cleanup: bool) -> ServicePublicationConfig {
    let config: ServicePublicationConfig = serde_json::from_value(json!({
      "enabled": true,
      "external_zones": [{
        "domain": "apps.example.com",
        "addresses": ["192.0.2.1"]
      }],
      "managed_records": [{
        "service_id": "web",
        "client_id": "connector",
        "host": "web.apps.example.com",
        "ingress_zone": "apps.example.com",
        "apply": true,
        "allow_cleanup": allow_cleanup,
        "policy": {
          "provider": "alidns",
          "zone": "example.com",
          "target": {"type": "A", "value": "192.0.2.1"},
          "ttl": 600
        }
      }]
    }))
    .unwrap();
    config.validate().unwrap();
    config
  }

  fn catalog(tag: &str) -> (std::path::PathBuf, crate::services::ServiceCatalog) {
    let path = std::env::temp_dir().join(format!(
      "intrax-cleanup-{tag}-{}-{}",
      std::process::id(),
      NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    let catalog =
      crate::services::ServiceCatalog::open(path.join("services.json"), path.join("certs"))
        .unwrap();
    (path, catalog)
  }

  #[test]
  fn cleanup_guard_requires_exact_grant_detached_service_and_catalog_revision() {
    use crate::services::ManagedService;
    let (path, catalog) = catalog("guard");
    let config = cleanup_config(true);
    let record = &config.managed_records[0];
    let safe = |revision| {
      cleanup_state_safe(
        &catalog,
        &config,
        "web",
        "connector",
        &record.host,
        &record.policy,
        revision,
      )
    };
    assert!(safe(0));
    assert!(!cleanup_state_safe(
      &catalog,
      &cleanup_config(false),
      "web",
      "connector",
      &record.host,
      &record.policy,
      0,
    ));
    assert!(!cleanup_state_safe(
      &catalog,
      &config,
      "web",
      "other-client",
      &record.host,
      &record.policy,
      0,
    ));
    assert!(!safe(1));

    let wildcard: ManagedService = serde_json::from_value(json!({
      "id": "other",
      "name": "other",
      "client_id": "connector",
      "tunnel_type": "http",
      "local_host": "127.0.0.1",
      "local_port": 8080,
      "domain": "*.apps.example.com"
    }))
    .unwrap();
    let (_, revision) = catalog.create(wildcard, &Default::default()).unwrap();
    assert!(!safe(revision));
    let (_, revision) = catalog.delete("other").unwrap();
    assert!(safe(revision));

    let recreated: ManagedService = serde_json::from_value(json!({
      "id": "web",
      "name": "web",
      "client_id": "connector",
      "tunnel_type": "http",
      "local_host": "127.0.0.1",
      "local_port": 8080,
      "domain": "other.apps.example.com"
    }))
    .unwrap();
    let (_, revision) = catalog.create(recreated, &Default::default()).unwrap();
    assert!(!safe(revision));
    let (_, revision) = catalog.delete("web").unwrap();
    assert!(safe(revision));
    let _ = std::fs::remove_dir_all(path);
  }

  #[test]
  fn superseded_cleanup_requires_replacement_route_and_grant() {
    use crate::services::ManagedService;
    let (path, catalog) = catalog("superseded");
    let mut config = cleanup_config(true);
    let old = config.managed_records[0].clone();
    let mut replacement = old.clone();
    replacement.host = "new.apps.example.com".into();
    config.managed_records.push(replacement);
    config.validate().unwrap();
    catalog.publication.configure(config.clone()).unwrap();
    let service: ManagedService = serde_json::from_value(json!({
      "id": "web",
      "client_id": "connector",
      "tunnel_type": "http",
      "local_host": "127.0.0.1",
      "local_port": 8080,
      "domain": "new.apps.example.com",
      "publication": {"mode": "managed", "zone": "apps.example.com"}
    }))
    .unwrap();
    let (_, revision) = catalog.create(service, &Default::default()).unwrap();
    assert!(superseded_target_safe(
      &catalog,
      &config,
      "web",
      "connector",
      &old.host,
      &old.policy,
      revision,
    ));
    assert!(!superseded_target_safe(
      &catalog,
      &config,
      "web",
      "other-client",
      &old.host,
      &old.policy,
      revision,
    ));
    assert!(!superseded_target_safe(
      &catalog,
      &config,
      "web",
      "connector",
      &old.host,
      &old.policy,
      revision - 1,
    ));
    config.managed_records[1].apply = false;
    assert!(!superseded_target_safe(
      &catalog,
      &config,
      "web",
      "connector",
      &old.host,
      &old.policy,
      revision,
    ));
    let _ = std::fs::remove_dir_all(path);
  }

  #[test]
  fn cleanup_backoff_is_bounded_and_honors_provider_hint() {
    for failures in [0, 1, 4, 32] {
      let delay = cleanup_retry_delay(failures, None);
      assert!((15..=900).contains(&delay), "{delay}");
    }
    assert!(
      cleanup_retry_delay(
        2,
        Some(DnsError::RateLimited(Some(Duration::from_secs(1200))))
      ) >= 1200
    );
    assert!(cleanup_retry_delay(32, Some(DnsError::Transport)) <= 900);
  }
}
