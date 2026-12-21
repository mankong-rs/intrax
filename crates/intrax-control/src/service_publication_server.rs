//! Publication checks bound to the current remote configuration/session.
use super::*;
use crate::service_publication::{PublicationView, ServicePublication};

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
