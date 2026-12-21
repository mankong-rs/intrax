//! DNS-01 is independent. Here a working HTTPS endpoint must already exist.
use super::*;
use crate::dns_provider::records::{
  Action, BusinessDns, Error, Journal, Observation as DnsObservation, Outcome, Target,
};
use intrax_core::publication::ManagedRecord;

fn pending(mut view: PublicationView, reason: &str) -> PublicationView {
  view.state = "pending".into();
  view.reason = Some(reason.into());
  view
}

fn provider_failure(mut view: PublicationView, error: Error) -> PublicationView {
  view.dns_state = "failed".into();
  let reason = match error {
    Error::Invalid => "configuration",
    Error::Credentials => "provider_credentials",
    Error::Conflict => "provider_conflict",
    Error::Stale => "configuration_pending",
    Error::Storage => "storage",
    Error::RateLimited(delay) => {
      view.retry_at = Some(
        unix_time().saturating_add(delay.unwrap_or(Duration::from_secs(60)).as_secs().max(10)),
      );
      "provider_limit"
    }
    Error::Uncertain => "provider_uncertain",
    Error::Transport | Error::Rejected | Error::Incomplete => "provider_error",
  };
  view.fail(reason)
}

pub(crate) async fn resolve(name: String, port: u16) -> Result<Vec<SocketAddr>, &'static str> {
  Ok(
    tokio::net::lookup_host((name.as_str(), port))
      .await
      .map_err(|_| "dns_lookup")?
      .take(65)
      .collect(),
  )
}

pub(crate) struct ManagedCheck<'a> {
  pub certificate_path: &'a str,
  pub grant: &'a ManagedRecord,
  pub zone: &'a ExternalPublicationZone,
  pub path: &'a str,
  pub timeout: Duration,
  pub journal: &'a Journal,
  pub revision: u64,
}

impl ManagedCheck<'_> {
  fn verify_leaf(&self, mut view: PublicationView) -> PublicationView {
    if view.state == "ready"
      && self.grant.certificate == intrax_core::publication::CertificateMode::Acme
    {
      let expected = intrax_io::cert::load_cert_chain(std::path::Path::new(self.certificate_path))
        .ok()
        .and_then(|chain| intrax_io::cert::fingerprint_sha256_certs(Some(&chain)));
      if expected.is_none() || expected != view.leaf_hash {
        view.tls_state = "pending".into();
        return pending(view, "acme_loading");
      }
    }
    view
  }

  async fn target_addresses<F>(
    &self,
    lookup: &impl Fn(String, u16) -> F,
  ) -> Result<Vec<SocketAddr>, &'static str>
  where
    F: Future<Output = Result<Vec<SocketAddr>, &'static str>>,
  {
    let zone = self.zone;
    let port = zone.https_port;
    let addresses = match &self.grant.policy.target {
      Target::A(ip) => vec![SocketAddr::new((*ip).into(), port)],
      Target::Aaaa(ip) => vec![SocketAddr::new((*ip).into(), port)],
      Target::Cname(name) => lookup(name.clone(), port).await?,
    };
    validated_addresses(addresses, zone)
  }

  /// Verify the intended destination with the service SNI and Host before a write.
  /// All CNAME destinations must pass, even when the public name is still absent.
  async fn preflight<F>(
    &self,
    lookup: &impl Fn(String, u16) -> F,
  ) -> Result<(PublicationView, Vec<SocketAddr>), Box<PublicationView>>
  where
    F: Future<Output = Result<Vec<SocketAddr>, &'static str>>,
  {
    let (grant, zone, path) = (self.grant, self.zone, self.path);
    let mut view = PublicationView::empty("pending");
    if !zone.covers(&grant.host) || grant.ingress_zone != zone.domain || !valid_probe_path(path) {
      return Err(Box::new(view.fail("configuration")));
    }
    let addresses = match self.target_addresses(lookup).await {
      Ok(v) => v,
      Err(e) => return Err(Box::new(view.fail(e))),
    };
    for address in &addresses {
      view = self.verify_leaf(inspect_addresses(zone, &grant.host, path, vec![*address]).await);
      view.observed_addresses.clear();
      view.dns_state = "unchecked".into();
      if view.state != "ready" {
        return Err(Box::new(view));
      }
    }
    Ok((view, addresses))
  }

  pub(crate) async fn run<F>(
    &self,
    client: Result<BusinessDns, Error>,
    still_current: impl Future<Output = bool> + Send + 'static,
    lookup: impl Fn(String, u16) -> F,
  ) -> PublicationView
  where
    F: Future<Output = Result<Vec<SocketAddr>, &'static str>>,
  {
    let (grant, zone, path, timeout) = (self.grant, self.zone, self.path, self.timeout);
    let (journal, revision) = (self.journal, self.revision);
    let host = grant.host.as_str();
    let client = match client {
      Ok(c) => Arc::new(c),
      Err(e) => return provider_failure(PublicationView::empty("pending"), e),
    };
    let (mut view, expected) = match tokio::time::timeout(timeout, self.preflight(&lookup)).await {
      Ok(Ok(v)) => v,
      Ok(Err(v)) => return *v,
      Err(_) => return PublicationView::empty("pending").fail("timeout"),
    };
    if !grant.apply {
      match client.inspect(host).await {
        Ok(DnsObservation::Absent) => {
          view.dns_state = "absent".into();
          return pending(view, "provider_preview");
        }
        Ok(_) => return provider_failure(view, Error::Conflict),
        Err(e) => return provider_failure(view, e),
      }
    }
    match journal
      .reconcile_guarded(
        client,
        &grant.service_id,
        revision,
        host,
        Action::Ensure,
        still_current,
      )
      .await
    {
      Ok(Outcome::Verified) => {}
      Ok(Outcome::Pending) => {
        view.dns_state = "propagating".into();
        return pending(view, "provider_pending");
      }
      Err(e) => return provider_failure(view, e),
      _ => return provider_failure(view, Error::Incomplete),
    }
    // A provider response does not prove that the recursive resolver sees this target.
    let public = tokio::time::timeout(timeout, async {
      let addresses = lookup(host.to_owned(), zone.https_port).await.ok()?;
      if addresses.is_empty()
        || addresses.len() > 64
        || addresses.iter().any(|a| !expected.contains(a))
      {
        return None;
      }
      Some(inspect_addresses(zone, host, path, addresses).await)
    })
    .await;
    match public {
      Ok(Some(result)) => self.verify_leaf(result),
      Ok(None) => {
        view.dns_state = "propagating".into();
        pending(view, "provider_pending")
      }
      Err(_) => view.fail("timeout"),
    }
  }
}
