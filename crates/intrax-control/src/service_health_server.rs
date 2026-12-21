//! Observation-only probes using the existing internal flow primitives.
use super::*;
pub(super) struct ProbePendingGuard {
  pub(super) pending: PendingFlows,
  pub(super) stream_id: u32,
  pub(super) outbound: mpsc::UnboundedSender<Message>,
}
impl Drop for ProbePendingGuard {
  fn drop(&mut self) {
    let pending = self.pending.clone();
    let stream_id = self.stream_id;
    let outbound = self.outbound.clone();
    tokio::spawn(async move {
      if pending.lock().await.remove(&stream_id).is_some() {
        let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id }));
      }
    });
  }
}

impl ServerCore {
  pub(super) async fn managed_service_target(
    &self,
    id: &str,
  ) -> Result<(crate::services::ManagedService, u64, TunnelState), &'static str> {
    let catalog = self.services.as_ref().ok_or("disabled")?;
    // export_file_snapshot supplies revision and service list under one lock.
    let (revision, entries) = catalog.snapshot();
    let service = entries
      .into_iter()
      .find(|s| s.id == id)
      .ok_or("not_found")?;
    let owner = self
      .client_index
      .lock()
      .await
      .get(&service.client_id)
      .cloned()
      .ok_or("blocked")?;
    let result = catalog.last_result(&service.client_id).ok_or("blocked")?;
    if result.owner.as_deref() != Some(owner.as_str())
      || result.revision != revision
      || !result.applied.iter().any(|s| s == id)
      || result.rejected.iter().any(|s| s.service_id == id)
    {
      return Err("blocked");
    }
    let key = service.tunnel_key().map_err(|_| "blocked")?;
    let members = self.registry.read().await.members(&key);
    let [member] = members.as_slice() else {
      return Err("blocked");
    };
    if member.owner != owner || member.spec != service.tunnel_spec().map_err(|_| "blocked")? {
      return Err("blocked");
    }
    Ok((service, revision, member.clone()))
  }

  async fn managed_probe_target(
    &self,
    id: &str,
  ) -> Result<(crate::services::ManagedService, u64, TunnelState), &'static str> {
    if self
      .services
      .as_ref()
      .and_then(|catalog| catalog.get(id))
      .is_some_and(|s| s.health.is_none())
    {
      return Err("disabled");
    }
    let (service, revision, member) = self.managed_service_target(id).await?;
    service.health.as_ref().ok_or("disabled")?;
    let key = member.key.clone();
    if self.lb.health_interval_secs > 0
      && (service.tunnel_type == "tcp"
        || self
          .lb
          .tunnels
          .get(&metrics_id(&key))
          .is_some_and(|cfg| cfg.health_path.is_some()))
    {
      return Err("lb_conflict");
    }
    Ok((service, revision, member))
  }

  pub async fn service_health_view(&self, id: &str) -> crate::service_health::ServiceHealthView {
    use crate::service_health::ServiceHealthView;
    match self.managed_probe_target(id).await {
      Ok((service, revision, member)) => self.services.as_ref().unwrap().health.view(
        id,
        revision,
        &member.owner,
        &member.instance,
        service.health.as_ref().unwrap(),
      ),
      Err("disabled") => ServiceHealthView::empty("disabled"),
      Err(_) => ServiceHealthView::empty("blocked"),
    }
  }

  pub async fn check_service_health(
    &self,
    id: &str,
  ) -> Result<crate::service_health::ServiceHealthView, &'static str> {
    self.check_managed_health(id, false).await
  }

  async fn check_managed_health(
    &self,
    id: &str,
    periodic: bool,
  ) -> Result<crate::service_health::ServiceHealthView, &'static str> {
    use crate::service_health::ServiceHealthView;
    let runtime = &self.services.as_ref().ok_or("disabled")?.health;
    let _periodic = if periodic {
      Some(
        runtime
          .periodic_permits
          .clone()
          .try_acquire_owned()
          .map_err(|_| "capacity")?,
      )
    } else {
      None
    };
    let _permit = runtime
      .permits
      .clone()
      .try_acquire_owned()
      .map_err(|_| "capacity")?;
    let (service, revision, member) = self.managed_probe_target(id).await?;
    let cfg = service.health.as_ref().unwrap();
    let _attempt = runtime.begin(
      id,
      revision,
      &member.owner,
      member.instance.clone(),
      Duration::from_secs(if periodic { cfg.interval_secs } else { 10 }),
    )?;
    let started = Instant::now();
    let result = tokio::time::timeout(
      Duration::from_secs(cfg.timeout_secs),
      self.execute_managed_probe(&service, &member),
    )
    .await
    .unwrap_or(Err("timeout"));
    let (_, current_revision, current) =
      self.managed_probe_target(id).await.map_err(|_| "changed")?;
    if revision != current_revision || !Arc::ptr_eq(&member.instance, &current.instance) {
      return Err("changed");
    }
    let (reason, status) = match result {
      Ok(status) => (None, status),
      Err(reason) => (Some(reason), None),
    };
    let view = ServiceHealthView {
      state: if reason.is_none() && status.is_none_or(|code| (200..300).contains(&code)) {
        "healthy"
      } else {
        "unhealthy"
      },
      checking: false,
      checked_at: Some(now_unix()),
      latency_ms: Some(started.elapsed().as_millis().min(u64::MAX as u128) as u64),
      reason: reason.or_else(|| {
        status
          .filter(|code| !(200..300).contains(code))
          .map(|_| "http_status")
      }),
      http_status: status,
    };
    let previous = runtime.view(id, revision, &member.owner, &member.instance, cfg);
    if periodic
      && previous.state != view.state
      && (view.state == "unhealthy" || previous.state == "unhealthy")
    {
      self.audit(
        if view.state == "unhealthy" {
          "service.health.unhealthy"
        } else {
          "service.health.recovered"
        },
        "system",
        format!("service:{id}"),
        "ok",
        Some(serde_json::json!({"reason": view.reason, "http_status": view.http_status})),
      );
    }
    runtime.finish(id, revision, view.clone(), periodic);
    Ok(view)
  }

  async fn execute_managed_probe(
    &self,
    service: &crate::services::ManagedService,
    member: &TunnelState,
  ) -> Result<Option<u16>, &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let cfg = service.health.as_ref().unwrap();
    let mut raw = self
      .open_raw_member_flow(&member.key, &member.owner, cfg.timeout_secs)
      .await
      .map_err(|_| "flow_open")?;
    if service.tunnel_type == "tcp" {
      let mut byte = [0];
      return match tokio::time::timeout(Duration::from_millis(150), raw.read(&mut byte)).await {
        Ok(Ok(0)) | Ok(Err(_)) => Err("closed"),
        _ => Ok(None),
      };
    }
    let rule = service.access_rule().map_err(|_| "tls")?;
    let tls = crate::upstream::resolve_tls(&self.upstream_tls_cache, &rule, &member.key, None)
      .map_err(|_| "tls")?;
    let mut io = crate::upstream::open_probe_io(raw, tls, Duration::from_secs(cfg.timeout_secs))
      .await
      .map_err(|_| "tls")?;
    let host = service
      .domain
      .as_deref()
      .unwrap_or("")
      .split('/')
      .next()
      .unwrap_or("");
    let request = format!(
      "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: intrax-health\r\nConnection: close\r\n\r\n",
      cfg.path.as_deref().unwrap_or("/")
    );
    io.write_all(request.as_bytes())
      .await
      .map_err(|_| "flow_open")?;
    let mut head = Vec::new();
    let mut buf = [0u8; 512];
    loop {
      if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
        if end + 4 > 16 * 1024 {
          return Err("invalid_response");
        }
        break;
      }
      if head.len() >= 16 * 1024 {
        return Err("invalid_response");
      }
      let n = io.read(&mut buf).await.map_err(|_| "invalid_response")?;
      if n == 0 {
        return Err("closed");
      }
      head.extend_from_slice(&buf[..n]);
    }
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    if line.len() < 12
      || !matches!(&line[..9], b"HTTP/1.1 " | b"HTTP/1.0 ")
      || !line[9..12].iter().all(u8::is_ascii_digit)
      || line.get(12).is_some_and(|b| *b != b' ')
    {
      return Err("invalid_response");
    }
    let code =
      (line[9] - b'0') as u16 * 100 + (line[10] - b'0') as u16 * 10 + (line[11] - b'0') as u16;
    if !(100..=599).contains(&code) {
      return Err("invalid_response");
    }
    let _ = io.shutdown().await;
    Ok(Some(code))
  }

  pub async fn service_health_prometheus(&self) -> String {
    let Some(catalog) = &self.services else {
      return String::new();
    };
    let mut text = catalog.health.prometheus();
    let states = [
      "disabled",
      "blocked",
      "unknown",
      "stale",
      "healthy",
      "unhealthy",
    ];
    let mut counts = [0usize; 6];
    for service in catalog.list() {
      let view = self.service_health_view(&service.id).await;
      if let Some(index) = states.iter().position(|state| *state == view.state) {
        counts[index] += 1;
      }
    }
    for (state, count) in states.into_iter().zip(counts) {
      text.push_str(&format!(
        "intrax_service_health_services{{state=\"{state}\"}} {count}\n"
      ));
    }
    text
  }

  pub(super) async fn managed_health_tick(&self) {
    let Some(catalog) = &self.services else {
      return;
    };
    let mut services = catalog.list();
    // Rotate the starting item so overload cannot starve later entries.
    if !services.is_empty() {
      let offset = now_unix() as usize % services.len();
      services.rotate_left(offset);
    }
    for service in services {
      if service
        .health
        .as_ref()
        .is_none_or(|cfg| cfg.interval_secs == 0)
      {
        continue;
      }
      let core = self.clone();
      tokio::spawn(async move {
        let _ = core.check_managed_health(&service.id, true).await;
      });
    }
  }
}
