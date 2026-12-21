//! Bounded, observation-only health checks for managed services.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceHealthConfig {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  #[serde(default)]
  pub interval_secs: u64,
  #[serde(default = "default_timeout")]
  pub timeout_secs: u64,
}
fn default_timeout() -> u64 {
  3
}
impl ServiceHealthConfig {
  pub fn validate(&self, service: &crate::services::ManagedService) -> Result<(), String> {
    if self.interval_secs != 0 && !(15..=3600).contains(&self.interval_secs)
      || !(1..=5).contains(&self.timeout_secs)
    {
      return Err("health interval must be 0 or 15..=3600, timeout 1..=5".into());
    }
    if service.group.is_some() || service.tunnel_type == "https" && !service.tls_terminate {
      return Err("health checks require a single TCP or terminated HTTP service".into());
    }
    if service.tunnel_type == "tcp" {
      if self.path.is_some() {
        return Err("TCP health checks cannot have a path".into());
      }
    } else {
      let p = self
        .path
        .as_deref()
        .ok_or("HTTP health checks require a path")?;
      if !p.starts_with('/')
        || p.starts_with("//")
        || p.len() > 512
        || p.bytes().any(|b| {
          !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'?' | b'#' | b'\\')
        })
        || service
          .domain
          .as_deref()
          .is_some_and(|d| d.starts_with("*."))
      {
        return Err("health path must be an ASCII origin path without query or fragment, with a concrete host".into());
      }
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceHealthView {
  pub state: &'static str,
  pub checking: bool,
  pub checked_at: Option<u64>,
  pub latency_ms: Option<u64>,
  pub reason: Option<&'static str>,
  pub http_status: Option<u16>,
}
impl ServiceHealthView {
  pub fn empty(state: &'static str) -> Self {
    Self {
      state,
      checking: false,
      checked_at: None,
      latency_ms: None,
      reason: None,
      http_status: None,
    }
  }
}

struct Slot {
  revision: u64,
  owner: String,
  instance: std::sync::Weak<()>,
  checking: bool,
  started: Instant,
  finished: Option<Instant>,
  result: ServiceHealthView,
}

pub struct ServiceHealthRuntime {
  slots: Mutex<HashMap<String, Slot>>,
  pub(crate) permits: Arc<tokio::sync::Semaphore>,
  pub(crate) periodic_permits: Arc<tokio::sync::Semaphore>,
  checks: [std::sync::atomic::AtomicU64; 4],
}
impl Default for ServiceHealthRuntime {
  fn default() -> Self {
    Self {
      slots: Mutex::new(HashMap::new()),
      permits: Arc::new(tokio::sync::Semaphore::new(16)),
      periodic_permits: Arc::new(tokio::sync::Semaphore::new(14)),
      checks: Default::default(),
    }
  }
}
pub(crate) struct HealthAttempt {
  runtime: Arc<ServiceHealthRuntime>,
  id: String,
  revision: u64,
  instance: Arc<()>,
}
impl Drop for HealthAttempt {
  fn drop(&mut self) {
    let mut slots = self.runtime.slots.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = slots.get_mut(&self.id)
      && slot.revision == self.revision
      && slot.instance.ptr_eq(&Arc::downgrade(&self.instance))
    {
      slot.checking = false;
    }
  }
}
impl ServiceHealthRuntime {
  pub(crate) fn begin(
    self: &Arc<Self>,
    id: &str,
    revision: u64,
    owner: &str,
    instance: Arc<()>,
    interval: Duration,
  ) -> Result<HealthAttempt, &'static str> {
    let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
    slots.retain(|_, slot| slot.instance.strong_count() > 0);
    if let Some(slot) = slots.get(id) {
      if slot.checking {
        return Err("checking");
      }
      if slot.revision == revision
        && slot.owner == owner
        && slot.instance.ptr_eq(&Arc::downgrade(&instance))
        && slot.started.elapsed() < interval
      {
        return Err("rate_limited");
      }
    }
    if slots.len() >= 128 && !slots.contains_key(id) {
      return Err("capacity");
    }
    let previous = slots.remove(id).filter(|s| {
      s.revision == revision && s.owner == owner && s.instance.ptr_eq(&Arc::downgrade(&instance))
    });
    slots.insert(
      id.into(),
      Slot {
        revision,
        owner: owner.into(),
        instance: Arc::downgrade(&instance),
        checking: true,
        started: Instant::now(),
        finished: previous.as_ref().and_then(|s| s.finished),
        result: previous
          .map(|s| s.result)
          .unwrap_or_else(|| ServiceHealthView::empty("unknown")),
      },
    );
    Ok(HealthAttempt {
      runtime: self.clone(),
      id: id.into(),
      revision,
      instance,
    })
  }
  pub(crate) fn finish(&self, id: &str, revision: u64, result: ServiceHealthView, periodic: bool) {
    let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = slots.get_mut(id)
      && slot.revision == revision
    {
      let index = usize::from(periodic) * 2 + usize::from(result.state != "healthy");
      self.checks[index].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
      slot.result = result;
      slot.finished = Some(Instant::now());
    }
  }
  pub(crate) fn view(
    &self,
    id: &str,
    revision: u64,
    owner: &str,
    instance: &Arc<()>,
    cfg: &ServiceHealthConfig,
  ) -> ServiceHealthView {
    let slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
    let Some(slot) = slots.get(id).filter(|s| {
      s.revision == revision && s.owner == owner && s.instance.ptr_eq(&Arc::downgrade(instance))
    }) else {
      return ServiceHealthView::empty("unknown");
    };
    let mut view = slot.result.clone();
    view.checking = slot.checking;
    let ttl = if cfg.interval_secs == 0 {
      300
    } else {
      2 * cfg.interval_secs + cfg.timeout_secs
    };
    if slot
      .finished
      .is_some_and(|at| at.elapsed() > Duration::from_secs(ttl))
    {
      view.state = "stale";
    }
    view
  }
  pub fn prometheus(&self) -> String {
    use std::sync::atomic::Ordering;
    let mut text = String::new();
    for (index, (kind, result)) in [
      ("manual", "success"),
      ("manual", "failure"),
      ("periodic", "success"),
      ("periodic", "failure"),
    ]
    .into_iter()
    .enumerate()
    {
      text.push_str(&format!(
        "intrax_service_checks_total{{kind=\"{kind}\",result=\"{result}\"}} {}\n",
        self.checks[index].load(Ordering::Relaxed)
      ));
    }
    text
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn attempts_are_bounded_and_registration_changes_hide_old_results() {
    let runtime = Arc::new(ServiceHealthRuntime::default());
    let instance = Arc::new(());
    let cfg = ServiceHealthConfig {
      path: Some("/health".into()),
      interval_secs: 30,
      timeout_secs: 3,
    };
    let attempt = runtime
      .begin("web", 1, "owner", instance.clone(), Duration::ZERO)
      .unwrap();
    assert!(matches!(
      runtime.begin("web", 1, "owner", instance.clone(), Duration::ZERO),
      Err("checking")
    ));
    let mut view = ServiceHealthView::empty("healthy");
    view.checked_at = Some(1);
    runtime.finish("web", 1, view, false);
    drop(attempt);
    assert_eq!(
      runtime.view("web", 1, "owner", &instance, &cfg).state,
      "healthy"
    );
    assert!(!runtime.view("web", 1, "owner", &instance, &cfg).checking);
    assert_eq!(
      runtime.view("web", 2, "owner", &instance, &cfg).state,
      "unknown"
    );
    assert_eq!(
      runtime.view("web", 1, "new-owner", &instance, &cfg).state,
      "unknown"
    );
    assert_eq!(
      runtime.view("web", 1, "owner", &Arc::new(()), &cfg).state,
      "unknown"
    );
    assert!(matches!(
      runtime.begin("web", 1, "owner", instance.clone(), Duration::from_secs(10)),
      Err("rate_limited")
    ));
    runtime
      .slots
      .lock()
      .unwrap()
      .get_mut("web")
      .unwrap()
      .finished = Some(Instant::now() - Duration::from_secs(64));
    assert_eq!(
      runtime.view("web", 1, "owner", &instance, &cfg).state,
      "stale"
    );
    assert!(
      runtime
        .prometheus()
        .contains("kind=\"manual\",result=\"success\"} 1")
    );
  }
}
