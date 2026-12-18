//! v0.11：隧道分组成员健康状态与负载均衡运行态（有界内存）。

use std::collections::{BTreeMap, HashMap};

use intrax_core::TunnelKey;
use intrax_core::config::LbConfig;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthState {
  Healthy,
  HalfOpen,
  Unhealthy { until: u64 },
}

#[derive(Debug, Clone)]
struct MemberHealth {
  state: HealthState,
  consecutive_failures: u32,
  last_error: Option<String>,
  last_check_at: Option<u64>,
  last_success_at: Option<u64>,
  half_open_trial: bool,
  next_probe_at: u64,
}

impl Default for MemberHealth {
  fn default() -> Self {
    Self {
      state: HealthState::Healthy,
      consecutive_failures: 0,
      last_error: None,
      last_check_at: None,
      last_success_at: None,
      half_open_trial: false,
      next_probe_at: 0,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthTransition {
  pub tunnel: String,
  pub owner: String,
  pub from: &'static str,
  pub to: &'static str,
  pub reason: Option<String>,
  pub at: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MemberHealthView {
  pub status: String,
  pub consecutive_failures: u32,
  pub last_check_at: Option<u64>,
  pub last_success_at: Option<u64>,
  pub last_error: Option<String>,
  pub unhealthy_until: Option<u64>,
}

impl MemberHealthView {
  pub fn healthy() -> Self {
    Self {
      status: "healthy".into(),
      consecutive_failures: 0,
      last_check_at: None,
      last_success_at: None,
      last_error: None,
      unhealthy_until: None,
    }
  }
}

#[derive(Default)]
pub struct LbRuntime {
  members: HashMap<(TunnelKey, String), MemberHealth>,
  rr_cursors: HashMap<TunnelKey, usize>,
  selection_counts: HashMap<(String, String), u64>,
  health_check_counts: HashMap<(String, String), u64>,
  no_healthy_audit: HashMap<TunnelKey, u64>,
}

fn status_label(state: &HealthState, now: u64) -> &'static str {
  match state {
    HealthState::Healthy => "healthy",
    HealthState::HalfOpen => "half_open",
    HealthState::Unhealthy { until } => {
      if now >= *until {
        "half_open"
      } else {
        "unhealthy"
      }
    }
  }
}

impl LbRuntime {
  pub fn register_member(&mut self, key: &TunnelKey, owner: &str) {
    self
      .members
      .entry((key.clone(), owner.to_string()))
      .or_default();
  }

  pub fn remove_member(&mut self, key: &TunnelKey, owner: &str) {
    self.members.remove(&(key.clone(), owner.to_string()));
  }

  pub fn remove_owner(&mut self, owner: &str) {
    self.members.retain(|(_, o), _| o != owner);
  }

  /// 成员当前是否可被选择（不修改状态）。
  pub fn selectable(&self, key: &TunnelKey, owner: &str, now: u64) -> bool {
    let Some(h) = self.members.get(&(key.clone(), owner.to_string())) else {
      return true;
    };
    match &h.state {
      HealthState::Healthy => true,
      HealthState::HalfOpen => !h.half_open_trial,
      HealthState::Unhealthy { until } => now >= *until,
    }
  }

  /// 选择成员后占用 half-open 单试探名额。
  pub fn claim_selection(&mut self, key: &TunnelKey, owner: &str, now: u64) {
    let h = self
      .members
      .entry((key.clone(), owner.to_string()))
      .or_default();
    match &h.state {
      HealthState::Healthy => {}
      HealthState::HalfOpen => {
        h.half_open_trial = true;
      }
      HealthState::Unhealthy { until } if now >= *until => {
        h.state = HealthState::HalfOpen;
        h.half_open_trial = true;
      }
      HealthState::Unhealthy { .. } => {}
    }
  }

  /// 下一个 round-robin 起始下标（按成员数取模并推进游标）。
  pub fn next_rr_index(&mut self, key: &TunnelKey, len: usize) -> usize {
    if len == 0 {
      return 0;
    }
    let cur = self.rr_cursors.entry(key.clone()).or_insert(0);
    let start = *cur % len;
    *cur = (start + 1) % len;
    start
  }

  pub fn record_flow_success(
    &mut self,
    key: &TunnelKey,
    owner: &str,
    now: u64,
  ) -> Option<HealthTransition> {
    let h = self
      .members
      .entry((key.clone(), owner.to_string()))
      .or_default();
    let from = status_label(&h.state, now);
    let was_unhealthy = from != "healthy" || h.consecutive_failures > 0;
    h.state = HealthState::Healthy;
    h.consecutive_failures = 0;
    h.half_open_trial = false;
    h.last_success_at = Some(now);
    h.last_error = None;
    if from != "healthy" && was_unhealthy {
      Some(HealthTransition {
        tunnel: crate::server::metrics_id(key),
        owner: owner.to_string(),
        from,
        to: "healthy",
        reason: None,
        at: now,
      })
    } else {
      None
    }
  }

  pub fn record_failure(
    &mut self,
    key: &TunnelKey,
    owner: &str,
    now: u64,
    reason: &str,
    cfg: &LbConfig,
  ) -> Option<HealthTransition> {
    let h = self
      .members
      .entry((key.clone(), owner.to_string()))
      .or_default();
    let from = status_label(&h.state, now);
    h.consecutive_failures = h.consecutive_failures.saturating_add(1);
    h.last_error = Some(reason.to_string());
    let half_open = matches!(h.state, HealthState::HalfOpen);
    if half_open || h.consecutive_failures >= cfg.failure_threshold {
      h.state = HealthState::Unhealthy {
        until: now.saturating_add(cfg.cooldown_secs),
      };
      h.half_open_trial = false;
      if from != "unhealthy" {
        return Some(HealthTransition {
          tunnel: crate::server::metrics_id(key),
          owner: owner.to_string(),
          from,
          to: "unhealthy",
          reason: Some(reason.to_string()),
          at: now,
        });
      }
    }
    None
  }

  /// 主动探测结果（成功立即恢复；失败计入连续失败阈值并刷新 last_check）。
  pub fn record_probe(
    &mut self,
    key: &TunnelKey,
    owner: &str,
    now: u64,
    ok: bool,
    reason: Option<&str>,
    cfg: &LbConfig,
  ) -> Option<HealthTransition> {
    let tunnel_id = crate::server::metrics_id(key);
    let result = if ok { "ok" } else { "failed" };
    *self
      .health_check_counts
      .entry((tunnel_id, result.to_string()))
      .or_insert(0) += 1;
    let h = self
      .members
      .entry((key.clone(), owner.to_string()))
      .or_default();
    h.last_check_at = Some(now);
    if ok {
      let from = status_label(&h.state, now);
      h.state = HealthState::Healthy;
      h.consecutive_failures = 0;
      h.half_open_trial = false;
      h.last_success_at = Some(now);
      h.last_error = None;
      if from != "healthy" {
        Some(HealthTransition {
          tunnel: crate::server::metrics_id(key),
          owner: owner.to_string(),
          from,
          to: "healthy",
          reason: None,
          at: now,
        })
      } else {
        None
      }
    } else {
      let res = self.record_failure(
        key,
        owner,
        now,
        reason.unwrap_or("health probe failed"),
        cfg,
      );
      if let Some(h) = self.members.get_mut(&(key.clone(), owner.to_string())) {
        h.last_check_at = Some(now);
      }
      res
    }
  }

  pub fn due_for_probe(&mut self, key: &TunnelKey, owner: &str, now: u64, interval: u64) -> bool {
    if interval == 0 {
      return false;
    }
    let h = self
      .members
      .entry((key.clone(), owner.to_string()))
      .or_default();
    if h.next_probe_at == 0 || now >= h.next_probe_at {
      h.next_probe_at = now.saturating_add(interval);
      true
    } else {
      false
    }
  }

  pub fn view(&self, key: &TunnelKey, owner: &str, now: u64) -> MemberHealthView {
    let Some(h) = self.members.get(&(key.clone(), owner.to_string())) else {
      return MemberHealthView::healthy();
    };
    let status = status_label(&h.state, now).to_string();
    let unhealthy_until = match &h.state {
      HealthState::Unhealthy { until } if now < *until => Some(*until),
      _ => None,
    };
    MemberHealthView {
      status,
      consecutive_failures: h.consecutive_failures,
      last_check_at: h.last_check_at,
      last_success_at: h.last_success_at,
      last_error: h.last_error.clone(),
      unhealthy_until,
    }
  }

  pub fn member_count(&self) -> usize {
    self.members.len()
  }

  pub fn record_selection(&mut self, key: &TunnelKey, result: &str) {
    let tunnel_id = crate::server::metrics_id(key);
    *self
      .selection_counts
      .entry((tunnel_id, result.to_string()))
      .or_insert(0) += 1;
  }

  pub fn selection_counts_snapshot(&self) -> Vec<(String, String, u64)> {
    let mut out: Vec<_> = self
      .selection_counts
      .iter()
      .map(|((k, r), n)| (k.clone(), r.clone(), *n))
      .collect();
    out.sort();
    out
  }

  pub fn health_check_counts_snapshot(&self) -> Vec<(String, String, u64)> {
    let mut out: Vec<_> = self
      .health_check_counts
      .iter()
      .map(|((k, r), n)| (k.clone(), r.clone(), *n))
      .collect();
    out.sort();
    out
  }

  /// 当前所有成员的 (owner, 健康视图)，按 owner 排序。
  pub fn members_health(&self, key: &TunnelKey, now: u64) -> Vec<(String, MemberHealthView)> {
    let mut out: Vec<(String, MemberHealthView)> = self
      .members
      .iter()
      .filter(|((k, _), _)| k == key)
      .map(|((_, owner), _)| (owner.clone(), self.view(key, owner, now)))
      .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
  }

  /// 无健康成员审计限频（默认 5s）。
  pub fn should_audit_no_healthy(&mut self, key: &TunnelKey, now: u64, interval: u64) -> bool {
    let last = self.no_healthy_audit.get(key).copied();
    if last.is_none_or(|t| now >= t.saturating_add(interval)) {
      self.no_healthy_audit.insert(key.clone(), now);
      true
    } else {
      false
    }
  }
}

/// 渲染 LB Prometheus 指标（当前成员 gauge + 运行态计数）。
pub fn render_prometheus(rt: &LbRuntime, now: u64) -> String {
  fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
      .replace('"', "\\\"")
      .replace('\n', "\\n")
  }
  let mut by_key: BTreeMap<String, (usize, usize)> = BTreeMap::new();
  for (key, owner) in rt.members.keys() {
    let id = crate::server::metrics_id(key);
    let e = by_key.entry(id).or_default();
    e.0 += 1;
    if status_label(
      &rt
        .members
        .get(&(key.clone(), owner.clone()))
        .map(|h| h.state.clone())
        .unwrap_or(HealthState::Healthy),
      now,
    ) == "healthy"
    {
      e.1 += 1;
    }
  }
  let mut out = String::new();
  out.push_str("# TYPE intrax_lb_members gauge\n");
  for (id, (total, _)) in &by_key {
    out.push_str(&format!(
      "intrax_lb_members{{key=\"{}\"}} {}\n",
      esc(id),
      total
    ));
  }
  out.push_str("# TYPE intrax_lb_members_healthy gauge\n");
  for (id, (_, healthy)) in &by_key {
    out.push_str(&format!(
      "intrax_lb_members_healthy{{key=\"{}\"}} {}\n",
      esc(id),
      healthy
    ));
  }
  out.push_str("# TYPE intrax_lb_health_checks_total counter\n");
  for (key, result, n) in rt.health_check_counts_snapshot() {
    out.push_str(&format!(
      "intrax_lb_health_checks_total{{key=\"{}\",result=\"{}\"}} {}\n",
      esc(&key),
      esc(&result),
      n
    ));
  }
  out.push_str("# TYPE intrax_lb_selections_total counter\n");
  for (key, result, n) in rt.selection_counts_snapshot() {
    out.push_str(&format!(
      "intrax_lb_selections_total{{key=\"{}\",member_result=\"{}\"}} {}\n",
      esc(&key),
      esc(&result),
      n
    ));
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::config::LbConfig;

  fn key() -> TunnelKey {
    TunnelKey {
      tunnel_type: intrax_core::TunnelType::Http,
      selector: intrax_core::TunnelSelector::Domain("app.example.com".into()),
    }
  }

  #[test]
  fn passive_failure_threshold_cooldown_and_recovery() {
    let k = key();
    let mut rt = LbRuntime::default();
    let cfg = LbConfig::default();
    rt.register_member(&k, "s1");
    for _ in 0..cfg.failure_threshold - 1 {
      assert!(rt.selectable(&k, "s1", 100));
      assert!(rt.record_failure(&k, "s1", 100, "boom", &cfg).is_none());
      assert!(rt.selectable(&k, "s1", 100));
    }
    let t = rt.record_failure(&k, "s1", 100, "boom", &cfg).unwrap();
    assert_eq!(t.from, "healthy");
    assert_eq!(t.to, "unhealthy");
    assert!(!rt.selectable(&k, "s1", 100));
    assert!(!rt.selectable(&k, "s1", 100 + cfg.cooldown_secs - 1));
    assert!(rt.selectable(&k, "s1", 100 + cfg.cooldown_secs));
    rt.claim_selection(&k, "s1", 100 + cfg.cooldown_secs);
    assert_eq!(
      rt.view(&k, "s1", 100 + cfg.cooldown_secs).status,
      "half_open"
    );
    // half-open 单试探
    assert!(!rt.selectable(&k, "s1", 100 + cfg.cooldown_secs));
    let t = rt
      .record_flow_success(&k, "s1", 100 + cfg.cooldown_secs)
      .unwrap();
    assert_eq!(t.to, "healthy");
    assert!(rt.selectable(&k, "s1", 100 + cfg.cooldown_secs));
  }

  #[test]
  fn half_open_failure_reopens_cooldown_and_probe_recovers() {
    let k = key();
    let mut rt = LbRuntime::default();
    let cfg = LbConfig::default();
    rt.register_member(&k, "s1");
    for _ in 0..cfg.failure_threshold {
      rt.record_failure(&k, "s1", 100, "x", &cfg);
    }
    let later = 100 + cfg.cooldown_secs;
    rt.claim_selection(&k, "s1", later);
    let t = rt
      .record_failure(&k, "s1", later + 1, "still", &cfg)
      .unwrap();
    assert_eq!(t.from, "half_open");
    assert_eq!(t.to, "unhealthy");
    assert!(!rt.selectable(&k, "s1", later + 2));
    let t = rt
      .record_probe(&k, "s1", later + cfg.cooldown_secs + 1, true, None, &cfg)
      .unwrap();
    assert_eq!(t.to, "healthy");
    assert_eq!(rt.view(&k, "s1", later + 200).status, "healthy");
  }

  #[test]
  fn probe_due_and_rr_cursor() {
    let k = key();
    let mut rt = LbRuntime::default();
    rt.register_member(&k, "s1");
    assert!(rt.due_for_probe(&k, "s1", 100, 10));
    assert!(!rt.due_for_probe(&k, "s1", 105, 10));
    assert!(rt.due_for_probe(&k, "s1", 110, 10));
    assert_eq!(rt.next_rr_index(&k, 3), 0);
    assert_eq!(rt.next_rr_index(&k, 3), 1);
    assert_eq!(rt.next_rr_index(&k, 3), 2);
    assert_eq!(rt.next_rr_index(&k, 3), 0);
  }
}
