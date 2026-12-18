//! v0.11：隧道分组成员健康状态与负载均衡运行态（有界内存）。

use std::collections::{BTreeMap, HashMap, VecDeque};

use intrax_core::TunnelKey;
use intrax_core::config::LbConfig;
use serde::Serialize;

use crate::telemetry::TelemetryMetric;

/// 最近健康转换事件环形缓冲上限（`/api/v1/lb/events`）。
pub const LB_EVENT_CAP: usize = 200;
/// 主动探测延迟直方图桶上限（毫秒）。
const PROBE_BUCKETS_MS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];

/// 探测延迟直方图快照行：(tunnel, [(le, 累计计数)], sum_ms, count)。
pub type ProbeHistogramRow = (String, Vec<(String, u64)>, u64, u64);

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
  /// v0.12：连续主动探测成功次数（`health_success_threshold` 抖动抑制）。
  consecutive_successes: u32,
  last_error: Option<String>,
  last_check_at: Option<u64>,
  last_success_at: Option<u64>,
  last_probe_latency_ms: Option<u64>,
  half_open_trial: bool,
  next_probe_at: u64,
}

impl Default for MemberHealth {
  fn default() -> Self {
    Self {
      state: HealthState::Healthy,
      consecutive_failures: 0,
      consecutive_successes: 0,
      last_error: None,
      last_check_at: None,
      last_success_at: None,
      last_probe_latency_ms: None,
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
  /// v0.12：最近一次主动探测耗时（毫秒）。
  pub last_probe_latency_ms: Option<u64>,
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
      last_probe_latency_ms: None,
    }
  }
}

/// v0.12：最近健康转换事件（`/api/v1/lb/events` 与告警 details 同源）。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LbEvent {
  pub at: u64,
  pub tunnel: String,
  pub group: Option<String>,
  pub owner: String,
  pub client_id: Option<String>,
  pub from: String,
  pub to: String,
  pub reason: Option<String>,
  pub source: String,
  pub consecutive_failures: u32,
  pub members_total: usize,
  pub members_healthy: usize,
}

#[derive(Default, Clone)]
struct ProbeHist {
  buckets: [u64; PROBE_BUCKETS_MS.len()],
  sum_ms: u64,
  count: u64,
}

impl ProbeHist {
  fn observe(&mut self, ms: u64) {
    self.count += 1;
    self.sum_ms = self.sum_ms.saturating_add(ms);
    for (i, le) in PROBE_BUCKETS_MS.iter().enumerate() {
      if ms <= *le {
        self.buckets[i] += 1;
      }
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
  /// (tunnel, from, to) -> 转换次数（v0.12）。
  transition_counts: HashMap<(String, String, String), u64>,
  /// 探测延迟直方图（按 tunnel id）。
  probe_hists: HashMap<String, ProbeHist>,
  /// 最近健康转换环形缓冲。
  events: VecDeque<LbEvent>,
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
    h.consecutive_successes = 0;
    h.half_open_trial = false;
    h.last_success_at = Some(now);
    h.last_error = None;
    let transition = if from != "healthy" && was_unhealthy {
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
    };
    if let Some(t) = &transition {
      self.count_transition(t);
    }
    transition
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
    h.consecutive_successes = 0;
    h.last_error = Some(reason.to_string());
    let half_open = matches!(h.state, HealthState::HalfOpen);
    if half_open || h.consecutive_failures >= cfg.failure_threshold {
      h.state = HealthState::Unhealthy {
        until: now.saturating_add(cfg.cooldown_secs),
      };
      h.half_open_trial = false;
      if from != "unhealthy" {
        let transition = HealthTransition {
          tunnel: crate::server::metrics_id(key),
          owner: owner.to_string(),
          from,
          to: "unhealthy",
          reason: Some(reason.to_string()),
          at: now,
        };
        self.count_transition(&transition);
        return Some(transition);
      }
    }
    None
  }

  /// 主动探测结果：成功达到 `health_success_threshold` 才恢复（默认 1 = 立即恢复）；
  /// 失败计入连续失败阈值并刷新 last_check。`latency_ms` 记入成员视图与延迟直方图。
  #[allow(clippy::too_many_arguments)]
  pub fn record_probe(
    &mut self,
    key: &TunnelKey,
    owner: &str,
    now: u64,
    ok: bool,
    reason: Option<&str>,
    latency_ms: u64,
    cfg: &LbConfig,
  ) -> Option<HealthTransition> {
    let tunnel_id = crate::server::metrics_id(key);
    let result = if ok { "ok" } else { "failed" };
    *self
      .health_check_counts
      .entry((tunnel_id.clone(), result.to_string()))
      .or_insert(0) += 1;
    self
      .probe_hists
      .entry(tunnel_id.clone())
      .or_default()
      .observe(latency_ms);
    let h = self
      .members
      .entry((key.clone(), owner.to_string()))
      .or_default();
    h.last_check_at = Some(now);
    h.last_probe_latency_ms = Some(latency_ms);
    if ok {
      let from = status_label(&h.state, now);
      h.consecutive_successes = h.consecutive_successes.saturating_add(1);
      h.last_success_at = Some(now);
      h.last_error = None;
      let threshold = cfg.health_success_threshold.max(1);
      if from == "healthy" || h.consecutive_successes >= threshold {
        h.state = HealthState::Healthy;
        h.consecutive_failures = 0;
        h.half_open_trial = false;
        if from != "healthy" {
          let transition = HealthTransition {
            tunnel: tunnel_id,
            owner: owner.to_string(),
            from,
            to: "healthy",
            reason: None,
            at: now,
          };
          self.count_transition(&transition);
          return Some(transition);
        }
      }
      None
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

  fn count_transition(&mut self, t: &HealthTransition) {
    *self
      .transition_counts
      .entry((t.tunnel.clone(), t.from.to_string(), t.to.to_string()))
      .or_insert(0) += 1;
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
      last_probe_latency_ms: h.last_probe_latency_ms,
    }
  }

  /// 记录最近健康转换事件（有界环形，最新在尾部）。
  pub fn push_event(&mut self, ev: LbEvent) {
    if self.events.len() >= LB_EVENT_CAP {
      self.events.pop_front();
    }
    self.events.push_back(ev);
  }

  /// 最近 `limit` 条转换事件（按时间升序返回）。
  pub fn events_snapshot(&self, limit: usize) -> Vec<LbEvent> {
    let limit = limit.clamp(1, LB_EVENT_CAP);
    let skip = self.events.len().saturating_sub(limit);
    self.events.iter().skip(skip).cloned().collect()
  }

  /// (tunnel, from, to, count) 转换计数快照（v0.12 Prometheus/OTLP）。
  pub fn transition_counts_snapshot(&self) -> Vec<(String, String, String, u64)> {
    let mut out: Vec<_> = self
      .transition_counts
      .iter()
      .map(|((t, f, to), n)| (t.clone(), f.clone(), to.clone(), *n))
      .collect();
    out.sort();
    out
  }

  /// 探测延迟直方图快照：(tunnel, 每桶累计计数, 总和毫秒, 总数)。
  pub fn probe_histogram_snapshot(&self) -> Vec<ProbeHistogramRow> {
    let mut out: Vec<_> = self
      .probe_hists
      .iter()
      .map(|(tunnel, h)| {
        let mut le = Vec::with_capacity(PROBE_BUCKETS_MS.len() + 1);
        for (i, bound) in PROBE_BUCKETS_MS.iter().enumerate() {
          le.push((format!("{:.3}", *bound as f64 / 1000.0), h.buckets[i]));
        }
        le.push(("+Inf".to_string(), h.count));
        (tunnel.clone(), le, h.sum_ms, h.count)
      })
      .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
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
  out.push_str("# TYPE intrax_lb_health_transitions_total counter\n");
  for (tunnel, from, to, n) in rt.transition_counts_snapshot() {
    out.push_str(&format!(
      "intrax_lb_health_transitions_total{{tunnel=\"{}\",from=\"{}\",to=\"{}\"}} {}\n",
      esc(&tunnel),
      esc(&from),
      esc(&to),
      n
    ));
  }
  out.push_str("# TYPE intrax_lb_probe_duration_seconds histogram\n");
  for (tunnel, buckets, sum_ms, count) in rt.probe_histogram_snapshot() {
    for (le, n) in &buckets {
      out.push_str(&format!(
        "intrax_lb_probe_duration_seconds_bucket{{tunnel=\"{}\",le=\"{}\"}} {}\n",
        esc(&tunnel),
        le,
        n
      ));
    }
    out.push_str(&format!(
      "intrax_lb_probe_duration_seconds_sum{{tunnel=\"{}\"}} {:.6}\n",
      esc(&tunnel),
      sum_ms as f64 / 1000.0
    ));
    out.push_str(&format!(
      "intrax_lb_probe_duration_seconds_count{{tunnel=\"{}\"}} {}\n",
      esc(&tunnel),
      count
    ));
  }
  out
}

/// v0.12：LB OTLP 指标（`intrax.lb.*`，与 Prometheus 同口径）。
pub fn otlp_metrics(rt: &LbRuntime, now: u64) -> Vec<TelemetryMetric> {
  let mut out = Vec::new();
  let mut by_key: BTreeMap<String, (u64, u64)> = BTreeMap::new();
  for (key, _owner) in rt.members.keys() {
    let id = crate::server::metrics_id(key);
    let entry = by_key.entry(id).or_default();
    entry.0 += 1;
  }
  for (key, owner) in rt.members.keys() {
    let id = crate::server::metrics_id(key);
    let state = rt
      .members
      .get(&(key.clone(), owner.clone()))
      .map(|h| h.state.clone())
      .unwrap_or(HealthState::Healthy);
    if status_label(&state, now) == "healthy" {
      by_key.entry(id).or_default().1 += 1;
    }
  }
  for (tunnel, (total, healthy)) in &by_key {
    out.push(
      TelemetryMetric::gauge_u64("intrax.lb.members", *total).with_attr("tunnel", tunnel.clone()),
    );
    out.push(
      TelemetryMetric::gauge_u64("intrax.lb.members_healthy", *healthy)
        .with_attr("tunnel", tunnel.clone()),
    );
  }
  for (tunnel, result, n) in rt.health_check_counts_snapshot() {
    out.push(
      TelemetryMetric::counter_u64("intrax.lb.health_checks_total", n)
        .with_attr("tunnel", tunnel)
        .with_attr("result", result),
    );
  }
  for (tunnel, result, n) in rt.selection_counts_snapshot() {
    out.push(
      TelemetryMetric::counter_u64("intrax.lb.selections_total", n)
        .with_attr("tunnel", tunnel)
        .with_attr("result", result),
    );
  }
  for (tunnel, from, to, n) in rt.transition_counts_snapshot() {
    out.push(
      TelemetryMetric::counter_u64("intrax.lb.health_transitions_total", n)
        .with_attr("tunnel", tunnel)
        .with_attr("from", from)
        .with_attr("to", to),
    );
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
      .record_probe(&k, "s1", later + cfg.cooldown_secs + 1, true, None, 3, &cfg)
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

  #[test]
  fn health_success_threshold_suppresses_flapping_and_records_latency_and_events() {
    let k = key();
    let mut rt = LbRuntime::default();
    rt.register_member(&k, "s1");
    let mut cfg = LbConfig {
      failure_threshold: 1,
      cooldown_secs: 10,
      health_success_threshold: 3,
      ..Default::default()
    };
    // 失败 → unhealthy 转换计数
    let t = rt
      .record_failure(&k, "s1", 100, "probe failed", &cfg)
      .unwrap();
    assert_eq!((t.from, t.to), ("healthy", "unhealthy"));
    assert_eq!(
      rt.transition_counts_snapshot(),
      vec![(
        "http:app.example.com".to_string(),
        "healthy".to_string(),
        "unhealthy".to_string(),
        1
      )]
    );
    // 冷却后半开：前两次成功不恢复，第 3 次才恢复
    let t1 = rt.record_probe(&k, "s1", 111, true, None, 4, &cfg);
    assert!(t1.is_none());
    let t2 = rt.record_probe(&k, "s1", 112, true, None, 6, &cfg);
    assert!(t2.is_none());
    let v = rt.view(&k, "s1", 112);
    assert_eq!(v.status, "half_open");
    assert_eq!(v.last_probe_latency_ms, Some(6));
    let t3 = rt.record_probe(&k, "s1", 113, true, None, 7, &cfg).unwrap();
    assert_eq!(t3.to, "healthy");
    assert_eq!(rt.view(&k, "s1", 113).status, "healthy");
    assert_eq!(
      rt.events_snapshot(10).len(),
      0,
      "events ring filled by server"
    );
    // 延迟直方图：3 次探测，全部 ≤10ms
    let hists = rt.probe_histogram_snapshot();
    assert_eq!(hists.len(), 1);
    assert_eq!(hists[0].3, 3);
    assert_eq!(hists[0].2, 17);
    // 默认阈值 1：一次成功立即恢复
    cfg.health_success_threshold = 1;
    rt.record_failure(&k, "s1", 200, "x", &cfg).unwrap();
    let tr = rt.record_probe(&k, "s1", 211, true, None, 1, &cfg).unwrap();
    assert_eq!(tr.to, "healthy");
    // 事件环形缓冲有界
    for i in 0..(LB_EVENT_CAP + 10) {
      rt.push_event(LbEvent {
        at: i as u64,
        tunnel: "http:app.example.com".into(),
        group: None,
        owner: "s1".into(),
        client_id: None,
        from: "healthy".into(),
        to: "unhealthy".into(),
        reason: None,
        source: "probe".into(),
        consecutive_failures: 1,
        members_total: 1,
        members_healthy: 0,
      });
    }
    let ev = rt.events_snapshot(500);
    assert_eq!(ev.len(), LB_EVENT_CAP);
    assert_eq!(ev.last().unwrap().at, (LB_EVENT_CAP + 9) as u64);
    // OTLP 指标含 5 个 intrax.lb.* 名
    let pts = otlp_metrics(&rt, 300);
    let names: Vec<_> = pts.iter().map(|m| m.name.as_str()).collect();
    for want in [
      "intrax.lb.members",
      "intrax.lb.members_healthy",
      "intrax.lb.health_checks_total",
      "intrax.lb.health_transitions_total",
    ] {
      assert!(names.contains(&want), "missing {want} in {names:?}");
    }
  }
}
