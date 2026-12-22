//! 可选 OpenTelemetry OTLP/HTTP JSON 导出（默认关闭）：指标快照与关键生命周期 span。
//!
//! 轻量实现，不引入完整 OpenTelemetry SDK/运行时；Prometheus 仍是主指标通道。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use intrax_core::config::TelemetryConfig;
use intrax_metrics::{
  LinuxFastpathSnapshot, RuntimeSnapshot, Snapshot, SystemSampler, SystemSnapshot,
};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

use crate::acme::AcmeStatusSnapshot;
use crate::inspector::{HttpMetrics, InspectorStatusSnapshot};
use crate::share::ShareStatusSnapshot;
use crate::state::{ClientStatus, RotationStatus};

const EVENT_QUEUE_CAPACITY: usize = 1024;
const MAX_TRACE_BATCH: usize = 512;
const MAX_ATTRS: usize = 32;

static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);

fn now_unix() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn now_unix_nanos() -> u128 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_nanos())
    .unwrap_or(0)
}

fn next_trace_id() -> String {
  let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
  let nanos = now_unix_nanos() as u64;
  format!("{:016x}{:016x}", nanos, seq)
}

fn next_span_id() -> String {
  let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
  format!("{:016x}", seq ^ (now_unix_nanos() as u64))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryKind {
  Gauge,
  Counter,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TelemetryValue {
  Int(i64),
  Double(f64),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TelemetryMetric {
  pub name: String,
  pub unit: String,
  pub kind: TelemetryKind,
  pub value: TelemetryValue,
  pub attributes: Vec<(String, String)>,
}

impl TelemetryMetric {
  pub fn gauge_i64(name: impl Into<String>, value: i64) -> Self {
    Self {
      name: name.into(),
      unit: String::new(),
      kind: TelemetryKind::Gauge,
      value: TelemetryValue::Int(value),
      attributes: Vec::new(),
    }
  }

  pub fn gauge_u64(name: impl Into<String>, value: u64) -> Self {
    Self::gauge_i64(name, value.min(i64::MAX as u64) as i64)
  }

  pub fn gauge_f64(name: impl Into<String>, value: f64) -> Self {
    Self {
      name: name.into(),
      unit: String::new(),
      kind: TelemetryKind::Gauge,
      value: TelemetryValue::Double(value),
      attributes: Vec::new(),
    }
  }

  pub fn counter_u64(name: impl Into<String>, value: u64) -> Self {
    Self {
      name: name.into(),
      unit: String::new(),
      kind: TelemetryKind::Counter,
      value: TelemetryValue::Int(value.min(i64::MAX as u64) as i64),
      attributes: Vec::new(),
    }
  }

  pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
    self.unit = unit.into();
    self
  }

  pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
    if self.attributes.len() < MAX_ATTRS {
      self.attributes.push((key.into(), value.into()));
    }
    self
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetrySpan {
  pub name: String,
  pub trace_id: String,
  pub span_id: String,
  pub parent_span_id: Option<String>,
  pub start_unix_nano: u128,
  pub end_unix_nano: u128,
  pub attributes: Vec<(String, String)>,
}

impl TelemetrySpan {
  pub fn new(
    name: impl Into<String>,
    elapsed: Duration,
    attributes: Vec<(String, String)>,
  ) -> Self {
    Self::new_with_trace(name, elapsed, attributes, None)
  }

  pub fn new_with_trace(
    name: impl Into<String>,
    elapsed: Duration,
    mut attributes: Vec<(String, String)>,
    trace_id: Option<String>,
  ) -> Self {
    let end_unix_nano = now_unix_nanos();
    let elapsed_nano = elapsed.as_nanos();
    let start_unix_nano = end_unix_nano.saturating_sub(elapsed_nano);
    let trace_id = trace_id.unwrap_or_else(next_trace_id);
    let span_id = next_span_id();
    if attributes.len() < MAX_ATTRS && !attributes.iter().any(|(k, _)| k == "request.id") {
      attributes.push(("request.id".into(), trace_id.clone()));
    }
    Self {
      name: name.into(),
      trace_id,
      span_id,
      parent_span_id: None,
      start_unix_nano,
      end_unix_nano,
      attributes,
    }
  }
}

#[derive(Default)]
struct Stats {
  metrics_ok: AtomicU64,
  metrics_fail: AtomicU64,
  traces_ok: AtomicU64,
  traces_fail: AtomicU64,
  spans_dropped: AtomicU64,
  last_export_at: AtomicU64,
  last_success_at: AtomicU64,
  last_error_at: AtomicU64,
  last_error: Mutex<Option<String>>,
}

impl Stats {
  fn record(&self, signal: &str, result: Result<(), String>) {
    let now = now_unix();
    self.last_export_at.store(now, Ordering::Relaxed);
    match result {
      Ok(()) => {
        match signal {
          "metrics" => {
            self.metrics_ok.fetch_add(1, Ordering::Relaxed);
          }
          _ => {
            self.traces_ok.fetch_add(1, Ordering::Relaxed);
          }
        }
        self.last_success_at.store(now, Ordering::Relaxed);
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
      }
      Err(err) => {
        match signal {
          "metrics" => {
            self.metrics_fail.fetch_add(1, Ordering::Relaxed);
          }
          _ => {
            self.traces_fail.fetch_add(1, Ordering::Relaxed);
          }
        }
        self.last_error_at.store(now, Ordering::Relaxed);
        let cleaned: String = err.chars().take(512).collect();
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(cleaned);
      }
    }
  }
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct TelemetryStatusSnapshot {
  pub enabled: bool,
  pub endpoint: Option<String>,
  pub service_name: String,
  pub headers_env: Option<String>,
  pub headers_configured: bool,
  pub interval_secs: u64,
  pub timeout_secs: u64,
  pub metrics_exports_success_total: u64,
  pub metrics_exports_failure_total: u64,
  pub traces_exports_success_total: u64,
  pub traces_exports_failure_total: u64,
  pub spans_dropped_total: u64,
  pub last_export_at: Option<u64>,
  pub last_success_at: Option<u64>,
  pub last_error_at: Option<u64>,
  pub last_error: Option<String>,
}

#[derive(Clone)]
pub struct TelemetryHandle {
  config: TelemetryConfig,
  service_name: String,
  headers_configured: bool,
  stats: Arc<Stats>,
  tx: Option<mpsc::Sender<TelemetrySpan>>,
}

fn opt_ts(value: u64) -> Option<u64> {
  (value > 0).then_some(value)
}

impl TelemetryHandle {
  /// 未启用/未配置时返回禁用句柄（不做任何网络或后台任务）。
  pub fn disabled(config: TelemetryConfig, default_service_name: &str) -> Self {
    let service_name = config
      .service_name
      .clone()
      .unwrap_or_else(|| default_service_name.to_string());
    Self {
      config,
      service_name,
      headers_configured: false,
      stats: Arc::new(Stats::default()),
      tx: None,
    }
  }

  pub fn enabled(&self) -> bool {
    self.tx.is_some()
  }

  fn record_span_raw(&self, span: TelemetrySpan) {
    let Some(tx) = &self.tx else {
      return;
    };
    match tx.try_send(span) {
      Ok(()) => {}
      Err(TrySendError::Full(_)) => {
        self.stats.spans_dropped.fetch_add(1, Ordering::Relaxed);
      }
      Err(TrySendError::Closed(_)) => {}
    }
  }

  pub fn record_span(
    &self,
    name: impl Into<String>,
    elapsed: Duration,
    attributes: Vec<(String, String)>,
  ) {
    self.record_span_with_trace(name, elapsed, attributes, None);
  }

  pub fn record_span_with_trace(
    &self,
    name: impl Into<String>,
    elapsed: Duration,
    attributes: Vec<(String, String)>,
    trace_id: Option<String>,
  ) {
    if !self.enabled() {
      return;
    }
    self.record_span_raw(TelemetrySpan::new_with_trace(
      name, elapsed, attributes, trace_id,
    ));
  }

  /// 仅在启用时创建 span 守卫；Drop 时记录耗时与属性。
  pub fn span(&self, name: &'static str) -> Option<TelemetrySpanGuard> {
    if !self.enabled() {
      return None;
    }
    Some(TelemetrySpanGuard {
      handle: self.clone(),
      name,
      start: Instant::now(),
      attributes: Vec::new(),
      failed: false,
      trace_id: None,
    })
  }

  pub fn snapshot(&self) -> TelemetryStatusSnapshot {
    let cfg = &self.config;
    TelemetryStatusSnapshot {
      enabled: self.enabled(),
      endpoint: cfg.otlp_endpoint.clone(),
      service_name: self.service_name.clone(),
      headers_env: cfg.headers_env.clone(),
      headers_configured: self.headers_configured,
      interval_secs: cfg.interval_secs,
      timeout_secs: cfg.timeout_secs,
      metrics_exports_success_total: self.stats.metrics_ok.load(Ordering::Relaxed),
      metrics_exports_failure_total: self.stats.metrics_fail.load(Ordering::Relaxed),
      traces_exports_success_total: self.stats.traces_ok.load(Ordering::Relaxed),
      traces_exports_failure_total: self.stats.traces_fail.load(Ordering::Relaxed),
      spans_dropped_total: self.stats.spans_dropped.load(Ordering::Relaxed),
      last_export_at: opt_ts(self.stats.last_export_at.load(Ordering::Relaxed)),
      last_success_at: opt_ts(self.stats.last_success_at.load(Ordering::Relaxed)),
      last_error_at: opt_ts(self.stats.last_error_at.load(Ordering::Relaxed)),
      last_error: self
        .stats
        .last_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
    }
  }

  pub fn render_prometheus(&self) -> String {
    let snap = self.snapshot();
    let mut out = String::new();
    out.push_str("# TYPE intrax_telemetry_enabled gauge\n");
    out.push_str(&format!(
      "intrax_telemetry_enabled {}\n",
      if snap.enabled { 1 } else { 0 }
    ));
    out.push_str("# TYPE intrax_telemetry_exports_total counter\n");
    out.push_str(&format!(
      "intrax_telemetry_exports_total{{signal=\"metrics\",result=\"success\"}} {}\n",
      snap.metrics_exports_success_total
    ));
    out.push_str(&format!(
      "intrax_telemetry_exports_total{{signal=\"metrics\",result=\"failure\"}} {}\n",
      snap.metrics_exports_failure_total
    ));
    out.push_str(&format!(
      "intrax_telemetry_exports_total{{signal=\"traces\",result=\"success\"}} {}\n",
      snap.traces_exports_success_total
    ));
    out.push_str(&format!(
      "intrax_telemetry_exports_total{{signal=\"traces\",result=\"failure\"}} {}\n",
      snap.traces_exports_failure_total
    ));
    out.push_str("# TYPE intrax_telemetry_spans_dropped_total counter\n");
    out.push_str(&format!(
      "intrax_telemetry_spans_dropped_total {}\n",
      snap.spans_dropped_total
    ));
    out
  }
}

/// RAII span 守卫：字段与耗时在 Drop 时提交到有界导出队列。
pub struct TelemetrySpanGuard {
  handle: TelemetryHandle,
  name: &'static str,
  start: Instant,
  attributes: Vec<(String, String)>,
  failed: bool,
  trace_id: Option<String>,
}

impl TelemetrySpanGuard {
  pub fn add_attr(&mut self, key: impl Into<String>, value: impl Into<String>) {
    if self.attributes.len() < MAX_ATTRS {
      self.attributes.push((key.into(), value.into()));
    }
  }

  pub fn set_failed(&mut self, failed: bool) {
    self.failed = failed;
  }

  /// v0.11：使用外部 W3C trace-id 关联该 span（否则沿用内部随机 trace-id）。
  pub fn set_trace_id(&mut self, trace_id: impl Into<String>) {
    self.trace_id = Some(trace_id.into());
  }
}

impl Drop for TelemetrySpanGuard {
  fn drop(&mut self) {
    if self.failed && self.attributes.len() < MAX_ATTRS {
      self.attributes.push(("error".into(), "true".into()));
    }
    self.handle.record_span_with_trace(
      self.name,
      self.start.elapsed(),
      std::mem::take(&mut self.attributes),
      self.trace_id.take(),
    );
  }
}

fn attr_json(key: &str, value: &str) -> serde_json::Value {
  serde_json::json!({"key": key, "value": {"stringValue": value}})
}

fn resource_attributes(service_name: &str) -> Vec<serde_json::Value> {
  let build = intrax_core::build_info::build_info();
  vec![
    attr_json("service.name", service_name),
    attr_json("service.version", build.version),
  ]
}

/// 构造 OTLP/HTTP JSON metrics payload（`resourceMetrics`）。
pub fn build_metrics_payload(
  service_name: &str,
  metrics: &[TelemetryMetric],
  timestamp_unix_nano: u128,
) -> serde_json::Value {
  let mut groups: BTreeMap<(String, String, u8), Vec<&TelemetryMetric>> = BTreeMap::new();
  for m in metrics {
    groups
      .entry((
        m.name.clone(),
        m.unit.clone(),
        match m.kind {
          TelemetryKind::Gauge => 0,
          TelemetryKind::Counter => 1,
        },
      ))
      .or_default()
      .push(m);
  }
  let mut out_metrics = Vec::new();
  for ((name, unit, kind), group) in groups {
    let points: Vec<serde_json::Value> = group
      .iter()
      .map(|m| {
        let mut point = serde_json::Map::new();
        point.insert(
          "timeUnixNano".into(),
          timestamp_unix_nano.to_string().into(),
        );
        match m.value {
          TelemetryValue::Int(v) => {
            point.insert("asInt".into(), v.to_string().into());
          }
          TelemetryValue::Double(v) => {
            point.insert("asDouble".into(), serde_json::json!(v));
          }
        }
        if !m.attributes.is_empty() {
          let attrs: Vec<serde_json::Value> =
            m.attributes.iter().map(|(k, v)| attr_json(k, v)).collect();
          point.insert("attributes".into(), serde_json::Value::Array(attrs));
        }
        serde_json::Value::Object(point)
      })
      .collect();
    let mut metric = serde_json::Map::new();
    metric.insert("name".into(), name.into());
    if !unit.is_empty() {
      metric.insert("unit".into(), unit.into());
    }
    if kind == 0 {
      metric.insert("gauge".into(), serde_json::json!({"dataPoints": points}));
    } else {
      metric.insert(
        "sum".into(),
        serde_json::json!({
            "dataPoints": points,
            "aggregationTemporality": 2,
            "isMonotonic": true,
        }),
      );
    }
    out_metrics.push(serde_json::Value::Object(metric));
  }
  serde_json::json!({
    "resourceMetrics": [{
      "resource": {"attributes": resource_attributes(service_name)},
      "scopeMetrics": [{
        "scope": {"name": "intrax", "version": intrax_core::build_info::build_info().version.to_string()},
        "metrics": out_metrics
      }]
    }]
  })
}

/// 构造 OTLP/HTTP JSON traces payload（`resourceSpans`）。
pub fn build_traces_payload(service_name: &str, spans: &[TelemetrySpan]) -> serde_json::Value {
  let spans_json: Vec<serde_json::Value> = spans
    .iter()
    .map(|s| {
      let attrs: Vec<serde_json::Value> =
        s.attributes.iter().map(|(k, v)| attr_json(k, v)).collect();
      let mut obj = serde_json::Map::new();
      obj.insert("traceId".into(), s.trace_id.clone().into());
      obj.insert("spanId".into(), s.span_id.clone().into());
      if let Some(parent) = &s.parent_span_id {
        obj.insert("parentSpanId".into(), parent.clone().into());
      }
      obj.insert("name".into(), s.name.clone().into());
      obj.insert("kind".into(), 1.into());
      obj.insert(
        "startTimeUnixNano".into(),
        s.start_unix_nano.to_string().into(),
      );
      obj.insert("endTimeUnixNano".into(), s.end_unix_nano.to_string().into());
      if !attrs.is_empty() {
        obj.insert("attributes".into(), serde_json::Value::Array(attrs));
      }
      serde_json::Value::Object(obj)
    })
    .collect();
  serde_json::json!({
    "resourceSpans": [{
      "resource": {"attributes": resource_attributes(service_name)},
      "scopeSpans": [{
        "scope": {"name": "intrax", "version": intrax_core::build_info::build_info().version.to_string()},
        "spans": spans_json
      }]
    }]
  })
}

/// 主机/进程指标（由 exporter 刷新 SystemSampler 后提供）。
pub fn system_metrics(sample: &SystemSnapshot) -> Vec<TelemetryMetric> {
  let mut out = Vec::new();
  if let Some(v) = sample.host.memory_total_bytes {
    out.push(TelemetryMetric::gauge_u64("intrax.host.memory.total_bytes", v).with_unit("By"));
  }
  if let Some(v) = sample.host.memory_used_bytes {
    out.push(TelemetryMetric::gauge_u64("intrax.host.memory.used_bytes", v).with_unit("By"));
  }
  if let Some(v) = sample.process.rss_bytes {
    out.push(TelemetryMetric::gauge_u64("intrax.process.rss_bytes", v).with_unit("By"));
  }
  if let Some(v) = sample.process.cpu_percent {
    out.push(TelemetryMetric::gauge_f64(
      "intrax.process.cpu_percent",
      v as f64,
    ));
  }
  if let Some(v) = sample.process.open_fds {
    out.push(TelemetryMetric::gauge_u64(
      "intrax.process.open_fds",
      v as u64,
    ));
  }
  out
}

pub fn runtime_metrics_points(
  rt: &RuntimeSnapshot,
  fp: &LinuxFastpathSnapshot,
) -> Vec<TelemetryMetric> {
  vec![
    TelemetryMetric::gauge_i64("intrax.sessions.online", rt.sessions_online),
    TelemetryMetric::counter_u64(
      "intrax.handshake_failures_total",
      rt.handshake_failures_total,
    ),
    TelemetryMetric::counter_u64(
      "intrax.identity_mismatches_total",
      rt.identity_mismatches_total,
    ),
    TelemetryMetric::counter_u64("intrax.session_takeovers_total", rt.session_takeovers_total),
    TelemetryMetric::counter_u64("intrax.admission_denied_total", rt.admission_denied_total),
    TelemetryMetric::counter_u64(
      "intrax.audit_write_errors_total",
      rt.audit_write_errors_total,
    ),
    TelemetryMetric::counter_u64("intrax.config_reload_ok_total", rt.config_reload_ok_total),
    TelemetryMetric::counter_u64(
      "intrax.config_reload_error_total",
      rt.config_reload_error_total,
    ),
    TelemetryMetric::counter_u64(
      "intrax.dashboard_auth_failures_total",
      rt.dashboard_auth_failures_total,
    ),
    TelemetryMetric::gauge_i64("intrax.mux.connections_active", rt.mux_connections_active),
    TelemetryMetric::counter_u64("intrax.mux.connections_total", rt.mux_connections_total),
    TelemetryMetric::counter_u64("intrax.mux.streams_total", rt.mux_streams_total),
    TelemetryMetric::counter_u64("intrax.mux.auth_failures_total", rt.mux_auth_failures_total),
    TelemetryMetric::counter_u64(
      "intrax.tunnel_rejects_acl_total",
      rt.tunnel_rejects_acl_total,
    ),
    TelemetryMetric::counter_u64("intrax.access_denied_total", rt.access_denied_total),
    TelemetryMetric::counter_u64("intrax.fastpath.splice_flows_total", fp.splice_flows),
    TelemetryMetric::counter_u64("intrax.fastpath.ktls_copy_flows_total", fp.ktls_copy_flows),
    TelemetryMetric::counter_u64("intrax.fastpath.userspace_flows_total", fp.userspace_flows),
  ]
}

pub fn registry_metrics(snap: &Snapshot) -> Vec<TelemetryMetric> {
  let mut out = vec![
    TelemetryMetric::gauge_u64("intrax.flows.active", snap.total_active_flows),
    TelemetryMetric::counter_u64("intrax.bytes.egress_total", snap.total_bytes_egress)
      .with_unit("By"),
    TelemetryMetric::counter_u64("intrax.bytes.ingress_total", snap.total_bytes_ingress)
      .with_unit("By"),
  ];
  for t in &snap.tunnels {
    let attrs = |m: TelemetryMetric| m.with_attr("tunnel", t.id.clone());
    out.push(attrs(TelemetryMetric::gauge_u64(
      "intrax.tunnel.active_flows",
      t.active_flows,
    )));
    out.push(attrs(TelemetryMetric::counter_u64(
      "intrax.tunnel.flows_total",
      t.total_flows,
    )));
    out.push(attrs(
      TelemetryMetric::counter_u64("intrax.tunnel.bytes_egress_total", t.bytes_egress)
        .with_unit("By"),
    ));
    out.push(attrs(
      TelemetryMetric::counter_u64("intrax.tunnel.bytes_ingress_total", t.bytes_ingress)
        .with_unit("By"),
    ));
    out.push(attrs(TelemetryMetric::counter_u64(
      "intrax.tunnel.errors_total",
      t.errors,
    )));
  }
  for c in &snap.clients {
    let attrs = |m: TelemetryMetric| m.with_attr("client", c.id.clone());
    out.push(attrs(TelemetryMetric::gauge_u64(
      "intrax.client.active_flows",
      c.active_flows,
    )));
    out.push(attrs(TelemetryMetric::counter_u64(
      "intrax.client.flows_total",
      c.total_flows,
    )));
    out.push(attrs(
      TelemetryMetric::counter_u64("intrax.client.bytes_egress_total", c.bytes_egress)
        .with_unit("By"),
    ));
    out.push(attrs(
      TelemetryMetric::counter_u64("intrax.client.bytes_ingress_total", c.bytes_ingress)
        .with_unit("By"),
    ));
    out.push(attrs(TelemetryMetric::counter_u64(
      "intrax.client.errors_total",
      c.errors,
    )));
  }
  out
}

pub fn acme_metrics(snap: &AcmeStatusSnapshot) -> Vec<TelemetryMetric> {
  let mut out = vec![
    TelemetryMetric::gauge_i64("intrax.acme.enabled", if snap.enabled { 1 } else { 0 }),
    TelemetryMetric::counter_u64("intrax.acme.renewals_total", snap.renewals_success_total)
      .with_attr("result", "success"),
    TelemetryMetric::counter_u64("intrax.acme.renewals_total", snap.renewals_failure_total)
      .with_attr("result", "failure"),
  ];
  if let Some(ts) = snap.last_success_at {
    out.push(TelemetryMetric::gauge_u64(
      "intrax.acme.last_success_timestamp_seconds",
      ts,
    ));
  }
  out
}

pub fn client_status_metrics(status: &ClientStatus) -> Vec<TelemetryMetric> {
  let connected = matches!(
    status.connection,
    crate::state::ConnectionState::Connected { .. }
  );
  let mut out = vec![
    TelemetryMetric::gauge_i64("intrax.client.connected", if connected { 1 } else { 0 }),
    TelemetryMetric::counter_u64(
      "intrax.client.reconnect_count_total",
      status.reconnect_count,
    ),
    TelemetryMetric::gauge_i64("intrax.mux.enabled", if status.mux.enabled { 1 } else { 0 }),
    TelemetryMetric::gauge_u64("intrax.mux.connections_active", status.mux.connections),
    TelemetryMetric::counter_u64("intrax.mux.streams_total", status.mux.streams_opened),
    TelemetryMetric::counter_u64("intrax.mux.fallbacks_total", status.mux.fallback_total),
    TelemetryMetric::counter_u64(
      "intrax.mux.open_timeouts_total",
      status.mux.open_timeouts_total,
    ),
    TelemetryMetric::gauge_u64("intrax.mux.queue_frames", status.mux.queued_frames),
    TelemetryMetric::gauge_u64("intrax.mux.queue_bytes", status.mux.queued_bytes),
    TelemetryMetric::counter_u64(
      "intrax.mux.control_frames_total",
      status.mux.control_frames_total,
    ),
    TelemetryMetric::counter_u64(
      "intrax.mux.flow_control_stalls_total",
      status.mux.flow_control_stalls_total,
    ),
  ];
  for t in &status.tunnels {
    let attrs = |m: TelemetryMetric| m.with_attr("tunnel", t.id.clone());
    out.push(attrs(TelemetryMetric::gauge_u64(
      "intrax.tunnel.active_flows",
      t.active_flows,
    )));
    out.push(attrs(TelemetryMetric::counter_u64(
      "intrax.tunnel.flows_total",
      t.total_flows,
    )));
    out.push(attrs(
      TelemetryMetric::counter_u64("intrax.tunnel.bytes_egress_total", t.bytes_egress)
        .with_unit("By"),
    ));
    out.push(attrs(
      TelemetryMetric::counter_u64("intrax.tunnel.bytes_ingress_total", t.bytes_ingress)
        .with_unit("By"),
    ));
    out.push(attrs(TelemetryMetric::counter_u64(
      "intrax.tunnel.errors_total",
      t.errors,
    )));
  }
  out
}

/// v0.15.2 客户端证书自动轮换状态指标（OTLP）。
pub fn client_rotation_metrics(status: &RotationStatus) -> Vec<TelemetryMetric> {
  let mut out = vec![
    TelemetryMetric::gauge_i64(
      "intrax.client.cert_rotation.enabled",
      if status.enabled { 1 } else { 0 },
    ),
    TelemetryMetric::gauge_i64(
      "intrax.client.cert_rotation.failed",
      if status.last_error.is_some() { 1 } else { 0 },
    ),
  ];
  if let Some(ts) = status.last_check_at {
    out.push(TelemetryMetric::gauge_u64(
      "intrax.client.cert_rotation.last_check_timestamp_seconds",
      ts,
    ));
  }
  if let Some(ts) = status.last_success_at {
    out.push(TelemetryMetric::gauge_u64(
      "intrax.client.cert_rotation.last_success_timestamp_seconds",
      ts,
    ));
  }
  if let Some(not_after) = status.last_cert_not_after
    && not_after >= 0
  {
    out.push(TelemetryMetric::gauge_u64(
      "intrax.client.cert_rotation.cert_not_after_timestamp_seconds",
      not_after as u64,
    ));
  }
  out
}

struct ParsedUrl<'a> {
  tls: bool,
  host: &'a str,
  port: u16,
  path: &'a str,
}

fn parse_url(url: &str) -> Result<ParsedUrl<'_>, String> {
  let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
    (true, r)
  } else if let Some(r) = url.strip_prefix("http://") {
    (false, r)
  } else {
    return Err("unsupported url scheme".into());
  };
  let (authority, path) = match rest.find('/') {
    Some(i) => (&rest[..i], &rest[i..]),
    None => (rest, "/"),
  };
  if authority.is_empty() {
    return Err("empty host".into());
  }
  let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
    let end = stripped.find(']').ok_or("bad ipv6 host")?;
    let host = &stripped[..end];
    let tail = &stripped[end + 1..];
    let port = if let Some(p) = tail.strip_prefix(':') {
      p.parse::<u16>().map_err(|_| "bad port")?
    } else if tls {
      443
    } else {
      80
    };
    (host, port)
  } else if let Some((h, p)) = authority.rsplit_once(':') {
    (h, p.parse::<u16>().map_err(|_| "bad port")?)
  } else {
    (authority, if tls { 443 } else { 80 })
  };
  if host.is_empty() {
    return Err("empty host".into());
  }
  Ok(ParsedUrl {
    tls,
    host,
    port,
    path,
  })
}

async fn tls_connect(
  tcp: TcpStream,
  host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
  let mut roots = rustls::RootCertStore::empty();
  let mut added = 0usize;
  for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
    if roots.add(cert.clone()).is_ok() {
      added += 1;
    }
  }
  if added == 0 {
    return Err("no trust anchors".into());
  }
  let provider = intrax_io::cert::crypto_provider();
  let cfg = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
  let name = rustls::pki_types::ServerName::try_from(host.to_string())
    .map_err(|e| format!("invalid host: {e}"))?;
  TlsConnector::from(Arc::new(cfg))
    .connect(name, tcp)
    .await
    .map_err(|e| e.to_string())
}

fn valid_header_name(name: &str) -> bool {
  !name.is_empty()
    && name.len() <= 128
    && name
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn percent_decode(input: &str) -> String {
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'%'
      && i + 2 < bytes.len()
      && let (Some(hi), Some(lo)) = (
        (bytes[i + 1] as char).to_digit(16),
        (bytes[i + 2] as char).to_digit(16),
      )
    {
      out.push(((hi << 4) | lo) as u8);
      i += 3;
      continue;
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).into_owned()
}

/// 解析 OTLP headers env 值：逗号分隔 `key=value`，值支持 `%XX` 百分号编码；非法条目丢弃。
fn parse_otlp_headers(raw: &str) -> Vec<(String, String)> {
  let mut out = Vec::new();
  for part in raw.split(',') {
    let Some((k, v)) = part.split_once('=') else {
      continue;
    };
    let key = k.trim();
    let value = percent_decode(v.trim());
    if valid_header_name(key) && !value.contains('\r') && !value.contains('\n') && !value.is_empty()
    {
      out.push((key.to_string(), value));
    }
  }
  out
}

async fn post_json(url: &str, headers: &[(String, String)], body: &[u8]) -> Result<(), String> {
  let u = parse_url(url)?;
  for (k, v) in headers {
    if !valid_header_name(k) || v.contains('\r') || v.contains('\n') {
      return Err("invalid HTTP header for telemetry request".into());
    }
  }
  let tcp = TcpStream::connect((u.host, u.port))
    .await
    .map_err(|e| e.to_string())?;
  let default_port = if u.tls { 443 } else { 80 };
  let host_header = if u.port == default_port {
    u.host.to_string()
  } else {
    format!("{}:{}", u.host, u.port)
  };
  let mut extra = String::new();
  for (k, v) in headers {
    extra.push_str(&format!("{k}: {v}\r\n"));
  }
  let head = format!(
    "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: intrax/{}\r\n{}\r\n",
    u.path,
    host_header,
    body.len(),
    env!("CARGO_PKG_VERSION"),
    extra
  );
  let response = if u.tls {
    let mut tls = tls_connect(tcp, u.host).await?;
    tls
      .write_all(head.as_bytes())
      .await
      .map_err(|e| e.to_string())?;
    tls.write_all(body).await.map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 256];
    let n = tls.read(&mut buf).await.map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&buf[..n]).into_owned()
  } else {
    let mut tcp = tcp;
    tcp
      .write_all(head.as_bytes())
      .await
      .map_err(|e| e.to_string())?;
    tcp.write_all(body).await.map_err(|e| e.to_string())?;
    tcp.flush().await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 256];
    let n = tcp.read(&mut buf).await.map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&buf[..n]).into_owned()
  };
  let status = response
    .lines()
    .next()
    .and_then(|l| l.split_whitespace().nth(1))
    .and_then(|s| s.parse::<u16>().ok())
    .ok_or("invalid http response")?;
  if (200..300).contains(&status) {
    Ok(())
  } else {
    Err(format!("http status {status}"))
  }
}

/// v0.9 Inspector HTTP 请求计数与环形缓冲状态指标。
pub fn inspector_metrics(
  snap: &InspectorStatusSnapshot,
  http: &HttpMetrics,
) -> Vec<TelemetryMetric> {
  let mut out = vec![
    TelemetryMetric::gauge_u64("intrax.inspector.enabled", if snap.enabled { 1 } else { 0 }),
    TelemetryMetric::gauge_u64("intrax.inspector.events_stored", snap.stored_events as u64),
    TelemetryMetric::counter_u64("intrax.inspector.events_evicted_total", snap.evicted_total),
  ];
  for (tunnel, class, count) in http.request_points() {
    out.push(
      TelemetryMetric::counter_u64("intrax.http.requests_total", count)
        .with_attr("tunnel", tunnel)
        .with_attr("status_class", class),
    );
  }
  for (tunnel, count) in http.rate_limited_points() {
    out.push(
      TelemetryMetric::counter_u64("intrax.http.rate_limited_total", count)
        .with_attr("tunnel", tunnel),
    );
  }
  out
}

/// v0.9 分享链接兑换/会话状态指标。
pub fn share_metrics(snap: &ShareStatusSnapshot) -> Vec<TelemetryMetric> {
  vec![
    TelemetryMetric::gauge_u64("intrax.share.enabled", if snap.enabled { 1 } else { 0 }),
    TelemetryMetric::counter_u64(
      "intrax.share.redemptions_total",
      snap.redemptions_success_total,
    )
    .with_attr("result", "success"),
    TelemetryMetric::counter_u64(
      "intrax.share.redemptions_total",
      snap.redemptions_failure_total,
    )
    .with_attr("result", "failure"),
    TelemetryMetric::gauge_u64("intrax.share.sessions_active", snap.sessions_active),
  ]
}

/// v0.10 访客 OIDC 状态与登录计数指标。
pub fn oidc_metrics(svc: &crate::oidc::OidcService) -> Vec<TelemetryMetric> {
  let snap = svc.status_snapshot();
  let logins = svc.login_counts();
  let mut out = vec![
    TelemetryMetric::gauge_u64("intrax.oidc.enabled", if snap.enabled { 1 } else { 0 }),
    TelemetryMetric::gauge_u64("intrax.oidc.sessions_active", snap.active_sessions as u64),
  ];
  for result in ["ok", "denied", "error", "rate_limited"] {
    out.push(
      TelemetryMetric::counter_u64(
        "intrax.oidc.logins_total",
        logins.get(result).copied().unwrap_or(0),
      )
      .with_attr("result", result),
    );
  }
  out
}

/// v0.15 客户端接入/证书轮换指标。
pub fn enrollment_metrics(
  svc: &crate::enrollment::EnrollmentService,
  now: u64,
) -> Vec<TelemetryMetric> {
  let stats = svc.stats();
  let summary = svc.summary(now);
  vec![
    TelemetryMetric::gauge_i64("intrax.enrollment.enabled", 1),
    TelemetryMetric::gauge_u64("intrax.enrollment.port", u64::from(svc.port())),
    TelemetryMetric::counter_u64("intrax.enroll.total", stats.enroll_ok).with_attr("result", "ok"),
    TelemetryMetric::counter_u64("intrax.enroll.total", stats.enroll_denied)
      .with_attr("result", "denied"),
    TelemetryMetric::counter_u64("intrax.enroll.total", stats.enroll_error)
      .with_attr("result", "error"),
    TelemetryMetric::counter_u64("intrax.client_cert_rotations.total", stats.rotation_ok)
      .with_attr("result", "ok"),
    TelemetryMetric::counter_u64("intrax.client_cert_rotations.total", stats.rotation_denied)
      .with_attr("result", "denied"),
    TelemetryMetric::counter_u64("intrax.client_cert_rotations.total", stats.rotation_error)
      .with_attr("result", "error"),
    TelemetryMetric::gauge_u64(
      "intrax.enrollment.tokens.active",
      summary.active_tokens as u64,
    ),
    TelemetryMetric::gauge_u64(
      "intrax.enrollment.connections.active",
      stats.active_connections,
    ),
    TelemetryMetric::gauge_u64(
      "intrax.enrollment.clients_with_cert",
      summary.clients_with_cert as u64,
    ),
    TelemetryMetric::gauge_u64(
      "intrax.enrollment.clients_expiring_soon",
      summary.clients_expiring_soon as u64,
    ),
  ]
}

pub type MetricsSource = Arc<dyn Fn(&SystemSnapshot) -> Vec<TelemetryMetric> + Send + Sync>;

/// 启动 OTLP/HTTP JSON 导出任务；未启用时返回禁用句柄且不创建后台任务。
pub async fn spawn_telemetry_exporter(
  config: TelemetryConfig,
  default_service_name: &'static str,
  source: MetricsSource,
  shutdown_rx: watch::Receiver<bool>,
) -> TelemetryHandle {
  let endpoint = match (config.enabled, config.otlp_endpoint.as_deref()) {
    (true, Some(ep)) if !ep.trim().is_empty() => ep.trim_end_matches('/').to_string(),
    _ => return TelemetryHandle::disabled(config, default_service_name),
  };
  let service_name = config
    .service_name
    .clone()
    .unwrap_or_else(|| default_service_name.to_string());
  let extra_headers = match config.headers_env.as_deref() {
    Some(var) => match std::env::var(var) {
      Ok(raw) => parse_otlp_headers(&raw),
      Err(_) => {
        tracing::warn!(
          "telemetry.headers_env {var} is not set; exporting without custom OTLP headers"
        );
        Vec::new()
      }
    },
    None => Vec::new(),
  };
  let headers_configured = !extra_headers.is_empty();
  let (tx, mut rx) = mpsc::channel::<TelemetrySpan>(EVENT_QUEUE_CAPACITY);
  let stats = Arc::new(Stats::default());
  let handle = TelemetryHandle {
    config: config.clone(),
    service_name: service_name.clone(),
    headers_configured,
    stats: stats.clone(),
    tx: Some(tx),
  };
  let sampler: SystemSampler = tokio::task::spawn_blocking(SystemSampler::new)
    .await
    .unwrap_or_default();
  let task_handle = handle.clone();
  tokio::spawn(async move {
    let mut shutdown_rx = shutdown_rx;
    let mut tick = tokio::time::interval(Duration::from_secs(config.interval_secs.max(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let metrics_url = format!("{endpoint}/v1/metrics");
    let traces_url = format!("{endpoint}/v1/traces");
    let timeout = Duration::from_secs(config.timeout_secs.max(1));
    let mut span_batch: Vec<TelemetrySpan> = Vec::new();
    loop {
      tokio::select! {
        _ = tick.tick() => {
          while span_batch.len() < MAX_TRACE_BATCH {
            match rx.try_recv() {
              Ok(span) => span_batch.push(span),
              Err(_) => break,
            }
          }
          let s = sampler.clone();
          let sys = tokio::task::spawn_blocking(move || {
            s.refresh();
            s.snapshot()
          })
          .await
          .unwrap_or_default();
          let mut metrics = system_metrics(&sys);
          metrics.extend(source(&sys));
          let metrics_json = build_metrics_payload(&service_name, &metrics, now_unix_nanos());
          let metrics_body = serde_json::to_vec(&metrics_json).unwrap_or_default();
          let res = tokio::time::timeout(
            timeout,
            post_json(&metrics_url, &extra_headers, &metrics_body),
          )
          .await;
          let result = match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("timeout".to_string()),
          };
          if let Err(e) = &result {
            tracing::debug!("OTLP metrics export failed: {e}");
          }
          stats.record("metrics", result);
          if !span_batch.is_empty() {
            let traces_json = build_traces_payload(&service_name, &span_batch);
            let traces_body = serde_json::to_vec(&traces_json).unwrap_or_default();
            let res = tokio::time::timeout(
              timeout,
              post_json(&traces_url, &extra_headers, &traces_body),
            )
            .await;
            let result = match res {
              Ok(Ok(())) => Ok(()),
              Ok(Err(e)) => Err(e),
              Err(_) => Err("timeout".to_string()),
            };
            if let Err(e) = &result {
              tracing::debug!("OTLP traces export failed: {e}");
            }
            stats.record("traces", result);
            span_batch.clear();
          }
        }
        changed = shutdown_rx.changed() => {
          if changed.is_err() || *shutdown_rx.borrow() {
            while span_batch.len() < MAX_TRACE_BATCH {
              match rx.try_recv() {
                Ok(span) => span_batch.push(span),
                Err(_) => break,
              }
            }
            if !span_batch.is_empty() {
              let traces_json = build_traces_payload(&service_name, &span_batch);
              let traces_body = serde_json::to_vec(&traces_json).unwrap_or_default();
              let res = tokio::time::timeout(
                timeout,
                post_json(&traces_url, &extra_headers, &traces_body),
              )
              .await;
              let result = match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("timeout".to_string()),
              };
              if let Err(e) = &result {
                tracing::debug!("OTLP traces flush failed on shutdown: {e}");
              }
              stats.record("traces", result);
            }
            break;
          }
        }
      }
    }
    drop(task_handle);
  });
  handle
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::atomic::AtomicBool;
  use tokio::net::TcpListener;

  #[test]
  fn client_rotation_metrics_cover_timestamps_and_failure() {
    let status = RotationStatus {
      enabled: true,
      port: Some(7443),
      server_name: Some("localhost".into()),
      renew_before_days: 14,
      check_interval_secs: 60,
      last_check_at: Some(150),
      last_success_at: Some(120),
      last_error: Some("boom".into()),
      last_cert_not_after: Some(1_800_000_000),
    };
    let points = client_rotation_metrics(&status);
    let find = |name: &str| points.iter().find(|p| p.name == name).unwrap();
    assert_eq!(
      find("intrax.client.cert_rotation.enabled").value,
      TelemetryValue::Int(1)
    );
    assert_eq!(
      find("intrax.client.cert_rotation.failed").value,
      TelemetryValue::Int(1)
    );
    assert_eq!(
      find("intrax.client.cert_rotation.last_check_timestamp_seconds").value,
      TelemetryValue::Int(150)
    );
    assert_eq!(
      find("intrax.client.cert_rotation.last_success_timestamp_seconds").value,
      TelemetryValue::Int(120)
    );
    assert_eq!(
      find("intrax.client.cert_rotation.cert_not_after_timestamp_seconds").value,
      TelemetryValue::Int(1_800_000_000)
    );
    let disabled = RotationStatus {
      enabled: false,
      last_check_at: None,
      last_success_at: None,
      last_error: None,
      last_cert_not_after: Some(-1),
      ..status
    };
    let points = client_rotation_metrics(&disabled);
    assert_eq!(points.len(), 2);
    assert_eq!(points[0].value, TelemetryValue::Int(0));
    assert_eq!(points[1].value, TelemetryValue::Int(0));
  }

  #[test]
  fn metrics_payload_shape_groups_attributes() {
    let metrics = vec![
      TelemetryMetric::gauge_u64("intrax.flows.active", 3),
      TelemetryMetric::counter_u64("intrax.tunnel.flows_total", 7).with_attr("tunnel", "tcp:1"),
      TelemetryMetric::counter_u64("intrax.tunnel.flows_total", 9).with_attr("tunnel", "tcp:2"),
    ];
    let value = build_metrics_payload("intrax-server", &metrics, 1_700_000_000_000_000_000);
    let resource = &value["resourceMetrics"][0]["resource"]["attributes"][0];
    assert_eq!(resource["key"], "service.name");
    assert_eq!(resource["value"]["stringValue"], "intrax-server");
    let listed = value["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
      .as_array()
      .unwrap();
    assert_eq!(listed.len(), 2);
    let flows = listed
      .iter()
      .find(|m| m["name"] == "intrax.flows.active")
      .unwrap();
    assert_eq!(
      flows["gauge"]["dataPoints"][0]["asInt"],
      serde_json::Value::String("3".into())
    );
    let tunnel = listed
      .iter()
      .find(|m| m["name"] == "intrax.tunnel.flows_total")
      .unwrap();
    let points = tunnel["sum"]["dataPoints"].as_array().unwrap();
    assert_eq!(points.len(), 2);
    assert_eq!(points[0]["attributes"][0]["key"], "tunnel");
    assert_eq!(points[0]["attributes"][0]["value"]["stringValue"], "tcp:1");
    assert_eq!(tunnel["sum"]["aggregationTemporality"], 2);
  }

  #[test]
  fn oidc_metrics_include_enabled_sessions_and_logins() {
    let svc = crate::oidc::OidcService::new(intrax_core::config::OidcConfig {
      enabled: true,
      issuer_url: "https://idp.example.com".into(),
      client_id: "intrax".into(),
      ..Default::default()
    });
    let metrics = oidc_metrics(&svc);
    assert!(
      metrics
        .iter()
        .any(|m| m.name == "intrax.oidc.enabled" && m.value == TelemetryValue::Int(1))
    );
    assert!(
      metrics
        .iter()
        .any(|m| m.name == "intrax.oidc.sessions_active" && m.value == TelemetryValue::Int(0))
    );
    for result in ["ok", "denied", "error", "rate_limited"] {
      assert!(metrics.iter().any(|m| {
        m.name == "intrax.oidc.logins_total"
          && m.value == TelemetryValue::Int(0)
          && m
            .attributes
            .iter()
            .any(|(k, v)| k == "result" && v == result)
      }));
    }
  }

  #[test]
  fn traces_payload_includes_request_id_and_attributes() {
    let mut attrs = vec![("tunnel".to_string(), "tcp:2222".to_string())];
    attrs.push(("client".to_string(), "office-nas".to_string()));
    let span = TelemetrySpan::new("flow.relay", Duration::from_millis(12), attrs);
    assert_eq!(span.trace_id.len(), 32);
    assert_eq!(span.span_id.len(), 16);
    let value = build_traces_payload("intrax-server", std::slice::from_ref(&span));
    let sp = &value["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(sp["name"], "flow.relay");
    assert_eq!(sp["traceId"], span.trace_id);
    assert_eq!(sp["startTimeUnixNano"], span.start_unix_nano.to_string());
    let attrs = sp["attributes"].as_array().unwrap();
    assert!(attrs.iter().any(|a| a["key"] == "request.id"));
    assert!(attrs.iter().any(|a| a["key"] == "tunnel"));
  }

  #[test]
  fn aggregate_metric_helpers_populate_expected_names() {
    let rt = RuntimeSnapshot {
      sessions_online: 2,
      mux_connections_total: 4,
      ..Default::default()
    };
    let fp = LinuxFastpathSnapshot::default();
    let metrics = runtime_metrics_points(&rt, &fp);
    assert!(
      metrics
        .iter()
        .any(|m| m.name == "intrax.sessions.online" && m.value == TelemetryValue::Int(2))
    );
    let snap = Snapshot {
      uptime_secs: 1,
      total_active_flows: 1,
      total_bytes_egress: 10,
      total_bytes_ingress: 20,
      tunnels: vec![intrax_metrics::TunnelSnap {
        id: "tcp:2222".into(),
        active_flows: 1,
        total_flows: 2,
        bytes_egress: 10,
        bytes_ingress: 20,
        errors: 0,
        generation: 1,
      }],
      clients: vec![],
    };
    let reg = registry_metrics(&snap);
    assert!(
      reg
        .iter()
        .any(|m| m.name == "intrax.tunnel.flows_total" && m.attributes[0].1 == "tcp:2222")
    );
    let acme = acme_metrics(&AcmeStatusSnapshot {
      enabled: true,
      renewals_success_total: 1,
      ..Default::default()
    });
    assert!(
      acme
        .iter()
        .any(|m| m.name == "intrax.acme.renewals_total" && m.attributes[0].1 == "success")
    );
  }

  #[tokio::test]
  async fn disabled_exporter_is_noop_and_status_reflects_config() {
    let cfg = TelemetryConfig::default();
    let handle = spawn_telemetry_exporter(
      cfg,
      "intrax-server",
      Arc::new(|_| Vec::new()),
      watch::channel(false).1,
    )
    .await;
    assert!(!handle.enabled());
    handle.record_span("x", Duration::from_millis(1), Vec::new());
    assert!(handle.span("flow.relay").is_none());
    let snap = handle.snapshot();
    assert!(!snap.enabled);
    assert_eq!(snap.service_name, "intrax-server");
    assert_eq!(snap.metrics_exports_success_total, 0);
    let prom = handle.render_prometheus();
    assert!(prom.contains("intrax_telemetry_enabled 0"));
  }

  #[test]
  fn parse_headers_env_supports_percent_encoding_and_drops_invalid_entries() {
    let parsed = parse_otlp_headers(
      "Authorization=Bearer%20tok, X-Test=ok, malformed, =empty, bad key=v, X-Empty=, X-Bad=a\nb, X-Tab=\t",
    );
    assert_eq!(
      parsed,
      vec![
        ("Authorization".to_string(), "Bearer tok".to_string()),
        ("X-Test".to_string(), "ok".to_string()),
      ]
    );
    assert!(parse_otlp_headers("").is_empty());
  }

  #[tokio::test]
  async fn post_json_sends_custom_headers_and_accepts_2xx() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
      let (mut socket, _) = listener.accept().await.unwrap();
      let mut buf = vec![0u8; 4096];
      let n = socket.read(&mut buf).await.unwrap();
      let request = String::from_utf8_lossy(&buf[..n]).into_owned();
      let _ = socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
      request
    });
    let headers = vec![("Authorization".to_string(), "Bearer token-abc".to_string())];
    post_json(&format!("http://{addr}/v1/metrics"), &headers, b"{}")
      .await
      .unwrap();
    let request = server.await.unwrap();
    assert!(request.starts_with("POST /v1/metrics HTTP/1.1\r\n"));
    assert!(request.contains("Authorization: Bearer token-abc\r\n"));
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn exporter_posts_metrics_and_traces_to_mock_collector() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received_metrics = Arc::new(AtomicBool::new(false));
    let received_traces = Arc::new(AtomicBool::new(false));
    let metrics_flag = received_metrics.clone();
    let traces_flag = received_traces.clone();
    let collector = tokio::spawn(async move {
      loop {
        let Ok((mut socket, _)) = listener.accept().await else {
          break;
        };
        let metrics_flag = metrics_flag.clone();
        let traces_flag = traces_flag.clone();
        tokio::spawn(async move {
          let mut buf = Vec::new();
          let mut chunk = [0u8; 4096];
          let header_end = loop {
            let Ok(n) = socket.read(&mut chunk).await else {
              return;
            };
            if n == 0 {
              return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
              break pos;
            }
          };
          let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
          let mut content_len = 0usize;
          for line in head.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':')
              && k.trim().eq_ignore_ascii_case("content-length")
            {
              content_len = v.trim().parse().unwrap_or(0);
            }
          }
          let mut have = buf.len() - (header_end + 4);
          let mut body = buf[header_end + 4..].to_vec();
          while have < content_len {
            let Ok(n) = socket.read(&mut chunk).await else {
              return;
            };
            if n == 0 {
              break;
            }
            body.extend_from_slice(&chunk[..n]);
            have += n;
          }
          body.truncate(content_len);
          let req_line = head.lines().next().unwrap_or("");
          if req_line.starts_with("POST /v1/metrics ") {
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if parsed["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
              .as_array()
              .is_some_and(|a| !a.is_empty())
            {
              metrics_flag.store(true, Ordering::SeqCst);
            }
          } else if req_line.starts_with("POST /v1/traces ") {
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if parsed["resourceSpans"][0]["scopeSpans"][0]["spans"]
              .as_array()
              .is_some_and(|a| a.iter().any(|s| s["name"] == "flow.relay"))
            {
              traces_flag.store(true, Ordering::SeqCst);
            }
          }
          let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        });
      }
    });

    let cfg = TelemetryConfig {
      enabled: true,
      otlp_endpoint: Some(format!("http://{addr}/")),
      service_name: Some("intrax-test".into()),
      headers_env: None,
      interval_secs: 1,
      timeout_secs: 2,
      trace_context: Default::default(),
    };
    let (tx, rx) = watch::channel(false);
    let handle = spawn_telemetry_exporter(
      cfg,
      "intrax-test",
      Arc::new(|_| vec![TelemetryMetric::gauge_u64("intrax.test.metric", 1)]),
      rx,
    )
    .await;
    assert!(handle.enabled());
    handle.record_span(
      "flow.relay",
      Duration::from_millis(5),
      vec![("tunnel".into(), "tcp:2222".into())],
    );
    let mut ok = false;
    for _ in 0..60 {
      if received_metrics.load(Ordering::SeqCst) && received_traces.load(Ordering::SeqCst) {
        ok = true;
        break;
      }
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
      ok,
      "mock collector did not receive metrics/traces: metrics={} traces={}",
      received_metrics.load(Ordering::SeqCst),
      received_traces.load(Ordering::SeqCst)
    );
    let snap = handle.snapshot();
    assert!(snap.metrics_exports_success_total >= 1);
    assert!(snap.traces_exports_success_total >= 1);
    assert!(snap.last_success_at.is_some());
    assert!(snap.headers_env.is_none());
    assert!(!snap.headers_configured);
    assert!(
      handle
        .render_prometheus()
        .contains("signal=\"metrics\",result=\"success\"")
    );
    let _ = tx.send(true);
    collector.abort();
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn exporter_flushes_pending_spans_with_custom_headers_on_shutdown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received_metrics = Arc::new(AtomicBool::new(false));
    let received_traces = Arc::new(AtomicBool::new(false));
    let saw_auth = Arc::new(AtomicBool::new(false));
    let metrics_flag = received_metrics.clone();
    let traces_flag = received_traces.clone();
    let auth_flag = saw_auth.clone();
    let collector = tokio::spawn(async move {
      loop {
        let Ok((mut socket, _)) = listener.accept().await else {
          break;
        };
        let metrics_flag = metrics_flag.clone();
        let traces_flag = traces_flag.clone();
        let auth_flag = auth_flag.clone();
        tokio::spawn(async move {
          let mut buf = Vec::new();
          let mut chunk = [0u8; 4096];
          let header_end = loop {
            let Ok(n) = socket.read(&mut chunk).await else {
              return;
            };
            if n == 0 {
              return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
              break pos;
            }
          };
          let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
          if head.contains("Authorization: Bearer flush-token") {
            auth_flag.store(true, Ordering::SeqCst);
          }
          let mut content_len = 0usize;
          for line in head.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':')
              && k.trim().eq_ignore_ascii_case("content-length")
            {
              content_len = v.trim().parse().unwrap_or(0);
            }
          }
          let mut body = buf[header_end + 4..].to_vec();
          while body.len() < content_len {
            let Ok(n) = socket.read(&mut chunk).await else {
              return;
            };
            if n == 0 {
              break;
            }
            body.extend_from_slice(&chunk[..n]);
          }
          body.truncate(content_len);
          let req_line = head.lines().next().unwrap_or("");
          if req_line.starts_with("POST /v1/metrics ") {
            metrics_flag.store(true, Ordering::SeqCst);
          } else if req_line.starts_with("POST /v1/traces ") {
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if parsed["resourceSpans"][0]["scopeSpans"][0]["spans"]
              .as_array()
              .is_some_and(|a| a.iter().any(|s| s["name"] == "shutdown.span"))
            {
              traces_flag.store(true, Ordering::SeqCst);
            }
          }
          let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        });
      }
    });

    let env_name = format!("INTRAX_TEST_OTLP_HEADERS_{}", std::process::id());
    // SAFETY: unique test-only environment name scoped to this test process.
    unsafe { std::env::set_var(&env_name, "Authorization=Bearer%20flush-token") };
    let cfg = TelemetryConfig {
      enabled: true,
      otlp_endpoint: Some(format!("http://{addr}/")),
      service_name: Some("intrax-test".into()),
      headers_env: Some(env_name.clone()),
      interval_secs: 3600,
      timeout_secs: 2,
      trace_context: Default::default(),
    };
    let (tx, rx) = watch::channel(false);
    let handle = spawn_telemetry_exporter(cfg, "intrax-test", Arc::new(|_| Vec::new()), rx).await;
    for _ in 0..40 {
      if received_metrics.load(Ordering::SeqCst) {
        break;
      }
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
      received_metrics.load(Ordering::SeqCst),
      "initial metrics export did not reach mock collector"
    );
    let snap = handle.snapshot();
    assert_eq!(snap.headers_env.as_deref(), Some(env_name.as_str()));
    assert!(snap.headers_configured);
    assert_eq!(
      snap.endpoint.as_deref(),
      Some(format!("http://{addr}/").as_str())
    );
    handle.record_span("shutdown.span", Duration::from_millis(1), Vec::new());
    let _ = tx.send(true);
    let mut flushed = false;
    for _ in 0..60 {
      if received_traces.load(Ordering::SeqCst)
        && handle.snapshot().traces_exports_success_total >= 1
      {
        flushed = true;
        break;
      }
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
      flushed,
      "pending spans were not flushed on shutdown: traces={} successes={}",
      received_traces.load(Ordering::SeqCst),
      handle.snapshot().traces_exports_success_total
    );
    assert!(
      saw_auth.load(Ordering::SeqCst),
      "custom OTLP headers were not sent"
    );
    // SAFETY: cleanup the unique test-only environment variable.
    unsafe { std::env::remove_var(&env_name) };
    collector.abort();
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn exporter_records_failure_for_unreachable_endpoint() {
    let cfg = TelemetryConfig {
      enabled: true,
      otlp_endpoint: Some("http://127.0.0.1:1".into()),
      service_name: None,
      headers_env: None,
      interval_secs: 1,
      timeout_secs: 1,
      trace_context: Default::default(),
    };
    let (tx, rx) = watch::channel(false);
    let handle = spawn_telemetry_exporter(cfg, "intrax-server", Arc::new(|_| Vec::new()), rx).await;
    let mut failed = false;
    for _ in 0..40 {
      let snap = handle.snapshot();
      if snap.metrics_exports_failure_total > 0 {
        assert!(snap.last_error.is_some());
        failed = true;
        break;
      }
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(failed, "expected metrics export failure counter");
    let _ = tx.send(true);
  }
}
