//! v0.9 HTTP 请求观测 Inspector：有界内存环形缓冲、事件查询、HTTP/HTTPS 终结观察器。
//!
//! 不捕获请求/响应正文；默认不记录 query 与 Header，Header 捕获时强制脱敏并截断。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use intrax_core::config::InspectorConfig;
use serde::{Deserialize, Serialize};

use intrax_io::error::IoError;
use intrax_io::transport::{DataRead, DataWrite};

const MAX_HEADER_BYTES: usize = 4096;
const MAX_HEADER_VALUE_BYTES: usize = 1024;
const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const TTFB_WINDOW: usize = 512;
const TTFB_BUCKETS: [f64; 8] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0];

/// v0.19：服务级 HTTP 滚动观测（不保存请求正文、Header 或 query）。
#[derive(Debug, Clone, Default, Serialize)]
pub struct HttpTunnelMetricsView {
  pub tunnel: String,
  pub requests_total: u64,
  pub response_bytes_total: u64,
  pub ttfb_samples: u64,
  pub ttfb_p50_ms: f64,
  pub ttfb_p95_ms: f64,
}

#[derive(Default)]
struct TtfbStats {
  samples: VecDeque<f64>,
  buckets: [u64; 9],
  total_count: u64,
  total_sum: f64,
}

impl TtfbStats {
  fn record(&mut self, seconds: f64) {
    let seconds = seconds.max(0.0);
    if self.samples.len() >= TTFB_WINDOW {
      self.samples.pop_front();
    }
    self.samples.push_back(seconds);
    let idx = TTFB_BUCKETS
      .iter()
      .position(|bound| seconds <= *bound)
      .unwrap_or(TTFB_BUCKETS.len());
    self.buckets[idx] += 1;
    self.total_count += 1;
    self.total_sum += seconds;
  }

  fn quantile_ms(&self, q: f64) -> f64 {
    if self.samples.is_empty() {
      return 0.0;
    }
    let mut values: Vec<f64> = self.samples.iter().copied().collect();
    values.sort_by(|a, b| a.total_cmp(b));
    let rank = ((values.len() - 1) as f64 * q).round() as usize;
    values[rank] * 1000.0
  }
}

fn now_unix_f64() -> f64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs_f64())
    .unwrap_or(0.0)
}

fn status_class(status: u16) -> &'static str {
  match status {
    100..=199 => "1xx",
    200..=299 => "2xx",
    300..=399 => "3xx",
    400..=499 => "4xx",
    500..=599 => "5xx",
    _ => "other",
  }
}

pub fn generate_request_id() -> String {
  use ring::rand::{SecureRandom, SystemRandom};
  let mut bytes = [0u8; 8];
  if SystemRandom::new().fill(&mut bytes).is_ok() {
    let mut out = String::with_capacity(16);
    for b in bytes {
      out.push_str(&format!("{b:02x}"));
    }
    out
  } else {
    let n = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0);
    format!("{:016x}", n as u64)
  }
}

pub fn is_sensitive_header(name: &str) -> bool {
  let lower = name.to_ascii_lowercase();
  matches!(
    lower.as_str(),
    "authorization"
      | "proxy-authorization"
      | "cookie"
      | "set-cookie"
      | "x-api-key"
      | "x-auth-token"
  ) || lower.contains("token")
    || lower.contains("secret")
    || lower.contains("password")
    || lower.contains("api-key")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
  if s.len() <= max_bytes {
    return s.to_string();
  }
  let mut end = max_bytes;
  while end > 0 && !s.is_char_boundary(end) {
    end -= 1;
  }
  format!("{}…", &s[..end])
}

/// 解析 HTTP 头块中的 Header 行（跳过 start_line），按捕获开关脱敏/截断。
pub fn parse_headers_from_head(head: &[u8], capture: bool) -> Option<BTreeMap<String, String>> {
  if !capture {
    return None;
  }
  let end = head
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .map(|p| p + 4)
    .unwrap_or(head.len());
  let text = std::str::from_utf8(&head[..end]).ok()?;
  let mut map = BTreeMap::new();
  let mut total = 0usize;
  for line in text.split("\r\n").skip(1) {
    if line.is_empty() {
      break;
    }
    let Some((name, value)) = line.split_once(':') else {
      continue;
    };
    let name = name.trim();
    if name.is_empty() || name.len() > 128 {
      continue;
    }
    let lower = name.to_ascii_lowercase();
    let value = if is_sensitive_header(name) {
      "[REDACTED]".to_string()
    } else {
      truncate_utf8(value.trim(), MAX_HEADER_VALUE_BYTES)
    };
    let entry_len = lower.len() + value.len();
    if total + entry_len > MAX_HEADER_BYTES {
      break;
    }
    total += entry_len;
    map
      .entry(lower)
      .and_modify(|v: &mut String| {
        v.push_str(", ");
        v.push_str(&value);
      })
      .or_insert(value);
  }
  Some(map)
}

/// 解析响应头块（须以 `\r\n\r\n` 结尾），返回 (status, headers)。
pub fn parse_response_head(
  head: &[u8],
  capture_headers: bool,
) -> Option<(u16, Option<BTreeMap<String, String>>)> {
  let end = head.windows(4).position(|w| w == b"\r\n\r\n")?;
  let text = std::str::from_utf8(&head[..end]).ok()?;
  let status_line = text.split("\r\n").next()?;
  let mut parts = status_line.split_whitespace();
  let version = parts.next()?;
  if !version.starts_with("HTTP/") {
    return None;
  }
  let code = parts.next()?.parse::<u16>().ok()?;
  let headers = parse_headers_from_head(&head[..end + 4], capture_headers);
  Some((code, headers))
}

/// 在响应头中覆盖/注入 `X-Request-Id`，保留状态行、其它 Header 与空行。
pub fn inject_response_request_id(head: &[u8], request_id: &str) -> Vec<u8> {
  let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") else {
    return head.to_vec();
  };
  let text = String::from_utf8_lossy(&head[..end]);
  let mut out = String::with_capacity(head.len() + 32);
  for (idx, line) in text.split("\r\n").enumerate() {
    if idx > 0
      && line
        .split_once(':')
        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("x-request-id"))
    {
      continue;
    }
    out.push_str(line);
    out.push_str("\r\n");
  }
  out.push_str(&format!("X-Request-Id: {request_id}\r\n\r\n"));
  out.into_bytes()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RequestMeta {
  pub tunnel: String,
  pub scheme: String,
  pub method: String,
  pub host: String,
  pub path: String,
  pub query_stripped: bool,
  pub client_ip: String,
  /// v0.11：`http/1.1` / `h2` / `h2c`（可选）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub protocol: Option<String>,
  /// v0.11：W3C trace-id（可选）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub trace_id: Option<String>,
  /// v0.12：WebSocket 等升级类型（可选，例如 `websocket`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upgrade: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RequestEvent {
  pub id: u64,
  pub ts: f64,
  pub request_id: String,
  pub tunnel: String,
  pub scheme: String,
  pub method: String,
  pub host: String,
  pub path: String,
  pub query_stripped: bool,
  pub status: Option<u16>,
  pub status_class: Option<String>,
  pub decision: String,
  pub client_ip: String,
  pub latency_ms: Option<u64>,
  pub request_bytes: u64,
  pub response_bytes: u64,
  pub user_agent: Option<String>,
  pub request_headers: Option<BTreeMap<String, String>>,
  pub response_headers: Option<BTreeMap<String, String>>,
  pub error: Option<String>,
  /// v0.11：`http/1.1` / `h2` / `h2c`（可选）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub protocol: Option<String>,
  /// v0.11：W3C trace-id（可选）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub trace_id: Option<String>,
  /// v0.12：本请求是否复用了上游连接池中的连接。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub upstream_reused: bool,
  /// v0.12：WebSocket 等升级类型（可选，例如 `websocket`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upgrade: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct InspectorQuery {
  pub limit: usize,
  pub before_id: Option<u64>,
  pub tunnel: Option<String>,
  pub method: Option<String>,
  pub status: Option<u16>,
  pub status_class: Option<String>,
  pub decision: Option<String>,
  pub search: Option<String>,
  /// v0.11：按 trace-id 精确过滤（可选）。
  pub trace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectorEventsView {
  pub enabled: bool,
  pub max_events: usize,
  pub stored_events: usize,
  pub evicted_total: u64,
  pub events: Vec<RequestEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct InspectorStatusSnapshot {
  pub enabled: bool,
  pub max_events: usize,
  pub stored_events: usize,
  pub evicted_total: u64,
}

const SSE_BROADCAST_CAPACITY: usize = 256;
const MAX_SSE_SUBSCRIBERS: usize = 32;

struct InspectorState {
  events: VecDeque<RequestEvent>,
  completed: BTreeSet<u64>,
  evicted: u64,
  next_id: u64,
}

/// SSE 订阅名额守卫（Drop 释放并发计数）。
pub struct SsePermit {
  active: Arc<AtomicUsize>,
}

impl Drop for SsePermit {
  fn drop(&mut self) {
    self.active.fetch_sub(1, Ordering::Relaxed);
  }
}

/// 轻量 HTTP 请求计数（无论 Inspector 开关均记录）。
#[derive(Default)]
pub struct HttpMetrics {
  requests: Mutex<BTreeMap<(String, String), u64>>,
  rate_limited: Mutex<BTreeMap<String, u64>>,
  response_bytes: Mutex<BTreeMap<String, u64>>,
  ttfb: Mutex<BTreeMap<String, TtfbStats>>,
}

impl HttpMetrics {
  pub fn record_request(&self, tunnel: &str, status: Option<u16>) {
    let class = status.map(status_class).unwrap_or("other").to_string();
    let mut map = self.requests.lock().unwrap_or_else(|e| e.into_inner());
    *map.entry((tunnel.to_string(), class)).or_insert(0) += 1;
  }

  pub fn record_rate_limited(&self, tunnel: &str) {
    let mut map = self.rate_limited.lock().unwrap_or_else(|e| e.into_inner());
    *map.entry(tunnel.to_string()).or_insert(0) += 1;
  }

  pub fn record_response_bytes(&self, tunnel: &str, bytes: u64) {
    let mut map = self
      .response_bytes
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    *map.entry(tunnel.to_string()).or_insert(0) += bytes;
  }

  pub fn record_ttfb(&self, tunnel: &str, elapsed: Duration) {
    let mut map = self.ttfb.lock().unwrap_or_else(|e| e.into_inner());
    map
      .entry(tunnel.to_string())
      .or_default()
      .record(elapsed.as_secs_f64());
  }

  pub fn tunnel_stats(&self) -> Vec<HttpTunnelMetricsView> {
    let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
    let response_bytes = self
      .response_bytes
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let ttfb = self.ttfb.lock().unwrap_or_else(|e| e.into_inner());
    let mut names = BTreeSet::new();
    names.extend(requests.keys().map(|(tunnel, _)| tunnel.clone()));
    names.extend(response_bytes.keys().cloned());
    names.extend(ttfb.keys().cloned());
    names
      .into_iter()
      .map(|tunnel| {
        let requests_total = requests
          .iter()
          .filter(|((name, _), _)| name == &tunnel)
          .map(|(_, count)| *count)
          .sum();
        let response_bytes_total = response_bytes.get(&tunnel).copied().unwrap_or(0);
        let stats = ttfb.get(&tunnel);
        HttpTunnelMetricsView {
          tunnel: tunnel.clone(),
          requests_total,
          response_bytes_total,
          ttfb_samples: stats.map(|s| s.samples.len() as u64).unwrap_or(0),
          ttfb_p50_ms: stats.map(|s| s.quantile_ms(0.50)).unwrap_or(0.0),
          ttfb_p95_ms: stats.map(|s| s.quantile_ms(0.95)).unwrap_or(0.0),
        }
      })
      .collect()
  }

  pub fn request_points(&self) -> Vec<(String, String, u64)> {
    let map = self.requests.lock().unwrap_or_else(|e| e.into_inner());
    map
      .iter()
      .map(|((tunnel, class), count)| (tunnel.clone(), class.clone(), *count))
      .collect()
  }

  pub fn rate_limited_points(&self) -> Vec<(String, u64)> {
    let map = self.rate_limited.lock().unwrap_or_else(|e| e.into_inner());
    map
      .iter()
      .map(|(tunnel, count)| (tunnel.clone(), *count))
      .collect()
  }

  pub fn render_prometheus(&self) -> String {
    let mut out = String::new();
    out.push_str("# TYPE intrax_http_requests_total counter\n");
    let reqs = self.requests.lock().unwrap_or_else(|e| e.into_inner());
    for ((tunnel, class), count) in reqs.iter() {
      out.push_str(&format!(
        "intrax_http_requests_total{{tunnel=\"{}\",status_class=\"{}\"}} {count}\n",
        escape_label(tunnel),
        escape_label(class)
      ));
    }
    drop(reqs);
    out.push_str("# TYPE intrax_http_response_bytes_total counter\n");
    let bytes = self
      .response_bytes
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    for (tunnel, total) in bytes.iter() {
      out.push_str(&format!(
        "intrax_http_response_bytes_total{{tunnel=\"{}\"}} {total}\n",
        escape_label(tunnel)
      ));
    }
    drop(bytes);
    let ttfb = self.ttfb.lock().unwrap_or_else(|e| e.into_inner());
    if !ttfb.is_empty() {
      out.push_str(
        "# HELP intrax_http_response_duration_seconds Upstream TTFB to response headers\n",
      );
      out.push_str("# TYPE intrax_http_response_duration_seconds histogram\n");
      for (tunnel, stats) in ttfb.iter() {
        let mut cumulative = 0u64;
        for (idx, bound) in TTFB_BUCKETS.iter().enumerate() {
          cumulative += stats.buckets[idx];
          out.push_str(&format!(
            "intrax_http_response_duration_seconds_bucket{{tunnel=\"{}\",le=\"{bound}\"}} {cumulative}\n",
            escape_label(tunnel)
          ));
        }
        cumulative += stats.buckets[TTFB_BUCKETS.len()];
        out.push_str(&format!(
          "intrax_http_response_duration_seconds_bucket{{tunnel=\"{}\",le=\"+Inf\"}} {cumulative}\n",
          escape_label(tunnel)
        ));
        out.push_str(&format!(
          "intrax_http_response_duration_seconds_sum{{tunnel=\"{}\"}} {}\nintrax_http_response_duration_seconds_count{{tunnel=\"{}\"}} {}\n",
          escape_label(tunnel),
          stats.total_sum,
          escape_label(tunnel),
          stats.total_count
        ));
      }
    }
    drop(ttfb);
    out.push_str("# TYPE intrax_http_rate_limited_total counter\n");
    let limited = self.rate_limited.lock().unwrap_or_else(|e| e.into_inner());
    for (tunnel, count) in limited.iter() {
      out.push_str(&format!(
        "intrax_http_rate_limited_total{{tunnel=\"{}\"}} {count}\n",
        escape_label(tunnel)
      ));
    }
    out
  }
}

fn escape_label(s: &str) -> String {
  s.replace('\\', "\\\\")
    .replace('"', "\\\"")
    .replace('\n', "\\n")
}

pub fn event_matches_query(q: &InspectorQuery, ev: &RequestEvent) -> bool {
  if q.before_id.is_some_and(|b| ev.id >= b) {
    return false;
  }
  if q.tunnel.as_deref().is_some_and(|t| ev.tunnel != t) {
    return false;
  }
  if q
    .method
    .as_deref()
    .is_some_and(|m| !ev.method.eq_ignore_ascii_case(m))
  {
    return false;
  }
  if q.status.is_some_and(|s| ev.status != Some(s)) {
    return false;
  }
  if q
    .status_class
    .as_deref()
    .is_some_and(|c| ev.status_class.as_deref() != Some(c))
  {
    return false;
  }
  if q.decision.as_deref().is_some_and(|d| ev.decision != d) {
    return false;
  }
  if q
    .trace_id
    .as_deref()
    .is_some_and(|t| ev.trace_id.as_deref() != Some(t))
  {
    return false;
  }
  if let Some(s) = q.search.as_deref()
    && !ev
      .path
      .to_ascii_lowercase()
      .contains(&s.to_ascii_lowercase())
    && !ev
      .host
      .to_ascii_lowercase()
      .contains(&s.to_ascii_lowercase())
  {
    return false;
  }
  true
}

pub struct Inspector {
  cfg: RwLock<InspectorConfig>,
  state: Mutex<InspectorState>,
  broadcast: tokio::sync::broadcast::Sender<RequestEvent>,
  sse_active: Arc<AtomicUsize>,
  pub http: HttpMetrics,
}

impl Inspector {
  pub fn new(cfg: InspectorConfig) -> Self {
    let (broadcast, _) = tokio::sync::broadcast::channel(SSE_BROADCAST_CAPACITY);
    Self {
      cfg: RwLock::new(cfg),
      state: Mutex::new(InspectorState {
        events: VecDeque::new(),
        completed: BTreeSet::new(),
        evicted: 0,
        next_id: 1,
      }),
      broadcast,
      sse_active: Arc::new(AtomicUsize::new(0)),
      http: HttpMetrics::default(),
    }
  }

  /// 订阅已完成事件广播；超过并发上限返回 None。
  pub fn subscribe_sse(
    &self,
  ) -> Option<(tokio::sync::broadcast::Receiver<RequestEvent>, SsePermit)> {
    if !self.enabled() {
      return None;
    }
    loop {
      let cur = self.sse_active.load(Ordering::Relaxed);
      if cur >= MAX_SSE_SUBSCRIBERS {
        return None;
      }
      if self
        .sse_active
        .compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
      {
        break;
      }
    }
    let rx = self.broadcast.subscribe();
    Some((
      rx,
      SsePermit {
        active: self.sse_active.clone(),
      },
    ))
  }

  pub fn sse_subscribers(&self) -> usize {
    self.sse_active.load(Ordering::Relaxed)
  }

  /// 断线续传：返回 (last_id 之后已完成事件, 是否需要 resync)。
  pub fn replay_after(&self, last_id: u64) -> (Vec<RequestEvent>, bool) {
    if last_id == 0 {
      return (Vec::new(), false);
    }
    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    match st.events.iter().position(|e| e.id == last_id) {
      Some(idx) => {
        let events = st
          .events
          .iter()
          .skip(idx + 1)
          .filter(|e| st.completed.contains(&e.id))
          .cloned()
          .collect();
        (events, false)
      }
      None => (Vec::new(), true),
    }
  }

  pub fn enabled(&self) -> bool {
    self.cfg.read().unwrap_or_else(|e| e.into_inner()).enabled
  }

  pub fn config(&self) -> InspectorConfig {
    self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
  }

  /// v0.20：运行时更新 Inspector 配置（不重启）。
  pub fn update_config(&self, next: InspectorConfig) -> Result<(), String> {
    next.validate().map_err(|e| e.to_string())?;
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = self.cfg.write().unwrap_or_else(|e| e.into_inner());
    if !next.enabled {
      st.events.clear();
      st.completed.clear();
    } else {
      if st.events.len() > next.max_events {
        let excess = st.events.len() - next.max_events;
        for _ in 0..excess {
          if let Some(old) = st.events.pop_front() {
            st.completed.remove(&old.id);
            st.evicted = st.evicted.saturating_add(1);
          }
        }
      }
      if !next.capture_headers {
        for ev in &mut st.events {
          ev.request_headers = None;
          ev.response_headers = None;
        }
      }
    }
    *cfg = next;
    Ok(())
  }

  fn push_event(&self, mut event: RequestEvent, completed: bool) -> Option<u64> {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let (enabled, max_events) = {
      let cfg = self.cfg.read().unwrap_or_else(|e| e.into_inner());
      (cfg.enabled, cfg.max_events)
    };
    if !enabled {
      return None;
    }
    let id = st.next_id;
    st.next_id = st.next_id.saturating_add(1);
    event.id = id;
    event.ts = now_unix_f64();
    if st.events.len() >= max_events {
      if let Some(old) = st.events.pop_front() {
        st.completed.remove(&old.id);
      }
      st.evicted = st.evicted.saturating_add(1);
    }
    if completed {
      st.completed.insert(id);
    }
    let published = completed.then(|| event.clone());
    st.events.push_back(event);
    drop(st);
    if let Some(ev) = published {
      let _ = self.broadcast.send(ev);
    }
    Some(id)
  }

  #[allow(clippy::too_many_arguments)]
  pub fn record_completed(
    &self,
    meta: RequestMeta,
    request_id: String,
    decision: &str,
    status: Option<u16>,
    request_headers: Option<BTreeMap<String, String>>,
    response_headers: Option<BTreeMap<String, String>>,
    latency_ms: Option<u64>,
    request_bytes: u64,
    response_bytes: u64,
    error: Option<String>,
  ) -> Option<u64> {
    if !self.enabled() {
      return None;
    }
    let user_agent = request_headers
      .as_ref()
      .and_then(|h| h.get("user-agent").cloned());
    self.push_event(
      RequestEvent {
        id: 0,
        ts: 0.0,
        request_id,
        tunnel: meta.tunnel,
        scheme: meta.scheme,
        method: meta.method,
        host: meta.host,
        path: meta.path,
        query_stripped: meta.query_stripped,
        status,
        status_class: status.map(status_class).map(str::to_string),
        decision: decision.to_string(),
        client_ip: meta.client_ip,
        latency_ms,
        request_bytes,
        response_bytes,
        user_agent,
        request_headers,
        response_headers,
        error,
        protocol: meta.protocol,
        trace_id: meta.trace_id,
        upstream_reused: false,
        upgrade: meta.upgrade,
      },
      true,
    )
  }

  pub fn start_event(
    &self,
    meta: RequestMeta,
    request_id: String,
    request_headers: Option<BTreeMap<String, String>>,
  ) -> Option<u64> {
    if !self.enabled() {
      return None;
    }
    let user_agent = request_headers
      .as_ref()
      .and_then(|h| h.get("user-agent").cloned());
    self.push_event(
      RequestEvent {
        id: 0,
        ts: 0.0,
        request_id,
        tunnel: meta.tunnel,
        scheme: meta.scheme,
        method: meta.method,
        host: meta.host,
        path: meta.path,
        query_stripped: meta.query_stripped,
        status: None,
        status_class: None,
        decision: "allow".into(),
        client_ip: meta.client_ip,
        latency_ms: None,
        request_bytes: 0,
        response_bytes: 0,
        user_agent,
        request_headers,
        response_headers: None,
        error: None,
        protocol: meta.protocol,
        trace_id: meta.trace_id,
        upstream_reused: false,
        upgrade: meta.upgrade,
      },
      false,
    )
  }

  pub fn set_response(
    &self,
    id: u64,
    status: u16,
    response_headers: Option<BTreeMap<String, String>>,
  ) {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ev) = st.events.iter_mut().rev().find(|e| e.id == id) {
      ev.status = Some(status);
      ev.status_class = Some(status_class(status).to_string());
      if response_headers.is_some() {
        ev.response_headers = response_headers;
      }
    }
  }

  /// v0.12：记录该请求是否复用上游连接池连接（Inspector `upstream_reused`）。
  pub fn set_upstream_reused(&self, id: u64, reused: bool) {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ev) = st.events.iter_mut().rev().find(|e| e.id == id) {
      ev.upstream_reused = reused;
    }
  }

  pub fn finish_event(
    &self,
    id: u64,
    latency_ms: u64,
    request_bytes: u64,
    response_bytes: u64,
    error: Option<String>,
  ) {
    let published = {
      let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      let mut published = None;
      if let Some(idx) = st.events.iter().rposition(|e| e.id == id) {
        let ev = &mut st.events[idx];
        ev.latency_ms = Some(latency_ms);
        ev.request_bytes = request_bytes;
        ev.response_bytes = response_bytes;
        ev.error = error;
        let cloned = ev.clone();
        st.completed.insert(id);
        published = Some(cloned);
      }
      published
    };
    if let Some(ev) = published {
      let _ = self.broadcast.send(ev);
    }
  }

  pub fn clear(&self) -> usize {
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let removed = st.events.len();
    st.events.clear();
    st.completed.clear();
    removed
  }

  pub fn status_snapshot(&self) -> InspectorStatusSnapshot {
    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = self.config();
    InspectorStatusSnapshot {
      enabled: cfg.enabled,
      max_events: cfg.max_events,
      stored_events: st.events.len(),
      evicted_total: st.evicted,
    }
  }

  pub fn query(&self, q: &InspectorQuery) -> InspectorEventsView {
    self.query_limited(q, 500)
  }

  /// 与 `query` 相同但允许自定义最大返回条数（服务端导出使用，调用方自行校验上限）。
  pub fn query_limited(&self, q: &InspectorQuery, max_limit: usize) -> InspectorEventsView {
    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = self.config();
    let limit = if q.limit == 0 {
      100
    } else {
      q.limit.min(max_limit.max(1))
    };
    let mut events = Vec::new();
    if cfg.enabled {
      for ev in st.events.iter().rev() {
        if events.len() >= limit {
          break;
        }
        if !event_matches_query(q, ev) {
          continue;
        }
        events.push(ev.clone());
      }
    }
    InspectorEventsView {
      enabled: cfg.enabled,
      max_events: cfg.max_events,
      stored_events: st.events.len(),
      evicted_total: st.evicted,
      events,
    }
  }

  pub fn render_prometheus(&self) -> String {
    let snap = self.status_snapshot();
    let mut out = String::new();
    out.push_str("# TYPE intrax_inspector_enabled gauge\n");
    out.push_str(&format!(
      "intrax_inspector_enabled {}\n",
      if snap.enabled { 1 } else { 0 }
    ));
    out.push_str("# TYPE intrax_inspector_stored_events gauge\n");
    out.push_str(&format!(
      "intrax_inspector_stored_events {}\n",
      snap.stored_events
    ));
    out.push_str("# TYPE intrax_inspector_events_evicted_total counter\n");
    out.push_str(&format!(
      "intrax_inspector_events_evicted_total {}\n",
      snap.evicted_total
    ));
    out.push_str(&self.http.render_prometheus());
    out
  }
}

/// 终结路径上的观察器计划：请求被允许转发时传给 flow 包装层。
pub struct FlowObservation {
  pub inspector: Arc<Inspector>,
  pub event_id: Option<u64>,
  pub request_id: String,
  pub tunnel: String,
}

impl FlowObservation {
  /// 在进入 relay 之前失败（准入/建流失败等）：记录 error 与请求计数。
  pub fn fail(self, error: String) {
    self.inspector.http.record_request(&self.tunnel, None);
    if let Some(id) = self.event_id {
      self.inspector.finish_event(id, 0, 0, 0, Some(error));
    }
  }

  pub fn wrap(
    self,
    dr: Box<dyn DataRead>,
    dw: Box<dyn DataWrite>,
  ) -> (Box<dyn DataRead>, Box<dyn DataWrite>, ObservedCompletion) {
    observe_stream(
      self.inspector,
      self.event_id,
      self.request_id,
      self.tunnel,
      dr,
      dw,
    )
  }
}

/// 观察器完成句柄：在转发结束后写回 latency/bytes/error。
pub struct ObservedCompletion {
  inspector: Arc<Inspector>,
  event_id: Option<u64>,
  request_id: String,
  tunnel: String,
  request_bytes: Arc<AtomicU64>,
  response_bytes: Arc<AtomicU64>,
  status: Arc<AtomicU16>,
  started: Instant,
}

impl ObservedCompletion {
  pub fn request_id(&self) -> &str {
    &self.request_id
  }

  pub fn finish(self, error: Option<String>) {
    let status = self.status.load(Ordering::Relaxed);
    let status_opt = (status != 0).then_some(status);
    self.inspector.http.record_request(&self.tunnel, status_opt);
    if let Some(id) = self.event_id {
      self.inspector.finish_event(
        id,
        self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        self.request_bytes.load(Ordering::Relaxed),
        self.response_bytes.load(Ordering::Relaxed),
        error,
      );
    }
  }
}

/// 构造观察器读写包装；返回 (reader, writer, completion)。
pub fn observe_stream(
  inspector: Arc<Inspector>,
  event_id: Option<u64>,
  request_id: String,
  tunnel: String,
  dr: Box<dyn DataRead>,
  dw: Box<dyn DataWrite>,
) -> (Box<dyn DataRead>, Box<dyn DataWrite>, ObservedCompletion) {
  let request_bytes = Arc::new(AtomicU64::new(0));
  let response_bytes = Arc::new(AtomicU64::new(0));
  let status = Arc::new(AtomicU16::new(0));
  let capture_headers = inspector.config().capture_headers;
  let completion = ObservedCompletion {
    inspector: inspector.clone(),
    event_id,
    request_id: request_id.clone(),
    tunnel,
    request_bytes: request_bytes.clone(),
    response_bytes: response_bytes.clone(),
    status: status.clone(),
    started: Instant::now(),
  };
  let reader = ObservedDataRead {
    inner: dr,
    inspector,
    event_id,
    request_id,
    capture_headers,
    response_bytes: response_bytes.clone(),
    status: status.clone(),
    head_buf: Vec::new(),
    pending: Vec::new(),
    head_done: false,
  };
  let writer = ObservedDataWrite {
    inner: dw,
    request_bytes,
  };
  (Box::new(reader), Box::new(writer), completion)
}

struct ObservedDataRead {
  inner: Box<dyn DataRead>,
  inspector: Arc<Inspector>,
  event_id: Option<u64>,
  request_id: String,
  capture_headers: bool,
  response_bytes: Arc<AtomicU64>,
  status: Arc<AtomicU16>,
  head_buf: Vec<u8>,
  pending: Vec<u8>,
  head_done: bool,
}

impl ObservedDataRead {
  fn finish_head(&mut self) {
    self.head_done = true;
    if self.head_buf.is_empty() {
      return;
    }
    if let Some((status, headers)) = parse_response_head(&self.head_buf, self.capture_headers) {
      let end = self
        .head_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(self.head_buf.len());
      let mut modified = inject_response_request_id(&self.head_buf[..end], &self.request_id);
      modified.extend_from_slice(&self.head_buf[end..]);
      self.pending = modified;
      self.status.store(status, Ordering::Relaxed);
      if let Some(id) = self.event_id {
        self.inspector.set_response(id, status, headers);
      }
    } else {
      self.pending = std::mem::take(&mut self.head_buf);
    }
    self.head_buf.clear();
  }
}

#[async_trait::async_trait]
impl DataRead for ObservedDataRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    if buf.is_empty() {
      return Ok(0);
    }
    if !self.pending.is_empty() {
      let n = buf.len().min(self.pending.len());
      buf[..n].copy_from_slice(&self.pending[..n]);
      self.pending.drain(..n);
      return Ok(n);
    }
    if !self.head_done {
      let mut tmp = [0u8; 4096];
      loop {
        let n = self.inner.read(&mut tmp).await?;
        if n == 0 {
          self.finish_head();
          if self.pending.is_empty() {
            return Ok(0);
          }
          let copy = buf.len().min(self.pending.len());
          buf[..copy].copy_from_slice(&self.pending[..copy]);
          self.pending.drain(..copy);
          return Ok(copy);
        }
        self.response_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.head_buf.extend_from_slice(&tmp[..n]);
        if self.head_buf.windows(4).any(|w| w == b"\r\n\r\n") {
          self.finish_head();
          let copy = buf.len().min(self.pending.len());
          buf[..copy].copy_from_slice(&self.pending[..copy]);
          self.pending.drain(..copy);
          return Ok(copy);
        }
        if self.head_buf.len() >= MAX_RESPONSE_HEAD {
          self.finish_head();
          let copy = buf.len().min(self.pending.len());
          buf[..copy].copy_from_slice(&self.pending[..copy]);
          self.pending.drain(..copy);
          return Ok(copy);
        }
      }
    }
    let n = self.inner.read(buf).await?;
    self.response_bytes.fetch_add(n as u64, Ordering::Relaxed);
    Ok(n)
  }
}

struct ObservedDataWrite {
  inner: Box<dyn DataWrite>,
  request_bytes: Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl DataWrite for ObservedDataWrite {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.inner.write(buf).await?;
    self
      .request_bytes
      .fetch_add(buf.len() as u64, Ordering::Relaxed);
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.inner.shutdown().await
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn cfg() -> InspectorConfig {
    InspectorConfig {
      enabled: true,
      max_events: 3,
      capture_headers: false,
      strip_query: true,
    }
  }

  fn meta(path: &str) -> RequestMeta {
    RequestMeta {
      tunnel: "https:app.example.com".into(),
      scheme: "https".into(),
      method: "GET".into(),
      host: "app.example.com".into(),
      path: path.into(),
      query_stripped: true,
      client_ip: "203.0.113.7".into(),
      protocol: None,
      trace_id: None,
      upgrade: None,
    }
  }

  #[test]
  fn ring_evicts_oldest_and_queries_filters() {
    let insp = Inspector::new(cfg());
    for i in 0..5 {
      insp
        .record_completed(
          meta(&format!("/p{i}")),
          format!("r{i}"),
          "allow",
          Some(200),
          None,
          None,
          Some(1),
          1,
          1,
          None,
        )
        .unwrap();
    }
    let snap = insp.status_snapshot();
    assert_eq!(snap.stored_events, 3);
    assert_eq!(snap.evicted_total, 2);
    let all = insp.query(&InspectorQuery::default());
    assert_eq!(all.events.len(), 3);
    assert_eq!(all.events[0].path, "/p4");
    let filtered = insp.query(&InspectorQuery {
      limit: 10,
      method: Some("get".into()),
      status_class: Some("2xx".into()),
      search: Some("/p3".into()),
      ..Default::default()
    });
    assert_eq!(filtered.events.len(), 1);
    assert_eq!(filtered.events[0].path, "/p3");
    assert_eq!(insp.clear(), 3);
    assert_eq!(insp.status_snapshot().stored_events, 0);
  }

  #[test]
  fn disabled_inspector_stores_nothing() {
    let insp = Inspector::new(InspectorConfig {
      enabled: false,
      ..cfg()
    });
    assert!(
      insp
        .record_completed(
          meta("/"),
          "r".into(),
          "allow",
          Some(200),
          None,
          None,
          None,
          0,
          0,
          None
        )
        .is_none()
    );
    let view = insp.query(&InspectorQuery::default());
    assert!(!view.enabled);
    assert!(view.events.is_empty());
  }

  #[test]
  fn runtime_config_disable_clears_and_reenable_captures_again() {
    let mut initial = cfg();
    initial.max_events = 10;
    let insp = Inspector::new(initial.clone());
    let id = insp
      .record_completed(
        meta("/before"),
        "r1".into(),
        "allow",
        Some(200),
        None,
        None,
        Some(1),
        1,
        1,
        None,
      )
      .unwrap();
    assert_eq!(id, 1);
    insp
      .update_config(InspectorConfig {
        enabled: false,
        ..initial.clone()
      })
      .unwrap();
    assert!(!insp.enabled());
    assert_eq!(insp.status_snapshot().stored_events, 0);
    assert!(
      insp
        .record_completed(
          meta("/disabled"),
          "r2".into(),
          "allow",
          Some(200),
          None,
          None,
          None,
          0,
          0,
          None,
        )
        .is_none()
    );
    insp.update_config(initial).unwrap();
    assert!(insp.enabled());
    assert!(
      insp
        .record_completed(
          meta("/after"),
          "r3".into(),
          "allow",
          Some(200),
          None,
          None,
          None,
          0,
          0,
          None,
        )
        .is_some()
    );
    let view = insp.query(&InspectorQuery::default());
    assert_eq!(view.events.len(), 1);
    assert_eq!(view.events[0].path, "/after");
  }

  #[test]
  fn runtime_config_trims_events_and_clears_headers() {
    let mut initial = cfg();
    initial.max_events = 20;
    initial.capture_headers = true;
    let insp = Inspector::new(initial);
    for i in 0..12 {
      let mut headers = BTreeMap::new();
      headers.insert("x-test".into(), format!("v{i}"));
      insp
        .record_completed(
          meta(&format!("/{i}")),
          format!("r{i}"),
          "allow",
          Some(200),
          Some(headers.clone()),
          Some(headers),
          Some(1),
          1,
          1,
          None,
        )
        .unwrap();
    }
    let mut next = insp.config();
    next.max_events = 10;
    next.capture_headers = false;
    insp.update_config(next).unwrap();
    let snap = insp.status_snapshot();
    assert_eq!(snap.max_events, 10);
    assert_eq!(snap.stored_events, 10);
    assert_eq!(snap.evicted_total, 2);
    let view = insp.query(&InspectorQuery::default());
    assert_eq!(view.events.len(), 10);
    assert!(view.events.iter().all(|ev| ev.request_headers.is_none()));
    assert!(view.events.iter().all(|ev| ev.response_headers.is_none()));
  }

  #[test]
  fn header_redaction_truncation_and_capture_flag() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer secret\r\nCookie: a=b\r\nSet-Cookie: s=1\r\nX-Api-Key: k\r\nX-Custom-Token: t\r\nX-Password: p\r\nUser-Agent: test-agent\r\n\r\n";
    assert!(parse_headers_from_head(head, false).is_none());
    let headers = parse_headers_from_head(head, true).unwrap();
    for (k, v) in &headers {
      if is_sensitive_header(k) {
        assert_eq!(v, "[REDACTED]", "sensitive header {k} must be redacted");
      }
    }
    assert_eq!(
      headers.get("authorization").map(String::as_str),
      Some("[REDACTED]")
    );
    assert_eq!(
      headers.get("cookie").map(String::as_str),
      Some("[REDACTED]")
    );
    assert_eq!(
      headers.get("user-agent").map(String::as_str),
      Some("test-agent")
    );
  }

  #[test]
  fn response_parse_and_request_id_injection() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: old\r\n\r\n";
    let (status, headers) = parse_response_head(head, true).unwrap();
    assert_eq!(status, 200);
    assert_eq!(
      headers.unwrap().get("content-type").map(String::as_str),
      Some("application/json")
    );
    let injected = inject_response_request_id(head, "abc123");
    let text = String::from_utf8(injected).unwrap();
    assert!(text.contains("X-Request-Id: abc123\r\n"));
    assert!(!text.contains("old"));
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
  }

  #[test]
  fn http_metrics_render() {
    let insp = Inspector::new(InspectorConfig::default());
    insp.http.record_request("https:a", Some(200));
    insp.http.record_request("https:a", Some(404));
    insp.http.record_request("https:a", None);
    insp.http.record_rate_limited("https:a");
    insp.http.record_response_bytes("https:a", 4096);
    insp.http.record_ttfb("https:a", Duration::from_millis(120));
    insp.http.record_ttfb("https:a", Duration::from_millis(40));
    let p = insp.render_prometheus();
    assert!(p.contains("intrax_http_requests_total{tunnel=\"https:a\",status_class=\"2xx\"} 1"));
    assert!(p.contains("intrax_http_requests_total{tunnel=\"https:a\",status_class=\"4xx\"} 1"));
    assert!(p.contains("intrax_http_requests_total{tunnel=\"https:a\",status_class=\"other\"} 1"));
    assert!(p.contains("intrax_http_rate_limited_total{tunnel=\"https:a\"} 1"));
    assert!(p.contains("intrax_http_response_bytes_total{tunnel=\"https:a\"} 4096"));
    assert!(
      p.contains("intrax_http_response_duration_seconds_bucket{tunnel=\"https:a\",le=\"0.05\"} 1")
    );
    assert!(p.contains("intrax_http_response_duration_seconds_count{tunnel=\"https:a\"} 2"));
    let stats = insp.http.tunnel_stats();
    assert_eq!(stats[0].requests_total, 3);
    assert_eq!(stats[0].response_bytes_total, 4096);
    assert!(stats[0].ttfb_p50_ms >= 40.0 && stats[0].ttfb_p50_ms <= 120.0);
  }
}
