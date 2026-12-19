//! v0.13：HTTP/3 访客终结（QUIC + h3，默认关闭）。
//!
//! 仅在 `[http3] enabled=true` 且与 `https_port` 同端口时绑定 UDP；TLS 1.3 + ALPN h3，
//! 复用现有请求策略/Share/OIDC/Inspector/上游（h1/h2，含 TLS/连接池）转发路径。
//! h3 仅支持普通 HTTP 请求；CONNECT 返回 405，Extended CONNECT（`:protocol`）返回 501。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri};
use intrax_core::config::Http3Config;
use intrax_io::error::IoError;
use intrax_io::quic::ReloadableHttp3Config;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::http::{HttpEvalOutcome, evaluate_terminated_request, record_route_not_found};
use crate::http_proxy::{ParsedRequest, RequestBody, parse_host_header};
use crate::http_visitor::{
  VisitorConn, forward_visitor_request, send_visitor_error, send_visitor_http1_bytes,
};
use crate::http2::{token_char, valid_header_name, valid_header_value};
use crate::server::ServerCore;

/// 握手/HTTP/3 初始化超时。
pub const H3_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 优雅关闭时等待在途请求的上限。
pub const H3_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// 在途请求完成（或收到对端关闭）后、发送 CONNECTION_CLOSE 前留给末包发送/交付的窗口。
/// quinn `Connection::close` 会立即发送 CONNECTION_CLOSE，对端可能丢弃尚未交付应用的末段响应数据。
const H3_CLOSE_FLUSH_GRACE: Duration = Duration::from_millis(500);
/// Alt-Svc 缓存时间（24h）。
pub const H3_ALTSVC_MA: u64 = 86_400;

/// 状态 API JSON：`/api/v1/system.http3`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Http3Status {
  pub enabled: bool,
  pub listening: bool,
  pub port: u16,
  pub max_concurrent_streams: u32,
  pub max_connections: u32,
  pub idle_timeout_secs: u64,
  pub advertise_alt_svc: bool,
  pub active_connections: u64,
  pub active_streams: u64,
  pub total_connections: u64,
  pub rejected_connections: u64,
  pub handshake_failures: u64,
}

/// 运行态 HTTP/3 状态与指标（同进程共享）。
pub struct Http3State {
  config: Http3Config,
  listening: AtomicBool,
  active_connections: AtomicU64,
  active_streams: AtomicU64,
  connections_accepted: AtomicU64,
  connections_closed: AtomicU64,
  rejected_connections: AtomicU64,
  handshake_failures: AtomicU64,
  reload: std::sync::Mutex<Option<ReloadableHttp3Config>>,
  endpoint: std::sync::Mutex<Option<quinn::Endpoint>>,
}

impl Http3State {
  pub fn new(config: Http3Config) -> Arc<Self> {
    Arc::new(Self {
      config,
      listening: AtomicBool::new(false),
      active_connections: AtomicU64::new(0),
      active_streams: AtomicU64::new(0),
      connections_accepted: AtomicU64::new(0),
      connections_closed: AtomicU64::new(0),
      rejected_connections: AtomicU64::new(0),
      handshake_failures: AtomicU64::new(0),
      reload: std::sync::Mutex::new(None),
      endpoint: std::sync::Mutex::new(None),
    })
  }

  pub fn config(&self) -> &Http3Config {
    &self.config
  }

  pub fn is_listening(&self) -> bool {
    self.listening.load(Ordering::Relaxed)
  }

  pub(crate) fn set_listening(&self, value: bool) {
    self.listening.store(value, Ordering::Relaxed);
  }

  pub(crate) fn set_reload(&self, reload: ReloadableHttp3Config) {
    *self.reload.lock().unwrap_or_else(|e| e.into_inner()) = Some(reload);
  }

  pub(crate) fn set_endpoint(&self, endpoint: quinn::Endpoint) {
    *self.endpoint.lock().unwrap_or_else(|e| e.into_inner()) = Some(endpoint);
  }

  pub(crate) fn take_endpoint(&self) -> Option<quinn::Endpoint> {
    self
      .endpoint
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .take()
  }

  pub fn reload_handle(&self) -> Option<ReloadableHttp3Config> {
    self
      .reload
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub(crate) fn clear_reload(&self) {
    *self.reload.lock().unwrap_or_else(|e| e.into_inner()) = None;
  }

  /// Alt-Svc 头值（仅监听成功且 advertise_alt_svc=true）。
  pub fn alt_svc_value(&self) -> Option<String> {
    if self.config.enabled && self.config.advertise_alt_svc && self.is_listening() {
      Some(format!("h3=\":{}\"; ma={H3_ALTSVC_MA}", self.config.port))
    } else {
      None
    }
  }

  pub fn status(&self) -> Http3Status {
    Http3Status {
      enabled: self.config.enabled,
      listening: self.is_listening(),
      port: self.config.port,
      max_concurrent_streams: self.config.max_concurrent_streams,
      max_connections: self.config.max_connections,
      idle_timeout_secs: self.config.idle_timeout_secs,
      advertise_alt_svc: self.config.advertise_alt_svc,
      active_connections: self.active_connections.load(Ordering::Relaxed),
      active_streams: self.active_streams.load(Ordering::Relaxed),
      total_connections: self.connections_accepted.load(Ordering::Relaxed),
      rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
      handshake_failures: self.handshake_failures.load(Ordering::Relaxed),
    }
  }

  fn record_accepted(&self) {
    self.connections_accepted.fetch_add(1, Ordering::Relaxed);
  }

  fn record_rejected(&self) {
    self.rejected_connections.fetch_add(1, Ordering::Relaxed);
  }

  fn record_handshake_failure(&self) {
    self.handshake_failures.fetch_add(1, Ordering::Relaxed);
  }

  fn record_closed(&self) {
    self.connections_closed.fetch_add(1, Ordering::Relaxed);
  }

  fn inc_active_connections(&self) {
    self.active_connections.fetch_add(1, Ordering::Relaxed);
  }

  fn dec_active_connections(&self) {
    let mut cur = self.active_connections.load(Ordering::Relaxed);
    while cur > 0 {
      match self.active_connections.compare_exchange_weak(
        cur,
        cur - 1,
        Ordering::Relaxed,
        Ordering::Relaxed,
      ) {
        Ok(_) => break,
        Err(v) => cur = v,
      }
    }
  }

  fn inc_active_streams(&self) {
    self.active_streams.fetch_add(1, Ordering::Relaxed);
  }

  fn dec_active_streams(&self) {
    let mut cur = self.active_streams.load(Ordering::Relaxed);
    while cur > 0 {
      match self.active_streams.compare_exchange_weak(
        cur,
        cur - 1,
        Ordering::Relaxed,
        Ordering::Relaxed,
      ) {
        Ok(_) => break,
        Err(v) => cur = v,
      }
    }
  }

  pub fn render_prometheus(&self) -> String {
    let enabled = if self.is_listening() { 1 } else { 0 };
    let active_conns = self.active_connections.load(Ordering::Relaxed);
    let active_streams = self.active_streams.load(Ordering::Relaxed);
    let accepted = self.connections_accepted.load(Ordering::Relaxed);
    let closed = self.connections_closed.load(Ordering::Relaxed);
    let rejected = self.rejected_connections.load(Ordering::Relaxed);
    let handshake_failed = self.handshake_failures.load(Ordering::Relaxed);
    format!(
      "# HELP intrax_http3_enabled HTTP/3 listener enabled (1) or not (0)\n# TYPE intrax_http3_enabled gauge\nintrax_http3_enabled {enabled}\n# HELP intrax_http3_connections_active Active HTTP/3 QUIC connections\n# TYPE intrax_http3_connections_active gauge\nintrax_http3_connections_active {active_conns}\n# HELP intrax_http3_connections_total HTTP/3 connection outcomes\n# TYPE intrax_http3_connections_total counter\nintrax_http3_connections_total{{result=\"accepted\"}} {accepted}\nintrax_http3_connections_total{{result=\"closed\"}} {closed}\nintrax_http3_connections_total{{result=\"rejected\"}} {rejected}\nintrax_http3_connections_total{{result=\"handshake_failed\"}} {handshake_failed}\n# HELP intrax_http3_streams_active Active HTTP/3 request streams\n# TYPE intrax_http3_streams_active gauge\nintrax_http3_streams_active {active_streams}\n"
    )
  }

  pub fn otlp_metrics(&self) -> Vec<crate::telemetry::TelemetryMetric> {
    use crate::telemetry::TelemetryMetric;
    let status = self.status();
    let closed = self.connections_closed.load(Ordering::Relaxed);
    vec![
      TelemetryMetric::gauge_u64("intrax.http3.enabled", u64::from(status.listening)),
      TelemetryMetric::gauge_u64("intrax.http3.connections_active", status.active_connections),
      TelemetryMetric::counter_u64("intrax.http3.connections_total", status.total_connections)
        .with_attr("result", "accepted"),
      TelemetryMetric::counter_u64("intrax.http3.connections_total", closed)
        .with_attr("result", "closed"),
      TelemetryMetric::counter_u64(
        "intrax.http3.connections_total",
        status.rejected_connections,
      )
      .with_attr("result", "rejected"),
      TelemetryMetric::counter_u64("intrax.http3.connections_total", status.handshake_failures)
        .with_attr("result", "handshake_failed"),
      TelemetryMetric::gauge_u64("intrax.http3.streams_active", status.active_streams),
    ]
  }
}

struct ConnectionGuard {
  state: Arc<Http3State>,
}

impl ConnectionGuard {
  fn new(state: Arc<Http3State>) -> Self {
    state.inc_active_connections();
    Self { state }
  }
}

impl Drop for ConnectionGuard {
  fn drop(&mut self) {
    self.state.dec_active_connections();
    self.state.record_closed();
  }
}

struct StreamGuard {
  state: Arc<Http3State>,
}

impl StreamGuard {
  fn new(state: Arc<Http3State>) -> Self {
    state.inc_active_streams();
    Self { state }
  }
}

impl Drop for StreamGuard {
  fn drop(&mut self) {
    self.state.dec_active_streams();
  }
}

fn resolve_bind_addr(bind: &str, port: u16) -> Result<SocketAddr, IoError> {
  if let Ok(ip) = bind.parse::<IpAddr>() {
    return Ok(SocketAddr::new(ip, port));
  }
  let mut addrs = std::net::ToSocketAddrs::to_socket_addrs(&(bind, port)).map_err(|e| {
    IoError::Io(std::io::Error::new(
      e.kind(),
      format!("resolve http3 bind {bind}:{port}: {e}"),
    ))
  })?;
  addrs.next().ok_or_else(|| {
    IoError::Io(std::io::Error::new(
      std::io::ErrorKind::AddrNotAvailable,
      format!("resolve http3 bind {bind}:{port}: no address"),
    ))
  })
}

/// 绑定 HTTP/3 QUIC 端点并标记为监听中；UDP 绑定失败返回错误（启动失败，不静默禁用）。
pub(crate) fn bind_http3_endpoint(
  state: &Arc<Http3State>,
  bind: &str,
  cert_path: &str,
  key_path: &str,
) -> Result<(), IoError> {
  if !state.config.enabled || state.is_listening() {
    return Ok(());
  }
  let transport = intrax_io::cert::http3_transport_config(
    state.config.max_concurrent_streams,
    state.config.idle_timeout_secs,
  );
  let server_config = intrax_io::cert::http3_server_config_from_pem_with_transport(
    std::path::Path::new(cert_path),
    std::path::Path::new(key_path),
    transport,
  )?;
  let addr = resolve_bind_addr(bind, state.config.port)?;
  let endpoint = quinn::Endpoint::server(server_config, addr).map_err(|e| {
    IoError::Io(std::io::Error::new(
      e.kind(),
      format!("bind http3 udp {addr}: {e}"),
    ))
  })?;
  let local = endpoint.local_addr().unwrap_or(addr);
  state.set_endpoint(endpoint.clone());
  state.set_reload(ReloadableHttp3Config::new(endpoint.clone()));
  state.set_listening(true);
  tracing::info!("intrax-server http3 listening on udp {local}");
  Ok(())
}

/// 启动 HTTP/3 接受循环（由 `Server::run_with_shutdown` 在关闭信号上优雅退出）。
pub(crate) fn spawn_http3_listener(
  core: ServerCore,
  endpoint: quinn::Endpoint,
  shutdown_rx: watch::Receiver<bool>,
) {
  tokio::spawn(async move {
    run_listener(core, endpoint, shutdown_rx).await;
  });
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
  if *rx.borrow() {
    return;
  }
  loop {
    if rx.changed().await.is_err() {
      return;
    }
    if *rx.borrow() {
      return;
    }
  }
}

async fn run_listener(
  core: ServerCore,
  endpoint: quinn::Endpoint,
  mut shutdown_rx: watch::Receiver<bool>,
) {
  let state = core.http3_state();
  let limit = state.config.max_connections.max(1) as usize;
  let semaphore = Arc::new(Semaphore::new(limit));
  let mut last_reject_log = 0u64;
  let started = std::time::Instant::now();
  loop {
    tokio::select! {
      biased;
      _ = wait_for_shutdown(&mut shutdown_rx) => break,
      incoming = endpoint.accept() => {
        let Some(incoming) = incoming else { break; };
        let permit = match semaphore.clone().try_acquire_owned() {
          Ok(p) => p,
          Err(_) => {
            state.record_rejected();
            incoming.refuse();
            let elapsed = started.elapsed().as_secs();
            if elapsed != last_reject_log {
              last_reject_log = elapsed;
              tracing::warn!(
                "http3 max_connections={} reached; refusing incoming connection",
                state.config.max_connections
              );
            }
            continue;
          }
        };
        let core = core.clone();
        let state = state.clone();
        let shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
          handle_connection(core, incoming, permit, state, shutdown).await;
        });
      }
    }
  }
  state.set_listening(false);
  state.clear_reload();
  drop(endpoint);
}

async fn handle_connection(
  core: ServerCore,
  incoming: quinn::Incoming,
  permit: OwnedSemaphorePermit,
  state: Arc<Http3State>,
  mut shutdown_rx: watch::Receiver<bool>,
) {
  let handshake = async {
    let connecting = incoming.accept().map_err(|e| e.to_string())?;
    connecting.await.map_err(|e| e.to_string())
  };
  let conn = match tokio::time::timeout(H3_HANDSHAKE_TIMEOUT, handshake).await {
    Ok(Ok(conn)) => conn,
    Ok(Err(e)) => {
      state.record_handshake_failure();
      tracing::debug!("http3 handshake failed: {e}");
      return;
    }
    Err(_) => {
      state.record_handshake_failure();
      tracing::debug!("http3 handshake timed out");
      return;
    }
  };
  let peer = conn.remote_address();
  let mut builder = h3::server::builder();
  builder.max_field_section_size(core.http2_config().max_header_list_size as u64);
  let building = builder.build(h3_quinn::Connection::new(conn.clone()));
  let mut h3_conn = match tokio::time::timeout(H3_HANDSHAKE_TIMEOUT, building).await {
    Ok(Ok(conn)) => conn,
    Ok(Err(e)) => {
      state.record_handshake_failure();
      tracing::debug!("http3 init failed peer={peer}: {e}");
      conn.close(quinn::VarInt::from_u32(0), b"h3 init failed");
      return;
    }
    Err(_) => {
      state.record_handshake_failure();
      tracing::debug!("http3 init timed out peer={peer}");
      conn.close(quinn::VarInt::from_u32(0), b"h3 init timeout");
      return;
    }
  };
  state.record_accepted();
  let _conn_guard = ConnectionGuard::new(state.clone());
  let mut tasks = JoinSet::new();
  loop {
    tokio::select! {
      biased;
      _ = wait_for_shutdown(&mut shutdown_rx) => break,
      res = h3_conn.accept() => {
        match res {
          Ok(Some(resolver)) => {
            let core = core.clone();
            let state = state.clone();
            let peer_ip = peer.ip();
            tasks.spawn(async move {
              let _stream_guard = StreamGuard::new(state);
              match resolver.resolve_request().await {
                Ok((request, stream)) => {
                  handle_h3_request(core, request, stream, peer_ip).await;
                }
                Err(e) => {
                  tracing::debug!("http3 resolve request failed: {e}");
                }
              }
            });
          }
          Ok(None) => break,
          Err(e) => {
            tracing::debug!("http3 connection ended peer={peer}: {e}");
            break;
          }
        }
      }
      Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
        if let Err(e) = joined && e.is_panic() {
          tracing::warn!("http3 request task panicked: {e}");
        }
      }
    }
  }
  // 优雅关闭：先发 GOAWAY，再等待在途请求最多 5s；超时 abort 并关闭 QUIC 连接。
  let _ = tokio::time::timeout(Duration::from_secs(2), h3_conn.shutdown(0)).await;
  let drain = async { while tasks.join_next().await.is_some() {} };
  if tokio::time::timeout(H3_SHUTDOWN_GRACE, drain)
    .await
    .is_err()
  {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    conn.close(quinn::VarInt::from_u32(0), b"shutdown");
  } else {
    // 在途请求均已结束：等待对端主动关闭或短暂 flush 窗口后再发 CONNECTION_CLOSE，
    // 避免末段响应数据与 CONNECTION_CLOSE 竞争导致客户端丢弃已入队响应。
    let _ = tokio::time::timeout(H3_CLOSE_FLUSH_GRACE, conn.closed()).await;
    conn.close(quinn::VarInt::from_u32(0), b"shutdown");
  }
  drop(_conn_guard);
  drop(permit);
}

#[derive(Debug)]
pub(crate) struct ParsedH3Request {
  pub(crate) parsed: ParsedRequest,
  pub(crate) head: Vec<u8>,
  pub(crate) host: String,
}

const MAX_H3_REQ_HEADERS: usize = 100;

/// 解析 h3 请求为统一 `ParsedRequest` 约定并生成与 h2 等价的审计头字节。
pub(crate) fn parse_h3_request(
  request: Request<()>,
) -> Result<ParsedH3Request, (u16, &'static str)> {
  // Extended CONNECT（:protocol/websocket/connect-udp 等）在普通终结路径明确拒绝。
  if request.extensions().get::<h3::ext::Protocol>().is_some() {
    return Err((501, "Extended CONNECT not supported over HTTP/3"));
  }
  let method = request.method().as_str().to_string();
  if method.is_empty()
    || method.len() > 32
    || !method.bytes().all(token_char)
    || method.eq_ignore_ascii_case("CONNECT")
  {
    return Err((405, "CONNECT/unsupported method over HTTP/3"));
  }
  let uri: &Uri = request.uri();
  let Some(authority) = uri.authority().map(|a| a.as_str().to_string()) else {
    return Err((400, "missing :authority"));
  };
  let Some(host) = parse_host_header(&authority) else {
    return Err((400, "invalid :authority"));
  };
  let target = uri
    .path_and_query()
    .map(|pq| pq.as_str().to_string())
    .unwrap_or_else(|| "/".into());
  if target.is_empty()
    || target.len() > 8192
    || !target.starts_with('/')
    || target
      .bytes()
      .any(|b| b == b'#' || b == b'\\' || b < 0x20 || b == 0x7f)
  {
    return Err((400, "invalid :path"));
  }
  let (path, query) = match target.split_once('?') {
    Some((p, q)) => (p.to_string(), Some(q.to_string())),
    None => (target.clone(), None),
  };
  if request.headers().len() + 1 > MAX_H3_REQ_HEADERS {
    return Err((431, "request headers too large"));
  }
  let mut headers: Vec<(String, String)> = vec![("Host".to_string(), authority.clone())];
  let mut content_length: Option<u64> = None;
  for (name, value) in request.headers() {
    let lower = name.as_str().to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    ) {
      return Err((400, "connection-specific header forbidden in HTTP/3"));
    }
    if lower == "te" {
      let Ok(v) = value.to_str() else {
        return Err((400, "invalid te header"));
      };
      if !v.trim().eq_ignore_ascii_case("trailers") {
        return Err((400, "te must be trailers in HTTP/3"));
      }
      headers.push(("te".to_string(), "trailers".to_string()));
      continue;
    }
    let Ok(v) = value.to_str() else {
      return Err((400, "non-UTF8 request header"));
    };
    if !valid_header_name(&lower) || !valid_header_value(v) {
      return Err((400, "invalid HTTP/3 header"));
    }
    if lower == "host" {
      let parsed = parse_host_header(v).ok_or((400, "invalid host header"))?;
      if parsed != host {
        return Err((400, "host header does not match :authority"));
      }
      continue;
    }
    if lower == "content-length" {
      let n = v
        .trim()
        .parse::<u64>()
        .map_err(|_| (400, "bad content-length"))?;
      if let Some(prev) = content_length
        && prev != n
      {
        return Err((400, "conflicting content-length"));
      }
      content_length = Some(n);
    }
    if lower == "expect" && !v.trim().eq_ignore_ascii_case("100-continue") {
      return Err((417, "Expectation Failed"));
    }
    headers.push((lower, v.to_string()));
  }
  let mut head = format!("{method} {target} HTTP/1.1\r\n");
  for (k, v) in &headers {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  if head.len() > crate::http_proxy::MAX_HEAD_SIZE {
    return Err((431, "request headers too large"));
  }
  let parsed = ParsedRequest {
    method,
    target,
    path,
    query,
    headers,
    host_header: Some(authority),
    host: Some(host.clone()),
    keep_alive: true,
    upgrade: false,
    expect_continue: false,
    body: RequestBody::Chunked,
    record_method: None,
    upgrade_name: None,
  };
  Ok(ParsedH3Request {
    parsed,
    head: head.into_bytes(),
    host,
  })
}

async fn handle_h3_request(
  core: ServerCore,
  request: Request<()>,
  stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
  peer_ip: IpAddr,
) {
  let (send, recv) = stream.split();
  let VisitorConn {
    req,
    resp: mut responder,
  } = VisitorConn::from_h3(recv, send);
  let parsed_h3 = match parse_h3_request(request) {
    Ok(v) => v,
    Err((status, msg)) => {
      tracing::debug!("http3 bad request: {msg}");
      let _ = send_visitor_error(&mut responder, status, &[], None).await;
      return;
    }
  };
  let host = parsed_h3.host.clone();
  let key_and_terminate = core
    .route_for_request("https", &host, &parsed_h3.parsed.path)
    .await;
  let Some((key, terminate)) = key_and_terminate else {
    let resp = record_route_not_found(&core, "https", &host, peer_ip, &parsed_h3.head, Some("h3"));
    let _ = send_visitor_http1_bytes(&mut responder, &resp).await;
    return;
  };
  if !terminate {
    let _ = send_visitor_error(&mut responder, 421, &[], None).await;
    return;
  }
  let outcome = evaluate_terminated_request(
    &core,
    &key,
    "https",
    &host,
    peer_ip,
    &parsed_h3.parsed,
    &parsed_h3.head,
    Some("h3"),
  )
  .await;
  match outcome {
    HttpEvalOutcome::Respond(bytes) => {
      let _ = send_visitor_http1_bytes(&mut responder, &bytes).await;
    }
    HttpEvalOutcome::Forward(plan) => {
      let visitor = VisitorConn {
        req,
        resp: responder,
      };
      forward_visitor_request(&core, &key, *plan, parsed_h3.parsed, visitor, "h3").await;
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use http::{HeaderValue, Method, Uri};

  fn req(method: &str, uri: &str) -> Request<()> {
    let mut r = Request::builder()
      .method(Method::from_bytes(method.as_bytes()).unwrap())
      .uri(uri.parse::<Uri>().unwrap())
      .body(())
      .unwrap();
    r.headers_mut()
      .insert("x-test", HeaderValue::from_static("ok"));
    r
  }

  #[test]
  fn parse_h3_basic_get_and_headers() {
    let mut r = req("GET", "https://app.example.com/path?a=1");
    r.headers_mut()
      .insert("host", HeaderValue::from_static("app.example.com"));
    let p = parse_h3_request(r).unwrap();
    assert_eq!(p.host, "app.example.com");
    assert_eq!(p.parsed.method, "GET");
    assert_eq!(p.parsed.path, "/path");
    assert_eq!(p.parsed.query.as_deref(), Some("a=1"));
    assert!(p.parsed.keep_alive);
    assert!(!p.parsed.upgrade);
    assert!(!p.parsed.expect_continue);
    assert!(matches!(p.parsed.body, RequestBody::Chunked));
    let head = String::from_utf8(p.head.clone()).unwrap();
    assert!(head.starts_with("GET /path?a=1 HTTP/1.1\r\n"));
    assert!(head.contains("Host: app.example.com\r\n"));
  }

  #[test]
  fn parse_h3_rejects_connect_and_extended_connect() {
    let connect = Request::builder()
      .method(Method::CONNECT)
      .uri("https://app.example.com/")
      .body(())
      .unwrap();
    assert_eq!(parse_h3_request(connect).unwrap_err().0, 405);

    let mut ws = Request::builder()
      .method(Method::CONNECT)
      .uri("https://app.example.com/ws")
      .body(())
      .unwrap();
    ws.extensions_mut().insert(h3::ext::Protocol::WEBSOCKET);
    assert_eq!(parse_h3_request(ws).unwrap_err().0, 501);
  }

  #[test]
  fn parse_h3_rejects_forbidden_headers_and_bad_path() {
    let mut r = req("POST", "https://app.example.com/");
    r.headers_mut()
      .insert("connection", HeaderValue::from_static("keep-alive"));
    assert_eq!(parse_h3_request(r).unwrap_err().0, 400);

    let mut r = req("POST", "https://app.example.com/");
    r.headers_mut()
      .insert("content-length", HeaderValue::from_static("1"));
    r.headers_mut()
      .append("content-length", HeaderValue::from_static("2"));
    assert_eq!(parse_h3_request(r).unwrap_err().0, 400);

    let mut r = req("POST", "https://app.example.com/");
    r.headers_mut()
      .insert("expect", HeaderValue::from_static("something"));
    assert_eq!(parse_h3_request(r).unwrap_err().0, 417);

    let r = req("GET", "https://app.example.com/bad\\path");
    assert_eq!(parse_h3_request(r).unwrap_err().0, 400);

    let mut r = req("GET", "https://app.example.com/");
    r.headers_mut()
      .insert("host", HeaderValue::from_static("other.example.com"));
    assert_eq!(parse_h3_request(r).unwrap_err().0, 400);
  }

  #[test]
  fn parse_h3_accepts_99_headers_and_rejects_100() {
    let mut ok = req("GET", "https://app.example.com/hello");
    for i in 0..98 {
      ok.headers_mut().insert(
        format!("x-h-{i}").parse::<http::HeaderName>().unwrap(),
        HeaderValue::from_static("v"),
      );
    }
    // 1 (x-test) + 98 = 99 个请求头 + Host = 100 段，允许（与 h2 一致）。
    assert!(parse_h3_request(ok).is_ok());
    let mut bad = req("GET", "https://app.example.com/hello");
    for i in 0..99 {
      bad.headers_mut().insert(
        format!("x-h-{i}").parse::<http::HeaderName>().unwrap(),
        HeaderValue::from_static("v"),
      );
    }
    assert_eq!(parse_h3_request(bad).unwrap_err().0, 431);
  }

  #[test]
  fn http3_state_alt_svc_and_metrics_snapshot() {
    let state = Http3State::new(Http3Config {
      enabled: true,
      port: 8443,
      ..Http3Config::default()
    });
    assert!(state.alt_svc_value().is_none());
    state.set_listening(true);
    assert_eq!(
      state.alt_svc_value().as_deref(),
      Some("h3=\":8443\"; ma=86400")
    );
    let status = state.status();
    assert!(status.enabled && status.listening);
    assert_eq!(status.port, 8443);
    let prom = state.render_prometheus();
    assert!(prom.contains("intrax_http3_enabled 1"));
    assert!(prom.contains("intrax_http3_connections_total{result=\"accepted\"} 0"));
    let otlp = state.otlp_metrics();
    assert!(otlp.iter().any(|m| m.name == "intrax.http3.enabled"));
    assert!(
      otlp
        .iter()
        .any(|m| m.name == "intrax.http3.connections_total")
    );

    let disabled = Http3State::new(Http3Config::default());
    assert!(disabled.alt_svc_value().is_none());
    assert!(!disabled.status().listening);
    assert!(
      disabled
        .render_prometheus()
        .contains("intrax_http3_enabled 0")
    );
  }
}
