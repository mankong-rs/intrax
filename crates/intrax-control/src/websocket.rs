//! v0.12 M4.3：HTTP/2 WebSocket（RFC 8441 Extended CONNECT）与 HTTP/1.1 ↔ h2 上游转换。
//!
//! - RFC 8441 不处理 `Sec-WebSocket-Key`/`Sec-WebSocket-Accept`（握手的 `:protocol = websocket`
//!   取代之）；h2 访客响应 `:status = 200` 不包含 `Sec-WebSocket-Accept`。为支持向 HTTP/1.1 上游
//!   合成 Upgrade 握手，本实现要求 h2 访客携带合法 `sec-websocket-key` 并原样转发给 HTTP/1.1 上游。
//! - 访客 h2 → h2 上游：上游须广告 `SETTINGS_ENABLE_CONNECT_PROTOCOL`，否则 502 并说明原因。
//! - 访客 HTTP/1.1 → h2 上游：把 `Upgrade: websocket` 翻译为 Extended CONNECT，向访客返回 101，
//!   其中 `Sec-WebSocket-Accept` 按访客 key 计算。
//! - WebSocket 流空闲超过 `websocket_idle_timeout_secs` 关闭；连接不进入上游连接池。

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use intrax_core::TunnelKey;
use intrax_core::config::{TunnelAccessRule, UpstreamScheme};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};

use crate::http::ForwardPlan;
use crate::http_proxy::{
  ParsedRequest, RequestBody, ResponseHead, apply_alt_svc_header, transform_response_headers,
};
use crate::server::ServerCore;
use crate::upstream::UpstreamIo as _;
use crate::upstream_pool::{AcquireError, H1Lease, H2Lease};

pub(crate) const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Default)]
pub(crate) struct WebsocketMetrics {
  active: AtomicUsize,
  total: Mutex<BTreeMap<(String, String, String, String), u64>>,
}

pub(crate) struct WsActiveGuard(Arc<WebsocketMetrics>);

impl Drop for WsActiveGuard {
  fn drop(&mut self) {
    self.0.active.fetch_sub(1, Ordering::Relaxed);
  }
}

impl WebsocketMetrics {
  pub(crate) fn active_guard(self: &Arc<Self>) -> WsActiveGuard {
    self.active.fetch_add(1, Ordering::Relaxed);
    WsActiveGuard(self.clone())
  }

  pub(crate) fn record(&self, tunnel: &str, visitor: &str, h2_upstream: bool, result: &str) {
    let key = (
      tunnel.to_string(),
      visitor.to_string(),
      h2_upstream.to_string(),
      result.to_string(),
    );
    *self
      .total
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .entry(key)
      .or_insert(0) += 1;
  }

  pub(crate) fn render_prometheus(&self) -> String {
    let mut out = String::new();
    out.push_str("# TYPE intrax_websocket_streams_active gauge\n");
    out.push_str(&format!(
      "intrax_websocket_streams_active {}\n",
      self.active.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_websocket_streams_total counter\n");
    let map = self.total.lock().unwrap_or_else(|e| e.into_inner());
    for ((tunnel, visitor, h2_upstream, result), n) in map.iter() {
      let esc = tunnel.replace('\\', "\\\\").replace('"', "\\\"");
      out.push_str(&format!(
        "intrax_websocket_streams_total{{tunnel=\"{esc}\",visitor=\"{visitor}\",h2_upstream=\"{h2_upstream}\",result=\"{result}\"}} {n}\n"
      ));
    }
    out
  }
}

/// 计算 RFC 6455 `Sec-WebSocket-Accept`（仅 HTTP/1.1 握手使用；RFC 8441 h2 握手不使用）。
pub(crate) fn websocket_accept(key: &str) -> String {
  let mut data = Vec::with_capacity(key.len() + WS_GUID.len());
  data.extend_from_slice(key.as_bytes());
  data.extend_from_slice(WS_GUID.as_bytes());
  let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &data);
  base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

fn valid_ws_key(key: &str) -> bool {
  base64::engine::general_purpose::STANDARD
    .decode(key.trim().as_bytes())
    .map(|b| b.len() == 16)
    .unwrap_or(false)
}

fn valid_header_name(s: &str) -> bool {
  !s.is_empty()
    && s.len() <= 128
    && s.bytes().all(|b| {
      b.is_ascii_alphanumeric()
        || matches!(
          b,
          b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
        )
    })
}

fn valid_header_value(v: &str) -> bool {
  !v.bytes()
    .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7f)
}

pub(crate) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
  headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case(name))
    .map(|(_, v)| v.as_str())
}

fn connection_header_forbidden(lower: &str) -> bool {
  matches!(
    lower,
    "connection"
      | "keep-alive"
      | "proxy-connection"
      | "transfer-encoding"
      | "upgrade"
      | "content-length"
  )
}

pub(crate) fn is_websocket_upgrade(parsed: &ParsedRequest) -> bool {
  parsed.upgrade
    && parsed
      .headers
      .iter()
      .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("websocket"))
}

/// 校验 HTTP/1.1 访客 WebSocket Upgrade 握手（翻译到 h2 上游前）；返回访客 Sec-WebSocket-Key。
pub(crate) fn validate_h1_ws_upgrade(
  parsed: &ParsedRequest,
) -> Result<String, (u16, &'static str)> {
  if !parsed.method.eq_ignore_ascii_case("GET") {
    return Err((400, "WebSocket handshake requires GET"));
  }
  let Some(key) = header_value(&parsed.headers, "sec-websocket-key") else {
    return Err((400, "missing sec-websocket-key"));
  };
  if !valid_ws_key(key) {
    return Err((400, "invalid sec-websocket-key"));
  }
  let version_ok = parsed
    .headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-version"))
    .flat_map(|(_, v)| v.split(','))
    .any(|v| v.trim() == "13");
  if !version_ok {
    return Err((426, "sec-websocket-version must be 13"));
  }
  Ok(key.trim().to_string())
}

/// 生成 HTTP/1.1 访客的 101 Switching Protocols 响应（Accept 按访客 key 计算；
/// 透传上游选定的 `sec-websocket-protocol`/`sec-websocket-extensions`）。
pub(crate) fn h1_ws_upgrade_response(
  request_id: Option<&str>,
  rule: &TunnelAccessRule,
  visitor_key: &str,
  upstream_headers: &[(String, String)],
) -> Vec<u8> {
  let mut headers = vec![
    ("Upgrade".to_string(), "websocket".to_string()),
    (
      "Sec-WebSocket-Accept".to_string(),
      websocket_accept(visitor_key),
    ),
  ];
  for name in ["sec-websocket-protocol", "sec-websocket-extensions"] {
    for (k, v) in upstream_headers {
      if k.eq_ignore_ascii_case(name) && valid_header_value(v) {
        headers.push((name.to_string(), v.clone()));
      }
    }
  }
  let head = ResponseHead {
    status: 101,
    reason: "Switching Protocols".into(),
    headers,
  };
  crate::http_proxy::rewrite_response_head(&head, request_id, rule, false, true, None)
}

pub(crate) struct H2WsRequest {
  pub parsed: ParsedRequest,
  pub head: Vec<u8>,
  pub host: String,
  pub authority: String,
}

/// 解析 h2 Extended CONNECT (`:method=CONNECT`, `:protocol=websocket`) 握手请求；
/// 策略评估按 `GET`（`parsed.method="GET"`），Inspector 记录 `method=CONNECT`、`upgrade=websocket`。
pub(crate) fn parse_h2_ws_request(
  request: &Request<RecvStream>,
) -> Result<H2WsRequest, (u16, String)> {
  let uri = request.uri();
  let authority = uri
    .authority()
    .map(|a| a.as_str().to_string())
    .ok_or_else(|| (400, "missing :authority".to_string()))?;
  let host = crate::http_proxy::parse_host_header(&authority)
    .ok_or_else(|| (400, "invalid :authority".to_string()))?;
  let target = uri
    .path_and_query()
    .map(|pq| pq.as_str().to_string())
    .unwrap_or_default();
  if target.is_empty()
    || target.len() > 8192
    || !target.starts_with('/')
    || target
      .bytes()
      .any(|b| b == b'#' || b == b'\\' || b < 0x20 || b == 0x7f)
  {
    return Err((400, "missing or invalid :path".to_string()));
  }
  let (path, query) = match target.split_once('?') {
    Some((p, q)) => (p.to_string(), Some(q.to_string())),
    None => (target.clone(), None),
  };
  let mut headers: Vec<(String, String)> = vec![("Host".to_string(), authority.clone())];
  let mut key: Option<String> = None;
  let mut versions: Vec<String> = Vec::new();
  for (name, value) in request.headers() {
    let lower = name.as_str().to_ascii_lowercase();
    if connection_header_forbidden(&lower) {
      return Err((
        400,
        format!("header {lower} is forbidden in extended CONNECT"),
      ));
    }
    if lower == "trailer" {
      return Err((400, "trailer header forbidden".to_string()));
    }
    let Ok(v) = value.to_str() else {
      return Err((400, "non-UTF8 request header".to_string()));
    };
    if !valid_header_name(&lower) || !valid_header_value(v) {
      return Err((400, "invalid request header".to_string()));
    }
    if lower == "te" {
      if !v.eq_ignore_ascii_case("trailers") {
        return Err((400, "te must be trailers".to_string()));
      }
      headers.push(("te".to_string(), "trailers".to_string()));
      continue;
    }
    if lower == "host" {
      let parsed = crate::http_proxy::parse_host_header(v)
        .ok_or_else(|| (400, "invalid host header".to_string()))?;
      if parsed != host {
        return Err((400, "host header does not match :authority".to_string()));
      }
      continue;
    }
    if lower == "sec-websocket-key" {
      if let Some(prev) = &key
        && prev != v.trim()
      {
        return Err((400, "conflicting sec-websocket-key".to_string()));
      }
      key = Some(v.trim().to_string());
    }
    if lower == "sec-websocket-version" {
      versions.extend(v.split(',').map(|s| s.trim().to_string()));
    }
    headers.push((lower, v.to_string()));
  }
  let Some(key) = key else {
    return Err((400, "missing sec-websocket-key".to_string()));
  };
  if !valid_ws_key(&key) {
    return Err((400, "invalid sec-websocket-key".to_string()));
  }
  if !versions.iter().any(|v| v == "13") {
    return Err((400, "sec-websocket-version must be 13".to_string()));
  }
  let mut head = format!("GET {target} HTTP/1.1\r\n");
  for (k, v) in &headers {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  if head.len() > crate::http_proxy::MAX_HEAD_SIZE {
    return Err((431, "request headers too large".to_string()));
  }
  let parsed = ParsedRequest {
    method: "GET".into(),
    target,
    path,
    query,
    headers,
    host_header: Some(authority.clone()),
    host: Some(host.clone()),
    keep_alive: true,
    upgrade: false,
    expect_continue: false,
    body: RequestBody::None,
    record_method: Some("CONNECT".into()),
    upgrade_name: Some("websocket".into()),
  };
  Ok(H2WsRequest {
    parsed,
    head: head.into_bytes(),
    host,
    authority,
  })
}

fn build_h2_ws_response(status: u16, headers: &[(String, String)]) -> Result<Response<()>, String> {
  let code = StatusCode::from_u16(status).map_err(|_| "invalid status".to_string())?;
  let mut map = HeaderMap::new();
  for (name, value) in headers {
    let lower = name.to_ascii_lowercase();
    if !valid_header_name(&lower) || !valid_header_value(value) {
      return Err(format!("invalid response header {name:?}"));
    }
    let hn = HeaderName::from_bytes(lower.as_bytes()).map_err(|e| e.to_string())?;
    let hv = HeaderValue::from_str(value).map_err(|e| e.to_string())?;
    map.append(hn, hv);
  }
  let mut resp = Response::builder()
    .status(code)
    .body(())
    .map_err(|e| e.to_string())?;
  *resp.headers_mut() = map;
  Ok(resp)
}

fn h2_ws_response_headers(
  plan: &ForwardPlan,
  upstream_headers: &[(String, String)],
) -> Vec<(String, String)> {
  let mut selected = Vec::new();
  for (k, v) in upstream_headers {
    let lower = k.to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "sec-websocket-protocol" | "sec-websocket-extensions"
    ) {
      selected.push((lower.clone(), v.clone()));
    }
  }
  let head = ResponseHead {
    status: 200,
    reason: String::new(),
    headers: selected,
  };
  let mut out = transform_response_headers(&head, plan.request_id.as_deref(), &plan.rule);
  apply_alt_svc_header(&mut out, &plan.rule, plan.alt_svc.as_deref());
  out
}

/// h2 流适配为 AsyncRead/AsyncWrite（DATA 载荷双向转发；写侧遵循 h2 流控）。
pub(crate) struct H2StreamIo {
  recv: RecvStream,
  send: SendStream<Bytes>,
  pending: Bytes,
  write_eof: bool,
}

impl H2StreamIo {
  pub(crate) fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
    Self {
      recv,
      send,
      pending: Bytes::new(),
      write_eof: false,
    }
  }
}

impl AsyncRead for H2StreamIo {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<std::io::Result<()>> {
    if buf.remaining() == 0 {
      return Poll::Ready(Ok(()));
    }
    if !self.pending.is_empty() {
      let take = self.pending.len().min(buf.remaining());
      buf.put_slice(&self.pending[..take]);
      self.pending = self.pending.slice(take..);
      return Poll::Ready(Ok(()));
    }
    loop {
      match self.recv.poll_data(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(None) => return Poll::Ready(Ok(())),
        Poll::Ready(Some(Err(e))) => {
          return Poll::Ready(Err(std::io::Error::other(e)));
        }
        Poll::Ready(Some(Ok(chunk))) => {
          let len = chunk.len();
          let _ = self.recv.flow_control().release_capacity(len);
          if len == 0 {
            continue;
          }
          let take = len.min(buf.remaining());
          buf.put_slice(&chunk[..take]);
          if take < len {
            self.pending = chunk.slice(take..);
          }
          return Poll::Ready(Ok(()));
        }
      }
    }
  }
}

impl AsyncWrite for H2StreamIo {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    data: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    if data.is_empty() {
      return Poll::Ready(Ok(0));
    }
    if self.write_eof {
      return Poll::Ready(Err(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "h2 send stream closed",
      )));
    }
    self.send.reserve_capacity(data.len());
    match self.send.poll_capacity(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(cap))) => {
        if cap == 0 {
          return Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "h2 send stream capacity zero",
          )));
        }
        let take = cap.min(data.len());
        if let Err(e) = self
          .send
          .send_data(Bytes::copy_from_slice(&data[..take]), false)
        {
          return Poll::Ready(Err(std::io::Error::other(e)));
        }
        Poll::Ready(Ok(take))
      }
      Poll::Ready(Some(Err(e))) => Poll::Ready(Err(std::io::Error::other(e))),
      Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "h2 send stream closed",
      ))),
    }
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    if !self.write_eof {
      self.write_eof = true;
      self
        .send
        .send_data(Bytes::new(), true)
        .map_err(std::io::Error::other)?;
    }
    Poll::Ready(Ok(()))
  }
}

pub(crate) async fn h2_send_all(
  send: &mut SendStream<Bytes>,
  mut data: Bytes,
) -> Result<(), String> {
  while !data.is_empty() {
    let len = data.len();
    send.reserve_capacity(len);
    let cap = poll_fn(|cx| match send.poll_capacity(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
      Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e.to_string())),
      Poll::Ready(None) => Poll::Ready(Ok(0)),
    })
    .await?;
    if cap == 0 {
      return Err("upstream h2 send stream closed".into());
    }
    let take = cap.min(len);
    send
      .send_data(data.slice(..take), false)
      .map_err(|e| e.to_string())?;
    data = data.slice(take..);
  }
  Ok(())
}

async fn pump_dir<R, W>(reader: &mut R, writer: &mut W, idle: Duration) -> Result<u64, String>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
{
  let mut buf = vec![0u8; 32 * 1024];
  let mut total = 0u64;
  loop {
    let n = match tokio::time::timeout(idle, tokio::io::AsyncReadExt::read(reader, &mut buf)).await
    {
      Err(_) => return Err(format!("websocket idle timeout after {}s", idle.as_secs())),
      Ok(Ok(0)) => {
        let _ = tokio::io::AsyncWriteExt::shutdown(writer).await;
        return Ok(total);
      }
      Ok(Ok(n)) => n,
      Ok(Err(e)) => return Err(format!("websocket read failed: {e}")),
    };
    tokio::io::AsyncWriteExt::write_all(writer, &buf[..n])
      .await
      .map_err(|e| format!("websocket write failed: {e}"))?;
    total += n as u64;
  }
}

/// 双向字节泵（空闲超时按读方向计时）；返回 `(a→b 字节, b→a 字节, error)`。
pub(crate) async fn relay_bidirectional<A, B>(
  a: &mut A,
  b: &mut B,
  idle: Duration,
) -> (u64, u64, Option<String>)
where
  A: AsyncRead + AsyncWrite + Unpin,
  B: AsyncRead + AsyncWrite + Unpin,
{
  let (a_res, b_res) = {
    let (mut ar, mut aw) = tokio::io::split(&mut *a);
    let (mut br, mut bw) = tokio::io::split(&mut *b);
    let f1 = pump_dir(&mut ar, &mut bw, idle);
    let f2 = pump_dir(&mut br, &mut aw, idle);
    tokio::pin!(f1);
    tokio::pin!(f2);
    let mut r1: Option<Result<u64, String>> = None;
    let mut r2: Option<Result<u64, String>> = None;
    while r1.is_none() || r2.is_none() {
      tokio::select! {
        r = &mut f1, if r1.is_none() => {
          let failed = r.is_err();
          r1 = Some(r);
          if failed { break; }
        }
        r = &mut f2, if r2.is_none() => {
          let failed = r.is_err();
          r2 = Some(r);
          if failed { break; }
        }
      }
    }
    (r1.unwrap_or(Ok(0)), r2.unwrap_or(Ok(0)))
  };
  let a_bytes = a_res.as_ref().copied().unwrap_or(0);
  let b_bytes = b_res.as_ref().copied().unwrap_or(0);
  let err = a_res.err().or_else(|| b_res.err());
  (a_bytes, b_bytes, err)
}

pub(crate) enum WsOpenError {
  Acquire(AcquireError),
  Unsupported(String),
  Handshake(String),
}

impl WsOpenError {
  pub(crate) fn status(&self) -> u16 {
    match self {
      WsOpenError::Acquire(e) => match e.flow_error() {
        Some("no healthy member") => 503,
        Some("client quota exceeded") => 429,
        _ => 502,
      },
      _ => 502,
    }
  }

  pub(crate) fn message(&self) -> String {
    match self {
      WsOpenError::Acquire(e) => format!("upstream connect failed: {}", e.message()),
      WsOpenError::Unsupported(m) | WsOpenError::Handshake(m) => m.clone(),
    }
  }
}

pub(crate) struct H2WsUpstream {
  pub lease: H2Lease,
  pub send: SendStream<Bytes>,
  pub recv: RecvStream,
  pub headers: Vec<(String, String)>,
}

fn build_h2_ws_request(
  plan: &ForwardPlan,
  authority: &str,
  target: &str,
) -> Result<Request<()>, String> {
  let text = std::str::from_utf8(&plan.upstream_head).map_err(|_| "upstream head not utf8")?;
  let mut lines = text.split("\r\n");
  let _first = lines.next().ok_or("missing upstream request line")?;
  let mut map = HeaderMap::new();
  for line in lines {
    if line.is_empty() {
      break;
    }
    let (name, value) = line.split_once(':').ok_or("bad upstream header")?;
    let lower = name.trim().to_ascii_lowercase();
    let value = value.trim();
    if matches!(
      lower.as_str(),
      "host"
        | "connection"
        | "keep-alive"
        | "proxy-connection"
        | "transfer-encoding"
        | "upgrade"
        | "trailer"
        | "content-length"
        | "expect"
    ) {
      continue;
    }
    if lower == "te" {
      if value.eq_ignore_ascii_case("trailers") {
        map.append(
          HeaderName::from_static("te"),
          HeaderValue::from_static("trailers"),
        );
      }
      continue;
    }
    if !valid_header_name(&lower) || !valid_header_value(value) {
      return Err(format!("invalid upstream header {name:?}"));
    }
    let hn = HeaderName::from_bytes(lower.as_bytes()).map_err(|e| e.to_string())?;
    let hv = HeaderValue::from_str(value).map_err(|e| e.to_string())?;
    map.append(hn, hv);
  }
  let scheme = match plan.rule.upstream_scheme {
    UpstreamScheme::Http => "http",
    UpstreamScheme::Https => "https",
  };
  let uri: Uri = format!("{scheme}://{authority}{target}")
    .parse()
    .map_err(|e| format!("invalid upstream ws uri: {e}"))?;
  let mut req = Request::builder()
    .method(Method::CONNECT)
    .version(http::Version::HTTP_2)
    .uri(uri)
    .body(())
    .map_err(|e| e.to_string())?;
  *req.headers_mut() = map;
  req
    .extensions_mut()
    .insert(h2::ext::Protocol::from_static("websocket"));
  Ok(req)
}

/// 以 Extended CONNECT 连接 h2 上游（连接不进入连接池）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_h2_ws_upstream(
  core: &ServerCore,
  key: &TunnelKey,
  rule: &TunnelAccessRule,
  plan: &ForwardPlan,
  authority: &str,
  target: &str,
  host: Option<&str>,
  request_id: Option<&str>,
  trace_id: Option<&str>,
) -> Result<H2WsUpstream, WsOpenError> {
  let lease =
    crate::upstream_pool::open_unpooled_h2(core, key, rule, host, request_id, trace_id, true)
      .await
      .map_err(WsOpenError::Acquire)?;
  let Some(send_req) = lease.send_handle() else {
    lease.discard();
    return Err(WsOpenError::Handshake(
      "upstream h2 connection unavailable".into(),
    ));
  };
  let mut ready = match send_req.ready().await {
    Ok(s) => s,
    Err(e) => {
      lease.mark_failed();
      lease.discard();
      return Err(WsOpenError::Handshake(format!(
        "upstream h2 not ready: {e}"
      )));
    }
  };
  // 初始 SETTINGS 由连接驱动任务异步读入；在握手超时内等待对端广告 extended CONNECT。
  let settings_deadline = tokio::time::Instant::now() + core.upstream_handshake_timeout();
  while !ready.is_extended_connect_protocol_enabled()
    && tokio::time::Instant::now() < settings_deadline
  {
    tokio::time::sleep(Duration::from_millis(2)).await;
  }
  if !ready.is_extended_connect_protocol_enabled() {
    lease.mark_failed();
    lease.discard();
    return Err(WsOpenError::Unsupported(
      "upstream h2 does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL (extended CONNECT unsupported)".into(),
    ));
  }
  let req = match build_h2_ws_request(plan, authority, target) {
    Ok(r) => r,
    Err(e) => {
      lease.mark_failed();
      lease.discard();
      return Err(WsOpenError::Handshake(e));
    }
  };
  let (resp_fut, up_send) = match ready.send_request(req, false) {
    Ok(v) => v,
    Err(e) => {
      lease.mark_failed();
      lease.discard();
      return Err(WsOpenError::Handshake(format!(
        "upstream h2 extended CONNECT failed: {e}"
      )));
    }
  };
  let response = match tokio::time::timeout(Duration::from_secs(60), resp_fut).await {
    Ok(Ok(r)) => r,
    Ok(Err(e)) => {
      lease.mark_failed();
      lease.discard();
      return Err(WsOpenError::Handshake(format!(
        "upstream h2 response error: {e}"
      )));
    }
    Err(_) => {
      lease.mark_failed();
      lease.discard();
      return Err(WsOpenError::Handshake(
        "upstream h2 response timed out".into(),
      ));
    }
  };
  let status = response.status().as_u16();
  let mut headers = Vec::new();
  for (k, v) in response.headers() {
    if let Ok(v) = v.to_str() {
      headers.push((k.as_str().to_string(), v.to_string()));
    }
  }
  if !(200..300).contains(&status) {
    lease.release();
    return Err(WsOpenError::Handshake(format!(
      "upstream h2 extended CONNECT rejected with status {status}"
    )));
  }
  let recv = response.into_body();
  Ok(H2WsUpstream {
    lease,
    send: up_send,
    recv,
    headers,
  })
}

fn h1_ws_upstream_head(plan: &ForwardPlan) -> Result<Vec<u8>, String> {
  let text = std::str::from_utf8(&plan.upstream_head).map_err(|_| "upstream head not utf8")?;
  let mut lines = text.split("\r\n");
  let first = lines.next().ok_or("missing upstream request line")?;
  let mut out = String::with_capacity(plan.upstream_head.len() + 64);
  out.push_str(first);
  out.push_str("\r\n");
  for line in lines {
    if line.is_empty() {
      break;
    }
    let lower = line
      .split_once(':')
      .map(|(k, _)| k.trim().to_ascii_lowercase())
      .unwrap_or_default();
    if matches!(
      lower.as_str(),
      "connection" | "keep-alive" | "proxy-connection" | "upgrade"
    ) {
      continue;
    }
    out.push_str(line);
    out.push_str("\r\n");
  }
  out.push_str("Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
  Ok(out.into_bytes())
}

pub(crate) fn finish_ws_event(
  plan: &ForwardPlan,
  status: Option<u16>,
  req_bytes: u64,
  resp_bytes: u64,
  error: Option<String>,
) {
  if let (Some(id), Some(status)) = (plan.event_id, status) {
    plan.inspector.set_response(id, status, None);
  }
  crate::http_proxy::finish_http_event(
    &plan.inspector,
    plan.event_id,
    &plan.tunnel,
    plan.started,
    status,
    req_bytes,
    resp_bytes,
    error,
  );
}

async fn fail_h2_ws(
  respond: &mut SendResponse<Bytes>,
  plan: &ForwardPlan,
  status: u16,
  req_bytes: u64,
  message: String,
) {
  let _ = crate::http2::send_h2_error(respond, status, &[], plan.request_id.as_deref()).await;
  finish_ws_event(plan, Some(status), req_bytes, 0, Some(message));
}

pub(crate) async fn serve_h2_ws(
  core: ServerCore,
  key: TunnelKey,
  plan: ForwardPlan,
  ws: H2WsRequest,
  receiver: RecvStream,
  mut respond: SendResponse<Bytes>,
  _protocol: &'static str,
) {
  let cfg = core.http2_config();
  let idle = Duration::from_secs(cfg.websocket_idle_timeout_secs.max(10));
  let metrics = core.websocket_metrics().clone();
  let h2_upstream = plan.rule.upstream_http2;
  let req_head_len = plan.upstream_head.len() as u64;
  let host_opt = ws.parsed.host.as_deref();
  let request_id = plan.request_id.clone();
  let trace_id = plan.trace.trace_id.clone();

  if h2_upstream {
    let up = match open_h2_ws_upstream(
      &core,
      &key,
      &plan.rule,
      &plan,
      &ws.authority,
      &ws.parsed.target,
      host_opt,
      request_id.as_deref(),
      trace_id.as_deref(),
    )
    .await
    {
      Ok(u) => u,
      Err(e) => {
        metrics.record(&plan.tunnel, "h2", true, "error");
        fail_h2_ws(&mut respond, &plan, e.status(), req_head_len, e.message()).await;
        return;
      }
    };
    let out_headers = h2_ws_response_headers(&plan, &up.headers);
    let resp = match build_h2_ws_response(200, &out_headers) {
      Ok(r) => r,
      Err(e) => {
        up.lease.mark_failed();
        up.lease.discard();
        metrics.record(&plan.tunnel, "h2", true, "error");
        fail_h2_ws(&mut respond, &plan, 502, req_head_len, e).await;
        return;
      }
    };
    let header_bytes = headers_estimate(&out_headers);
    let visitor_send = match respond.send_response(resp, false) {
      Ok(s) => s,
      Err(e) => {
        up.lease.mark_failed();
        up.lease.discard();
        metrics.record(&plan.tunnel, "h2", true, "error");
        finish_ws_event(
          &plan,
          Some(200),
          req_head_len,
          header_bytes,
          Some(format!("visitor response failed: {e}")),
        );
        return;
      }
    };
    metrics.record(&plan.tunnel, "h2", true, "ok");
    let _active = metrics.active_guard();
    let H2WsUpstream {
      lease,
      send: up_send,
      recv: up_recv,
      ..
    } = up;
    let mut visitor_io = H2StreamIo::new(receiver, visitor_send);
    let mut upstream_io = H2StreamIo::new(up_recv, up_send);
    let (v2u, u2v, err) = relay_bidirectional(&mut visitor_io, &mut upstream_io, idle).await;
    if err.is_some() {
      lease.mark_failed();
      lease.discard();
    } else {
      lease.release();
    }
    finish_ws_event(
      &plan,
      Some(200),
      req_head_len + v2u,
      header_bytes + u2v,
      err,
    );
    return;
  }

  // 访客 h2 → HTTP/1.1 上游：合成 Upgrade 请求并转发访客 Sec-WebSocket-Key。
  let mut lease: H1Lease = match crate::upstream_pool::open_unpooled_h1(
    &core,
    &key,
    &plan.rule,
    host_opt,
    request_id.as_deref(),
    trace_id.as_deref(),
    true,
  )
  .await
  {
    Ok(l) => l,
    Err(e) => {
      metrics.record(&plan.tunnel, "h2", false, "error");
      let err = WsOpenError::Acquire(e);
      fail_h2_ws(
        &mut respond,
        &plan,
        err.status(),
        req_head_len,
        err.message(),
      )
      .await;
      return;
    }
  };
  let head_bytes = match h1_ws_upstream_head(&plan) {
    Ok(h) => h,
    Err(e) => {
      lease.release(false);
      metrics.record(&plan.tunnel, "h2", false, "error");
      fail_h2_ws(&mut respond, &plan, 502, req_head_len, e).await;
      return;
    }
  };
  if let Err(e) = lease.write_all(&head_bytes).await {
    lease.mark_failed();
    lease.release(false);
    metrics.record(&plan.tunnel, "h2", false, "error");
    fail_h2_ws(
      &mut respond,
      &plan,
      502,
      req_head_len,
      format!("upstream websocket write failed: {e}"),
    )
    .await;
    return;
  }
  let mut rbuf = crate::http_proxy::FlowBuf::new();
  let raw = match rbuf.read_head(&mut lease).await {
    Ok(Some(raw)) => raw,
    Ok(None) => {
      lease.mark_failed();
      lease.release(false);
      metrics.record(&plan.tunnel, "h2", false, "error");
      fail_h2_ws(
        &mut respond,
        &plan,
        502,
        req_head_len,
        "upstream closed before websocket handshake response".into(),
      )
      .await;
      return;
    }
    Err(e) => {
      lease.mark_failed();
      lease.release(false);
      metrics.record(&plan.tunnel, "h2", false, "error");
      fail_h2_ws(
        &mut respond,
        &plan,
        502,
        req_head_len,
        format!("upstream websocket response head failed: {e}"),
      )
      .await;
      return;
    }
  };
  let (head, _framing) = match crate::http_proxy::parse_response_head(&raw, false) {
    Ok(v) => v,
    Err(e) => {
      lease.mark_failed();
      lease.release(false);
      metrics.record(&plan.tunnel, "h2", false, "error");
      fail_h2_ws(
        &mut respond,
        &plan,
        502,
        req_head_len,
        format!("invalid upstream websocket response: {e}"),
      )
      .await;
      return;
    }
  };
  if head.status != 101 {
    lease.release(false);
    metrics.record(&plan.tunnel, "h2", false, "error");
    fail_h2_ws(
      &mut respond,
      &plan,
      502,
      req_head_len,
      format!(
        "upstream websocket handshake rejected with status {}",
        head.status
      ),
    )
    .await;
    return;
  }
  let out_headers = h2_ws_response_headers(&plan, &head.headers);
  let resp = match build_h2_ws_response(200, &out_headers) {
    Ok(r) => r,
    Err(e) => {
      lease.mark_failed();
      lease.release(false);
      metrics.record(&plan.tunnel, "h2", false, "error");
      fail_h2_ws(&mut respond, &plan, 502, req_head_len, e).await;
      return;
    }
  };
  let header_bytes = headers_estimate(&out_headers);
  let mut visitor_send = match respond.send_response(resp, false) {
    Ok(s) => s,
    Err(e) => {
      lease.mark_failed();
      lease.release(false);
      metrics.record(&plan.tunnel, "h2", false, "error");
      finish_ws_event(
        &plan,
        Some(200),
        req_head_len,
        header_bytes,
        Some(format!("visitor response failed: {e}")),
      );
      return;
    }
  };
  let leftover = rbuf.take_remaining();
  let mut early_resp_bytes = header_bytes;
  if !leftover.is_empty() {
    if let Err(e) = h2_send_all(&mut visitor_send, Bytes::from(leftover.clone())).await {
      lease.mark_failed();
      lease.release(false);
      metrics.record(&plan.tunnel, "h2", false, "error");
      finish_ws_event(&plan, Some(200), req_head_len, header_bytes, Some(e));
      return;
    }
    early_resp_bytes += leftover.len() as u64;
  }
  metrics.record(&plan.tunnel, "h2", false, "ok");
  let _active = metrics.active_guard();
  let mut visitor_io = H2StreamIo::new(receiver, visitor_send);
  let mut upstream_io = &mut lease;
  let (v2u, u2v, err) = relay_bidirectional(&mut visitor_io, &mut upstream_io, idle).await;
  if err.is_some() {
    lease.mark_failed();
    lease.release(false);
  } else {
    lease.release(false);
  }
  finish_ws_event(
    &plan,
    Some(200),
    req_head_len + v2u,
    early_resp_bytes + u2v,
    err,
  );
}

fn headers_estimate(headers: &[(String, String)]) -> u64 {
  headers
    .iter()
    .map(|(k, v)| k.len() as u64 + v.len() as u64 + 4)
    .sum::<u64>()
    + 64
}

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  #[test]
  fn accept_matches_rfc6455_example() {
    assert_eq!(
      websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
      "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    assert!(valid_ws_key("dGhlIHNhbXBsZSBub25jZQ=="));
    assert!(!valid_ws_key("short"));
  }

  #[tokio::test]
  async fn relay_times_out_when_idle_and_reports_error() {
    let (mut a, _a_peer) = tokio::io::duplex(1024);
    let (mut b, _b_peer) = tokio::io::duplex(1024);
    let (a2b, b2a, err) = relay_bidirectional(&mut a, &mut b, Duration::from_millis(80)).await;
    assert_eq!(a2b, 0);
    assert_eq!(b2a, 0);
    assert!(
      err.as_deref().is_some_and(|e| e.contains("idle timeout")),
      "err={err:?}"
    );
  }

  #[tokio::test]
  async fn relay_forwards_both_directions() {
    let (mut a, mut a_peer) = tokio::io::duplex(4096);
    let (mut b, mut b_peer) = tokio::io::duplex(4096);
    let relay =
      tokio::spawn(
        async move { relay_bidirectional(&mut a, &mut b, Duration::from_secs(2)).await },
      );
    a_peer.write_all(b"ping").await.unwrap();
    b_peer.write_all(b"pong").await.unwrap();
    let mut buf = [0u8; 4];
    b_peer.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    a_peer.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    a_peer.shutdown().await.unwrap();
    b_peer.shutdown().await.unwrap();
    let (a2b, b2a, err) = relay.await.unwrap();
    assert!(err.is_none(), "{err:?}");
    assert_eq!(a2b, 4);
    assert_eq!(b2a, 4);
  }
}
