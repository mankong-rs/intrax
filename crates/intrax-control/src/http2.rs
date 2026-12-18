//! v0.11：HTTP/2/gRPC 终结代理（HTTPS ALPN h2 与可选 h2c）。
//!
//! 每个 h2 stream 使用独立上游 flow；默认将请求翻译为 HTTP/1.1 上游，
//! `[access.tunnels] upstream_http2=true` 时通过 h2c prior knowledge 连接本地服务（gRPC/双向流）。

use std::future::poll_fn;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri};
use intrax_core::TunnelKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::access;
use crate::http::{
  ForwardPlan, HttpEvalOutcome, evaluate_terminated_request, record_route_not_found,
};
use crate::http_proxy::{
  FlowBuf, MAX_LINE_SIZE, ResponseFraming, ResponseHead, finish_http_event, parse_host_header,
  parse_response_head, transform_response_headers, upstream_response_keep_alive,
};
use crate::inspector::parse_headers_from_head;
use crate::server::ServerCore;
use crate::upstream::UpstreamIo;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(60);
const TRAILERS_MAX: usize = 100;

/// 明文 HTTP 入口：识别 h2c prior knowledge 后分流 h2 或 h1。
pub(crate) async fn serve_plain_http_connection(
  core: ServerCore,
  mut socket: TcpStream,
  peer_ip: IpAddr,
) {
  let mut buf: Vec<u8> = Vec::with_capacity(H2_PREFACE.len());
  let mut extra: Vec<u8> = Vec::new();
  let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
  loop {
    if buf.len() == H2_PREFACE.len() || !H2_PREFACE.starts_with(&buf) {
      break;
    }
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
      break;
    }
    let mut tmp = [0u8; 64];
    let n = match tokio::time::timeout(remaining, socket.read(&mut tmp)).await {
      Ok(Ok(n)) => n,
      _ => break,
    };
    if n == 0 {
      break;
    }
    buf.extend_from_slice(&tmp[..n]);
    if buf.len() > H2_PREFACE.len() {
      extra = buf.split_off(H2_PREFACE.len());
      break;
    }
  }
  let is_h2c = buf == H2_PREFACE;
  let io = PrefixedIo::new(buf, extra, socket);
  let cfg = core.http2_config();
  if is_h2c && cfg.enabled && cfg.enable_h2c {
    serve_h2_connection(core, io, "http", peer_ip, "h2c").await;
  } else {
    crate::http_proxy::serve_http_connection(core, io, "http", peer_ip).await;
  }
}

/// 包装预读字节（h2c preface 检测/回放），实现 AsyncRead/AsyncWrite。
pub(crate) struct PrefixedIo<S> {
  prefix: Vec<u8>,
  prefix_pos: usize,
  extra: Vec<u8>,
  extra_pos: usize,
  inner: S,
}

impl<S> PrefixedIo<S> {
  fn new(prefix: Vec<u8>, extra: Vec<u8>, inner: S) -> Self {
    Self {
      prefix,
      prefix_pos: 0,
      extra,
      extra_pos: 0,
      inner,
    }
  }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
  fn poll_read(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
  ) -> Poll<std::io::Result<()>> {
    if self.prefix_pos < self.prefix.len() {
      let n = buf.remaining().min(self.prefix.len() - self.prefix_pos);
      buf.put_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
      self.prefix_pos += n;
      return Poll::Ready(Ok(()));
    }
    if self.extra_pos < self.extra.len() {
      let n = buf.remaining().min(self.extra.len() - self.extra_pos);
      buf.put_slice(&self.extra[self.extra_pos..self.extra_pos + n]);
      self.extra_pos += n;
      return Poll::Ready(Ok(()));
    }
    std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
  fn poll_write(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
    data: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
  }

  fn poll_flush(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
  ) -> Poll<std::io::Result<()>> {
    std::pin::Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_shutdown(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
  ) -> Poll<std::io::Result<()>> {
    std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
  }
}

/// 处理一条 HTTP/2 连接（TLS ALPN h2 或 h2c）。
pub(crate) async fn serve_h2_connection<S>(
  core: ServerCore,
  io: S,
  scheme: &'static str,
  peer_ip: IpAddr,
  protocol: &'static str,
) where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let cfg = core.http2_config();
  if !cfg.enabled {
    return;
  }
  let mut builder = h2::server::Builder::new();
  builder
    .max_concurrent_streams(cfg.max_concurrent_streams)
    .max_header_list_size(cfg.max_header_list_size);
  if cfg.enable_connect_protocol {
    builder.enable_connect_protocol();
  }
  let mut conn = match builder.handshake(io).await {
    Ok(c) => c,
    Err(e) => {
      tracing::debug!("http2 handshake failed ({protocol}): {e}");
      return;
    }
  };
  while let Some(result) = conn.accept().await {
    match result {
      Ok((request, respond)) => {
        let core = core.clone();
        tokio::spawn(async move {
          handle_h2_request(core, request, respond, scheme, peer_ip, protocol).await;
        });
      }
      Err(e) => {
        tracing::debug!("http2 connection ended ({protocol}): {e}");
        break;
      }
    }
  }
}

fn token_char(b: u8) -> bool {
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
}

fn valid_header_name(s: &str) -> bool {
  !s.is_empty() && s.len() <= 128 && s.bytes().all(token_char)
}

fn valid_header_value(v: &str) -> bool {
  !v.bytes()
    .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7f)
}

fn status_reason(status: u16) -> &'static str {
  match status {
    200 => "OK",
    204 => "No Content",
    301 => "Moved Permanently",
    302 => "Found",
    303 => "See Other",
    307 => "Temporary Redirect",
    308 => "Permanent Redirect",
    400 => "Bad Request",
    401 => "Unauthorized",
    403 => "Forbidden",
    404 => "Not Found",
    405 => "Method Not Allowed",
    408 => "Request Timeout",
    413 => "Payload Too Large",
    414 => "URI Too Long",
    417 => "Expectation Failed",
    421 => "Misdirected Request",
    429 => "Too Many Requests",
    431 => "Request Header Fields Too Large",
    500 => "Internal Server Error",
    501 => "Not Implemented",
    502 => "Bad Gateway",
    503 => "Service Unavailable",
    504 => "Gateway Timeout",
    505 => "HTTP Version Not Supported",
    _ => "",
  }
}

fn build_h2_response(status: u16, headers: &[(String, String)]) -> Result<Response<()>, String> {
  let code = StatusCode::from_u16(status).map_err(|_| "invalid status".to_string())?;
  let mut map = HeaderMap::new();
  for (name, value) in headers {
    let lower = name.to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "connection"
        | "keep-alive"
        | "proxy-connection"
        | "transfer-encoding"
        | "upgrade"
        | "te"
        | "trailer"
    ) {
      continue;
    }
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

type ParsedHttp1Response = (u16, Vec<(String, String)>, Bytes);

fn parse_http1_response(bytes: &[u8]) -> Result<ParsedHttp1Response, String> {
  let pos = bytes
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .ok_or_else(|| "invalid http1 response".to_string())?;
  let text = std::str::from_utf8(&bytes[..pos]).map_err(|_| "non-utf8 response".to_string())?;
  let mut lines = text.split("\r\n");
  let status_line = lines.next().ok_or("missing status line")?;
  let mut parts = status_line.splitn(3, ' ');
  let version = parts.next().unwrap_or("");
  if !version.starts_with("HTTP/1.") {
    return Err("bad status line".into());
  }
  let status = parts
    .next()
    .and_then(|s| s.parse::<u16>().ok())
    .filter(|s| (100..=999).contains(s))
    .ok_or("bad status")?;
  let mut headers = Vec::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.push((k.trim().to_string(), v.trim().to_string()));
    }
  }
  Ok((status, headers, Bytes::copy_from_slice(&bytes[pos + 4..])))
}

async fn send_h2_http1_bytes(
  respond: &mut SendResponse<Bytes>,
  bytes: &[u8],
) -> Result<(), String> {
  let (status, headers, body) = parse_http1_response(bytes)?;
  let resp = build_h2_response(status, &headers)?;
  if body.is_empty() {
    respond
      .send_response(resp, true)
      .map_err(|e| e.to_string())?;
    return Ok(());
  }
  let mut stream = respond
    .send_response(resp, false)
    .map_err(|e| e.to_string())?;
  send_h2_data(&mut stream, body, true).await
}

pub(crate) async fn send_h2_error(
  respond: &mut SendResponse<Bytes>,
  status: u16,
  extra: &[(&str, &str)],
  request_id: Option<&str>,
) {
  let bytes = access::error_response(status, status_reason(status), extra, request_id);
  let _ = send_h2_http1_bytes(respond, &bytes).await;
}

async fn send_h2_data(
  stream: &mut SendStream<Bytes>,
  data: Bytes,
  end_stream: bool,
) -> Result<(), String> {
  if data.is_empty() {
    if end_stream {
      stream
        .send_data(Bytes::new(), true)
        .map_err(|e| e.to_string())?;
    }
    return Ok(());
  }
  let total = data.len();
  let mut offset = 0usize;
  while offset < total {
    let remaining = total - offset;
    stream.reserve_capacity(remaining);
    let cap = poll_fn(|cx| match stream.poll_capacity(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
      Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e.to_string())),
      Poll::Ready(None) => Poll::Ready(Ok(0)),
    })
    .await?;
    if cap == 0 {
      return Err("h2 stream closed before response body finished".into());
    }
    let take = remaining.min(cap);
    let end = end_stream && offset + take == total;
    stream
      .send_data(data.slice(offset..offset + take), end)
      .map_err(|e| e.to_string())?;
    offset += take;
  }
  Ok(())
}

fn headers_estimate(headers: &[(String, String)]) -> u64 {
  headers
    .iter()
    .map(|(k, v)| k.len() as u64 + v.len() as u64 + 4)
    .sum()
}

fn set_inspector_response_from_headers(
  plan: &ForwardPlan,
  status: u16,
  headers: &[(String, String)],
) {
  if let Some(id) = plan.event_id {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", status_reason(status));
    for (k, v) in headers {
      head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let map = parse_headers_from_head(head.as_bytes(), plan.inspector.config().capture_headers);
    plan.inspector.set_response(id, status, map);
  }
}

struct ParsedH2Request {
  parsed: crate::http_proxy::ParsedRequest,
  head: Vec<u8>,
}

fn parse_h2_request(
  request: &Request<RecvStream>,
) -> Result<(ParsedH2Request, String, String), (u16, &'static str)> {
  let method = request.method().as_str().to_string();
  if method.is_empty()
    || method.len() > 32
    || !method.bytes().all(token_char)
    || method.eq_ignore_ascii_case("CONNECT")
  {
    return Err((405, "CONNECT/unsupported method over HTTP/2"));
  }
  let uri = request.uri();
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
  let mut headers: Vec<(String, String)> = vec![("Host".to_string(), authority.clone())];
  let mut content_length: Option<u64> = None;
  for (name, value) in request.headers() {
    let lower = name.as_str().to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    ) {
      return Err((400, "connection-specific header forbidden in HTTP/2"));
    }
    if lower == "te" {
      let Ok(v) = value.to_str() else {
        return Err((400, "invalid te header"));
      };
      if !v.eq_ignore_ascii_case("trailers") {
        return Err((400, "te must be trailers in HTTP/2"));
      }
      headers.push(("te".to_string(), "trailers".to_string()));
      continue;
    }
    let Ok(v) = value.to_str() else {
      return Err((400, "non-UTF8 request header"));
    };
    if !valid_header_name(&lower) || !valid_header_value(v) {
      return Err((400, "invalid HTTP/2 header"));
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
    headers.push((lower, v.to_string()));
  }
  // 保留 Host 在 parsed.headers 供上游 HTTP/1.1 翻译与策略使用；h2 上游会移除 Host 并使用 :authority。
  let mut head = format!("{method} {target} HTTP/1.1\r\n");
  for (k, v) in &headers {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  if head.len() > crate::http_proxy::MAX_HEAD_SIZE {
    return Err((431, "request headers too large"));
  }
  let parsed = crate::http_proxy::ParsedRequest {
    method,
    target,
    path,
    query,
    headers,
    host_header: Some(authority.clone()),
    host: Some(host.clone()),
    keep_alive: true,
    upgrade: false,
    expect_continue: false,
    body: crate::http_proxy::RequestBody::Chunked,
    record_method: None,
    upgrade_name: None,
  };
  Ok((
    ParsedH2Request {
      parsed,
      head: head.into_bytes(),
    },
    host,
    authority,
  ))
}

async fn handle_h2_request(
  core: ServerCore,
  request: Request<RecvStream>,
  mut respond: SendResponse<Bytes>,
  scheme: &'static str,
  peer_ip: IpAddr,
  protocol: &'static str,
) {
  if request.method() == http::Method::CONNECT {
    let proto = request
      .extensions()
      .get::<h2::ext::Protocol>()
      .map(|p| p.as_str().to_string());
    match proto.as_deref() {
      Some("websocket") => {
        if !core.http2_config().enable_connect_protocol {
          send_h2_error(&mut respond, 405, &[], None).await;
          return;
        }
        let ws = match crate::websocket::parse_h2_ws_request(&request) {
          Ok(w) => w,
          Err((status, msg)) => {
            tracing::debug!("http2 websocket bad request: {msg}");
            send_h2_error(&mut respond, status, &[], None).await;
            return;
          }
        };
        let key_and_terminate = core
          .route_for_request(scheme, &ws.host, &ws.parsed.path)
          .await;
        let Some((key, terminate)) = key_and_terminate else {
          let resp =
            record_route_not_found(&core, scheme, &ws.host, peer_ip, &ws.head, Some(protocol));
          let _ = send_h2_http1_bytes(&mut respond, &resp).await;
          return;
        };
        if scheme == "https" && !terminate {
          send_h2_error(&mut respond, 421, &[], None).await;
          return;
        }
        let receiver = request.into_body();
        let outcome = evaluate_terminated_request(
          &core,
          &key,
          scheme,
          &ws.host,
          peer_ip,
          &ws.parsed,
          &ws.head,
          Some(protocol),
        )
        .await;
        match outcome {
          HttpEvalOutcome::Respond(bytes) => {
            let _ = send_h2_http1_bytes(&mut respond, &bytes).await;
          }
          HttpEvalOutcome::Forward(plan) => {
            crate::websocket::serve_h2_ws(core, key, *plan, ws, receiver, respond, protocol).await;
          }
        }
        return;
      }
      Some(_) => {
        send_h2_error(&mut respond, 501, &[], None).await;
        return;
      }
      None => {
        crate::connect::handle_h2_connect(core, request, respond, peer_ip, protocol).await;
        return;
      }
    }
  }
  let (parsed_h2, host, _authority) = match parse_h2_request(&request) {
    Ok(v) => v,
    Err((status, msg)) => {
      tracing::debug!("http2 bad request: {msg}");
      send_h2_error(&mut respond, status, &[], None).await;
      return;
    }
  };
  let key_and_terminate = core
    .route_for_request(scheme, &host, &parsed_h2.parsed.path)
    .await;
  let Some((key, terminate)) = key_and_terminate else {
    let resp = record_route_not_found(
      &core,
      scheme,
      &host,
      peer_ip,
      &parsed_h2.head,
      Some(protocol),
    );
    let _ = send_h2_http1_bytes(&mut respond, &resp).await;
    return;
  };
  if scheme == "https" && !terminate {
    send_h2_error(&mut respond, 421, &[], None).await;
    return;
  }
  let receiver = request.into_body();
  let outcome = evaluate_terminated_request(
    &core,
    &key,
    scheme,
    &host,
    peer_ip,
    &parsed_h2.parsed,
    &parsed_h2.head,
    Some(protocol),
  )
  .await;
  match outcome {
    HttpEvalOutcome::Respond(bytes) => {
      let _ = send_h2_http1_bytes(&mut respond, &bytes).await;
    }
    HttpEvalOutcome::Forward(plan) => {
      forward_h2_request(
        &core,
        &key,
        *plan,
        parsed_h2.parsed,
        receiver,
        respond,
        protocol,
      )
      .await;
    }
  }
}

fn is_grpc(headers: &[(String, String)]) -> bool {
  headers.iter().any(|(k, v)| {
    k.eq_ignore_ascii_case("content-type")
      && v
        .trim()
        .to_ascii_lowercase()
        .starts_with("application/grpc")
  })
}

fn finish_h2_event(
  plan: &ForwardPlan,
  status: Option<u16>,
  req_bytes: u64,
  resp_bytes: u64,
  error: Option<String>,
) {
  if let (Some(id), Some(status)) = (plan.event_id, status) {
    plan.inspector.set_response(id, status, None);
  }
  finish_http_event(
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

fn part_request_bytes(plan: &ForwardPlan, body: u64) -> u64 {
  plan.upstream_head.len() as u64 + body
}

async fn forward_h2_request(
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  parsed: crate::http_proxy::ParsedRequest,
  mut receiver: RecvStream,
  mut respond: SendResponse<Bytes>,
  protocol: &'static str,
) {
  if !plan.rule.upstream_http2 && is_grpc(&parsed.headers) {
    let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
    finish_h2_event(
      &plan,
      Some(502),
      part_request_bytes(&plan, 0),
      0,
      Some("grpc requires upstream_http2=true".into()),
    );
    return;
  }
  if plan.rule.upstream_http2 {
    forward_h2_to_h2(core, key, plan, parsed, receiver, respond, protocol).await;
  } else {
    forward_h2_to_h1(core, key, plan, parsed, &mut receiver, respond, protocol).await;
  }
}

fn h2_acquire_error(
  e: &crate::upstream_pool::AcquireError,
) -> (u16, Vec<(&'static str, &'static str)>, String) {
  match e.flow_error() {
    Some("no healthy member") => (
      503,
      vec![("retry-after", "1")],
      format!("flow open failed: {}", e.message()),
    ),
    Some("client quota exceeded") => (
      429,
      Vec::new(),
      format!("flow open failed: {}", e.message()),
    ),
    Some(_) => (
      502,
      Vec::new(),
      format!("flow open failed: {}", e.message()),
    ),
    None => (
      502,
      Vec::new(),
      format!("upstream connect failed: {}", e.message()),
    ),
  }
}

#[allow(clippy::too_many_arguments)]
async fn forward_h2_to_h1(
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  parsed: crate::http_proxy::ParsedRequest,
  receiver: &mut RecvStream,
  mut respond: SendResponse<Bytes>,
  _protocol: &'static str,
) {
  let content_length: Option<u64> = parsed
    .headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    .and_then(|(_, v)| v.trim().parse::<u64>().ok());
  let request_ended = receiver.is_end_stream();
  let chunked_translate = content_length.is_none() && !request_ended;

  let mut upstream_head = plan.upstream_head.clone();
  if chunked_translate {
    // 在最终空行前插入 Transfer-Encoding: chunked。
    if let Some(pos) = upstream_head.windows(4).rposition(|w| w == b"\r\n\r\n") {
      let mut next = Vec::with_capacity(upstream_head.len() + 30);
      next.extend_from_slice(&upstream_head[..pos + 2]);
      next.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
      next.extend_from_slice(b"\r\n");
      upstream_head = next;
    }
  }
  let idempotent =
    matches!(parsed.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE") && request_ended;
  let request_host = parsed.host.as_deref();
  let mut lease = match crate::upstream_pool::acquire_h1_upstream(
    core,
    key,
    &plan.rule,
    request_host,
    plan.request_id.as_deref(),
    plan.trace.trace_id.as_deref(),
    true,
  )
  .await
  {
    Ok(l) => l,
    Err(e) => {
      if e.is_alpn_mismatch() {
        core.record_upstream_alpn_mismatch(&plan.tunnel);
      }
      let (status, extra, msg) = h2_acquire_error(&e);
      let _ = send_h2_error(&mut respond, status, &extra, plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(status),
        part_request_bytes(&plan, 0),
        0,
        Some(msg),
      );
      return;
    }
  };
  let mut req_bytes = 0u64;
  let mut retried = false;
  loop {
    match lease.write_all(&upstream_head).await {
      Ok(()) => {
        req_bytes += upstream_head.len() as u64;
        break;
      }
      Err(e) => {
        let reused = lease.reused();
        lease.mark_failed();
        if reused && !retried && idempotent {
          retried = true;
          lease.release(false);
          lease = match crate::upstream_pool::acquire_h1_upstream(
            core,
            key,
            &plan.rule,
            request_host,
            plan.request_id.as_deref(),
            plan.trace.trace_id.as_deref(),
            false,
          )
          .await
          {
            Ok(l) => l,
            Err(e2) => {
              if e2.is_alpn_mismatch() {
                core.record_upstream_alpn_mismatch(&plan.tunnel);
              }
              let (status, extra, msg) = h2_acquire_error(&e2);
              let _ = send_h2_error(&mut respond, status, &extra, plan.request_id.as_deref()).await;
              finish_h2_event(
                &plan,
                Some(status),
                part_request_bytes(&plan, 0),
                0,
                Some(msg),
              );
              return;
            }
          };
          continue;
        }
        lease.release(false);
        let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some(format!("upstream write failed: {e}")),
        );
        return;
      }
    }
  }
  if lease.reused()
    && let Some(id) = plan.event_id
  {
    plan.inspector.set_upstream_reused(id, true);
  }
  let flow = &mut lease;

  // 转发请求体到 HTTP/1.1 上游（chunked 或固定 CL）。
  let mut body_total = 0u64;
  let mut body_error: Option<String> = None;
  loop {
    match receiver.data().await {
      Some(Ok(chunk)) => {
        let len = chunk.len();
        let _ = receiver.flow_control().release_capacity(len);
        if len == 0 {
          continue;
        }
        if let Some(cl) = content_length
          && body_total + len as u64 > cl
        {
          body_error = Some("request body exceeds content-length".into());
          break;
        }
        if chunked_translate {
          let head = format!("{:x}\r\n", len);
          if let Err(e) = flow.write_all(head.as_bytes()).await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
            break;
          }
          if let Err(e) = flow.write_all(&chunk).await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
            break;
          }
          if let Err(e) = flow.write_all(b"\r\n").await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
            break;
          }
          req_bytes += head.len() as u64 + len as u64 + 2;
        } else if let Err(e) = flow.write_all(&chunk).await {
          flow.mark_failed();
          body_error = Some(format!("upstream write failed: {e}"));
          break;
        } else {
          req_bytes += len as u64;
        }
        body_total += len as u64;
      }
      Some(Err(e)) => {
        body_error = Some(format!("request body error: {e}"));
        break;
      }
      None => break,
    }
  }
  if body_error.is_none() {
    let trailers = match receiver.trailers().await {
      Ok(t) => t,
      Err(e) => {
        body_error = Some(format!("request trailers error: {e}"));
        None
      }
    };
    if body_error.is_none() && chunked_translate {
      if let Some(trailers) = trailers.filter(|t| !t.is_empty()) {
        let mut chunk_tail = String::from("0\r\n");
        for (name, value) in trailers.iter() {
          let Ok(v) = value.to_str() else {
            body_error = Some("non-UTF8 request trailer".into());
            break;
          };
          chunk_tail.push_str(&format!("{}: {}\r\n", name.as_str(), v));
        }
        chunk_tail.push_str("\r\n");
        if body_error.is_none() {
          if let Err(e) = flow.write_all(chunk_tail.as_bytes()).await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
          } else {
            req_bytes += chunk_tail.len() as u64;
          }
        }
      } else if let Err(e) = flow.write_all(b"0\r\n\r\n").await {
        flow.mark_failed();
        body_error = Some(format!("upstream write failed: {e}"));
      } else {
        req_bytes += 5;
      }
    }
  }
  if body_error.is_none()
    && let Some(cl) = content_length
    && body_total != cl
  {
    body_error = Some("request body shorter than content-length".into());
  }
  if let Some(err) = body_error {
    let _ = send_h2_error(&mut respond, 400, &[], plan.request_id.as_deref()).await;
    finish_h2_event(&plan, Some(400), req_bytes, 0, Some(err));
    return;
  }

  // 读取上游 HTTP/1.1 响应头。
  let mut rbuf = FlowBuf::new();
  let (head, framing, upstream_http10) = loop {
    let raw = match rbuf.read_head(flow).await {
      Ok(Some(raw)) => raw,
      Ok(None) => {
        flow.mark_failed();
        let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some("upstream closed without response".into()),
        );
        return;
      }
      Err(e) => {
        flow.mark_failed();
        let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some(format!("response head failed: {e}")),
        );
        return;
      }
    };
    let upstream_http10 = raw.starts_with(b"HTTP/1.0");
    let (head, framing) = match parse_response_head(&raw, parsed.is_head()) {
      Ok(v) => v,
      Err(e) => {
        flow.mark_failed();
        let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some(format!("invalid response: {e}")),
        );
        return;
      }
    };
    if (100..200).contains(&head.status) && head.status != 101 {
      continue;
    }
    break (head, framing, upstream_http10);
  };
  if head.status == 101 {
    flow.mark_failed();
    let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
    finish_h2_event(
      &plan,
      Some(502),
      req_bytes,
      0,
      Some("upstream 101 upgrade not supported over HTTP/2".into()),
    );
    return;
  }
  let status = head.status;
  let out_headers = transform_response_headers(&head, plan.request_id.as_deref(), &plan.rule);
  set_inspector_response_from_headers(&plan, status, &out_headers);
  let header_bytes = headers_estimate(&out_headers);
  let resp = match build_h2_response(status, &out_headers) {
    Ok(r) => r,
    Err(e) => {
      flow.mark_failed();
      let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(status),
        req_bytes,
        header_bytes,
        Some(format!("invalid response headers: {e}")),
      );
      return;
    }
  };

  let response_reusable = !matches!(framing, ResponseFraming::UntilEof);
  let no_body = matches!(framing, ResponseFraming::NoBody | ResponseFraming::Fixed(0));
  if no_body {
    if let Err(e) = respond.send_response(resp, true) {
      finish_h2_event(
        &plan,
        Some(status),
        req_bytes,
        header_bytes,
        Some(format!("visitor response failed: {e}")),
      );
      lease.release(false);
      return;
    }
    finish_h2_event(&plan, Some(status), req_bytes, header_bytes, None);
    let leftover = rbuf.take_remaining();
    let reusable = lease.is_pooled()
      && !lease.failed_flag()
      && upstream_response_keep_alive(upstream_http10, &head.headers)
      && leftover.is_empty();
    lease.release(reusable);
    return;
  }
  let mut stream = match respond.send_response(resp, false) {
    Ok(s) => s,
    Err(e) => {
      finish_h2_event(
        &plan,
        Some(status),
        req_bytes,
        header_bytes,
        Some(format!("visitor response failed: {e}")),
      );
      lease.release(false);
      return;
    }
  };
  let mut resp_bytes = header_bytes;
  let mut error: Option<String> = None;
  match framing {
    ResponseFraming::Fixed(mut remaining) => {
      while remaining > 0 {
        let want = remaining.min(64 * 1024) as usize;
        match rbuf.read_up_to(flow, want).await {
          Ok(Some(chunk)) => {
            let len = chunk.len() as u64;
            if let Err(e) = send_h2_data(&mut stream, Bytes::from(chunk), false).await {
              error = Some(format!("visitor write failed: {e}"));
              break;
            }
            resp_bytes += len;
            remaining -= len;
          }
          Ok(None) => {
            flow.mark_failed();
            error = Some("unexpected eof in response body".into());
            break;
          }
          Err(e) => {
            error = Some(format!("response body failed: {e}"));
            break;
          }
        }
      }
      if error.is_none()
        && let Err(e) = send_h2_data(&mut stream, Bytes::new(), true).await
      {
        error = Some(format!("visitor end stream failed: {e}"));
      }
    }
    ResponseFraming::Chunked => {
      let mut trailers_count = 0usize;
      loop {
        let line = match rbuf.read_line(flow, MAX_LINE_SIZE).await {
          Ok(l) => l,
          Err(e) => {
            error = Some(format!("chunk line failed: {e}"));
            break;
          }
        };
        let text = String::from_utf8_lossy(&line);
        let size_part = text
          .trim_end_matches("\r\n")
          .split(';')
          .next()
          .unwrap_or("")
          .trim();
        let size = match usize::from_str_radix(size_part, 16) {
          Ok(n) => n,
          Err(_) => {
            error = Some("invalid response chunk size".into());
            break;
          }
        };
        if size == 0 {
          let mut trailers_map = HeaderMap::new();
          loop {
            trailers_count += 1;
            if trailers_count > TRAILERS_MAX {
              error = Some("too many response trailers".into());
              break;
            }
            let tline = match rbuf.read_line(flow, MAX_LINE_SIZE).await {
              Ok(l) => l,
              Err(e) => {
                error = Some(format!("response trailer failed: {e}"));
                break;
              }
            };
            if tline == b"\r\n" {
              break;
            }
            let ttext = String::from_utf8_lossy(&tline);
            let trimmed = ttext.trim_end_matches("\r\n");
            let Some((name, value)) = trimmed.split_once(':') else {
              error = Some("invalid response trailer".into());
              break;
            };
            let lower = name.trim().to_ascii_lowercase();
            if !valid_header_name(&lower) || !valid_header_value(value.trim()) {
              error = Some("invalid response trailer header".into());
              break;
            }
            if let (Ok(hn), Ok(hv)) = (
              HeaderName::from_bytes(lower.as_bytes()),
              HeaderValue::from_str(value.trim()),
            ) {
              trailers_map.append(hn, hv);
            }
          }
          if error.is_none() {
            if trailers_map.is_empty() {
              if let Err(e) = send_h2_data(&mut stream, Bytes::new(), true).await {
                error = Some(format!("visitor end stream failed: {e}"));
              }
            } else {
              if let Err(e) = stream.send_trailers(trailers_map) {
                error = Some(format!("visitor trailers failed: {e}"));
              }
            }
          }
          break;
        }
        let chunk = match rbuf.read_exact_bytes(flow, size).await {
          Ok(c) => c,
          Err(e) => {
            error = Some(format!("response body failed: {e}"));
            break;
          }
        };
        let len = chunk.len() as u64;
        if let Err(e) = send_h2_data(&mut stream, Bytes::from(chunk), false).await {
          error = Some(format!("visitor write failed: {e}"));
          break;
        }
        resp_bytes += len;
        let crlf = match rbuf.read_line(flow, 2).await {
          Ok(l) => l,
          Err(e) => {
            error = Some(format!("response chunk terminator failed: {e}"));
            break;
          }
        };
        if crlf != b"\r\n" {
          error = Some("invalid response chunk terminator".into());
          break;
        }
      }
    }
    ResponseFraming::UntilEof => loop {
      match rbuf.read_up_to(flow, 64 * 1024).await {
        Ok(Some(chunk)) => {
          let len = chunk.len() as u64;
          if let Err(e) = send_h2_data(&mut stream, Bytes::from(chunk), false).await {
            error = Some(format!("visitor write failed: {e}"));
            break;
          }
          resp_bytes += len;
        }
        Ok(None) => {
          if let Err(e) = send_h2_data(&mut stream, Bytes::new(), true).await {
            error = Some(format!("visitor end stream failed: {e}"));
          }
          break;
        }
        Err(e) => {
          error = Some(format!("response body failed: {e}"));
          break;
        }
      }
    },
    ResponseFraming::NoBody => {}
  }
  if error.is_some() {
    flow.mark_failed();
  }
  finish_h2_event(&plan, Some(status), req_bytes, resp_bytes, error);
  let leftover = rbuf.take_remaining();
  let reusable = lease.is_pooled()
    && !lease.failed_flag()
    && response_reusable
    && upstream_response_keep_alive(upstream_http10, &head.headers)
    && leftover.is_empty();
  lease.release(reusable);
  let _ = _protocol;
}

fn strip_trailers_map(mut map: HeaderMap) -> HeaderMap {
  // 仅拒绝连接相关/伪头（h2 库已规范化）；保留其它 trailer 头。
  map.remove("connection");
  map
}

fn build_h2_upstream_request(
  plan: &ForwardPlan,
  parsed: &crate::http_proxy::ParsedRequest,
) -> Result<Request<()>, String> {
  let text = std::str::from_utf8(&plan.upstream_head).map_err(|_| "upstream head not utf8")?;
  let mut lines = text.split("\r\n");
  let req_line = lines.next().ok_or("missing request line")?;
  let mut parts = req_line.split(' ');
  let _method = parts.next();
  let _target = parts.next();
  let _version = parts.next();
  if _method.is_none() || _target.is_none() || _version.is_none() {
    return Err("invalid upstream request line".into());
  }
  let mut host: Option<String> = None;
  let mut map = HeaderMap::new();
  for line in lines {
    if line.is_empty() {
      break;
    }
    let (name, value) = line.split_once(':').ok_or("bad upstream header")?;
    let lower = name.trim().to_ascii_lowercase();
    let value = value.trim();
    if lower == "host" {
      host = Some(value.to_string());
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
    if matches!(
      lower.as_str(),
      "connection"
        | "keep-alive"
        | "proxy-connection"
        | "transfer-encoding"
        | "upgrade"
        | "trailer"
    ) {
      continue;
    }
    if !valid_header_name(&lower) || !valid_header_value(value) {
      return Err(format!("invalid upstream header {name:?}"));
    }
    let hn = HeaderName::from_bytes(lower.as_bytes()).map_err(|e| e.to_string())?;
    let hv = HeaderValue::from_str(value).map_err(|e| e.to_string())?;
    map.append(hn, hv);
  }
  let authority = host
    .or_else(|| parsed.host_header.clone())
    .ok_or("upstream request missing host")?;
  let scheme = match plan.rule.upstream_scheme {
    intrax_core::config::UpstreamScheme::Http => "http",
    intrax_core::config::UpstreamScheme::Https => "https",
  };
  let uri: Uri = format!("{scheme}://{authority}{}", parsed.target)
    .parse()
    .map_err(|e| format!("invalid upstream uri: {e}"))?;
  let mut req = Request::builder()
    .method(parsed.method.as_str())
    .uri(uri)
    .body(())
    .map_err(|e| e.to_string())?;
  *req.headers_mut() = map;
  Ok(req)
}

async fn send_h2_client_data(
  stream: &mut SendStream<Bytes>,
  data: Bytes,
  end_stream: bool,
) -> Result<(), String> {
  if data.is_empty() {
    if end_stream {
      stream
        .send_data(Bytes::new(), true)
        .map_err(|e| e.to_string())?;
    }
    return Ok(());
  }
  let total = data.len();
  let mut offset = 0usize;
  while offset < total {
    let remaining = total - offset;
    stream.reserve_capacity(remaining);
    let cap = poll_fn(|cx| match stream.poll_capacity(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
      Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e.to_string())),
      Poll::Ready(None) => Poll::Ready(Ok(0)),
    })
    .await?;
    if cap == 0 {
      return Err("upstream h2 send stream closed".into());
    }
    let take = remaining.min(cap);
    let end = end_stream && offset + take == total;
    stream
      .send_data(data.slice(offset..offset + take), end)
      .map_err(|e| e.to_string())?;
    offset += take;
  }
  Ok(())
}

fn h2_header_pairs(map: &HeaderMap) -> Result<Vec<(String, String)>, String> {
  let mut out = Vec::new();
  for (name, value) in map.iter() {
    let lower = name.as_str().to_ascii_lowercase();
    let v = value
      .to_str()
      .map_err(|_| format!("non-UTF8 upstream header {lower}"))?;
    if !valid_header_name(&lower) || !valid_header_value(v) {
      return Err(format!("invalid upstream response header {lower}"));
    }
    out.push((lower, v.to_string()));
  }
  Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn forward_h2_to_h2(
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  parsed: crate::http_proxy::ParsedRequest,
  mut receiver: RecvStream,
  mut respond: SendResponse<Bytes>,
  _protocol: &'static str,
) {
  if let Err(e) = build_h2_upstream_request(&plan, &parsed) {
    let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
    finish_h2_event(&plan, Some(502), 0, 0, Some(e));
    return;
  }
  let request_end = receiver.is_end_stream();
  let request_host = parsed.host.as_deref();
  let idempotent = matches!(parsed.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
  let mut lease = match crate::upstream_pool::acquire_h2_upstream(
    core,
    key,
    &plan.rule,
    request_host,
    plan.request_id.as_deref(),
    plan.trace.trace_id.as_deref(),
    true,
  )
  .await
  {
    Ok(l) => l,
    Err(e) => {
      if e.is_alpn_mismatch() {
        core.record_upstream_alpn_mismatch(&plan.tunnel);
      }
      let (status, extra, msg) = h2_acquire_error(&e);
      let _ = send_h2_error(&mut respond, status, &extra, plan.request_id.as_deref()).await;
      finish_h2_event(&plan, Some(status), 0, 0, Some(msg));
      return;
    }
  };
  let mut retried = false;
  let (response_fut, mut up_send) = loop {
    let send_req = match lease.send_handle() {
      Some(s) => s,
      None => {
        lease.mark_failed();
        if lease.reused() && !retried && idempotent && request_end {
          retried = true;
          lease.discard();
          lease = match crate::upstream_pool::acquire_h2_upstream(
            core,
            key,
            &plan.rule,
            request_host,
            plan.request_id.as_deref(),
            plan.trace.trace_id.as_deref(),
            false,
          )
          .await
          {
            Ok(l) => l,
            Err(e) => {
              if e.is_alpn_mismatch() {
                core.record_upstream_alpn_mismatch(&plan.tunnel);
              }
              let (status, extra, msg) = h2_acquire_error(&e);
              let _ = send_h2_error(&mut respond, status, &extra, plan.request_id.as_deref()).await;
              finish_h2_event(&plan, Some(status), 0, 0, Some(msg));
              return;
            }
          };
          continue;
        }
        lease.discard();
        let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          0,
          0,
          Some("upstream h2 connection unavailable".into()),
        );
        return;
      }
    };
    let req = match build_h2_upstream_request(&plan, &parsed) {
      Ok(r) => r,
      Err(e) => {
        lease.discard();
        let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(&plan, Some(502), 0, 0, Some(e));
        return;
      }
    };
    let send_res = match send_req.ready().await {
      Ok(mut ready) => match ready.send_request(req, request_end) {
        Ok(v) => Ok(v),
        Err(e) => Err(format!("upstream h2 request failed: {e}")),
      },
      Err(e) => Err(format!("upstream h2 not ready: {e}")),
    };
    match send_res {
      Ok((response_fut, up_send)) => {
        if lease.reused()
          && let Some(id) = plan.event_id
        {
          plan.inspector.set_upstream_reused(id, true);
        }
        break (response_fut, up_send);
      }
      Err(msg) => {
        let reused = lease.reused();
        lease.mark_failed();
        if reused && !retried && idempotent && request_end {
          retried = true;
          lease.discard();
          lease = match crate::upstream_pool::acquire_h2_upstream(
            core,
            key,
            &plan.rule,
            request_host,
            plan.request_id.as_deref(),
            plan.trace.trace_id.as_deref(),
            false,
          )
          .await
          {
            Ok(l) => l,
            Err(e) => {
              if e.is_alpn_mismatch() {
                core.record_upstream_alpn_mismatch(&plan.tunnel);
              }
              let (status, extra, emsg) = h2_acquire_error(&e);
              let _ = send_h2_error(&mut respond, status, &extra, plan.request_id.as_deref()).await;
              finish_h2_event(&plan, Some(status), 0, 0, Some(emsg));
              return;
            }
          };
          continue;
        }
        lease.discard();
        let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(&plan, Some(502), 0, 0, Some(msg));
        return;
      }
    }
  };

  let req_body_bytes = Arc::new(AtomicU64::new(0));
  let req_body_bytes_task = req_body_bytes.clone();
  let cleanup_body = lease.cleanup_arc();
  let body_task = if request_end {
    None
  } else {
    Some(tokio::spawn(async move {
      let mut total = 0u64;
      loop {
        match receiver.data().await {
          Some(Ok(chunk)) => {
            let len = chunk.len();
            let _ = receiver.flow_control().release_capacity(len);
            if len == 0 {
              continue;
            }
            if let Err(e) = send_h2_client_data(&mut up_send, chunk, false).await {
              cleanup_body.mark_failed();
              return Err(e);
            }
            total += len as u64;
            req_body_bytes_task.store(total, Ordering::Relaxed);
          }
          Some(Err(e)) => return Err(format!("request body error: {e}")),
          None => break,
        }
      }
      match receiver.trailers().await {
        Ok(Some(trailers)) if !trailers.is_empty() => up_send
          .send_trailers(strip_trailers_map(trailers))
          .map_err(|e| e.to_string()),
        Ok(_) => send_h2_client_data(&mut up_send, Bytes::new(), true).await,
        Err(e) => Err(format!("request trailers error: {e}")),
      }
    }))
  };

  let response = match tokio::time::timeout(RESPONSE_HEAD_TIMEOUT, response_fut).await {
    Ok(Ok(r)) => r,
    Ok(Err(e)) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(502),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some(format!("upstream h2 response error: {e}")),
      );
      return;
    }
    Err(_) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(504),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some("upstream h2 response timed out".into()),
      );
      return;
    }
  };
  let status = response.status().as_u16();
  let upstream_headers = match h2_header_pairs(response.headers()) {
    Ok(h) => h,
    Err(e) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(502),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some(e),
      );
      return;
    }
  };
  let upstream_head = ResponseHead {
    status,
    reason: String::new(),
    headers: upstream_headers,
  };
  let out_headers =
    transform_response_headers(&upstream_head, plan.request_id.as_deref(), &plan.rule);
  set_inspector_response_from_headers(&plan, status, &out_headers);
  let header_bytes = headers_estimate(&out_headers);
  let out_resp = match build_h2_response(status, &out_headers) {
    Ok(r) => r,
    Err(e) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_h2_error(&mut respond, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(502),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some(e),
      );
      return;
    }
  };
  let mut visitor_stream = match respond.send_response(out_resp, false) {
    Ok(s) => s,
    Err(e) => {
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      finish_h2_event(
        &plan,
        Some(status),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        header_bytes,
        Some(format!("visitor response failed: {e}")),
      );
      return;
    }
  };
  let mut resp_bytes = header_bytes;
  let mut body_recv = response.into_body();
  let mut error: Option<String> = None;
  loop {
    match body_recv.data().await {
      Some(Ok(chunk)) => {
        let len = chunk.len();
        let _ = body_recv.flow_control().release_capacity(len);
        if len == 0 {
          continue;
        }
        if let Err(e) = send_h2_data(&mut visitor_stream, chunk, false).await {
          error = Some(format!("visitor write failed: {e}"));
          break;
        }
        resp_bytes += len as u64;
      }
      Some(Err(e)) => {
        lease.mark_failed();
        error = Some(format!("upstream h2 response body error: {e}"));
        break;
      }
      None => break,
    }
  }
  if error.is_none() {
    match body_recv.trailers().await {
      Ok(Some(trailers)) if !trailers.is_empty() => {
        if let Err(e) = visitor_stream.send_trailers(strip_trailers_map(trailers)) {
          error = Some(format!("visitor trailers failed: {e}"));
        }
      }
      Ok(_) => {
        if let Err(e) = send_h2_data(&mut visitor_stream, Bytes::new(), true).await {
          error = Some(format!("visitor end stream failed: {e}"));
        }
      }
      Err(e) => {
        lease.mark_failed();
        error = Some(format!("upstream h2 trailers error: {e}"));
      }
    }
  }
  if let Some(t) = body_task {
    if t.is_finished() {
      match t.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
          if error.is_none() {
            error = Some(format!("request body error: {e}"));
          }
        }
        Err(_) => {}
      }
    } else {
      t.abort();
    }
  }
  let failed = error.is_some();
  if failed {
    // 已经发送响应头后出错，尽力重置 visitor stream。
    lease.mark_failed();
  }
  finish_h2_event(
    &plan,
    Some(status),
    part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
    resp_bytes,
    error,
  );
  if failed {
    lease.discard();
  } else {
    lease.release();
  }
}
