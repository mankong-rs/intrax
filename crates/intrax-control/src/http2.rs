//! v0.11：HTTP/2/gRPC 终结代理（HTTPS ALPN h2 与可选 h2c）。
//!
//! 每个 h2 stream 使用独立上游 flow；默认将请求翻译为 HTTP/1.1 上游，
//! `[access.tunnels] upstream_http2=true` 时通过 h2c prior knowledge 连接本地服务（gRPC/双向流）。

use std::future::poll_fn;
use std::net::IpAddr;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri};
use intrax_core::TunnelKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;

use crate::access;
use crate::http::{
  ForwardPlan, HttpEvalOutcome, evaluate_terminated_request, record_route_not_found,
};
use crate::http_proxy::{finish_http_event, parse_host_header};
use crate::inspector::parse_headers_from_head;
use crate::server::ServerCore;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub(crate) const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const TRAILERS_MAX: usize = 100;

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

pub(crate) fn token_char(b: u8) -> bool {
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

pub(crate) fn valid_header_name(s: &str) -> bool {
  !s.is_empty() && s.len() <= 128 && s.bytes().all(token_char)
}

pub(crate) fn valid_header_value(v: &str) -> bool {
  !v.bytes()
    .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7f)
}

pub(crate) fn status_reason(status: u16) -> &'static str {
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

pub(crate) fn build_h2_response(
  status: u16,
  headers: &[(String, String)],
) -> Result<Response<()>, String> {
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

pub(crate) fn parse_http1_response(bytes: &[u8]) -> Result<ParsedHttp1Response, String> {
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

pub(crate) async fn send_h2_data(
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

pub(crate) fn headers_estimate(headers: &[(String, String)]) -> u64 {
  headers
    .iter()
    .map(|(k, v)| k.len() as u64 + v.len() as u64 + 4)
    .sum()
}

pub(crate) fn set_inspector_response_from_headers(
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

pub(crate) fn is_grpc(headers: &[(String, String)]) -> bool {
  headers.iter().any(|(k, v)| {
    k.eq_ignore_ascii_case("content-type")
      && v
        .trim()
        .to_ascii_lowercase()
        .starts_with("application/grpc")
  })
}

pub(crate) fn finish_h2_event(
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

pub(crate) fn part_request_bytes(plan: &ForwardPlan, body: u64) -> u64 {
  plan.upstream_head.len() as u64 + body
}

async fn forward_h2_request(
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  parsed: crate::http_proxy::ParsedRequest,
  receiver: RecvStream,
  respond: SendResponse<Bytes>,
  protocol: &'static str,
) {
  let visitor = crate::http_visitor::VisitorConn::from_h2(receiver, respond);
  crate::http_visitor::forward_visitor_request(core, key, plan, parsed, visitor, protocol).await;
}

pub(crate) fn h2_acquire_error(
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

pub(crate) fn strip_trailers_map(mut map: HeaderMap) -> HeaderMap {
  // 仅拒绝连接相关/伪头（h2 库已规范化）；保留其它 trailer 头。
  map.remove("connection");
  map
}

pub(crate) fn build_h2_upstream_request(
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

pub(crate) async fn send_h2_client_data(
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

pub(crate) fn h2_header_pairs(map: &HeaderMap) -> Result<Vec<(String, String)>, String> {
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
