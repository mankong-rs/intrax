//! v0.10：完整 HTTP/1.1 终结代理：逐请求解析/策略、keep-alive、流式 body、
//! chunked/Content-Length 分帧、Upgrade 透传；每个上游请求使用独立 flow 且 Connection: close。

use std::net::IpAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use intrax_core::TunnelKey;
use intrax_core::config::TunnelAccessRule;
use intrax_io::error::IoError;
use intrax_io::forward::{is_peer_disconnect, is_peer_disconnect_io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::access;
use crate::http::{
  ForwardPlan, HttpEvalOutcome, evaluate_terminated_request, record_route_not_found,
};
use crate::inspector::{Inspector, parse_headers_from_head};
use crate::server::ServerCore;
use crate::upstream::UpstreamIo;

pub(crate) const MAX_HEAD_SIZE: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
pub(crate) const MAX_LINE_SIZE: usize = 8 * 1024;
const INITIAL_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
  Http10,
  Http11,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBody {
  None,
  Fixed(u64),
  Chunked,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedRequest {
  pub method: String,
  pub target: String,
  pub path: String,
  pub query: Option<String>,
  pub headers: Vec<(String, String)>,
  pub host_header: Option<String>,
  pub host: Option<String>,
  pub keep_alive: bool,
  pub upgrade: bool,
  pub expect_continue: bool,
  pub body: RequestBody,
  /// v0.12：Inspector 记录的方法（如 h2 Extended CONNECT 按 GET 评估但记录 CONNECT）。
  pub record_method: Option<String>,
  /// v0.12：Inspector 记录的升级类型（如 websocket）。
  pub upgrade_name: Option<String>,
}

impl ParsedRequest {
  pub fn is_head(&self) -> bool {
    self.method.eq_ignore_ascii_case("HEAD")
  }

  /// v0.19：Range 与 Upgrade 请求在自动模式下走独立数据连接，避免大响应占用交互 mux。
  pub fn prefers_direct_flow(&self) -> bool {
    self.upgrade
      || self.headers.iter().any(|(name, value)| {
        (name.eq_ignore_ascii_case("range") && !value.trim().is_empty())
          || (name.eq_ignore_ascii_case("upgrade") && !value.trim().is_empty())
      })
  }
}

fn header_token_char(b: u8) -> bool {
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

fn valid_header_name_str(s: &str) -> bool {
  !s.is_empty() && s.len() <= 128 && s.bytes().all(header_token_char)
}

pub(crate) fn parse_host_header(raw: &str) -> Option<String> {
  let v = raw.trim();
  if v.is_empty() || v.len() > 255 {
    return None;
  }
  let host = if let Some(stripped) = v.strip_prefix('[') {
    let end = stripped.find(']')?;
    let tail = &stripped[end + 1..];
    if !tail.is_empty() && !(tail.starts_with(':') && tail[1..].bytes().all(|b| b.is_ascii_digit()))
    {
      return None;
    }
    &v[..=end + 1]
  } else if let Some((h, p)) = v.rsplit_once(':') {
    if h.contains(':') {
      return None;
    }
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
    h
  } else {
    v
  };
  if host.is_empty()
    || host.len() > 255
    || !host
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':' | b'_'))
  {
    return None;
  }
  Some(host.to_ascii_lowercase())
}

/// 严格解析请求头；拒绝请求走私组合与非法 Header 语法。
pub(crate) fn parse_request_head(head: &[u8]) -> Result<ParsedRequest, (u16, &'static str)> {
  if head.len() > MAX_HEAD_SIZE || !head.ends_with(b"\r\n\r\n") {
    return Err((400, "Bad Request"));
  }
  let text = std::str::from_utf8(head).map_err(|_| (400, "Bad Request"))?;
  let block = &text[..text.len() - 4];
  let mut lines = block.split("\r\n");
  let request_line = lines.next().ok_or((400, "Bad Request"))?;
  if request_line
    .bytes()
    .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
  {
    return Err((400, "Bad Request"));
  }
  let parts: Vec<&str> = request_line.split(' ').collect();
  if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
    return Err((400, "Bad Request"));
  }
  let (method, target, version_str) = (parts[0], parts[1], parts[2]);
  if method.len() > 32 || !method.bytes().all(header_token_char) {
    return Err((400, "Bad Request"));
  }
  let is_connect = method.eq_ignore_ascii_case("CONNECT");
  if target.is_empty() || target.len() > 8192 || (!is_connect && !target.starts_with('/')) {
    return Err((400, "Bad Request"));
  }
  if target
    .bytes()
    .any(|b| b == b'#' || b == b'\\' || b < 0x20 || b == 0x7f)
  {
    return Err((400, "Bad Request"));
  }
  let (path, query) = if is_connect {
    if target.contains('?') {
      return Err((400, "Bad Request"));
    }
    ("/".to_string(), None)
  } else {
    match target.split_once('?') {
      Some((p, q)) => (p.to_string(), Some(q.to_string())),
      None => (target.to_string(), None),
    }
  };
  if !is_connect && (path.is_empty() || !path.starts_with('/')) {
    return Err((400, "Bad Request"));
  }
  let version = match version_str {
    "HTTP/1.1" => HttpVersion::Http11,
    "HTTP/1.0" => HttpVersion::Http10,
    v if v.starts_with("HTTP/") => return Err((505, "HTTP Version Not Supported")),
    _ => return Err((400, "Bad Request")),
  };

  let mut headers: Vec<(String, String)> = Vec::new();
  for line in lines {
    if line.is_empty() {
      return Err((400, "Bad Request"));
    }
    if line.starts_with(' ') || line.starts_with('\t') {
      return Err((400, "Bad Request"));
    }
    if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
      return Err((400, "Bad Request"));
    }
    if headers.len() >= MAX_HEADERS {
      return Err((400, "Bad Request"));
    }
    let (name, value) = line.split_once(':').ok_or((400, "Bad Request"))?;
    if !valid_header_name_str(name) {
      return Err((400, "Bad Request"));
    }
    let value = value.trim_matches([' ', '\t']).to_string();
    headers.push((name.to_string(), value));
  }

  let host_values: Vec<&str> = headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
    .map(|(_, v)| v.as_str())
    .collect();
  if host_values.len() != 1 {
    return Err((400, "Bad Request"));
  }
  let host_header = host_values[0].to_string();
  let host = parse_host_header(&host_header).ok_or((400, "Bad Request"))?;

  let connection_tokens: Vec<String> = headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
    .flat_map(|(_, v)| v.split(','))
    .map(|t| t.trim().to_ascii_lowercase())
    .filter(|t| !t.is_empty())
    .collect();
  let keep_alive = match version {
    HttpVersion::Http11 => !connection_tokens.iter().any(|t| t == "close"),
    HttpVersion::Http10 => connection_tokens.iter().any(|t| t == "keep-alive"),
  };
  let upgrade = connection_tokens.iter().any(|t| t == "upgrade")
    && headers
      .iter()
      .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && !v.is_empty());
  let upgrade_name = if upgrade
    && headers
      .iter()
      .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("websocket"))
  {
    Some("websocket".to_string())
  } else {
    None
  };

  let mut expect_continue = false;
  for (k, v) in &headers {
    if k.eq_ignore_ascii_case("expect") {
      if v.eq_ignore_ascii_case("100-continue") {
        expect_continue = true;
      } else {
        return Err((417, "Expectation Failed"));
      }
    }
  }

  let te_tokens: Vec<String> = headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    .flat_map(|(_, v)| v.split(','))
    .map(|t| t.trim().to_ascii_lowercase())
    .filter(|t| !t.is_empty())
    .collect();
  let cl_values: Vec<&str> = headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    .map(|(_, v)| v.as_str())
    .collect();
  let chunked = if !te_tokens.is_empty() {
    if !cl_values.is_empty() {
      return Err((400, "Bad Request"));
    }
    if te_tokens.len() == 1 && te_tokens[0] == "chunked" {
      true
    } else {
      return Err((501, "Not Implemented"));
    }
  } else {
    false
  };
  let mut content_length: Option<u64> = None;
  if !chunked && !cl_values.is_empty() {
    let mut parsed: Vec<u64> = Vec::new();
    for raw in cl_values {
      let v = raw.trim();
      if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err((400, "Bad Request"));
      }
      let n = v.parse::<u64>().map_err(|_| (400, "Bad Request"))?;
      parsed.push(n);
    }
    if parsed.windows(2).any(|w| w[0] != w[1]) {
      return Err((400, "Bad Request"));
    }
    content_length = parsed.first().copied();
  }
  let body = if chunked {
    RequestBody::Chunked
  } else if let Some(n) = content_length
    && n > 0
  {
    RequestBody::Fixed(n)
  } else {
    RequestBody::None
  };

  let _ = version;
  Ok(ParsedRequest {
    method: method.to_string(),
    target: target.to_string(),
    path,
    query,
    headers,
    host_header: Some(host_header),
    host: Some(host),
    keep_alive,
    upgrade,
    expect_continue,
    body,
    record_method: None,
    upgrade_name,
  })
}

struct ConnBuf<S> {
  io: S,
  buf: Vec<u8>,
  pos: usize,
}

#[derive(Debug)]
enum BodyErr {
  Visitor(String),
  Upstream(String),
}

#[derive(Debug)]
enum ResponseBodyError {
  Visitor(std::io::Error),
  Upstream(String),
}

impl std::fmt::Display for ResponseBodyError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Visitor(e) => write!(f, "visitor write failed: {e}"),
      Self::Upstream(e) => write!(f, "{e}"),
    }
  }
}

impl From<String> for ResponseBodyError {
  fn from(value: String) -> Self {
    Self::Upstream(value)
  }
}

impl std::fmt::Display for BodyErr {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      BodyErr::Visitor(e) => write!(f, "visitor: {e}"),
      BodyErr::Upstream(e) => write!(f, "upstream: {e}"),
    }
  }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ConnBuf<S> {
  fn new(io: S) -> Self {
    Self {
      io,
      buf: Vec::with_capacity(8192),
      pos: 0,
    }
  }

  fn available(&self) -> usize {
    self.buf.len().saturating_sub(self.pos)
  }

  fn compact(&mut self) {
    if self.pos > 8192 || self.pos == self.buf.len() {
      self.buf.drain(..self.pos);
      self.pos = 0;
    }
  }

  fn take_buffered(&mut self) -> Vec<u8> {
    let out = self.buf[self.pos..].to_vec();
    self.buf.clear();
    self.pos = 0;
    out
  }

  async fn write_all(&mut self, data: &[u8]) -> Result<(), IoError> {
    self.io.write_all(data).await.map_err(IoError::from)
  }

  async fn fill_timeout(&mut self, timeout: Duration) -> Result<usize, BodyErr> {
    self.compact();
    let mut tmp = [0u8; 8192];
    let n = match tokio::time::timeout(timeout, self.io.read(&mut tmp)).await {
      Ok(Ok(n)) => n,
      Ok(Err(e)) => return Err(BodyErr::Visitor(e.to_string())),
      Err(_) => return Err(BodyErr::Visitor("visitor read timed out".into())),
    };
    if n > 0 {
      self.buf.extend_from_slice(&tmp[..n]);
    }
    Ok(n)
  }

  async fn read_head(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, BodyErr> {
    loop {
      if let Some(rel) = self.buf[self.pos..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
      {
        let end = self.pos + rel + 4;
        let head = self.buf[self.pos..end].to_vec();
        self.pos = end;
        return Ok(Some(head));
      }
      if self.available() > MAX_HEAD_SIZE {
        return Err(BodyErr::Visitor("request head too large".into()));
      }
      let n = self.fill_timeout(timeout).await?;
      if n == 0 {
        if self.available() == 0 {
          return Ok(None);
        }
        return Err(BodyErr::Visitor("incomplete request head".into()));
      }
    }
  }

  async fn read_line(&mut self, max: usize, timeout: Duration) -> Result<Vec<u8>, BodyErr> {
    loop {
      if let Some(rel) = self.buf[self.pos..].windows(2).position(|w| w == b"\r\n") {
        let end = self.pos + rel + 2;
        let line = self.buf[self.pos..end].to_vec();
        self.pos = end;
        return Ok(line);
      }
      if self.available() > max {
        return Err(BodyErr::Visitor("line too long".into()));
      }
      let n = self.fill_timeout(timeout).await?;
      if n == 0 {
        return Err(BodyErr::Visitor("unexpected eof reading line".into()));
      }
    }
  }

  async fn forward_fixed_body<U: UpstreamIo>(
    &mut self,
    mut left: u64,
    flow: &mut U,
    req_bytes: &mut u64,
  ) -> Result<(), BodyErr> {
    while left > 0 {
      if self.available() == 0 {
        let got = self.fill_timeout(KEEP_ALIVE_IDLE_TIMEOUT).await?;
        if got == 0 {
          return Err(BodyErr::Visitor("unexpected eof in request body".into()));
        }
      }
      let take = (left as usize).min(self.available()).min(64 * 1024);
      let chunk = self.buf[self.pos..self.pos + take].to_vec();
      self.pos += take;
      left -= take as u64;
      flow.write_all(&chunk).await.map_err(|e| {
        flow.mark_failed();
        BodyErr::Upstream(e.to_string())
      })?;
      *req_bytes += take as u64;
    }
    Ok(())
  }

  async fn forward_chunked_body<U: UpstreamIo>(
    &mut self,
    flow: &mut U,
    req_bytes: &mut u64,
  ) -> Result<(), BodyErr> {
    let mut trailers = 0usize;
    loop {
      let line = self
        .read_line(MAX_LINE_SIZE, KEEP_ALIVE_IDLE_TIMEOUT)
        .await?;
      flow.write_all(&line).await.map_err(|e| {
        flow.mark_failed();
        BodyErr::Upstream(e.to_string())
      })?;
      *req_bytes += line.len() as u64;
      let text = String::from_utf8_lossy(&line);
      let size_part = text
        .trim_end_matches("\r\n")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
      let size = usize::from_str_radix(size_part, 16)
        .map_err(|_| BodyErr::Visitor("invalid chunk size".into()))?;
      if size == 0 {
        loop {
          trailers += 1;
          if trailers > 100 {
            return Err(BodyErr::Visitor("too many trailers".into()));
          }
          let tline = self
            .read_line(MAX_LINE_SIZE, KEEP_ALIVE_IDLE_TIMEOUT)
            .await?;
          flow.write_all(&tline).await.map_err(|e| {
            flow.mark_failed();
            BodyErr::Upstream(e.to_string())
          })?;
          *req_bytes += tline.len() as u64;
          if tline == b"\r\n" {
            return Ok(());
          }
        }
      }
      self
        .forward_fixed_body(size as u64, flow, req_bytes)
        .await?;
      let crlf = self.read_line(2, KEEP_ALIVE_IDLE_TIMEOUT).await?;
      if crlf != b"\r\n" {
        return Err(BodyErr::Visitor("invalid chunk terminator".into()));
      }
      flow.write_all(&crlf).await.map_err(|e| {
        flow.mark_failed();
        BodyErr::Upstream(e.to_string())
      })?;
      *req_bytes += 2;
    }
  }
}

pub(crate) struct FlowBuf {
  data: Vec<u8>,
  pos: usize,
}

impl FlowBuf {
  pub(crate) fn new() -> Self {
    Self {
      data: Vec::with_capacity(8192),
      pos: 0,
    }
  }

  fn available(&self) -> usize {
    self.data.len().saturating_sub(self.pos)
  }

  fn compact(&mut self) {
    if self.pos > 8192 || self.pos == self.data.len() {
      self.data.drain(..self.pos);
      self.pos = 0;
    }
  }

  pub(crate) fn take_remaining(&mut self) -> Vec<u8> {
    let out = self.data[self.pos..].to_vec();
    self.data.clear();
    self.pos = 0;
    out
  }

  pub(crate) async fn fill<U: UpstreamIo>(&mut self, flow: &mut U) -> Result<usize, String> {
    self.compact();
    let mut tmp = [0u8; 16 * 1024];
    let n = match tokio::time::timeout(UPSTREAM_READ_TIMEOUT, flow.read(&mut tmp)).await {
      Ok(Ok(n)) => n,
      Ok(Err(e)) => {
        flow.mark_failed();
        return Err(e.to_string());
      }
      Err(_) => {
        flow.mark_failed();
        return Err("upstream read timed out".into());
      }
    };
    if n > 0 {
      self.data.extend_from_slice(&tmp[..n]);
    }
    Ok(n)
  }

  pub(crate) async fn read_head<U: UpstreamIo>(
    &mut self,
    flow: &mut U,
  ) -> Result<Option<Vec<u8>>, String> {
    loop {
      if let Some(rel) = self.data[self.pos..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
      {
        let end = self.pos + rel + 4;
        let head = self.data[self.pos..end].to_vec();
        self.pos = end;
        return Ok(Some(head));
      }
      if self.available() > MAX_HEAD_SIZE {
        flow.mark_failed();
        return Err("response head too large".into());
      }
      let n = self.fill(flow).await?;
      if n == 0 {
        if self.available() == 0 {
          return Ok(None);
        }
        flow.mark_failed();
        return Err("incomplete response head".into());
      }
    }
  }

  pub(crate) async fn read_line<U: UpstreamIo>(
    &mut self,
    flow: &mut U,
    max: usize,
  ) -> Result<Vec<u8>, String> {
    loop {
      if let Some(rel) = self.data[self.pos..].windows(2).position(|w| w == b"\r\n") {
        let end = self.pos + rel + 2;
        let line = self.data[self.pos..end].to_vec();
        self.pos = end;
        return Ok(line);
      }
      if self.available() > max {
        flow.mark_failed();
        return Err("response line too long".into());
      }
      let n = self.fill(flow).await?;
      if n == 0 {
        flow.mark_failed();
        return Err("unexpected eof reading response line".into());
      }
    }
  }

  /// v0.11：读取下一段可用响应体字节（优先缓冲，最多 `max` 字节）；EOF 返回 None。
  pub(crate) async fn read_up_to<U: UpstreamIo>(
    &mut self,
    flow: &mut U,
    max: usize,
  ) -> Result<Option<Vec<u8>>, String> {
    if self.available() == 0 {
      let n = self.fill(flow).await?;
      if n == 0 {
        return Ok(None);
      }
    }
    let take = self.available().min(max.max(1)).min(64 * 1024);
    let chunk = self.data[self.pos..self.pos + take].to_vec();
    self.pos += take;
    Ok(Some(chunk))
  }

  /// v0.11：精确读取响应体字节；不足则报错并标记成员失败。
  pub(crate) async fn read_exact_bytes<U: UpstreamIo>(
    &mut self,
    flow: &mut U,
    n: usize,
  ) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(n.min(64 * 1024));
    while out.len() < n {
      if self.available() == 0 {
        let got = self.fill(flow).await?;
        if got == 0 {
          flow.mark_failed();
          return Err("unexpected eof in response body".into());
        }
      }
      let take = (n - out.len()).min(self.available());
      out.extend_from_slice(&self.data[self.pos..self.pos + take]);
      self.pos += take;
    }
    Ok(out)
  }

  async fn forward_exact_to_visitor<S, U>(
    &mut self,
    mut left: u64,
    flow: &mut U,
    conn: &mut ConnBuf<S>,
    resp_bytes: &mut u64,
  ) -> Result<(), ResponseBodyError>
  where
    S: AsyncRead + AsyncWrite + Unpin,
    U: UpstreamIo,
  {
    while left > 0 {
      if self.available() == 0 {
        let n = self.fill(flow).await?;
        if n == 0 {
          flow.mark_failed();
          return Err(ResponseBodyError::Upstream(
            "unexpected eof in response body".into(),
          ));
        }
      }
      let take = (left as usize).min(self.available()).min(64 * 1024);
      let chunk = self.data[self.pos..self.pos + take].to_vec();
      self.pos += take;
      left -= take as u64;
      if let Err(e) = conn.io.write_all(&chunk).await {
        return Err(ResponseBodyError::Visitor(e));
      }
      *resp_bytes += take as u64;
    }
    Ok(())
  }

  async fn forward_chunked_to_visitor<S, U>(
    &mut self,
    flow: &mut U,
    conn: &mut ConnBuf<S>,
    resp_bytes: &mut u64,
  ) -> Result<(), ResponseBodyError>
  where
    S: AsyncRead + AsyncWrite + Unpin,
    U: UpstreamIo,
  {
    let mut trailers = 0usize;
    loop {
      let line = self.read_line(flow, MAX_LINE_SIZE).await?;
      if let Err(e) = conn.io.write_all(&line).await {
        return Err(ResponseBodyError::Visitor(e));
      }
      *resp_bytes += line.len() as u64;
      let text = String::from_utf8_lossy(&line);
      let size_part = text
        .trim_end_matches("\r\n")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
      let size = usize::from_str_radix(size_part, 16).map_err(|_| {
        flow.mark_failed();
        ResponseBodyError::Upstream("invalid response chunk size".into())
      })?;
      if size == 0 {
        loop {
          trailers += 1;
          if trailers > 100 {
            flow.mark_failed();
            return Err(ResponseBodyError::Upstream(
              "too many response trailers".into(),
            ));
          }
          let tline = self.read_line(flow, MAX_LINE_SIZE).await?;
          if let Err(e) = conn.io.write_all(&tline).await {
            return Err(ResponseBodyError::Visitor(e));
          }
          *resp_bytes += tline.len() as u64;
          if tline == b"\r\n" {
            return Ok(());
          }
        }
      }
      self
        .forward_exact_to_visitor(size as u64, flow, conn, resp_bytes)
        .await?;
      let crlf = self.read_line(flow, 2).await?;
      if crlf != b"\r\n" {
        flow.mark_failed();
        return Err(ResponseBodyError::Upstream(
          "invalid response chunk terminator".into(),
        ));
      }
      if let Err(e) = conn.io.write_all(&crlf).await {
        return Err(ResponseBodyError::Visitor(e));
      }
      *resp_bytes += 2;
    }
  }

  async fn forward_until_eof<S, U>(
    &mut self,
    flow: &mut U,
    conn: &mut ConnBuf<S>,
    resp_bytes: &mut u64,
  ) -> Result<(), ResponseBodyError>
  where
    S: AsyncRead + AsyncWrite + Unpin,
    U: UpstreamIo,
  {
    loop {
      if self.available() > 0 {
        let take = self.available().min(64 * 1024);
        let chunk = self.data[self.pos..self.pos + take].to_vec();
        self.pos += take;
        if let Err(e) = conn.io.write_all(&chunk).await {
          return Err(ResponseBodyError::Visitor(e));
        }
        *resp_bytes += take as u64;
        continue;
      }
      let n = self.fill(flow).await?;
      if n == 0 {
        return Ok(());
      }
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseFraming {
  NoBody,
  Fixed(u64),
  Chunked,
  UntilEof,
}

pub(crate) struct ResponseHead {
  pub(crate) status: u16,
  pub(crate) reason: String,
  pub(crate) headers: Vec<(String, String)>,
}

pub(crate) fn parse_response_head(
  raw: &[u8],
  request_is_head: bool,
) -> Result<(ResponseHead, ResponseFraming), String> {
  if raw.len() > MAX_HEAD_SIZE || !raw.ends_with(b"\r\n\r\n") {
    return Err("invalid response head".into());
  }
  let text = std::str::from_utf8(raw).map_err(|_| "response head not utf8".to_string())?;
  let block = &text[..text.len() - 4];
  let mut lines = block.split("\r\n");
  let status_line = lines.next().ok_or("missing status line")?;
  let mut parts = status_line.splitn(3, ' ');
  let version = parts.next().unwrap_or("");
  if !version.starts_with("HTTP/1.") {
    return Err("bad response version".into());
  }
  let status = parts
    .next()
    .and_then(|s| s.parse::<u16>().ok())
    .filter(|s| (100..=999).contains(s))
    .ok_or("bad response status")?;
  let reason = parts.next().unwrap_or("").trim().to_string();
  let mut headers = Vec::new();
  for line in lines {
    if line.is_empty() {
      return Err("unexpected blank response header line".into());
    }
    let (k, v) = line.split_once(':').ok_or("bad response header")?;
    if !valid_header_name_str(k) {
      return Err("bad response header name".into());
    }
    let v = v.trim_matches([' ', '\t']).to_string();
    if headers.len() >= MAX_HEADERS {
      return Err("too many response headers".into());
    }
    headers.push((k.to_string(), v));
  }
  let head = ResponseHead {
    status,
    reason,
    headers,
  };
  let no_body = request_is_head
    || (100..200).contains(&status)
    || status == 204
    || status == 304
    || status == 101;
  if no_body {
    return Ok((head, ResponseFraming::NoBody));
  }
  let te_tokens: Vec<String> = head
    .headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    .flat_map(|(_, v)| v.split(','))
    .map(|t| t.trim().to_ascii_lowercase())
    .filter(|t| !t.is_empty())
    .collect();
  let cl_values: Vec<&str> = head
    .headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    .map(|(_, v)| v.as_str())
    .collect();
  if !te_tokens.is_empty() {
    if !cl_values.is_empty() {
      return Err("response has both transfer-encoding and content-length".into());
    }
    if te_tokens.len() == 1 && te_tokens[0] == "chunked" {
      return Ok((head, ResponseFraming::Chunked));
    }
    return Err("unsupported response transfer-encoding".into());
  }
  if !cl_values.is_empty() {
    let mut parsed = Vec::new();
    for raw in cl_values {
      let v = raw.trim();
      if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err("bad response content-length".into());
      }
      parsed.push(
        v.parse::<u64>()
          .map_err(|_| "bad response content-length".to_string())?,
      );
    }
    if parsed.windows(2).any(|w| w[0] != w[1]) {
      return Err("conflicting response content-length".into());
    }
    return Ok((head, ResponseFraming::Fixed(parsed[0])));
  }
  Ok((head, ResponseFraming::UntilEof))
}

pub(crate) fn rewrite_response_head(
  head: &ResponseHead,
  request_id: Option<&str>,
  rule: &TunnelAccessRule,
  keep_alive: bool,
  upgrade: bool,
  alt_svc: Option<&str>,
) -> Vec<u8> {
  let mut out = String::new();
  if head.reason.is_empty() {
    out.push_str(&format!("HTTP/1.1 {}\r\n", head.status));
  } else {
    out.push_str(&format!("HTTP/1.1 {} {}\r\n", head.status, head.reason));
  }
  let remove_lower: Vec<String> = rule
    .remove_response_headers
    .iter()
    .map(|s| s.to_ascii_lowercase())
    .collect();
  let set_lower: Vec<String> = rule
    .set_response_headers
    .keys()
    .map(|s| s.to_ascii_lowercase())
    .collect();
  let remove_alt = remove_lower.iter().any(|s| s == "alt-svc");
  let set_alt = set_lower.iter().any(|s| s == "alt-svc");
  let upstream_alt = head
    .headers
    .iter()
    .any(|(name, _)| name.eq_ignore_ascii_case("alt-svc"));
  for (name, value) in &head.headers {
    let lower = name.to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "connection" | "keep-alive" | "proxy-connection" | "te" | "trailer"
    ) {
      continue;
    }
    if lower == "upgrade" {
      if upgrade {
        out.push_str(&format!("Upgrade: {value}\r\n"));
      }
      continue;
    }
    if request_id.is_some() && lower == "x-request-id" {
      continue;
    }
    if remove_lower.contains(&lower) || set_lower.contains(&lower) {
      continue;
    }
    out.push_str(&format!("{name}: {value}\r\n"));
  }
  for (name, value) in &rule.set_response_headers {
    out.push_str(&format!("{name}: {value}\r\n"));
  }
  if let Some(val) = alt_svc
    && !val.is_empty()
    && !remove_alt
    && !set_alt
    && !upstream_alt
  {
    out.push_str(&format!("Alt-Svc: {val}\r\n"));
  }
  if let Some(id) = request_id {
    out.push_str(&format!("X-Request-Id: {id}\r\n"));
  }
  if upgrade {
    out.push_str("Connection: Upgrade\r\n");
  } else if keep_alive {
    out.push_str("Connection: keep-alive\r\n");
  } else {
    out.push_str("Connection: close\r\n");
  }
  out.push_str("\r\n");
  out.into_bytes()
}

/// v0.11：生成 HTTP/2 安全响应头列表（应用响应头策略/注入 request-id；剔除逐跳头与 framing 头）。
pub(crate) fn transform_response_headers(
  head: &ResponseHead,
  request_id: Option<&str>,
  rule: &TunnelAccessRule,
) -> Vec<(String, String)> {
  let remove_lower: Vec<String> = rule
    .remove_response_headers
    .iter()
    .map(|s| s.to_ascii_lowercase())
    .collect();
  let set_lower: Vec<String> = rule
    .set_response_headers
    .keys()
    .map(|s| s.to_ascii_lowercase())
    .collect();
  let mut out = Vec::new();
  for (name, value) in &head.headers {
    let lower = name.to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "connection"
        | "keep-alive"
        | "proxy-connection"
        | "te"
        | "trailer"
        | "transfer-encoding"
        | "upgrade"
    ) {
      continue;
    }
    if request_id.is_some() && lower == "x-request-id" {
      continue;
    }
    if remove_lower.contains(&lower) || set_lower.contains(&lower) {
      continue;
    }
    out.push((name.clone(), value.clone()));
  }
  for (name, value) in &rule.set_response_headers {
    out.push((name.clone(), value.clone()));
  }
  if let Some(id) = request_id {
    out.push(("X-Request-Id".to_string(), id.to_string()));
  }
  out
}

/// v0.13：为 h2/h3 响应头应用 Alt-Svc 注入（不覆盖已有 Alt-Svc，尊重 remove_response_headers）。
pub(crate) fn apply_alt_svc_header(
  headers: &mut Vec<(String, String)>,
  rule: &TunnelAccessRule,
  alt_svc: Option<&str>,
) {
  let Some(val) = alt_svc.filter(|v| !v.is_empty()) else {
    return;
  };
  if rule
    .remove_response_headers
    .iter()
    .any(|h| h.eq_ignore_ascii_case("alt-svc"))
  {
    return;
  }
  if headers
    .iter()
    .any(|(k, _)| k.eq_ignore_ascii_case("alt-svc"))
  {
    return;
  }
  headers.push(("Alt-Svc".to_string(), val.to_string()));
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_http_event(
  inspector: &Inspector,
  event_id: Option<u64>,
  tunnel: &str,
  started: Instant,
  status: Option<u16>,
  req_bytes: u64,
  resp_bytes: u64,
  error: Option<String>,
) {
  inspector.http.record_request(tunnel, status);
  inspector.http.record_response_bytes(tunnel, resp_bytes);
  if let Some(id) = event_id {
    inspector.finish_event(
      id,
      started.elapsed().as_millis().min(u64::MAX as u128) as u64,
      req_bytes,
      resp_bytes,
      error,
    );
  }
}

async fn pump_visitor_to_upstream<R, W>(vr: &mut R, uw: &mut W) -> Result<u64, String>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
{
  let mut buf = vec![0u8; 64 * 1024];
  let mut total = 0u64;
  loop {
    let n = vr
      .read(&mut buf)
      .await
      .map_err(|e| format!("visitor read: {e}"))?;
    if n == 0 {
      let _ = uw.shutdown().await;
      return Ok(total);
    }
    uw.write_all(&buf[..n])
      .await
      .map_err(|e| format!("upstream write: {e}"))?;
    total += n as u64;
  }
}

async fn pump_upstream_to_visitor<R, W>(ur: &mut R, vw: &mut W) -> Result<u64, String>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
{
  let mut buf = vec![0u8; 64 * 1024];
  let mut total = 0u64;
  loop {
    let n = ur
      .read(&mut buf)
      .await
      .map_err(|e| format!("upstream read: {e}"))?;
    if n == 0 {
      let _ = vw.shutdown().await;
      return Ok(total);
    }
    vw.write_all(&buf[..n])
      .await
      .map_err(|e| format!("visitor write: {e}"))?;
    total += n as u64;
  }
}

async fn relay_upgrade<S, U>(
  visitor_io: &mut S,
  up: &mut U,
  req_bytes: &mut u64,
  resp_bytes: &mut u64,
) -> Result<(), String>
where
  S: AsyncRead + AsyncWrite + Unpin,
  U: UpstreamIo,
{
  let (a_res, b_res) = {
    let (mut vr, mut vw) = tokio::io::split(&mut *visitor_io);
    let (mut ur, mut uw) = tokio::io::split(&mut *up);
    let a = pump_visitor_to_upstream(&mut vr, &mut uw);
    let b = pump_upstream_to_visitor(&mut ur, &mut vw);
    tokio::pin!(a);
    tokio::pin!(b);
    let mut a_res: Option<Result<u64, String>> = None;
    let mut b_res: Option<Result<u64, String>> = None;
    while a_res.is_none() || b_res.is_none() {
      tokio::select! {
        r = &mut a, if a_res.is_none() => {
          let failed = r.is_err();
          a_res = Some(r);
          if failed { break; }
        }
        r = &mut b, if b_res.is_none() => {
          let failed = r.is_err();
          b_res = Some(r);
          if failed { break; }
        }
      }
    }
    (a_res.unwrap_or(Ok(0)), b_res.unwrap_or(Ok(0)))
  };
  *req_bytes += a_res.as_ref().copied().unwrap_or(0);
  *resp_bytes += b_res.as_ref().copied().unwrap_or(0);
  let err = a_res.err().or_else(|| b_res.err());
  if err.is_some() {
    up.mark_failed();
  }
  match err {
    Some(e) => Err(e),
    None => Ok(()),
  }
}

fn method_idempotent(method: &str) -> bool {
  matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
}

/// v0.12：上游 HTTP/1.1 响应是否允许保持连接（HTTP/1.1 默认保持；`Connection: close` 或 HTTP/1.0 未声明 keep-alive 关闭）。
pub(crate) fn upstream_response_keep_alive(http10: bool, headers: &[(String, String)]) -> bool {
  let mut keep = !http10;
  for (k, v) in headers {
    if !k.eq_ignore_ascii_case("connection") {
      continue;
    }
    for token in v.split(',') {
      let t = token.trim();
      if t.eq_ignore_ascii_case("close") {
        return false;
      }
      if t.eq_ignore_ascii_case("keep-alive") {
        keep = true;
      }
    }
  }
  keep
}

fn acquire_status(
  e: &crate::upstream_pool::AcquireError,
) -> (u16, &'static str, Vec<(&'static str, &'static str)>) {
  match e.flow_error() {
    Some("no healthy member") => (503, "Service Unavailable", vec![("Retry-After", "1")]),
    Some("client quota exceeded") => (429, "Too Many Requests", vec![]),
    _ => (502, "Bad Gateway", vec![]),
  }
}

fn acquire_event_message(e: &crate::upstream_pool::AcquireError) -> String {
  if e.flow_error().is_some() {
    format!("flow open failed: {}", e.message())
  } else {
    format!("upstream connect failed: {}", e.message())
  }
}

/// v0.12 M4.3：HTTP/1.1 访客 WebSocket Upgrade 翻译到 h2 上游 Extended CONNECT。
async fn handle_h1_websocket_to_h2<S>(
  conn: &mut ConnBuf<S>,
  core: &ServerCore,
  key: &TunnelKey,
  plan: &ForwardPlan,
  req: &ParsedRequest,
) -> bool
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let inspector = plan.inspector.clone();
  let event_id = plan.event_id;
  let tunnel = plan.tunnel.clone();
  let started = plan.started;
  let visitor_key = match crate::websocket::validate_h1_ws_upgrade(req) {
    Ok(k) => k,
    Err((status, msg)) => {
      let extra: Vec<(&str, &str)> = if status == 426 {
        vec![("Sec-WebSocket-Version", "13")]
      } else {
        Vec::new()
      };
      let reason = if status == 426 {
        "Upgrade Required"
      } else {
        "Bad Request"
      };
      let _ = conn
        .write_all(&access::error_response(
          status,
          reason,
          &extra,
          plan.request_id.as_deref(),
        ))
        .await;
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        None,
        0,
        0,
        Some(msg.to_string()),
      );
      return false;
    }
  };
  let authority = req
    .host_header
    .clone()
    .or_else(|| req.host.clone())
    .unwrap_or_default();
  let up = match crate::websocket::open_h2_ws_upstream(
    core,
    key,
    &plan.rule,
    plan,
    &authority,
    &req.target,
    req.host.as_deref(),
    plan.request_id.as_deref(),
    plan.trace.trace_id.as_deref(),
  )
  .await
  {
    Ok(u) => u,
    Err(e) => {
      let status = e.status();
      let reason = match status {
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Bad Gateway",
      };
      let extra: Vec<(&str, &str)> = if status == 503 {
        vec![("Retry-After", "1")]
      } else {
        Vec::new()
      };
      let _ = conn
        .write_all(&access::error_response(
          status,
          reason,
          &extra,
          plan.request_id.as_deref(),
        ))
        .await;
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        None,
        0,
        0,
        Some(e.message()),
      );
      return false;
    }
  };
  let resp101 = crate::websocket::h1_ws_upgrade_response(
    plan.request_id.as_deref(),
    &plan.rule,
    &visitor_key,
    &up.headers,
  );
  if let Err(e) = conn.write_all(&resp101).await {
    up.lease.mark_failed();
    up.lease.discard();
    finish_http_event(
      &inspector,
      event_id,
      &tunnel,
      started,
      None,
      0,
      0,
      Some(format!("visitor 101 write failed after h2 upgrade: {e}")),
    );
    return false;
  }
  let mut req_bytes = plan.upstream_head.len() as u64;
  let resp_bytes = resp101.len() as u64;
  let crate::websocket::H2WsUpstream {
    lease,
    mut send,
    recv,
    ..
  } = up;
  let leftover = conn.take_buffered();
  if !leftover.is_empty() {
    let len = leftover.len() as u64;
    if let Err(e) = crate::websocket::h2_send_all(&mut send, Bytes::from(leftover)).await {
      lease.mark_failed();
      lease.discard();
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        Some(101),
        req_bytes,
        resp_bytes,
        Some(e),
      );
      return false;
    }
    req_bytes += len;
  }
  let cfg = core.http2_config();
  let idle = Duration::from_secs(cfg.websocket_idle_timeout_secs.max(10));
  let metrics = core.websocket_metrics().clone();
  metrics.record(&plan.tunnel, "http1.1", true, "ok");
  let _active = metrics.active_guard();
  let mut up_io = crate::websocket::H2StreamIo::new(recv, send);
  let (v2u, u2v, err) = crate::websocket::relay_bidirectional(&mut conn.io, &mut up_io, idle).await;
  if err.is_some() {
    lease.mark_failed();
    lease.discard();
  } else {
    lease.release();
  }
  finish_http_event(
    &inspector,
    event_id,
    &tunnel,
    started,
    Some(101),
    req_bytes + v2u,
    resp_bytes + u2v,
    err,
  );
  false
}

async fn handle_forward<S>(
  conn: &mut ConnBuf<S>,
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  req: &ParsedRequest,
) -> bool
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let inspector = plan.inspector.clone();
  let event_id = plan.event_id;
  let tunnel = plan.tunnel.clone();
  let started = plan.started;
  let mut req_bytes = 0u64;
  let mut resp_bytes = 0u64;

  if plan.upgrade_requested
    && plan.rule.upstream_http2
    && crate::websocket::is_websocket_upgrade(req)
  {
    return handle_h1_websocket_to_h2(conn, core, key, &plan, req).await;
  }
  let idempotent = method_idempotent(&req.method);
  let request_host = req.host.as_deref();
  let request_prefers_direct = req.prefers_direct_flow();
  let acquire_res = if plan.upgrade_requested {
    crate::upstream_pool::open_unpooled_h1(
      core,
      key,
      &plan.rule,
      request_host,
      plan.request_id.as_deref(),
      plan.trace.trace_id.as_deref(),
      true,
    )
    .await
  } else {
    crate::upstream_pool::acquire_h1_upstream(
      core,
      key,
      &plan.rule,
      request_host,
      plan.request_id.as_deref(),
      plan.trace.trace_id.as_deref(),
      true,
      request_prefers_direct,
    )
    .await
  };
  let mut lease = match acquire_res {
    Ok(l) => l,
    Err(e) => {
      if e.is_alpn_mismatch() {
        core.record_upstream_alpn_mismatch(&plan.tunnel);
      }
      let (status, reason, extra) = acquire_status(&e);
      let _ = conn
        .write_all(&access::error_response(
          status,
          reason,
          &extra,
          plan.request_id.as_deref(),
        ))
        .await;
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        None,
        0,
        0,
        Some(acquire_event_message(&e)),
      );
      return false;
    }
  };

  // 请求头必须在任何请求字节写入前完成；复用连接上幂等方法写头失败时在新连接重试一次。
  let mut retried = false;
  loop {
    match lease.write_all(&plan.upstream_head).await {
      Ok(()) => {
        req_bytes += plan.upstream_head.len() as u64;
        break;
      }
      Err(e) => {
        let reused = lease.reused();
        lease.mark_failed();
        if reused && !retried && idempotent && !plan.upgrade_requested {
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
            request_prefers_direct,
          )
          .await
          {
            Ok(l) => l,
            Err(e2) => {
              if e2.is_alpn_mismatch() {
                core.record_upstream_alpn_mismatch(&plan.tunnel);
              }
              let (status, reason, extra) = acquire_status(&e2);
              let _ = conn
                .write_all(&access::error_response(
                  status,
                  reason,
                  &extra,
                  plan.request_id.as_deref(),
                ))
                .await;
              finish_http_event(
                &inspector,
                event_id,
                &tunnel,
                started,
                None,
                0,
                0,
                Some(acquire_event_message(&e2)),
              );
              return false;
            }
          };
          continue;
        }
        lease.release(false);
        let _ = conn
          .write_all(&access::error_response(
            502,
            "Bad Gateway",
            &[],
            plan.request_id.as_deref(),
          ))
          .await;
        finish_http_event(
          &inspector,
          event_id,
          &tunnel,
          started,
          None,
          plan.upstream_head.len() as u64,
          0,
          Some(format!("upstream write failed: {e}")),
        );
        return false;
      }
    }
  }
  if lease.reused()
    && let Some(id) = event_id
  {
    inspector.set_upstream_reused(id, true);
  }
  let mut flow = &mut lease;

  if plan.expect_continue
    && let Err(e) = conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await
  {
    finish_http_event(
      &inspector,
      event_id,
      &tunnel,
      started,
      None,
      req_bytes,
      0,
      (!is_peer_disconnect(&e)).then(|| "visitor write failed before request body".into()),
    );
    return false;
  }

  let body_res = match req.body {
    RequestBody::None => Ok(()),
    RequestBody::Fixed(n) => conn.forward_fixed_body(n, &mut flow, &mut req_bytes).await,
    RequestBody::Chunked => conn.forward_chunked_body(&mut flow, &mut req_bytes).await,
  };
  if let Err(e) = body_res {
    let is_upstream = matches!(e, BodyErr::Upstream(_));
    let msg = e.to_string();
    if is_upstream {
      let _ = conn
        .write_all(&access::error_response(
          502,
          "Bad Gateway",
          &[],
          plan.request_id.as_deref(),
        ))
        .await;
    }
    finish_http_event(
      &inspector,
      event_id,
      &tunnel,
      started,
      None,
      req_bytes,
      0,
      Some(format!("request body failed: {msg}")),
    );
    return false;
  }

  let mut rbuf = FlowBuf::new();
  let (head, framing, upstream_http10) = loop {
    let raw = match rbuf.read_head(&mut flow).await {
      Ok(Some(raw)) => raw,
      Ok(None) => {
        flow.mark_failed();
        let _ = conn
          .write_all(&access::error_response(
            502,
            "Bad Gateway",
            &[],
            plan.request_id.as_deref(),
          ))
          .await;
        finish_http_event(
          &inspector,
          event_id,
          &tunnel,
          started,
          None,
          req_bytes,
          0,
          Some("upstream closed without response".into()),
        );
        return false;
      }
      Err(e) => {
        flow.mark_failed();
        let _ = conn
          .write_all(&access::error_response(
            502,
            "Bad Gateway",
            &[],
            plan.request_id.as_deref(),
          ))
          .await;
        finish_http_event(
          &inspector,
          event_id,
          &tunnel,
          started,
          None,
          req_bytes,
          0,
          Some(format!("response head failed: {e}")),
        );
        return false;
      }
    };
    inspector.http.record_ttfb(&tunnel, started.elapsed());
    let upstream_http10 = raw.starts_with(b"HTTP/1.0");
    let (resp, framing) = match parse_response_head(&raw, plan.method_is_head) {
      Ok(v) => v,
      Err(e) => {
        flow.mark_failed();
        let _ = conn
          .write_all(&access::error_response(
            502,
            "Bad Gateway",
            &[],
            plan.request_id.as_deref(),
          ))
          .await;
        finish_http_event(
          &inspector,
          event_id,
          &tunnel,
          started,
          None,
          req_bytes,
          0,
          Some(format!("invalid response: {e}")),
        );
        return false;
      }
    };
    if (100..200).contains(&resp.status) && resp.status != 101 {
      continue;
    }
    break (resp, framing, upstream_http10);
  };

  let status = head.status;
  if status == 101 {
    if !plan.upgrade_requested {
      flow.mark_failed();
      let _ = conn
        .write_all(&access::error_response(
          502,
          "Bad Gateway",
          &[],
          plan.request_id.as_deref(),
        ))
        .await;
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        None,
        req_bytes,
        0,
        Some("unexpected 101 response".into()),
      );
      return false;
    }
    let rewritten = rewrite_response_head(
      &head,
      plan.request_id.as_deref(),
      &plan.rule,
      false,
      true,
      plan.alt_svc.as_deref(),
    );
    let resp_headers = if event_id.is_some() {
      parse_headers_from_head(&rewritten, inspector.config().capture_headers)
    } else {
      None
    };
    if let Some(id) = event_id {
      inspector.set_response(id, 101, resp_headers);
    }
    if let Err(e) = conn.write_all(&rewritten).await {
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        Some(101),
        req_bytes,
        resp_bytes,
        (!is_peer_disconnect(&e)).then(|| "visitor write failed on 101".into()),
      );
      return false;
    }
    resp_bytes += rewritten.len() as u64;
    let flow_leftover = rbuf.take_remaining();
    if !flow_leftover.is_empty() {
      if let Err(e) = conn.write_all(&flow_leftover).await {
        finish_http_event(
          &inspector,
          event_id,
          &tunnel,
          started,
          Some(101),
          req_bytes,
          resp_bytes,
          (!is_peer_disconnect(&e)).then(|| "visitor write failed after 101".into()),
        );
        return false;
      }
      resp_bytes += flow_leftover.len() as u64;
    }
    let visitor_leftover = conn.take_buffered();
    if !visitor_leftover.is_empty() {
      if let Err(e) = flow.write_all(&visitor_leftover).await {
        flow.mark_failed();
        finish_http_event(
          &inspector,
          event_id,
          &tunnel,
          started,
          Some(101),
          req_bytes,
          resp_bytes,
          Some(format!("upstream write failed after 101: {e}")),
        );
        return false;
      }
      req_bytes += visitor_leftover.len() as u64;
    }
    let err = relay_upgrade(&mut conn.io, &mut flow, &mut req_bytes, &mut resp_bytes)
      .await
      .err();
    finish_http_event(
      &inspector,
      event_id,
      &tunnel,
      started,
      Some(101),
      req_bytes,
      resp_bytes,
      err,
    );
    return false;
  }

  let response_reusable = !matches!(framing, ResponseFraming::UntilEof);
  let keep_alive_out = plan.keep_alive_requested && response_reusable && !plan.upgrade_requested;
  let rewritten = rewrite_response_head(
    &head,
    plan.request_id.as_deref(),
    &plan.rule,
    keep_alive_out,
    false,
    plan.alt_svc.as_deref(),
  );
  let resp_headers = if event_id.is_some() {
    parse_headers_from_head(&rewritten, inspector.config().capture_headers)
  } else {
    None
  };
  if let Some(id) = event_id {
    inspector.set_response(id, status, resp_headers);
  }
  if let Err(e) = conn.write_all(&rewritten).await {
    finish_http_event(
      &inspector,
      event_id,
      &tunnel,
      started,
      Some(status),
      req_bytes,
      resp_bytes,
      (!is_peer_disconnect(&e)).then(|| format!("visitor write failed: {e}")),
    );
    return false;
  }
  resp_bytes += rewritten.len() as u64;

  let body_res = match framing {
    ResponseFraming::NoBody => Ok(()),
    ResponseFraming::Fixed(n) => {
      rbuf
        .forward_exact_to_visitor(n, &mut flow, conn, &mut resp_bytes)
        .await
    }
    ResponseFraming::Chunked => {
      rbuf
        .forward_chunked_to_visitor(&mut flow, conn, &mut resp_bytes)
        .await
    }
    ResponseFraming::UntilEof => {
      rbuf
        .forward_until_eof(&mut flow, conn, &mut resp_bytes)
        .await
    }
  };
  match body_res {
    Ok(()) => {}
    Err(ResponseBodyError::Visitor(e)) => {
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        Some(status),
        req_bytes,
        resp_bytes,
        (!is_peer_disconnect_io(&e))
          .then(|| format!("response body failed: visitor write failed: {e}")),
      );
      return false;
    }
    Err(ResponseBodyError::Upstream(e)) => {
      finish_http_event(
        &inspector,
        event_id,
        &tunnel,
        started,
        Some(status),
        req_bytes,
        resp_bytes,
        Some(format!("response body failed: {e}")),
      );
      return false;
    }
  }
  finish_http_event(
    &inspector,
    event_id,
    &tunnel,
    started,
    Some(status),
    req_bytes,
    resp_bytes,
    None,
  );
  let leftover = rbuf.take_remaining();
  let reusable = lease.is_pooled()
    && !plan.upgrade_requested
    && response_reusable
    && upstream_response_keep_alive(upstream_http10, &head.headers)
    && leftover.is_empty()
    && !lease.failed_flag();
  lease.release(reusable);
  keep_alive_out
}

async fn write_connect_deny<S>(conn: &mut ConnBuf<S>, deny: &crate::connect::ConnectDeny)
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  tracing::debug!(
    "http1 CONNECT denied status={}: {}",
    deny.status,
    deny.message
  );
  let extra: Vec<(&str, &str)> = deny
    .headers
    .iter()
    .map(|(k, v)| (k.as_str(), v.as_str()))
    .collect();
  let _ = conn
    .write_all(&access::error_response(
      deny.status,
      deny.reason,
      &extra,
      None,
    ))
    .await;
}

/// v0.12 M4.4：HTTP/1.1 CONNECT 隧道（200 Connection Established 后独占连接）。
async fn handle_h1_connect<S>(
  conn: &mut ConnBuf<S>,
  core: &ServerCore,
  peer_ip: IpAddr,
  req: &ParsedRequest,
  head: &[u8],
) where
  S: AsyncRead + AsyncWrite + Unpin,
{
  if !matches!(req.body, RequestBody::None) {
    let _ = conn
      .write_all(&access::error_response(400, "Bad Request", &[], None))
      .await;
    return;
  }
  let grant = match crate::connect::authorize_connect(core, &req.target, peer_ip, head).await {
    Ok(g) => g,
    Err(d) => {
      write_connect_deny(conn, &d).await;
      return;
    }
  };
  let mut upstream = match crate::connect::open_connect_flow(core, &grant).await {
    Ok(f) => f,
    Err(d) => {
      write_connect_deny(conn, &d).await;
      return;
    }
  };
  if conn
    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    .await
    .is_err()
  {
    upstream.mark_failed();
    return;
  }
  let leftover = conn.take_buffered();
  if !leftover.is_empty()
    && let Err(_) = upstream.write_chunk(&leftover).await
  {
    upstream.mark_failed();
    return;
  }
  let (_, _, err) = crate::connect::relay_h1_flow(&mut conn.io, &mut upstream).await;
  if err.is_some() {
    upstream.mark_failed();
  }
}

/// 处理一条访客 HTTP/HTTPS 终结连接（HTTP/1.0 与 HTTP/1.1，支持 keep-alive 与 Upgrade）。
pub(crate) async fn serve_http_connection<S>(
  core: ServerCore,
  socket: S,
  scheme: &'static str,
  peer_ip: IpAddr,
) where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let mut conn = ConnBuf::new(socket);
  let mut first_request = true;
  loop {
    let timeout = if first_request {
      INITIAL_HEAD_TIMEOUT
    } else {
      KEEP_ALIVE_IDLE_TIMEOUT
    };
    let head = match conn.read_head(timeout).await {
      Ok(Some(h)) => h,
      _ => break,
    };
    first_request = false;
    if scheme == "http"
      && let Some(resp) = core.acme_challenge_response(&head)
    {
      let _ = conn.write_all(&resp).await;
      break;
    }
    let parsed = match parse_request_head(&head) {
      Ok(p) => p,
      Err((status, reason)) => {
        let _ = conn
          .write_all(&access::error_response(status, reason, &[], None))
          .await;
        break;
      }
    };
    if parsed.method.eq_ignore_ascii_case("CONNECT") {
      handle_h1_connect(&mut conn, &core, peer_ip, &parsed, &head).await;
      break;
    }
    let Some(host) = parsed.host.clone() else {
      let _ = conn
        .write_all(&access::error_response(400, "Bad Request", &[], None))
        .await;
      break;
    };
    let Some((key, terminate)) = core.route_for_request(scheme, &host, &parsed.path).await else {
      let resp = record_route_not_found(&core, scheme, &host, peer_ip, &head, Some("http/1.1"));
      let _ = conn.write_all(&resp).await;
      break;
    };
    if scheme == "https" && !terminate {
      let _ = conn
        .write_all(&access::error_response(
          421,
          "Misdirected Request",
          &[],
          None,
        ))
        .await;
      break;
    }
    let outcome = evaluate_terminated_request(
      &core,
      &key,
      scheme,
      &host,
      peer_ip,
      &parsed,
      &head,
      Some("http/1.1"),
    )
    .await;
    match outcome {
      HttpEvalOutcome::Respond(resp) => {
        let _ = conn.write_all(&resp).await;
        break;
      }
      HttpEvalOutcome::Forward(plan) => {
        let keep = handle_forward(&mut conn, &core, &key, *plan, &parsed).await;
        if !keep {
          break;
        }
      }
    }
  }
  let _ = conn.io.shutdown().await;
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_request_head_accepts_basic_and_chunked() {
    let head = b"POST /a?x=1 HTTP/1.1\r\nHost: App.Example.com:8080\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n";
    let p = parse_request_head(head).unwrap();
    assert_eq!(p.method, "POST");
    assert_eq!(p.path, "/a");
    assert_eq!(p.query.as_deref(), Some("x=1"));
    assert_eq!(p.host.as_deref(), Some("app.example.com"));
    assert_eq!(p.host_header.as_deref(), Some("App.Example.com:8080"));
    assert!(p.keep_alive);
    assert_eq!(p.body, RequestBody::Chunked);
    let head = b"GET / HTTP/1.0\r\nHost: a\r\n\r\n";
    let p = parse_request_head(head).unwrap();
    assert!(!p.keep_alive);
    assert_eq!(p.body, RequestBody::None);
  }

  #[test]
  fn range_and_upgrade_requests_prefer_direct_data_flow() {
    let plain = parse_request_head(b"GET /api HTTP/1.1\r\nHost: app.example.com\r\n\r\n").unwrap();
    assert!(!plain.prefers_direct_flow());

    let range = parse_request_head(
      b"GET /video.mp4 HTTP/1.1\r\nHost: media.example.com\r\nRange: bytes=0-1048575\r\n\r\n",
    )
    .unwrap();
    assert!(range.prefers_direct_flow());

    let upgrade = parse_request_head(
      b"GET /ws HTTP/1.1\r\nHost: app.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .unwrap();
    assert!(upgrade.prefers_direct_flow());
  }

  #[test]
  fn parse_request_head_rejects_smuggling_and_bad_syntax() {
    let cases: Vec<(&[u8], u16)> = vec![
      (
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        400,
      ),
      (
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        400,
      ),
      (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
      (b"GET / HTTP/1.1\r\n\r\n", 400),
      (b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n z\r\n\r\n", 400),
      (b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: v\r\n\r\n", 400),
      (
        b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
        501,
      ),
      (b"GET / HTTP/2.0\r\nHost: a\r\n\r\n", 505),
      (b"GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ];
    for (head, status) in cases {
      let err = parse_request_head(head).unwrap_err();
      assert_eq!(err.0, status, "head={:?}", String::from_utf8_lossy(head));
    }
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nExpect: something\r\n\r\n";
    assert_eq!(parse_request_head(head).unwrap_err().0, 417);
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n";
    let p = parse_request_head(head).unwrap();
    assert!(p.expect_continue);
    assert_eq!(p.body, RequestBody::Fixed(3));
  }

  #[test]
  fn parse_response_head_framing_and_conflicts() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
    let (h, f) = parse_response_head(raw, false).unwrap();
    assert_eq!(h.status, 200);
    assert_eq!(f, ResponseFraming::Fixed(2));

    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (_, f) = parse_response_head(raw, false).unwrap();
    assert_eq!(f, ResponseFraming::Chunked);

    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n";
    assert!(parse_response_head(raw, false).is_err());

    let raw = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
    let (_, f) = parse_response_head(raw, false).unwrap();
    assert_eq!(f, ResponseFraming::NoBody);

    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n";
    let (_, f) = parse_response_head(raw, true).unwrap();
    assert_eq!(f, ResponseFraming::NoBody);

    let raw = b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n";
    let (_, f) = parse_response_head(raw, false).unwrap();
    assert_eq!(f, ResponseFraming::UntilEof);
  }

  #[test]
  fn rewrite_response_head_applies_policy_and_connection() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nServer: up\r\nX-Remove: 1\r\nX-Request-Id: old\r\nConnection: close\r\nKeep-Alive: timeout=5\r\nUpgrade: h2c\r\n\r\n";
    let (head, _) = parse_response_head(raw, false).unwrap();
    let rule = TunnelAccessRule {
      set_response_headers: [("X-Frame-Options".to_string(), "DENY".to_string())]
        .into_iter()
        .collect(),
      remove_response_headers: vec!["x-remove".into(), "server".into()],
      ..TunnelAccessRule::default()
    };
    let out = String::from_utf8(rewrite_response_head(
      &head,
      Some("rid1"),
      &rule,
      true,
      false,
      None,
    ))
    .unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(out.contains("Content-Type: text/plain\r\n"));
    assert!(out.contains("X-Frame-Options: DENY\r\n"));
    assert!(out.contains("X-Request-Id: rid1\r\n"));
    assert!(out.contains("Connection: keep-alive\r\n"));
    assert!(!out.contains("Server:"));
    assert!(!out.contains("X-Remove"));
    assert!(!out.contains("old"));
    assert!(!out.contains("Keep-Alive"));
    assert!(!out.contains("Upgrade"));
  }
  #[test]
  fn alt_svc_injection_respects_existing_remove_and_policy() {
    let val = "h3=\":8443\"; ma=86400";
    let mut headers = Vec::new();
    apply_alt_svc_header(&mut headers, &TunnelAccessRule::default(), Some(val));
    assert_eq!(headers, vec![("Alt-Svc".to_string(), val.to_string())]);
    // 已有 Alt-Svc 不覆盖
    let mut existing = vec![("alt-svc".to_string(), "h2=\":9443\"".to_string())];
    apply_alt_svc_header(&mut existing, &TunnelAccessRule::default(), Some(val));
    assert_eq!(existing.len(), 1);
    assert_eq!(existing[0].1, "h2=\":9443\"");
    // remove_response_headers 含 alt-svc 抑制注入
    let rule = TunnelAccessRule {
      remove_response_headers: vec!["Alt-Svc".into()],
      ..Default::default()
    };
    let mut removed = Vec::new();
    apply_alt_svc_header(&mut removed, &rule, Some(val));
    assert!(removed.is_empty());
    // rewrite_response_head 同理
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let (head, _) = parse_response_head(raw, false).unwrap();
    let out = String::from_utf8(rewrite_response_head(
      &head,
      None,
      &TunnelAccessRule::default(),
      true,
      false,
      Some(val),
    ))
    .unwrap();
    assert!(out.contains("Alt-Svc: h3=\":8443\"; ma=86400\r\n"), "{out}");
    let out = String::from_utf8(rewrite_response_head(
      &head,
      None,
      &rule,
      true,
      false,
      Some(val),
    ))
    .unwrap();
    assert!(!out.to_ascii_lowercase().contains("alt-svc"), "{out}");
  }
}
