//! v0.12 M4.4：HTTP/2 与 HTTP/1.1 CONNECT 隧道（固定目标：已注册 TCP 隧道 + connect_hosts 白名单）。
//!
//! 不是正向代理：`:authority = host[:port]`（缺省端口 443）只映射到 `tcp:<port>` 隧道，
//! 且 host 必须命中该隧道访问规则的 `connect_hosts`（精确或 `*.` 通配）。目标本地地址完全由
//! 已注册隧道的客户端侧配置决定，服务端不解析也不拨号任意地址。

use std::net::IpAddr;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use intrax_core::{TunnelKey, TunnelSelector, TunnelType};
use intrax_io::transport::{DataRead, DataWrite};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::access;
use crate::server::{FlowCleanup, FlowExchange, ServerCore};

#[derive(Debug)]
pub(crate) struct ConnectDeny {
  pub status: u16,
  pub reason: &'static str,
  pub headers: Vec<(String, String)>,
  pub message: String,
}

impl ConnectDeny {
  fn new(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
    Self {
      status,
      reason,
      headers: Vec::new(),
      message: message.into(),
    }
  }

  fn with_header(mut self, name: &str, value: &str) -> Self {
    self.headers.push((name.to_string(), value.to_string()));
    self
  }
}

pub(crate) struct ConnectGrant {
  pub key: TunnelKey,
  pub tunnel_id: String,
  pub authority: String,
  pub host: String,
  pub port: u16,
  pub visitor_ip: IpAddr,
}

/// 解析 CONNECT authority（`host[:port]`，默认 443）；仅接受主机名/IP 字面量，无 userinfo/路径。
pub(crate) fn parse_connect_authority(raw: &str) -> Option<(String, u16)> {
  let raw = raw.trim();
  if raw.is_empty()
    || raw.len() > 300
    || raw.contains(['/', '?', '#', '@', '\\'])
    || raw.chars().any(|c| c.is_control() || c.is_whitespace())
  {
    return None;
  }
  let (host_raw, port) = if let Some(rest) = raw.strip_prefix('[') {
    let end = rest.find(']')?;
    let host = &rest[..end];
    let after = &rest[end + 1..];
    let port = if after.is_empty() {
      443
    } else {
      after.strip_prefix(':')?.parse::<u16>().ok()?
    };
    (host, port)
  } else if let Some((h, p)) = raw.rsplit_once(':') {
    if h.contains(':') {
      return None;
    }
    let port = p.parse::<u16>().ok()?;
    (h, port)
  } else {
    (raw, 443)
  };
  if port == 0 {
    return None;
  }
  let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
  if host.is_empty() || host.len() > 253 {
    return None;
  }
  let valid_ip = host.parse::<std::net::IpAddr>().is_ok();
  let valid_name = host.split('.').all(|label| {
    !label.is_empty()
      && label.len() <= 63
      && !label.starts_with('-')
      && !label.ends_with('-')
      && label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
  });
  if !valid_ip && !valid_name {
    return None;
  }
  Some((host, port))
}

/// `connect_hosts` 匹配：精确忽略大小写，或 `*.suffix`（匹配任意子域，不匹配裸域）。
pub(crate) fn connect_host_allowed(patterns: &[String], host: &str) -> bool {
  let host = host.trim_end_matches('.').to_ascii_lowercase();
  patterns.iter().any(|p| {
    let p = p.trim().to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
      host.len() > suffix.len() + 1
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
      !p.is_empty() && p == host
    }
  })
}

/// 访问控制评估（未开启 405 / 格式错误 400 / 未知隧道 404 / 未允许 host/策略 403 / 限速 429 / Basic 401）。
pub(crate) async fn authorize_connect(
  core: &ServerCore,
  authority_raw: &str,
  peer_ip: IpAddr,
  head: &[u8],
) -> Result<ConnectGrant, ConnectDeny> {
  if !core.http2_config().enable_connect_tunnel {
    return Err(ConnectDeny::new(
      405,
      "Method Not Allowed",
      "CONNECT tunnel disabled (http2.enable_connect_tunnel=false)",
    ));
  }
  let Some((host, port)) = parse_connect_authority(authority_raw) else {
    return Err(ConnectDeny::new(
      400,
      "Bad Request",
      format!("invalid CONNECT authority {authority_raw:?}"),
    ));
  };
  let key = TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(port),
  };
  if !core.tunnel_registered(&key).await {
    return Err(ConnectDeny::new(
      404,
      "Not Found",
      format!("no registered tunnel for tcp:{port}"),
    ));
  }
  let rule = core.access_rule(&key);
  if rule.require_share || rule.require_oidc {
    return Err(ConnectDeny::new(
      403,
      "Forbidden",
      "CONNECT is not allowed on tunnels requiring share/OIDC login flow",
    ));
  }
  if rule.connect_hosts.is_empty() || !connect_host_allowed(&rule.connect_hosts, &host) {
    return Err(ConnectDeny::new(
      403,
      "Forbidden",
      format!("CONNECT host {host:?} is not in connect_hosts"),
    ));
  }
  let tunnel_id = crate::server::metrics_id(&key);
  let visitor_ip = core.resolve_visitor_ip(peer_ip, head);
  if !access::ip_allowed(&rule, visitor_ip) {
    return Err(ConnectDeny::new(
      403,
      "Forbidden",
      "visitor IP denied by access rule",
    ));
  }
  if rule.rate_limit_rps > 0
    && !core.check_http_rate_limit(
      &tunnel_id,
      visitor_ip,
      rule.rate_limit_rps,
      rule.effective_rate_burst(),
    )
  {
    return Err(
      ConnectDeny::new(429, "Too Many Requests", "CONNECT rate limit exceeded")
        .with_header("Retry-After", "1"),
    );
  }
  if access::basic_auth_enabled(&rule) && !access::basic_auth_ok_proxy(&rule, head) {
    return Err(
      ConnectDeny::new(401, "Unauthorized", "CONNECT basic authentication required")
        .with_header("Proxy-Authenticate", "Basic realm=\"intrax\""),
    );
  }
  Ok(ConnectGrant {
    key,
    tunnel_id,
    authority: authority_raw.trim().to_string(),
    host,
    port,
    visitor_ip,
  })
}

/// TCP 隧道 flow 适配为 AsyncRead/AsyncWrite（按 TCP 隧道 flow 计量，复用统一 flow 配额/账本/关闭通知）。
pub(crate) struct TunnelFlowIo {
  reader: Box<dyn DataRead>,
  writer: Box<dyn DataWrite>,
  cleanup: FlowCleanup,
}

impl TunnelFlowIo {
  fn new(flow: FlowExchange) -> Self {
    let (reader, writer, cleanup) = flow.into_halves();
    Self {
      reader,
      writer,
      cleanup,
    }
  }

  pub(crate) fn mark_failed(&self) {
    self.cleanup.mark_failed();
  }

  pub(crate) async fn write_chunk(&mut self, data: &[u8]) -> Result<(), String> {
    self.writer.write(data).await.map_err(|e| e.to_string())
  }

  fn halves(
    &mut self,
  ) -> (
    &mut (dyn DataRead + 'static),
    &mut (dyn DataWrite + 'static),
  ) {
    (&mut *self.reader, &mut *self.writer)
  }
}

async fn pump_visitor_to_flow<R: AsyncRead + Unpin>(
  vr: &mut R,
  writer: &mut (dyn DataWrite + 'static),
) -> Result<u64, String> {
  let mut buf = vec![0u8; 32 * 1024];
  let mut total = 0u64;
  loop {
    let n = vr
      .read(&mut buf)
      .await
      .map_err(|e| format!("visitor read failed: {e}"))?;
    if n == 0 {
      writer.shutdown().await.map_err(|e| e.to_string())?;
      return Ok(total);
    }
    writer
      .write(&buf[..n])
      .await
      .map_err(|e| format!("tunnel flow write failed: {e}"))?;
    total += n as u64;
  }
}

async fn pump_flow_to_visitor<W: AsyncWrite + Unpin>(
  reader: &mut (dyn DataRead + 'static),
  vw: &mut W,
) -> Result<u64, String> {
  let mut buf = vec![0u8; 32 * 1024];
  let mut total = 0u64;
  loop {
    let n = reader
      .read(&mut buf)
      .await
      .map_err(|e| format!("tunnel flow read failed: {e}"))?;
    if n == 0 {
      vw.shutdown().await.map_err(|e| e.to_string())?;
      return Ok(total);
    }
    vw.write_all(&buf[..n])
      .await
      .map_err(|e| format!("visitor write failed: {e}"))?;
    total += n as u64;
  }
}

async fn pump_h2_to_flow(
  recv: &mut RecvStream,
  writer: &mut (dyn DataWrite + 'static),
) -> Result<u64, String> {
  let mut total = 0u64;
  loop {
    match recv.data().await {
      Some(Ok(chunk)) => {
        let len = chunk.len();
        let _ = recv.flow_control().release_capacity(len);
        if len == 0 {
          continue;
        }
        writer
          .write(&chunk)
          .await
          .map_err(|e| format!("tunnel flow write failed: {e}"))?;
        total += len as u64;
      }
      Some(Err(e)) => return Err(format!("visitor stream error: {e}")),
      None => {
        writer.shutdown().await.map_err(|e| e.to_string())?;
        return Ok(total);
      }
    }
  }
}

async fn pump_flow_to_h2(
  reader: &mut (dyn DataRead + 'static),
  send: &mut SendStream<Bytes>,
) -> Result<u64, String> {
  let mut buf = vec![0u8; 32 * 1024];
  let mut total = 0u64;
  loop {
    let n = reader
      .read(&mut buf)
      .await
      .map_err(|e| format!("tunnel flow read failed: {e}"))?;
    if n == 0 {
      send
        .send_data(Bytes::new(), true)
        .map_err(|e| format!("visitor end stream failed: {e}"))?;
      return Ok(total);
    }
    crate::websocket::h2_send_all(send, Bytes::copy_from_slice(&buf[..n])).await?;
    total += n as u64;
  }
}

/// HTTP/1.1 CONNECT 隧道双向转发（访客 END/EOF → flow shutdown 写侧；flow EOF → 访客 shutdown）。
pub(crate) async fn relay_h1_flow<S>(
  visitor_io: &mut S,
  flow: &mut TunnelFlowIo,
) -> (u64, u64, Option<String>)
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let (reader, writer) = flow.halves();
  let (a_res, b_res) = {
    let (mut vr, mut vw) = tokio::io::split(&mut *visitor_io);
    let f1 = pump_visitor_to_flow(&mut vr, writer);
    let f2 = pump_flow_to_visitor(reader, &mut vw);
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
  let a = a_res.as_ref().copied().unwrap_or(0);
  let b = b_res.as_ref().copied().unwrap_or(0);
  let err = a_res.err().or_else(|| b_res.err());
  (a, b, err)
}

async fn relay_h2_flow(
  mut recv: RecvStream,
  mut send: SendStream<Bytes>,
  flow: &mut TunnelFlowIo,
) -> (u64, u64, Option<String>) {
  let (reader, writer) = flow.halves();
  let (a_res, b_res) = {
    let f1 = pump_h2_to_flow(&mut recv, writer);
    let f2 = pump_flow_to_h2(reader, &mut send);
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
  let a = a_res.as_ref().copied().unwrap_or(0);
  let b = b_res.as_ref().copied().unwrap_or(0);
  let err = a_res.err().or_else(|| b_res.err());
  (a, b, err)
}

/// 打开 TCP 隧道 flow（走客户端 flow 名额/限速/账本/健康选择）并记录 `connect.open` 审计。
pub(crate) async fn open_connect_flow(
  core: &ServerCore,
  grant: &ConnectGrant,
) -> Result<TunnelFlowIo, ConnectDeny> {
  if core.admission_denied(&grant.key).await {
    return Err(
      ConnectDeny::new(429, "Too Many Requests", "tunnel admission denied (quota)")
        .with_header("Retry-After", "1"),
    );
  }
  let flow = match core.open_http_flow(&grant.key, None, None, true).await {
    Ok(f) => f,
    Err(e) => {
      return Err(match e.as_str() {
        "no healthy member" => ConnectDeny::new(503, "Service Unavailable", "no healthy member")
          .with_header("Retry-After", "1"),
        "client quota exceeded" => ConnectDeny::new(429, "Too Many Requests", e),
        "tunnel not registered" => ConnectDeny::new(404, "Not Found", e),
        other => ConnectDeny::new(502, "Bad Gateway", other),
      });
    }
  };
  core.audit(
    "connect.open",
    "visitor",
    format!("tunnel:{}", grant.tunnel_id),
    "ok",
    Some(serde_json::json!({
      "tunnel": grant.tunnel_id,
      "authority": grant.authority,
      "host": grant.host,
      "port": grant.port,
      "visitor_ip": grant.visitor_ip.to_string(),
    })),
  );
  Ok(TunnelFlowIo::new(flow))
}

/// HTTP/2 无 `:protocol` 的 CONNECT：固定目标 TCP 隧道；200 后原始字节双向转发（半关闭映射为 END_STREAM）。
pub(crate) async fn handle_h2_connect(
  core: ServerCore,
  request: http::Request<RecvStream>,
  mut respond: SendResponse<Bytes>,
  peer_ip: IpAddr,
  _protocol: &'static str,
) {
  let uri = request.uri();
  let authority = uri
    .authority()
    .map(|a| a.as_str().to_string())
    .unwrap_or_else(|| {
      let s = uri.to_string();
      s.strip_prefix("//").unwrap_or(&s).to_string()
    });
  let mut head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
  for (name, value) in request.headers() {
    if let Ok(v) = value.to_str() {
      head.push_str(&format!("{}: {v}\r\n", name.as_str()));
    }
  }
  head.push_str("\r\n");
  let head_bytes = head.into_bytes();
  let grant = match authorize_connect(&core, &authority, peer_ip, &head_bytes).await {
    Ok(g) => g,
    Err(d) => {
      tracing::debug!("http2 CONNECT denied status={}: {}", d.status, d.message);
      let extra: Vec<(&str, &str)> = d
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
      crate::http2::send_h2_error(&mut respond, d.status, &extra, None).await;
      return;
    }
  };
  let mut upstream = match open_connect_flow(&core, &grant).await {
    Ok(f) => f,
    Err(d) => {
      tracing::debug!(
        "http2 CONNECT flow denied status={}: {}",
        d.status,
        d.message
      );
      let extra: Vec<(&str, &str)> = d
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
      crate::http2::send_h2_error(&mut respond, d.status, &extra, None).await;
      return;
    }
  };
  let receiver = request.into_body();
  let resp = http::Response::builder()
    .status(200)
    .body(())
    .unwrap_or_else(|_| http::Response::new(()));
  let visitor_send = match respond.send_response(resp, false) {
    Ok(s) => s,
    Err(_) => {
      upstream.mark_failed();
      return;
    }
  };
  let (_, _, err) = relay_h2_flow(receiver, visitor_send, &mut upstream).await;
  if err.is_some() {
    upstream.mark_failed();
  }
}
