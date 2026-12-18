use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use intrax_core::TunnelKey;
use intrax_core::config::CookieSecureMode;
use intrax_io::error::IoError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::access::{
  self, RequestTarget, basic_auth_enabled, basic_auth_ok, method_allowed, parse_request_line,
};
use crate::inspector::{
  FlowObservation, Inspector, RequestMeta, generate_request_id, parse_headers_from_head,
};
use crate::server::{ServerCore, metrics_id};
use crate::share::{
  RedeemError, SHARE_COOKIE_NAME, ShareService, cookie_value, is_share_reserved_path,
  parse_next_path, redact_share_path, share_token_from_path,
};

pub const MAX_HEAD_SIZE: usize = 16 * 1024;

pub(crate) struct HttpForwardPlan {
  pub prefix: Vec<u8>,
  pub observation: Option<FlowObservation>,
}

pub(crate) enum HttpEvalOutcome {
  Forward(HttpForwardPlan),
  Respond(Vec<u8>),
}

pub async fn http_router(port: u16, bind: String, core: ServerCore) {
  let listener = match TcpListener::bind((bind.as_str(), port)).await {
    Ok(l) => l,
    Err(e) => {
      tracing::warn!("bind http port {port} failed: {e}");
      return;
    }
  };
  loop {
    let (mut socket, peer) = match listener.accept().await {
      Ok(v) => {
        let _ = v.0.set_nodelay(true);
        v
      }
      Err(_) => continue,
    };
    let core = core.clone();
    tokio::spawn(async move {
      let (head, rest) = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_head(&mut socket),
      )
      .await
      {
        Ok(Ok(v)) => v,
        _ => return,
      };
      if let Some(resp) = core.acme_challenge_response(&head) {
        let _ = socket.write_all(&resp).await;
        return;
      }
      let host = match parse_host(&head) {
        Some(h) => h.to_ascii_lowercase(),
        None => {
          let _ = socket
            .write_all(
              b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
          return;
        }
      };
      let (key, _terminate) = match core.route_for(&host).await {
        Some(v) => v,
        None => {
          let resp = record_route_not_found(&core, "http", &host, peer.ip(), &head);
          let _ = socket.write_all(&resp).await;
          return;
        }
      };
      match evaluate_terminated_request(&core, &key, "http", &host, peer.ip(), &head, &rest).await {
        HttpEvalOutcome::Respond(resp) => {
          let _ = socket.write_all(&resp).await;
        }
        HttpEvalOutcome::Forward(plan) => {
          core
            .handle_flow_tcp_observed(key, socket, plan.prefix, plan.observation)
            .await;
        }
      }
    });
  }
}

struct EvalContext<'a> {
  core: &'a ServerCore,
  key: &'a TunnelKey,
  tunnel: String,
  peer: IpAddr,
  head: &'a [u8],
  request_id: Option<String>,
  meta: RequestMeta,
  req_headers: Option<BTreeMap<String, String>>,
  inspector: Arc<Inspector>,
}

impl EvalContext<'_> {
  fn deny(
    &self,
    decision: &str,
    status: u16,
    reason: &str,
    extra: &[(&str, &str)],
    audit_reason: Option<&str>,
  ) -> HttpEvalOutcome {
    if let Some(audit_reason) = audit_reason {
      self
        .core
        .record_access_denied(self.key, self.peer, audit_reason);
    }
    self
      .inspector
      .http
      .record_request(&self.tunnel, Some(status));
    if self.inspector.enabled() {
      self.inspector.record_completed(
        self.meta.clone(),
        self.request_id.clone().unwrap_or_default(),
        decision,
        Some(status),
        self.req_headers.clone(),
        None,
        Some(0),
        self.head.len() as u64,
        0,
        None,
      );
    }
    HttpEvalOutcome::Respond(access::error_response(
      status,
      reason,
      extra,
      self.request_id.as_deref(),
    ))
  }
}

fn recorded_path_and_query<'a>(rt: RequestTarget<'a>, strip_query: bool) -> (String, bool) {
  if is_share_reserved_path(rt.path) {
    (redact_share_path(rt.path), true)
  } else if strip_query {
    (rt.path.to_string(), true)
  } else {
    (rt.target.to_string(), false)
  }
}

fn request_meta(
  tunnel: &str,
  scheme: &str,
  host: &str,
  peer: IpAddr,
  method: &str,
  path: String,
  query_stripped: bool,
) -> RequestMeta {
  RequestMeta {
    tunnel: tunnel.to_string(),
    scheme: scheme.to_string(),
    method: method.to_string(),
    host: host.to_string(),
    path,
    query_stripped,
    client_ip: peer.to_string(),
  }
}

/// 路由不存在时的 404 与 Inspector 事件（不进入隧道）。
pub(crate) fn record_route_not_found(
  core: &ServerCore,
  scheme: &'static str,
  host: &str,
  peer: IpAddr,
  head: &[u8],
) -> Vec<u8> {
  let visitor_ip = core.resolve_visitor_ip(peer, head);
  let inspector = core.inspector_handle();
  let enabled = inspector.enabled();
  let request_id = enabled.then(generate_request_id);
  let req_headers = if enabled && inspector.config().capture_headers {
    parse_headers_from_head(head, true)
  } else {
    None
  };
  let rt = parse_request_line(head);
  let (method, path, stripped) = match rt {
    Some(rt) => {
      let (p, s) = recorded_path_and_query(rt, inspector.config().strip_query);
      (rt.method.to_string(), p, s)
    }
    None => ("-".to_string(), "-".to_string(), true),
  };
  let meta = request_meta("unknown", scheme, host, visitor_ip, &method, path, stripped);
  inspector.http.record_request("unknown", Some(404));
  if enabled {
    inspector.record_completed(
      meta,
      request_id.clone().unwrap_or_default(),
      "route_not_found",
      Some(404),
      req_headers,
      None,
      Some(0),
      head.len() as u64,
      0,
      None,
    );
  }
  access::error_response(404, "Not Found", &[], request_id.as_deref())
}

pub(crate) async fn evaluate_terminated_request(
  core: &ServerCore,
  key: &TunnelKey,
  scheme: &'static str,
  host: &str,
  peer: IpAddr,
  head: &[u8],
  rest: &[u8],
) -> HttpEvalOutcome {
  let tunnel = metrics_id(key);
  let visitor_ip = core.resolve_visitor_ip(peer, head);
  let inspector = core.inspector_handle();
  let inspector_enabled = inspector.enabled();
  let request_id = inspector_enabled.then(generate_request_id);
  let req_headers = if inspector_enabled && inspector.config().capture_headers {
    parse_headers_from_head(head, true)
  } else {
    None
  };
  let rule = core.access_rule(key);

  let Some(rt) = parse_request_line(head) else {
    let meta = request_meta(
      &tunnel,
      scheme,
      &host.to_ascii_lowercase(),
      visitor_ip,
      "-",
      "-".into(),
      true,
    );
    let ctx = EvalContext {
      core,
      key,
      tunnel,
      peer: visitor_ip,
      head,
      request_id,
      meta,
      req_headers,
      inspector,
    };
    return ctx.deny("bad_request", 400, "Bad Request", &[], None);
  };
  let (recorded_path, query_stripped) = recorded_path_and_query(rt, inspector.config().strip_query);
  let meta = request_meta(
    &tunnel,
    scheme,
    &host.to_ascii_lowercase(),
    visitor_ip,
    rt.method,
    recorded_path,
    query_stripped,
  );
  let ctx = EvalContext {
    core,
    key,
    tunnel: tunnel.clone(),
    peer: visitor_ip,
    head,
    request_id: request_id.clone(),
    meta,
    req_headers,
    inspector: inspector.clone(),
  };

  if !access::ip_allowed(&rule, visitor_ip) {
    return ctx.deny("deny_ip", 403, "Forbidden", &[], Some("ip"));
  }
  if !method_allowed(&rule, rt.method) {
    let allow = rule.allow_methods.join(", ");
    return ctx.deny(
      "deny_method",
      405,
      "Method Not Allowed",
      &[("Allow", allow.as_str())],
      Some("method"),
    );
  }
  if rule.rate_limit_rps > 0
    && !core.check_http_rate_limit(
      &tunnel,
      visitor_ip,
      rule.rate_limit_rps,
      rule.effective_rate_burst(),
    )
  {
    inspector.http.record_rate_limited(&tunnel);
    return ctx.deny(
      "deny_rate_limit",
      429,
      "Too Many Requests",
      &[("Retry-After", "1")],
      Some("rate_limit"),
    );
  }
  if basic_auth_enabled(&rule) && !basic_auth_ok(&rule, head) {
    return ctx.deny(
      "deny_basic_auth",
      401,
      "Unauthorized",
      &[("WWW-Authenticate", "Basic realm=\"intrax\"")],
      Some("basic_auth"),
    );
  }

  if rule.require_share {
    let Some(shares): Option<Arc<ShareService>> =
      core.share_service_handle().filter(|s| s.enabled())
    else {
      return ctx.deny("deny_share", 503, "Service Unavailable", &[], Some("share"));
    };
    let now = crate::state::now_unix();
    if is_share_reserved_path(rt.path) {
      if rt.method != "GET" {
        return ctx.deny(
          "deny_method",
          405,
          "Method Not Allowed",
          &[("Allow", "GET")],
          None,
        );
      }
      let Some(token) = share_token_from_path(rt.path) else {
        return ctx.deny("deny_share", 404, "Not Found", &[], None);
      };
      let next = match parse_next_path(rt.query) {
        Ok(next) => next,
        Err(_) => return ctx.deny("bad_request", 400, "Bad Request", &[], None),
      };
      if let Some(remaining) = shares.blocked_for(visitor_ip) {
        let retry = remaining.as_secs().max(1).to_string();
        return ctx.deny(
          "deny_share",
          429,
          "Too Many Requests",
          &[("Retry-After", retry.as_str())],
          None,
        );
      }
      match shares.redeem(token, &tunnel, next.as_deref(), now) {
        Ok(outcome) => {
          shares.record_success_for_ip(visitor_ip);
          core.audit(
            "share.redeem",
            format!("share:{}", outcome.share.id),
            format!("tunnel:{tunnel}"),
            "ok",
            Some(serde_json::json!({
              "share_id": outcome.share.id,
              "label": outcome.share.label,
              "client_ip": visitor_ip.to_string(),
            })),
          );
          inspector.http.record_request(&tunnel, Some(302));
          let secure = match shares.config().cookie_secure {
            CookieSecureMode::Always => true,
            CookieSecureMode::Never => false,
            CookieSecureMode::Auto => scheme == "https",
          };
          let cookie = format!(
            "{SHARE_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
            outcome.session_id,
            outcome.max_age_secs,
            if secure { "; Secure" } else { "" }
          );
          return HttpEvalOutcome::Respond(share_redirect_response(
            &outcome.redirect_to,
            &cookie,
            request_id.as_deref(),
          ));
        }
        Err(RedeemError::InvalidTarget) => {
          return ctx.deny("bad_request", 400, "Bad Request", &[], None);
        }
        Err(e) => {
          shares.record_failure_for_ip(visitor_ip);
          let (status, reason) = match e {
            RedeemError::NotFound => (404, "Not Found"),
            RedeemError::Gone => (410, "Gone"),
            RedeemError::Disabled
            | RedeemError::InvalidTarget
            | RedeemError::Capacity
            | RedeemError::Persist(_) => (503, "Service Unavailable"),
          };
          return ctx.deny("deny_share", status, reason, &[], None);
        }
      }
    } else {
      let cookie = cookie_value(head, SHARE_COOKIE_NAME);
      let ok = cookie
        .as_deref()
        .is_some_and(|session| shares.validate_session(session, &tunnel, rt.path, now));
      if !ok {
        return ctx.deny("deny_share", 401, "Unauthorized", &[], Some("share"));
      }
    }
  }

  if core.admission_denied(key).await {
    return ctx.deny("deny_admission", 429, "Too Many Requests", &[], None);
  }

  let force_close = inspector_enabled || rule.has_http_policy();
  let mut prefix = inject_forwarded_with_options(
    head,
    &visitor_ip.to_string(),
    scheme,
    request_id.as_deref(),
    force_close,
  );
  prefix.extend_from_slice(rest);
  let observation = if inspector_enabled {
    let event_id = inspector.start_event(
      ctx.meta.clone(),
      request_id.clone().unwrap_or_default(),
      ctx.req_headers.clone(),
    );
    Some(FlowObservation {
      inspector: inspector.clone(),
      event_id,
      request_id: request_id.unwrap_or_default(),
      tunnel,
    })
  } else {
    inspector.http.record_request(&tunnel, None);
    None
  };
  HttpEvalOutcome::Forward(HttpForwardPlan {
    prefix,
    observation,
  })
}

fn share_redirect_response(location: &str, cookie: &str, request_id: Option<&str>) -> Vec<u8> {
  let mut out = String::new();
  out.push_str("HTTP/1.1 302 Found\r\n");
  out.push_str(&format!("Location: {location}\r\n"));
  out.push_str(&format!("Set-Cookie: {cookie}\r\n"));
  out.push_str("Cache-Control: no-store\r\n");
  out.push_str("Referrer-Policy: no-referrer\r\n");
  if let Some(id) = request_id {
    out.push_str(&format!("X-Request-Id: {id}\r\n"));
  }
  out.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
  out.into_bytes()
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
  buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// 读取请求头直到 `\r\n\r\n`，返回 (头含结尾, over-read 余量)。
pub(crate) async fn read_head<R>(mut socket: R) -> Result<(Vec<u8>, Vec<u8>), IoError>
where
  R: tokio::io::AsyncRead + Unpin,
{
  let mut buf: Vec<u8> = Vec::with_capacity(4096);
  let mut chunk = [0u8; 1024];
  loop {
    if let Some(pos) = find_double_crlf(&buf) {
      let head = buf[..pos + 4].to_vec();
      let rest = buf[pos + 4..].to_vec();
      return Ok((head, rest));
    }
    if buf.len() >= MAX_HEAD_SIZE {
      return Err(IoError::Closed);
    }
    let n = socket.read(&mut chunk).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    buf.extend_from_slice(&chunk[..n]);
  }
}

fn parse_host(head: &[u8]) -> Option<&str> {
  let text = std::str::from_utf8(head).ok()?;
  let mut lines = text.split("\r\n");
  lines.next()?; // 请求行
  for line in lines {
    if line.is_empty() {
      break;
    }
    if let Some((k, v)) = line.split_once(':')
      && k.trim().eq_ignore_ascii_case("host")
    {
      let v = v.trim();
      // 去掉可选端口：`example.com:8080` → `example.com`（IPv6 字面量不动）。
      return Some(match v.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => v,
      });
    }
  }
  None
}

#[cfg(test)]
pub(crate) fn inject_forwarded(head: &[u8], client_ip: &str, proto: &str) -> Vec<u8> {
  inject_forwarded_with_options(head, client_ip, proto, None, false)
}

pub(crate) fn inject_forwarded_with_options(
  head: &[u8],
  client_ip: &str,
  proto: &str,
  request_id: Option<&str>,
  force_close: bool,
) -> Vec<u8> {
  let text = std::str::from_utf8(head).unwrap_or("");
  if let Some(pos) = text.find("\r\n\r\n") {
    let mut out = String::new();
    // 剥离访客自带的转发头，避免伪造；按需覆盖单请求语义与请求 ID。
    for line in text[..pos].split("\r\n") {
      let lower = line.to_ascii_lowercase();
      if lower.starts_with("x-forwarded-for:")
        || lower.starts_with("x-real-ip:")
        || lower.starts_with("x-forwarded-proto:")
        || (request_id.is_some() && lower.starts_with("x-request-id:"))
        || (force_close
          && (lower.starts_with("connection:")
            || lower.starts_with("keep-alive:")
            || lower.starts_with("proxy-connection:")))
      {
        continue;
      }
      out.push_str(line);
      out.push_str("\r\n");
    }
    out.push_str(&format!("X-Forwarded-For: {client_ip}\r\n"));
    out.push_str(&format!("X-Real-IP: {client_ip}\r\n"));
    out.push_str(&format!("X-Forwarded-Proto: {proto}\r\n"));
    if let Some(id) = request_id {
      out.push_str(&format!("X-Request-Id: {id}\r\n"));
    }
    if force_close {
      out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
  } else {
    head.to_vec()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn find_double_crlf_works() {
    assert_eq!(find_double_crlf(b"GET / HTTP/1.1\r\n\r\n"), Some(14));
    assert_eq!(find_double_crlf(b"abc"), None);
  }

  #[test]
  fn parse_host_strips_port() {
    let head = b"GET / HTTP/1.1\r\nHost: a.example.com:8080\r\n\r\n";
    assert_eq!(parse_host(head), Some("a.example.com"));
  }

  #[test]
  fn inject_forwarded_strips_inbound() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n";
    let out = String::from_utf8(inject_forwarded(head, "1.2.3.4", "http")).unwrap();
    assert!(!out.contains("9.9.9.9"));
    assert!(out.contains("X-Forwarded-For: 1.2.3.4"));
  }

  #[test]
  fn inject_forwarded_options_override_request_id_and_connection() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nX-Request-Id: spoof\r\nKeep-Alive: timeout=5\r\n\r\n";
    let out = String::from_utf8(inject_forwarded_with_options(
      head,
      "1.2.3.4",
      "https",
      Some("rid123"),
      true,
    ))
    .unwrap();
    assert!(out.contains("X-Request-Id: rid123\r\n"));
    assert!(!out.contains("spoof"));
    assert!(!out.contains("Keep-Alive"));
    assert!(!out.contains("keep-alive"));
    assert!(out.contains("Connection: close\r\n"));
  }

  #[test]
  fn parse_host_extracts() {
    let head = b"GET / HTTP/1.1\r\nHost: A.example.com\r\nUser-Agent: t\r\n\r\n";
    assert_eq!(parse_host(head), Some("A.example.com"));
    assert_eq!(parse_host(b"GET / HTTP/1.1\r\n\r\n"), None);
  }

  #[test]
  fn inject_forwarded_adds_headers() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let out = inject_forwarded(head, "1.2.3.4", "http");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("X-Forwarded-For: 1.2.3.4"));
    assert!(text.contains("X-Real-IP: 1.2.3.4"));
    assert!(text.ends_with("\r\n\r\n"));
  }

  #[test]
  fn recorded_path_redacts_share_tokens() {
    let head = b"GET /.well-known/intrax/share/secret-token?next=/x HTTP/1.1\r\nHost: a\r\n\r\n";
    let rt = parse_request_line(head).unwrap();
    let (path, stripped) = recorded_path_and_query(rt, false);
    assert_eq!(path, "/.well-known/intrax/share/<redacted>");
    assert!(stripped);
  }
}
