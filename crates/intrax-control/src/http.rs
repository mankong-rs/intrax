use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use intrax_core::TunnelKey;
use intrax_core::config::{CookieSecureMode, TunnelAccessRule, UpstreamPoolToggle};
use tokio::net::TcpListener;

use crate::access::{self, basic_auth_enabled, basic_auth_ok, method_allowed, parse_request_line};
use crate::http_proxy::ParsedRequest;
use crate::inspector::{Inspector, RequestMeta, generate_request_id, parse_headers_from_head};
use crate::oidc::{
  self, OIDC_CALLBACK_PATH, OIDC_COOKIE_NAME, OIDC_LOGIN_PATH, OIDC_LOGOUT_PATH, OidcError,
  SessionIdentity, is_oidc_reserved_path,
};
use crate::server::{ServerCore, metrics_id};
use crate::share::{
  RedeemError, SHARE_COOKIE_NAME, ShareService, cookie_value, is_share_reserved_path,
  parse_next_path, path_within_prefix, share_token_from_path, tunnel_path_prefix,
};
use crate::trace_context::{TracePlan, plan_trace_context};

pub(crate) struct ForwardPlan {
  pub upstream_head: Vec<u8>,
  pub request_id: Option<String>,
  pub event_id: Option<u64>,
  pub tunnel: String,
  pub inspector: Arc<Inspector>,
  pub started: Instant,
  pub rule: TunnelAccessRule,
  pub keep_alive_requested: bool,
  pub upgrade_requested: bool,
  pub expect_continue: bool,
  pub method_is_head: bool,
  /// v0.11：W3C trace 上下文上游注入/剥离计划。
  pub trace: TracePlan,
  /// v0.13：HTTPS 响应的 Alt-Svc 注入值（仅监听成功且允许时；h3 响应自身为 None）。
  pub alt_svc: Option<String>,
}

pub(crate) enum HttpEvalOutcome {
  Forward(Box<ForwardPlan>),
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
  http_router_with_listener(listener, core).await;
}

/// Serve HTTP on an already bound socket, including OS-assigned ephemeral ports.
pub async fn http_router_with_listener(listener: TcpListener, core: ServerCore) {
  loop {
    let (socket, peer) = match listener.accept().await {
      Ok(v) => {
        let _ = v.0.set_nodelay(true);
        v
      }
      Err(_) => continue,
    };
    let core = core.clone();
    tokio::spawn(async move {
      crate::http2::serve_plain_http_connection(core, socket, peer.ip()).await;
    });
  }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
  buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// 读取请求头直到 `\r\n\r\n`，返回 (头含结尾, over-read 余量)。
pub(crate) async fn read_head<R>(
  mut socket: R,
) -> Result<(Vec<u8>, Vec<u8>), intrax_io::error::IoError>
where
  R: tokio::io::AsyncRead + Unpin,
{
  use tokio::io::AsyncReadExt;
  let mut buf: Vec<u8> = Vec::with_capacity(4096);
  let mut chunk = [0u8; 1024];
  loop {
    if let Some(pos) = find_double_crlf(&buf) {
      let head = buf[..pos + 4].to_vec();
      let rest = buf[pos + 4..].to_vec();
      return Ok((head, rest));
    }
    if buf.len() >= 16 * 1024 {
      return Err(intrax_io::error::IoError::Closed);
    }
    let n = socket.read(&mut chunk).await?;
    if n == 0 {
      return Err(intrax_io::error::IoError::Closed);
    }
    buf.extend_from_slice(&chunk[..n]);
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
  alt_svc: Option<String>,
}

impl EvalContext<'_> {
  fn respond(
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
    let alt_extra: Vec<(&str, &str)>;
    let extra: &[(&str, &str)] = if let Some(val) = self.alt_svc.as_deref()
      && !extra.iter().any(|(k, _)| k.eq_ignore_ascii_case("alt-svc"))
    {
      alt_extra = extra
        .iter()
        .copied()
        .chain(std::iter::once(("Alt-Svc", val)))
        .collect();
      &alt_extra
    } else {
      extra
    };
    let resp = access::error_response(status, reason, extra, self.request_id.as_deref());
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
        resp.len() as u64,
        None,
      );
    }
    HttpEvalOutcome::Respond(resp)
  }

  fn deny(
    &self,
    decision: &str,
    status: u16,
    reason: &str,
    extra: &[(&str, &str)],
    audit_reason: Option<&str>,
  ) -> HttpEvalOutcome {
    self.respond(decision, status, reason, extra, audit_reason)
  }

  fn oidc_error(&self, err: OidcError) -> HttpEvalOutcome {
    let status = err.status_code();
    let reason = match status {
      400 => "Bad Request",
      401 => "Unauthorized",
      403 => "Forbidden",
      429 => "Too Many Requests",
      501 => "Not Implemented",
      502 => "Bad Gateway",
      _ => "Service Unavailable",
    };
    let retry = match err {
      OidcError::RateLimited {
        retry_after_secs, ..
      } => Some(retry_after_secs.max(1).to_string()),
      _ => None,
    };
    let extra = match &retry {
      Some(v) => vec![("Retry-After", v.as_str())],
      None => Vec::new(),
    };
    self.respond("deny_oidc", status, reason, &extra, None)
  }
}

fn redact_reserved_in_path(path: &str) -> Option<String> {
  if let Some(idx) = path.find("/.well-known/intrax/share/") {
    return Some(format!(
      "{}/.well-known/intrax/share/<redacted>",
      &path[..idx]
    ));
  }
  if let Some(idx) = path.find("/.well-known/intrax/oidc") {
    let end = idx + "/.well-known/intrax/oidc".len();
    if path.len() == end || path.as_bytes().get(end) == Some(&b'/') {
      return Some(format!(
        "{}/.well-known/intrax/oidc/<redacted>",
        &path[..idx]
      ));
    }
  }
  None
}

fn recorded_path_and_query(path: &str, target: &str, strip_query: bool) -> (String, bool) {
  if let Some(redacted) = redact_reserved_in_path(path) {
    (redacted, true)
  } else if strip_query {
    (path.to_string(), true)
  } else {
    (target.to_string(), false)
  }
}

fn relative_tunnel_path<'a>(prefix: Option<&str>, path: &'a str) -> Option<&'a str> {
  match prefix {
    None => Some(path),
    Some(prefix) => {
      if path == prefix {
        Some("/")
      } else {
        path
          .strip_prefix(prefix)
          .filter(|rest| rest.starts_with('/'))
      }
    }
  }
}

fn safe_identity_header(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty()
    || trimmed.len() > 1024
    || !trimmed.bytes().all(|b| (0x20..0x7f).contains(&b))
  {
    return None;
  }
  Some(trimmed.to_string())
}

#[allow(clippy::too_many_arguments)]
fn request_meta(
  tunnel: &str,
  scheme: &str,
  host: &str,
  peer: IpAddr,
  method: &str,
  path: String,
  query_stripped: bool,
  protocol: Option<&str>,
  trace_id: Option<&str>,
  upgrade: Option<&str>,
) -> RequestMeta {
  RequestMeta {
    tunnel: tunnel.to_string(),
    scheme: scheme.to_string(),
    method: method.to_string(),
    host: host.to_string(),
    path,
    query_stripped,
    client_ip: peer.to_string(),
    protocol: protocol.map(str::to_string),
    trace_id: trace_id.map(str::to_string),
    upgrade: upgrade.map(str::to_string),
  }
}

fn cookie_from_headers(headers: &[(String, String)], name: &str) -> Option<String> {
  for (k, v) in headers {
    if !k.eq_ignore_ascii_case("cookie") {
      continue;
    }
    for part in v.split(';') {
      let part = part.trim();
      if let Some((n, val)) = part.split_once('=')
        && n.trim() == name
      {
        return Some(val.trim().to_string());
      }
    }
  }
  None
}

/// 路由不存在时的 404 与 Inspector 事件（不进入隧道）。
pub(crate) fn record_route_not_found(
  core: &ServerCore,
  scheme: &'static str,
  host: &str,
  peer: IpAddr,
  head: &[u8],
  protocol: Option<&str>,
) -> Vec<u8> {
  let effective_scheme = core.effective_scheme(scheme, peer, head);
  let visitor_ip = core.resolve_visitor_ip(peer, head);
  let inspector = core.inspector_handle();
  let enabled = inspector.enabled();
  let request_id = core
    .trusted_request_id(peer, head)
    .or_else(|| enabled.then(generate_request_id));
  let req_headers = if enabled && inspector.config().capture_headers {
    parse_headers_from_head(head, true)
  } else {
    None
  };
  let rt = parse_request_line(head);
  let (method, path, stripped) = match rt {
    Some(rt) => {
      let (p, s) = recorded_path_and_query(rt.path, rt.target, inspector.config().strip_query);
      (rt.method.to_string(), p, s)
    }
    None => ("-".to_string(), "-".to_string(), true),
  };
  let meta = request_meta(
    "unknown",
    effective_scheme,
    host,
    visitor_ip,
    &method,
    path,
    stripped,
    protocol,
    None,
    None,
  );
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
  let alt = if protocol != Some("h3") {
    core.alt_svc_header(scheme, None)
  } else {
    None
  };
  let extra: Vec<(&str, &str)> = alt
    .as_deref()
    .map(|v| vec![("Alt-Svc", v)])
    .unwrap_or_default();
  access::error_response(404, "Not Found", &extra, request_id.as_deref())
}

#[cfg(test)]
fn build_upstream_head(
  parsed: &ParsedRequest,
  rule: &TunnelAccessRule,
  client_ip: &str,
  proto: &str,
  request_id: Option<&str>,
  identity: Option<&SessionIdentity>,
) -> Vec<u8> {
  build_upstream_head_with_trace(
    parsed,
    rule,
    client_ip,
    proto,
    request_id,
    identity,
    &TracePlan::default(),
  )
}

#[allow(clippy::too_many_arguments)]
fn build_upstream_head_with_trace(
  parsed: &ParsedRequest,
  rule: &TunnelAccessRule,
  client_ip: &str,
  proto: &str,
  request_id: Option<&str>,
  identity: Option<&SessionIdentity>,
  trace: &TracePlan,
) -> Vec<u8> {
  let remove_lower: Vec<String> = rule
    .remove_request_headers
    .iter()
    .map(|s| s.to_ascii_lowercase())
    .collect();
  let set_lower: Vec<String> = rule
    .set_request_headers
    .keys()
    .map(|s| s.to_ascii_lowercase())
    .collect();
  let mut out = String::new();
  out.push_str(&format!("{} {} HTTP/1.1\r\n", parsed.method, parsed.target));
  for (name, value) in &parsed.headers {
    let lower = name.to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "connection"
        | "keep-alive"
        | "proxy-connection"
        | "x-forwarded-for"
        | "x-real-ip"
        | "x-forwarded-proto"
        | "x-request-id"
        | "expect"
    ) {
      continue;
    }
    if lower == "upgrade" {
      if parsed.upgrade {
        out.push_str(&format!("Upgrade: {value}\r\n"));
      }
      continue;
    }
    if lower.starts_with("x-intrax-oidc-") {
      continue;
    }
    if trace.strip && matches!(lower.as_str(), "traceparent" | "tracestate") {
      continue;
    }
    if remove_lower.contains(&lower) || set_lower.contains(&lower) {
      continue;
    }
    out.push_str(&format!("{name}: {value}\r\n"));
  }
  for (name, value) in &rule.set_request_headers {
    out.push_str(&format!("{name}: {value}\r\n"));
  }
  out.push_str(&format!("X-Forwarded-For: {client_ip}\r\n"));
  out.push_str(&format!("X-Real-IP: {client_ip}\r\n"));
  out.push_str(&format!("X-Forwarded-Proto: {proto}\r\n"));
  if let Some(id) = request_id {
    out.push_str(&format!("X-Request-Id: {id}\r\n"));
  }
  if let Some(tp) = &trace.traceparent
    && !remove_lower.contains(&"traceparent".to_string())
    && !set_lower.contains(&"traceparent".to_string())
  {
    out.push_str(&format!("traceparent: {tp}\r\n"));
  }
  if let Some(ts) = &trace.tracestate
    && !remove_lower.contains(&"tracestate".to_string())
    && !set_lower.contains(&"tracestate".to_string())
  {
    out.push_str(&format!("tracestate: {ts}\r\n"));
  }
  if let Some(identity) = identity {
    if let Some(subject) = safe_identity_header(&identity.subject) {
      out.push_str(&format!("X-Intrax-Oidc-Subject: {subject}\r\n"));
    }
    if let Some(email) = identity.email.as_deref().and_then(safe_identity_header) {
      out.push_str(&format!("X-Intrax-Oidc-Email: {email}\r\n"));
    }
    if !identity.groups.is_empty() {
      let joined = identity.groups.join(",");
      if let Some(groups) = safe_identity_header(&joined) {
        out.push_str(&format!("X-Intrax-Oidc-Groups: {groups}\r\n"));
      }
    }
  }
  if parsed.upgrade {
    out.push_str("Connection: Upgrade\r\n");
  } else if rule.upstream_pool == UpstreamPoolToggle::On {
    // v0.12：池化 HTTP/1.1 上游保持长连接（响应完整且上游未要求关闭时归还池）。
    out.push_str("Connection: keep-alive\r\n");
  } else {
    out.push_str("Connection: close\r\n");
  }
  out.push_str("\r\n");
  out.into_bytes()
}

fn cookie_secure_for(mode: CookieSecureMode, scheme: &str) -> bool {
  match mode {
    CookieSecureMode::Always => true,
    CookieSecureMode::Never => false,
    CookieSecureMode::Auto => scheme == "https",
  }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_terminated_request(
  core: &ServerCore,
  key: &TunnelKey,
  scheme: &'static str,
  host: &str,
  peer: IpAddr,
  parsed: &ParsedRequest,
  head: &[u8],
  protocol: Option<&str>,
) -> HttpEvalOutcome {
  let listener_scheme = scheme;
  let scheme = core.effective_scheme(listener_scheme, peer, head);
  let tunnel = metrics_id(key);
  let visitor_ip = core.resolve_visitor_ip(peer, head);
  let inspector = core.inspector_handle();
  let inspector_enabled = inspector.enabled();
  let request_id = core
    .trusted_request_id(peer, head)
    .or_else(|| inspector_enabled.then(generate_request_id));
  let req_headers = if inspector_enabled && inspector.config().capture_headers {
    parse_headers_from_head(head, true)
  } else {
    None
  };
  let rule = core.access_rule(key);
  let alt_svc = if protocol != Some("h3") {
    core.alt_svc_header(listener_scheme, Some(&rule))
  } else {
    None
  };
  let route_prefix = tunnel_path_prefix(&tunnel);
  let relative_path = relative_tunnel_path(route_prefix.as_deref(), &parsed.path);
  let share_reserved = relative_path.filter(|rel| is_share_reserved_path(rel));
  let oidc_reserved = relative_path.filter(|rel| is_oidc_reserved_path(rel));
  let mut oidc_identity: Option<SessionIdentity> = None;
  let (recorded_path, query_stripped) =
    recorded_path_and_query(&parsed.path, &parsed.target, inspector.config().strip_query);
  let trace_plan = plan_trace_context(core.trace_context(), &parsed.headers);
  let meta = request_meta(
    &tunnel,
    scheme,
    &host.to_ascii_lowercase(),
    visitor_ip,
    parsed.record_method.as_deref().unwrap_or(&parsed.method),
    recorded_path,
    query_stripped,
    protocol,
    trace_plan.trace_id.as_deref(),
    parsed.upgrade_name.as_deref(),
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
    alt_svc: alt_svc.clone(),
  };

  if !access::ip_allowed(&rule, visitor_ip) {
    return ctx.deny("deny_ip", 403, "Forbidden", &[], Some("ip"));
  }
  if !method_allowed(&rule, &parsed.method) {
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

  let share_exempt = rule.require_oidc && oidc_reserved.is_some();
  if rule.require_share && !share_exempt {
    let Some(shares): Option<Arc<ShareService>> =
      core.share_service_handle().filter(|s| s.enabled())
    else {
      return ctx.deny("deny_share", 503, "Service Unavailable", &[], Some("share"));
    };
    let now = crate::state::now_unix();
    if let Some(reserved_rel) = share_reserved {
      if parsed.method != "GET" {
        return ctx.deny(
          "deny_method",
          405,
          "Method Not Allowed",
          &[("Allow", "GET")],
          None,
        );
      }
      let Some(token) = share_token_from_path(reserved_rel) else {
        return ctx.deny("deny_share", 404, "Not Found", &[], None);
      };
      let next = match parse_next_path(parsed.query.as_deref()) {
        Ok(next) => next,
        Err(_) => return ctx.deny("bad_request", 400, "Bad Request", &[], None),
      };
      if let Some(next) = &next {
        let path = next.split('?').next().unwrap_or(next);
        if !path_within_prefix(route_prefix.as_deref(), path) {
          return ctx.deny("bad_request", 400, "Bad Request", &[], None);
        }
      }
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
          let secure = cookie_secure_for(shares.config().cookie_secure, scheme);
          let cookie = format!(
            "{SHARE_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
            outcome.session_id,
            outcome.max_age_secs,
            if secure { "; Secure" } else { "" }
          );
          let extra = [
            ("Location", outcome.redirect_to.as_str()),
            ("Set-Cookie", cookie.as_str()),
            ("Cache-Control", "no-store"),
            ("Referrer-Policy", "no-referrer"),
          ];
          return ctx.respond("allow", 302, "Found", &extra, None);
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
        .is_some_and(|session| shares.validate_session(session, &tunnel, &parsed.path, now));
      if !ok {
        return ctx.deny("deny_share", 401, "Unauthorized", &[], Some("share"));
      }
    }
  }

  let oidc_exempt_share = rule.require_share && share_reserved.is_some();
  if rule.require_oidc && !oidc_exempt_share {
    let Some(oidc) = core.oidc_service_handle().filter(|s| s.enabled()) else {
      return ctx.deny("deny_oidc", 503, "Service Unavailable", &[], Some("oidc"));
    };
    let now = crate::state::now_unix();
    if let Some(reserved_rel) = oidc_reserved {
      if parsed.method != "GET" {
        return ctx.deny(
          "deny_method",
          405,
          "Method Not Allowed",
          &[("Allow", "GET")],
          None,
        );
      }
      if reserved_rel == OIDC_LOGIN_PATH {
        let params = oidc::parse_query_map(parsed.query.as_deref());
        let next = params.get("next").map(String::as_str);
        let host_header = parsed.host_header.as_deref().unwrap_or(host);
        return match oidc
          .begin_login(&tunnel, scheme, host_header, next, now)
          .await
        {
          Ok(url) => {
            let extra = [
              ("Location", url.as_str()),
              ("Cache-Control", "no-store"),
              ("Referrer-Policy", "no-referrer"),
            ];
            ctx.respond("oidc_redirect", 302, "Found", &extra, None)
          }
          Err(e) => ctx.oidc_error(e),
        };
      }
      if reserved_rel == OIDC_CALLBACK_PATH {
        return match oidc
          .complete_callback(&tunnel, parsed.query.as_deref(), visitor_ip, now)
          .await
        {
          Ok(outcome) => {
            let secure = cookie_secure_for(oidc.config().cookie_secure, scheme);
            let cookie = format!(
              "{OIDC_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
              outcome.session_id,
              outcome.max_age_secs,
              if secure { "; Secure" } else { "" }
            );
            let extra = [
              ("Location", outcome.next.as_str()),
              ("Set-Cookie", cookie.as_str()),
              ("Cache-Control", "no-store"),
              ("Referrer-Policy", "no-referrer"),
            ];
            ctx.respond("allow", 302, "Found", &extra, None)
          }
          Err(e) => ctx.oidc_error(e),
        };
      }
      if reserved_rel == OIDC_LOGOUT_PATH {
        let cookie = cookie_from_headers(&parsed.headers, OIDC_COOKIE_NAME);
        let _ = oidc.logout(cookie.as_deref().unwrap_or(""), visitor_ip, now);
        let secure = cookie_secure_for(oidc.config().cookie_secure, scheme);
        let clear = format!(
          "{OIDC_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{}",
          if secure { "; Secure" } else { "" }
        );
        let extra = [
          ("Set-Cookie", clear.as_str()),
          ("Cache-Control", "no-store"),
        ];
        return ctx.respond("allow", 200, "OK", &extra, None);
      }
      return ctx.deny("deny_oidc", 404, "Not Found", &[], None);
    }
    let cookie = cookie_from_headers(&parsed.headers, OIDC_COOKIE_NAME);
    let identity = cookie
      .as_deref()
      .and_then(|sid| oidc.session_identity(sid, now));
    match identity {
      Some(identity) => oidc_identity = Some(identity),
      None => {
        let target = if parsed.target.len() <= 2048 {
          parsed.target.as_str()
        } else {
          parsed.path.as_str()
        };
        let prefix = route_prefix.as_deref().unwrap_or("");
        let loc = format!(
          "{prefix}{OIDC_LOGIN_PATH}?next={}",
          oidc::url_encode(target)
        );
        let extra = [
          ("Location", loc.as_str()),
          ("Cache-Control", "no-store"),
          ("Referrer-Policy", "no-referrer"),
        ];
        return ctx.respond("oidc_redirect", 302, "Found", &extra, Some("oidc"));
      }
    }
  }

  if core.admission_denied(key).await {
    return ctx.deny("deny_admission", 429, "Too Many Requests", &[], None);
  }

  let upstream_head = build_upstream_head_with_trace(
    parsed,
    &rule,
    &visitor_ip.to_string(),
    scheme,
    request_id.as_deref(),
    oidc_identity.as_ref(),
    &trace_plan,
  );
  let event_id = if inspector_enabled {
    inspector.start_event(
      ctx.meta.clone(),
      request_id.clone().unwrap_or_default(),
      ctx.req_headers.clone(),
    )
  } else {
    None
  };
  HttpEvalOutcome::Forward(Box::new(ForwardPlan {
    upstream_head,
    request_id,
    event_id,
    tunnel,
    inspector,
    started: Instant::now(),
    rule,
    keep_alive_requested: parsed.keep_alive,
    upgrade_requested: parsed.upgrade,
    expect_continue: parsed.expect_continue,
    method_is_head: parsed.is_head(),
    trace: trace_plan,
    alt_svc,
  }))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::http_proxy::RequestBody;

  fn parsed(headers: Vec<(&str, &str)>) -> ParsedRequest {
    ParsedRequest {
      method: "GET".into(),
      target: "/x?y=1".into(),
      path: "/x".into(),
      query: Some("y=1".into()),
      headers: headers
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
      host_header: Some("app.example.com".into()),
      host: Some("app.example.com".into()),
      keep_alive: true,
      upgrade: false,
      expect_continue: false,
      body: RequestBody::None,
      record_method: None,
      upgrade_name: None,
    }
  }

  #[test]
  fn recorded_path_redacts_share_and_oidc_reserved_paths() {
    assert_eq!(
      recorded_path_and_query(
        "/.well-known/intrax/share/tok",
        "/.well-known/intrax/share/tok?next=/x",
        false
      ),
      ("/.well-known/intrax/share/<redacted>".to_string(), true)
    );
    assert_eq!(
      recorded_path_and_query(
        OIDC_CALLBACK_PATH,
        "/.well-known/intrax/oidc/callback?code=x&state=y",
        false
      ),
      ("/.well-known/intrax/oidc/<redacted>".to_string(), true)
    );
    assert_eq!(
      recorded_path_and_query(
        "/docs/.well-known/intrax/share/tok?next=/docs/a",
        "/docs/.well-known/intrax/share/tok?next=/docs/a",
        false
      ),
      (
        "/docs/.well-known/intrax/share/<redacted>".to_string(),
        true
      )
    );
    assert_eq!(
      recorded_path_and_query(
        "/docs/.well-known/intrax/oidc/login",
        "/docs/.well-known/intrax/oidc/login?next=/x",
        false
      ),
      ("/docs/.well-known/intrax/oidc/<redacted>".to_string(), true)
    );
    assert_eq!(
      recorded_path_and_query("/x", "/x?y=1", false),
      ("/x?y=1".to_string(), false)
    );
    assert_eq!(
      recorded_path_and_query("/x", "/x?y=1", true),
      ("/x".to_string(), true)
    );
  }

  #[test]
  fn upstream_head_strips_spoofing_applies_policy_and_connection() {
    let req = parsed(vec![
      ("Host", "app.example.com"),
      ("Connection", "keep-alive"),
      ("Keep-Alive", "timeout=5"),
      ("X-Forwarded-For", "9.9.9.9"),
      ("X-Request-Id", "spoof"),
      ("X-Remove", "me"),
      ("X-Keep", "yes"),
      ("Content-Length", "0"),
    ]);
    let rule = TunnelAccessRule {
      set_request_headers: [("X-Env".to_string(), "prod".to_string())]
        .into_iter()
        .collect(),
      remove_request_headers: vec!["x-remove".into()],
      ..TunnelAccessRule::default()
    };
    let out = String::from_utf8(build_upstream_head(
      &req,
      &rule,
      "1.2.3.4",
      "https",
      Some("rid123"),
      None,
    ))
    .unwrap();
    assert!(out.starts_with("GET /x?y=1 HTTP/1.1\r\n"));
    assert!(out.contains("Host: app.example.com\r\n"));
    assert!(out.contains("X-Env: prod\r\n"));
    assert!(out.contains("X-Keep: yes\r\n"));
    assert!(out.contains("Content-Length: 0\r\n"));
    assert!(out.contains("X-Forwarded-For: 1.2.3.4\r\n"));
    assert!(out.contains("X-Real-IP: 1.2.3.4\r\n"));
    assert!(out.contains("X-Forwarded-Proto: https\r\n"));
    assert!(out.contains("X-Request-Id: rid123\r\n"));
    assert!(out.contains("Connection: close\r\n"));
    assert!(!out.contains("9.9.9.9"));
    assert!(!out.contains("spoof"));
    assert!(!out.contains("X-Remove"));
    assert!(!out.contains("Keep-Alive"));
  }

  #[test]
  fn upstream_head_upgrade_preserves_upgrade_connection() {
    let mut req = parsed(vec![
      ("Host", "app.example.com"),
      ("Connection", "keep-alive, Upgrade"),
      ("Upgrade", "websocket"),
    ]);
    req.upgrade = true;
    let out = String::from_utf8(build_upstream_head(
      &req,
      &TunnelAccessRule::default(),
      "1.2.3.4",
      "http",
      None,
      None,
    ))
    .unwrap();
    assert!(out.contains("Upgrade: websocket\r\n"));
    assert!(out.contains("Connection: Upgrade\r\n"));
    assert!(!out.contains("keep-alive"));
  }

  #[test]
  fn upstream_head_injects_oidc_identity_and_strips_spoofing() {
    let req = parsed(vec![
      ("Host", "app.example.com"),
      ("X-Intrax-Oidc-Subject", "spoof"),
      ("X-Intrax-Oidc-Email", "spoof@evil"),
      ("X-Intrax-Oidc-Groups", "admin"),
      ("X-Forwarded-User", "keep"),
    ]);
    let identity = SessionIdentity {
      subject: "user-123".into(),
      email: Some("alice@example.com".into()),
      groups: vec!["devs".into(), "ops".into()],
    };
    let out = String::from_utf8(build_upstream_head(
      &req,
      &TunnelAccessRule::default(),
      "1.2.3.4",
      "https",
      None,
      Some(&identity),
    ))
    .unwrap();
    assert!(out.contains("X-Intrax-Oidc-Subject: user-123\r\n"));
    assert!(out.contains("X-Intrax-Oidc-Email: alice@example.com\r\n"));
    assert!(out.contains("X-Intrax-Oidc-Groups: devs,ops\r\n"));
    assert!(!out.contains("spoof"));
    assert!(!out.contains("admin"));
    assert!(out.contains("X-Forwarded-User: keep\r\n"));
    // 无可打印 ASCII 值时跳过该身份头，不产生非法 Header
    let weird = SessionIdentity {
      subject: "bad\nsubject".into(),
      email: Some("非ASCII@example.com".into()),
      groups: vec![],
    };
    let out = String::from_utf8(build_upstream_head(
      &req,
      &TunnelAccessRule::default(),
      "1.2.3.4",
      "https",
      None,
      Some(&weird),
    ))
    .unwrap();
    assert!(!out.contains("X-Intrax-Oidc-"));
  }

  #[test]
  fn cookie_from_headers_parses_multiple_cookies() {
    let headers = vec![
      (
        "Cookie".to_string(),
        "a=1; intrax_oidc=abc; b=2".to_string(),
      ),
      ("X".to_string(), "y".to_string()),
    ];
    assert_eq!(
      cookie_from_headers(&headers, "intrax_oidc").as_deref(),
      Some("abc")
    );
    assert_eq!(cookie_from_headers(&headers, "missing"), None);
  }
}
