//! 访客访问策略：IP CIDR 匹配与 HTTP Basic Auth 校验。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use base64::Engine;
use intrax_core::config::TunnelAccessRule;
use intrax_core::constant_time_eq;
use ipnet::IpNet;

pub const RESPONSE_403: &[u8] =
  b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RESPONSE_401: &[u8] = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"intrax\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// deny 优先；allow 非空时仅允许匹配项；无规则默认允许。
pub fn ip_allowed(rule: &TunnelAccessRule, ip: IpAddr) -> bool {
  for cidr in &rule.deny_cidrs {
    if let Ok(net) = cidr.parse::<IpNet>()
      && net.contains(&ip)
    {
      return false;
    }
  }
  if rule.allow_cidrs.is_empty() {
    return true;
  }
  rule.allow_cidrs.iter().any(|cidr| {
    cidr
      .parse::<IpNet>()
      .map(|net| net.contains(&ip))
      .unwrap_or(false)
  })
}

pub fn basic_auth_enabled(rule: &TunnelAccessRule) -> bool {
  rule.basic_auth_user.is_some() && rule.basic_auth_password_hash.is_some()
}

/// 从 HTTP 请求头块中提取指定 header（大小写不敏感）。
pub fn header_value(head: &[u8], name: &str) -> Option<String> {
  let text = std::str::from_utf8(head).ok()?;
  let mut lines = text.split("\r\n");
  lines.next()?; // 请求行
  for line in lines {
    if line.is_empty() {
      break;
    }
    if let Some((k, v)) = line.split_once(':')
      && k.trim().eq_ignore_ascii_case(name)
    {
      return Some(v.trim().to_string());
    }
  }
  None
}

fn verify_password(password: &str, hash: &str) -> bool {
  if hash.starts_with("$argon2id$") {
    let Ok(parsed) = PasswordHash::new(hash) else {
      return false;
    };
    Argon2::default()
      .verify_password(password.as_bytes(), &parsed)
      .is_ok()
  } else if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
    bcrypt::verify(password, hash).unwrap_or(false)
  } else {
    false
  }
}

/// 检查 HTTP(S) 终结模式 Basic Auth；未配置时返回 true。
pub fn basic_auth_ok(rule: &TunnelAccessRule, head: &[u8]) -> bool {
  basic_auth_value_ok(rule, header_value(head, "authorization"))
}

/// v0.12：CONNECT 隧道 Basic Auth：接受 `Proxy-Authorization` 或 `Authorization`。
pub fn basic_auth_ok_proxy(rule: &TunnelAccessRule, head: &[u8]) -> bool {
  let value =
    header_value(head, "authorization").or_else(|| header_value(head, "proxy-authorization"));
  basic_auth_value_ok(rule, value)
}

fn basic_auth_value_ok(rule: &TunnelAccessRule, auth: Option<String>) -> bool {
  if !basic_auth_enabled(rule) {
    return true;
  }
  let Some(user) = rule.basic_auth_user.as_deref() else {
    return true;
  };
  let Some(hash) = rule.basic_auth_password_hash.as_deref() else {
    return true;
  };
  let Some(auth) = auth else {
    return false;
  };
  let Some(encoded) = auth
    .strip_prefix("Basic ")
    .or_else(|| auth.strip_prefix("basic "))
  else {
    return false;
  };
  let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
    return false;
  };
  let Ok(text) = std::str::from_utf8(&raw) else {
    return false;
  };
  let Some((got_user, password)) = text.split_once(':') else {
    return false;
  };
  constant_time_eq(got_user.as_bytes(), user.as_bytes()) && verify_password(password, hash)
}

/// 判断对端 IP 是否属于配置的可信代理 CIDR。
pub fn is_trusted_proxy(trusted: &[String], ip: IpAddr) -> bool {
  trusted.iter().any(|cidr| {
    cidr
      .parse::<IpNet>()
      .map(|net| net.contains(&ip))
      .unwrap_or(false)
  })
}

/// 解析有效访客 IP：仅当直接对端属于可信代理时解析 `X-Forwarded-For`，
/// 从右向左跳过可信代理，取第一个非可信地址；解析失败/缺失时回退到对端 IP。
pub fn resolve_visitor_ip(trusted: &[String], peer: IpAddr, head: &[u8]) -> IpAddr {
  if trusted.is_empty() || !is_trusted_proxy(trusted, peer) {
    return peer;
  }
  let Some(raw) = header_value(head, "x-forwarded-for") else {
    return peer;
  };
  let chain: Vec<IpAddr> = raw
    .split(',')
    .filter_map(|part| part.trim().parse::<IpAddr>().ok())
    .collect();
  if chain.is_empty() {
    return peer;
  }
  for ip in chain.iter().rev() {
    if !is_trusted_proxy(trusted, *ip) {
      return *ip;
    }
  }
  chain[0]
}

/// 解析有效的外部协议 scheme：仅当直连对端属于可信代理时读取 `X-Forwarded-Proto`，
/// 取最右侧（最后一段）合法取值 `http`/`https`；否则回退到监听器协议。
pub fn resolve_forwarded_scheme(
  trusted: &[String],
  peer: IpAddr,
  listener_scheme: &'static str,
  head: &[u8],
) -> &'static str {
  if trusted.is_empty() || !is_trusted_proxy(trusted, peer) {
    return listener_scheme;
  }
  let Some(raw) = header_value(head, "x-forwarded-proto") else {
    return listener_scheme;
  };
  let Some(last) = raw.rsplit(',').next().map(str::trim) else {
    return listener_scheme;
  };
  if last.eq_ignore_ascii_case("https") {
    "https"
  } else if last.eq_ignore_ascii_case("http") {
    "http"
  } else {
    listener_scheme
  }
}

/// 解析可信代理传入的 `X-Request-Id`：仅当直连对端属于可信代理且值合法时接受。
/// 合法值为 1..=128 个 `[A-Za-z0-9._:-]` 字符。
pub fn resolve_request_id(trusted: &[String], peer: IpAddr, head: &[u8]) -> Option<String> {
  if trusted.is_empty() || !is_trusted_proxy(trusted, peer) {
    return None;
  }
  let raw = header_value(head, "x-request-id")?;
  let value = raw.trim();
  if value.is_empty()
    || value.len() > 128
    || !value
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
  {
    return None;
  }
  Some(value.to_string())
}

/// 解析 HTTP 请求行（仅 HTTP/1.x 终结路径使用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestTarget<'a> {
  pub method: &'a str,
  pub target: &'a str,
  pub path: &'a str,
  pub query: Option<&'a str>,
}

pub fn parse_request_line(head: &[u8]) -> Option<RequestTarget<'_>> {
  let text = std::str::from_utf8(head).ok()?;
  let line = text.split("\r\n").next()?;
  let mut parts = line.split_whitespace();
  let method = parts.next()?;
  let target = parts.next()?;
  let version = parts.next()?;
  if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
    return None;
  }
  let (path, query) = match target.split_once('?') {
    Some((p, q)) => (p, Some(q)),
    None => (target, None),
  };
  Some(RequestTarget {
    method,
    target,
    path,
    query,
  })
}

pub fn method_allowed(rule: &TunnelAccessRule, method: &str) -> bool {
  rule.allow_methods.is_empty() || rule.allow_methods.iter().any(|m| m == method)
}

/// 构造空 body HTTP 错误响应（可选 `X-Request-Id` 与额外头）。
pub fn error_response(
  status: u16,
  reason: &str,
  extra_headers: &[(&str, &str)],
  request_id: Option<&str>,
) -> Vec<u8> {
  let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
  for (k, v) in extra_headers {
    out.push_str(&format!("{k}: {v}\r\n"));
  }
  if let Some(id) = request_id {
    out.push_str(&format!("X-Request-Id: {id}\r\n"));
  }
  out.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
  out.into_bytes()
}

#[derive(Debug, Clone)]
struct RateBucket {
  tokens: f64,
  last_refill: Instant,
  last_seen: Instant,
}

const RATE_LIMIT_MAX_KEYS: usize = 65_536;
const RATE_LIMIT_IDLE: Duration = Duration::from_secs(300);

/// 按 (隧道, 访客 IP) 的 HTTP 请求令牌桶限速器（有界）。
#[derive(Default)]
pub struct HttpRequestRateLimiter {
  buckets: Mutex<HashMap<(String, IpAddr), RateBucket>>,
}

impl HttpRequestRateLimiter {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn check(&self, tunnel: &str, ip: IpAddr, rps: u32, burst: u32, now: Instant) -> bool {
    if rps == 0 {
      return true;
    }
    let burst = if burst == 0 { rps } else { burst };
    let burst_f = burst as f64;
    let rps_f = rps as f64;
    let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
    let key = (tunnel.to_string(), ip);
    if map.len() >= RATE_LIMIT_MAX_KEYS && !map.contains_key(&key) {
      map.retain(|_, b| {
        now
          .checked_duration_since(b.last_seen)
          .is_none_or(|idle| idle < RATE_LIMIT_IDLE)
      });
      if map.len() >= RATE_LIMIT_MAX_KEYS
        && let Some(oldest) = map
          .iter()
          .min_by_key(|(_, b)| b.last_seen)
          .map(|(k, _)| k.clone())
      {
        map.remove(&oldest);
      }
    }
    let bucket = map.entry(key).or_insert_with(|| RateBucket {
      tokens: burst_f,
      last_refill: now,
      last_seen: now,
    });
    let elapsed = now
      .checked_duration_since(bucket.last_refill)
      .map(|d| d.as_secs_f64())
      .unwrap_or(0.0);
    if elapsed > 0.0 {
      bucket.tokens = (bucket.tokens + elapsed * rps_f).min(burst_f);
      bucket.last_refill = now;
    }
    bucket.last_seen = now;
    if bucket.tokens >= 1.0 {
      bucket.tokens -= 1.0;
      true
    } else {
      false
    }
  }

  pub fn len(&self) -> usize {
    self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn rule() -> TunnelAccessRule {
    TunnelAccessRule {
      allow_cidrs: vec!["10.0.0.0/8".into(), "fd00::/8".into()],
      deny_cidrs: vec!["10.1.0.0/16".into()],
      basic_auth_user: None,
      basic_auth_password_hash: None,
      ..Default::default()
    }
  }

  #[test]
  fn method_allowlist_and_request_line_parsing() {
    let line = parse_request_line(b"POST /x?y=1 HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert_eq!(line.method, "POST");
    assert_eq!(line.path, "/x");
    assert_eq!(line.query, Some("y=1"));
    let r = TunnelAccessRule {
      allow_methods: vec!["GET".into(), "POST".into()],
      ..Default::default()
    };
    assert!(method_allowed(&r, "POST"));
    assert!(!method_allowed(&r, "DELETE"));
    let all = TunnelAccessRule::default();
    assert!(method_allowed(&all, "PATCH"));
    assert!(parse_request_line(b"GET / HTTP/2.0\r\n").is_some());
    assert!(parse_request_line(b"bad\r\n").is_none());
  }

  #[test]
  fn request_rate_limiter_allows_burst_then_refills() {
    let limiter = HttpRequestRateLimiter::new();
    let now = Instant::now();
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    assert!(limiter.check("https:a", ip, 2, 3, now));
    assert!(limiter.check("https:a", ip, 2, 3, now));
    assert!(limiter.check("https:a", ip, 2, 3, now));
    assert!(!limiter.check("https:a", ip, 2, 3, now));
    assert!(limiter.check("https:a", ip, 2, 3, now + Duration::from_millis(500)));
    assert!(!limiter.check("https:a", ip, 2, 3, now + Duration::from_millis(500)));
    assert!(limiter.check("https:a", ip, 2, 3, now + Duration::from_secs(1)));
    assert_eq!(limiter.len(), 1);
    assert!(limiter.check("https:b", ip, 0, 0, now));
    assert_eq!(limiter.len(), 1);
  }

  #[test]
  fn error_response_has_request_id_and_extra_headers() {
    let resp = error_response(
      405,
      "Method Not Allowed",
      &[("Allow", "GET, HEAD")],
      Some("abc"),
    );
    let text = String::from_utf8(resp).unwrap();
    assert!(text.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    assert!(text.contains("Allow: GET, HEAD\r\n"));
    assert!(text.contains("X-Request-Id: abc\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
  }

  #[test]
  fn cidr_allow_deny_v4_v6_deny_priority() {
    let r = rule();
    assert!(ip_allowed(&r, "10.0.5.1".parse().unwrap()));
    assert!(!ip_allowed(&r, "10.1.2.3".parse().unwrap()));
    assert!(!ip_allowed(&r, "192.168.1.1".parse().unwrap()));
    assert!(ip_allowed(&r, "fd00::1".parse().unwrap()));
    assert!(!ip_allowed(&r, "2001:db8::1".parse().unwrap()));
  }

  #[test]
  fn basic_auth_bcrypt_works() {
    let hash = bcrypt::hash("secret", 4).unwrap();
    let r = TunnelAccessRule {
      basic_auth_user: Some("guest".into()),
      basic_auth_password_hash: Some(hash),
      ..Default::default()
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode("guest:secret");
    let head = format!("GET / HTTP/1.1\r\nAuthorization: Basic {encoded}\r\n\r\n");
    assert!(basic_auth_ok(&r, head.as_bytes()));
    assert!(!basic_auth_ok(&r, b"GET / HTTP/1.1\r\n\r\n"));
    let wrong = base64::engine::general_purpose::STANDARD.encode("guest:wrong");
    let head = format!("GET / HTTP/1.1\r\nAuthorization: Basic {wrong}\r\n\r\n");
    assert!(!basic_auth_ok(&r, head.as_bytes()));
  }

  #[test]
  fn trusted_proxy_forwarded_scheme_and_request_id() {
    let trusted = vec!["127.0.0.1/32".to_string(), "10.0.0.0/8".to_string()];
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let untrusted: IpAddr = "198.51.100.5".parse().unwrap();

    let https_head =
      b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Proto: https\r\nX-Request-Id: req-123\r\n\r\n";
    assert_eq!(
      resolve_forwarded_scheme(&trusted, peer, "http", https_head),
      "https"
    );
    assert_eq!(
      resolve_forwarded_scheme(&trusted, peer, "http", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
      "http"
    );
    assert_eq!(
      resolve_forwarded_scheme(&trusted, untrusted, "http", https_head),
      "http"
    );

    // 多段 XFP 取最右（最接近 intrax 的可信代理追加的值）；非法值回退监听器协议。
    let multi = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Proto: https, http\r\n\r\n";
    assert_eq!(
      resolve_forwarded_scheme(&trusted, peer, "http", multi),
      "http"
    );
    let upper = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Proto: HTTPS\r\n\r\n";
    assert_eq!(
      resolve_forwarded_scheme(&trusted, peer, "http", upper),
      "https"
    );
    let invalid = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Proto: ftp\r\n\r\n";
    assert_eq!(
      resolve_forwarded_scheme(&trusted, peer, "http", invalid),
      "http"
    );

    assert_eq!(
      resolve_request_id(&trusted, peer, https_head),
      Some("req-123".to_string())
    );
    assert_eq!(resolve_request_id(&trusted, untrusted, https_head), None);
    let bad_id = b"GET / HTTP/1.1\r\nHost: a\r\nX-Request-Id: bad id\r\n\r\n";
    assert_eq!(resolve_request_id(&trusted, peer, bad_id), None);
    let long_id = format!(
      "GET / HTTP/1.1\r\nHost: a\r\nX-Request-Id: {}\r\n\r\n",
      "a".repeat(129)
    );
    assert_eq!(resolve_request_id(&trusted, peer, long_id.as_bytes()), None);
  }

  #[test]
  fn trusted_proxy_xff_resolution() {
    let trusted = vec!["10.0.0.0/8".to_string(), "127.0.0.1/32".to_string()];
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 203.0.113.7, 10.1.2.3\r\n\r\n";
    assert_eq!(
      resolve_visitor_ip(&trusted, peer, head),
      "203.0.113.7".parse::<IpAddr>().unwrap()
    );
    // 直接用对端不可信时忽略 XFF
    let untrusted: IpAddr = "198.51.100.5".parse().unwrap();
    assert_eq!(resolve_visitor_ip(&trusted, untrusted, head), untrusted);
    // 代理链全为可信时退回最左项
    let only_trusted = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 10.0.0.5\r\n\r\n";
    assert_eq!(
      resolve_visitor_ip(&trusted, peer, only_trusted),
      "10.0.0.5".parse::<IpAddr>().unwrap()
    );
    // 缺失或非法 XFF 回退 peer
    assert_eq!(
      resolve_visitor_ip(&trusted, peer, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
      peer
    );
    assert_eq!(
      resolve_visitor_ip(
        &trusted,
        peer,
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: bad\r\n\r\n"
      ),
      peer
    );
  }
}
