//! 访客访问策略：IP CIDR 匹配与 HTTP Basic Auth 校验。

use std::net::IpAddr;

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
  if !basic_auth_enabled(rule) {
    return true;
  }
  let Some(user) = rule.basic_auth_user.as_deref() else {
    return true;
  };
  let Some(hash) = rule.basic_auth_password_hash.as_deref() else {
    return true;
  };
  let Some(auth) = header_value(head, "authorization") else {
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

#[cfg(test)]
mod tests {
  use super::*;

  fn rule() -> TunnelAccessRule {
    TunnelAccessRule {
      allow_cidrs: vec!["10.0.0.0/8".into(), "fd00::/8".into()],
      deny_cidrs: vec!["10.1.0.0/16".into()],
      basic_auth_user: None,
      basic_auth_password_hash: None,
    }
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
}
