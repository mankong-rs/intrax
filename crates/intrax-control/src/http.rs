use intrax_io::error::IoError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::access::{RESPONSE_401, RESPONSE_403};
use crate::server::ServerCore;

pub const MAX_HEAD_SIZE: usize = 16 * 1024;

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
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
          return;
        }
      };
      let (key, _terminate) = match core.route_for(&host).await {
        Some(v) => v,
        None => {
          let _ = socket
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
          return;
        }
      };
      if !core.visitor_ip_allowed(&key, peer.ip()) {
        core.record_access_denied(&key, peer.ip(), "ip");
        let _ = socket.write_all(RESPONSE_403).await;
        return;
      }
      if !core.visitor_basic_auth_ok(&key, &head) {
        core.record_access_denied(&key, peer.ip(), "basic_auth");
        let _ = socket.write_all(RESPONSE_401).await;
        return;
      }
      if core.admission_denied(&key).await {
        let _ = socket
          .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")
          .await;
        return;
      }
      let mut prefix = inject_forwarded(&head, &peer.ip().to_string(), "http");
      prefix.extend_from_slice(&rest);
      core.handle_flow_tcp(key, socket, prefix).await;
    });
  }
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

pub(crate) fn inject_forwarded(head: &[u8], client_ip: &str, proto: &str) -> Vec<u8> {
  let text = std::str::from_utf8(head).unwrap_or("");
  if let Some(pos) = text.find("\r\n\r\n") {
    let mut out = String::new();
    // 剥离访客自带的转发头，避免伪造。
    for line in text[..pos].split("\r\n") {
      let lower = line.to_ascii_lowercase();
      if lower.starts_with("x-forwarded-for:")
        || lower.starts_with("x-real-ip:")
        || lower.starts_with("x-forwarded-proto:")
      {
        continue;
      }
      out.push_str(line);
      out.push_str("\r\n");
    }
    out.push_str(&format!("X-Forwarded-For: {client_ip}\r\n"));
    out.push_str(&format!("X-Real-IP: {client_ip}\r\n"));
    out.push_str(&format!("X-Forwarded-Proto: {proto}\r\n"));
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
}
