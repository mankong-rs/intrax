//! v0.10：轻量出站 HTTP(S) 客户端（OIDC Discovery/JWKS/Token 使用）。
//! 仅支持 HTTP/1.1、单请求、不跟随重定向；响应体与头有大小上限。

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_HEAD_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
  pub tls: bool,
  pub host: String,
  pub port: u16,
  pub path: String,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
  pub status: u16,
  #[allow(dead_code)]
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
}

impl HttpResponse {
  #[allow(dead_code)]
  pub fn header(&self, name: &str) -> Option<&str> {
    self
      .headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.as_str())
  }
}

pub fn parse_url(url: &str) -> Result<ParsedUrl, String> {
  let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
    (true, r)
  } else if let Some(r) = url.strip_prefix("http://") {
    (false, r)
  } else {
    return Err("unsupported url scheme".into());
  };
  if rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
    return Err("url contains whitespace/control".into());
  }
  let (authority, path) = match rest.find(['/', '?', '#']) {
    Some(i) => {
      let a = &rest[..i];
      let tail = &rest[i..];
      if tail.starts_with('#') {
        return Err("url fragment not allowed".into());
      }
      if tail.starts_with('?') {
        (a, format!("/{tail}"))
      } else {
        (a, tail.to_string())
      }
    }
    None => (rest, "/".to_string()),
  };
  if authority.is_empty() || authority.contains('@') {
    return Err("invalid url authority".into());
  }
  let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
    let end = stripped.find(']').ok_or("bad ipv6 host")?;
    let host = &stripped[..end];
    let tail = &stripped[end + 1..];
    let port = if let Some(p) = tail.strip_prefix(':') {
      p.parse::<u16>().map_err(|_| "bad port")?
    } else if tail.is_empty() {
      if tls { 443 } else { 80 }
    } else {
      return Err("bad ipv6 authority".into());
    };
    (host.to_string(), port)
  } else if let Some((h, p)) = authority.rsplit_once(':') {
    if h.contains(':') {
      return Err("bad host".into());
    }
    (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?)
  } else {
    (authority.to_string(), if tls { 443 } else { 80 })
  };
  if host.is_empty() {
    return Err("empty host".into());
  }
  Ok(ParsedUrl {
    tls,
    host,
    port,
    path,
  })
}

fn valid_header_name(name: &str) -> bool {
  !name.is_empty()
    && name.len() <= 128
    && name.bytes().all(|b| {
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

fn valid_header_value(value: &str) -> bool {
  !value.contains('\r') && !value.contains('\n') && !value.contains('\0')
}

fn host_header(u: &ParsedUrl) -> String {
  let host = if u.host.contains(':') {
    format!("[{}]", u.host)
  } else {
    u.host.clone()
  };
  let default_port = if u.tls { 443 } else { 80 };
  if u.port == default_port {
    host
  } else {
    format!("{host}:{}", u.port)
  }
}

async fn tls_connect(
  tcp: TcpStream,
  host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
  let mut roots = rustls::RootCertStore::empty();
  let mut added = 0usize;
  for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
    if roots.add(cert.clone()).is_ok() {
      added += 1;
    }
  }
  if added == 0 {
    return Err("no trust anchors".into());
  }
  let provider = intrax_io::cert::crypto_provider();
  let cfg = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
  let name = rustls::pki_types::ServerName::try_from(host.to_string())
    .map_err(|e| format!("invalid host: {e}"))?;
  TlsConnector::from(std::sync::Arc::new(cfg))
    .connect(name, tcp)
    .await
    .map_err(|e| e.to_string())
}

trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

struct BodyReader<'a> {
  stream: &'a mut (dyn IoStream + 'a),
  buf: Vec<u8>,
  pos: usize,
  max_body: usize,
}

impl BodyReader<'_> {
  fn remaining(&self) -> usize {
    self.buf.len().saturating_sub(self.pos)
  }

  async fn fill(&mut self) -> Result<usize, String> {
    if self.pos > 0 {
      self.buf.drain(..self.pos);
      self.pos = 0;
    }
    let mut tmp = [0u8; 8192];
    let n = self
      .stream
      .read(&mut tmp)
      .await
      .map_err(|e| e.to_string())?;
    if n > 0 {
      self.buf.extend_from_slice(&tmp[..n]);
    }
    Ok(n)
  }

  async fn read_exact_into(&mut self, n: usize, out: &mut Vec<u8>) -> Result<(), String> {
    if out.len().saturating_add(n) > self.max_body {
      return Err("response body exceeds limit".into());
    }
    let mut left = n;
    while left > 0 {
      if self.remaining() == 0 {
        let got = self.fill().await?;
        if got == 0 {
          return Err("unexpected eof reading body".into());
        }
      }
      let take = left.min(self.remaining());
      out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
      self.pos += take;
      left -= take;
    }
    Ok(())
  }

  async fn read_crlf(&mut self) -> Result<(), String> {
    let mut line = Vec::new();
    self.read_line(&mut line, 2).await?;
    if line != b"\r\n" {
      return Err("expected CRLF".into());
    }
    Ok(())
  }

  async fn read_line(&mut self, out: &mut Vec<u8>, max: usize) -> Result<(), String> {
    loop {
      if let Some(rel) = self.buf[self.pos..].windows(2).position(|w| w == b"\r\n") {
        let end = self.pos + rel + 2;
        out.extend_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        return Ok(());
      }
      if self.remaining() > max {
        return Err("line too long".into());
      }
      let got = self.fill().await?;
      if got == 0 {
        return Err("unexpected eof reading line".into());
      }
    }
  }

  async fn read_to_end_limit(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
    loop {
      if self.remaining() > 0 {
        let avail = self.remaining();
        if out.len().saturating_add(avail) > self.max_body {
          return Err("response body exceeds limit".into());
        }
        out.extend_from_slice(&self.buf[self.pos..]);
        self.pos = self.buf.len();
      }
      let got = self.fill().await?;
      if got == 0 {
        return Ok(());
      }
    }
  }
}

pub(crate) fn parse_head(head: &[u8]) -> Result<(u16, Vec<(String, String)>), String> {
  let text = std::str::from_utf8(head).map_err(|_| "response head not utf8")?;
  let mut lines = text.split("\r\n");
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
  let mut headers = Vec::new();
  for line in lines {
    if line.is_empty() {
      break;
    }
    let (k, v) = line.split_once(':').ok_or("bad response header")?;
    if !valid_header_name(k.trim()) || k.trim() != k {
      return Err("bad response header name".into());
    }
    let v = v.trim();
    if !valid_header_value(v) {
      return Err("bad response header value".into());
    }
    headers.push((k.to_string(), v.to_string()));
  }
  Ok((status, headers))
}

async fn request_inner(
  method: &str,
  url: &str,
  headers: &[(String, String)],
  body: Option<&[u8]>,
  max_body: usize,
) -> Result<HttpResponse, String> {
  if method.is_empty()
    || method.len() > 16
    || !method
      .bytes()
      .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
  {
    return Err("invalid method".into());
  }
  let u = parse_url(url)?;
  for (k, v) in headers {
    if !valid_header_name(k) || !valid_header_value(v) {
      return Err("invalid request header".into());
    }
  }
  let tcp = TcpStream::connect((u.host.as_str(), u.port))
    .await
    .map_err(|e| format!("connect failed: {e}"))?;
  let _ = tcp.set_nodelay(true);
  let stream: Box<dyn IoStream> = if u.tls {
    Box::new(tls_connect(tcp, &u.host).await?)
  } else {
    Box::new(tcp)
  };
  let mut stream = stream;
  let mut head = format!(
    "{method} {} HTTP/1.1\r\nHost: {}\r\n",
    u.path,
    host_header(&u)
  );
  if body.is_some() {
    head.push_str(&format!(
      "Content-Length: {}\r\n",
      body.map_or(0, |b| b.len())
    ));
  }
  head.push_str(&format!(
    "User-Agent: intrax/{}\r\n",
    env!("CARGO_PKG_VERSION")
  ));
  for (k, v) in headers {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("Connection: close\r\n\r\n");
  stream
    .write_all(head.as_bytes())
    .await
    .map_err(|e| e.to_string())?;
  if let Some(body) = body
    && !body.is_empty()
  {
    stream.write_all(body).await.map_err(|e| e.to_string())?;
  }
  stream.flush().await.map_err(|e| e.to_string())?;

  // 读取响应头（支持 1xx 临时响应跳过，但 OIDC 服务端预期单响应；仍正确跳过 100）。
  let (status, resp_headers, rest) = loop {
    let mut raw = Vec::new();
    let head_end = loop {
      if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos;
      }
      if raw.len() > MAX_HEAD_SIZE {
        return Err("response head too large".into());
      }
      let mut tmp = [0u8; 4096];
      let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
      if n == 0 {
        return Err("eof before response head".into());
      }
      raw.extend_from_slice(&tmp[..n]);
    };
    let head = raw[..head_end + 4].to_vec();
    let rest = raw[head_end + 4..].to_vec();
    let (status, headers) = parse_head(&head)?;
    if (100..200).contains(&status) {
      continue;
    }
    break (status, headers, rest);
  };

  let mut reader = BodyReader {
    stream: &mut *stream,
    buf: rest,
    pos: 0,
    max_body,
  };
  let mut out = Vec::new();
  let chunked = resp_headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    .flat_map(|(_, v)| v.split(','))
    .map(|s| s.trim().to_ascii_lowercase())
    .collect::<Vec<_>>();
  let content_lengths: Vec<u64> = resp_headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    .map(|(_, v)| {
      v.trim()
        .parse::<u64>()
        .map_err(|_| "bad content-length".to_string())
    })
    .collect::<Result<Vec<_>, _>>()?;
  let no_body = method.eq_ignore_ascii_case("HEAD")
    || (100..200).contains(&status)
    || status == 204
    || status == 304;
  if no_body {
    // 忽略响应体
  } else if !chunked.is_empty() {
    if chunked.last().is_some_and(|s| s == "chunked") && chunked.len() == 1 {
      loop {
        let mut line = Vec::new();
        reader.read_line(&mut line, 1024).await?;
        let line_str = String::from_utf8_lossy(&line);
        let size_part = line_str
          .trim_end_matches("\r\n")
          .split(';')
          .next()
          .unwrap_or("")
          .trim();
        let size =
          usize::from_str_radix(size_part, 16).map_err(|_| "bad chunk size".to_string())?;
        if size == 0 {
          //  trailers 直到空行
          loop {
            let mut trailer = Vec::new();
            reader.read_line(&mut trailer, 8192).await?;
            if trailer == b"\r\n" {
              break;
            }
          }
          break;
        }
        reader.read_exact_into(size, &mut out).await?;
        reader.read_crlf().await?;
      }
    } else {
      return Err("unsupported transfer-encoding".into());
    }
  } else if let Some(&first) = content_lengths.first() {
    if content_lengths.iter().any(|&n| n != first) {
      return Err("conflicting content-length".into());
    }
    let len = usize::try_from(first).map_err(|_| "content-length too large".to_string())?;
    if len > max_body {
      return Err("response body exceeds limit".into());
    }
    reader.read_exact_into(len, &mut out).await?;
  } else {
    reader.read_to_end_limit(&mut out).await?;
  }
  Ok(HttpResponse {
    status,
    headers: resp_headers,
    body: out,
  })
}

pub async fn request(
  method: &str,
  url: &str,
  headers: &[(String, String)],
  body: Option<&[u8]>,
  timeout: Duration,
  max_body: usize,
) -> Result<HttpResponse, String> {
  tokio::time::timeout(timeout, request_inner(method, url, headers, body, max_body))
    .await
    .map_err(|_| "request timed out".to_string())?
}

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::net::TcpListener;

  #[test]
  fn parse_url_works() {
    let u = parse_url("https://idp.example.com/auth?x=1").unwrap();
    assert!(u.tls);
    assert_eq!(u.host, "idp.example.com");
    assert_eq!(u.port, 443);
    assert_eq!(u.path, "/auth?x=1");
    let u = parse_url("http://127.0.0.1:8080/a").unwrap();
    assert!(!u.tls);
    assert_eq!(u.port, 8080);
    let u = parse_url("http://[::1]:9000/").unwrap();
    assert_eq!(u.host, "::1");
    assert_eq!(u.port, 9000);
    assert!(parse_url("ftp://x").is_err());
    assert!(parse_url("http://user@host/").is_err());
  }

  async fn serve_once(resp: &'static [u8]) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let task = tokio::spawn(async move {
      let (mut s, _) = l.accept().await.unwrap();
      let mut got = Vec::new();
      let mut b = [0u8; 2048];
      let mut head_end = None;
      loop {
        let n = s.read(&mut b).await.unwrap();
        if n == 0 {
          break;
        }
        got.extend_from_slice(&b[..n]);
        if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
          head_end = Some(pos + 4);
          break;
        }
      }
      if let Some(pos) = head_end {
        let head = String::from_utf8_lossy(&got[..pos]).to_ascii_lowercase();
        let cl = head
          .lines()
          .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim() == "content-length" {
              v.trim().parse::<usize>().ok()
            } else {
              None
            }
          })
          .unwrap_or(0);
        while got.len() < pos + cl {
          let n = s.read(&mut b).await.unwrap();
          if n == 0 {
            break;
          }
          got.extend_from_slice(&b[..n]);
        }
      }
      s.write_all(resp).await.unwrap();
      got
    });
    (format!("http://{addr}"), task)
  }

  #[tokio::test]
  async fn request_reads_content_length_and_posts_body() {
    let (base, task) =
      serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Test: yes\r\n\r\nok").await;
    let resp = request(
      "POST",
      &format!("{base}/token"),
      &[("Content-Type".into(), "application/json".into())],
      Some(b"{\"a\":1}"),
      Duration::from_secs(2),
      1024,
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("x-test"), Some("yes"));
    assert_eq!(resp.body, b"ok");
    let req = String::from_utf8(task.await.unwrap()).unwrap();
    assert!(req.contains("POST /token HTTP/1.1"));
    assert!(req.contains("Content-Length: 7"));
    assert!(req.contains("{\"a\":1}"));
  }

  #[tokio::test]
  async fn request_decodes_chunked_body() {
    let (base, _task) = serve_once(
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n3\r\n!!!\r\n0\r\n\r\n",
    )
    .await;
    let resp = request(
      "GET",
      &format!("{base}/"),
      &[],
      None,
      Duration::from_secs(2),
      1024,
    )
    .await
    .unwrap();
    assert_eq!(resp.body, b"hi!!!");
  }

  #[tokio::test]
  async fn request_enforces_body_limit() {
    let (base, _task) =
      serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789").await;
    let err = request(
      "GET",
      &format!("{base}/"),
      &[],
      None,
      Duration::from_secs(2),
      4,
    )
    .await
    .unwrap_err();
    assert!(err.contains("exceeds limit"), "err={err}");
  }
}
