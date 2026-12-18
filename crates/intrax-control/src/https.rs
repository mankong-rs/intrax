use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use intrax_io::error::IoError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::access::{RESPONSE_401, RESPONSE_403};
use crate::http::{inject_forwarded, read_head};
use crate::server::ServerCore;

pub const MAX_HELLO_SIZE: usize = 16 * 1024;

pub async fn https_router(port: u16, bind: String, core: ServerCore) {
  let listener = match TcpListener::bind((bind.as_str(), port)).await {
    Ok(l) => l,
    Err(e) => {
      tracing::warn!("bind https port {port} failed: {e}");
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
      let (buf, sni) =
        match tokio::time::timeout(std::time::Duration::from_secs(10), read_sni(&mut socket)).await
        {
          Ok(Ok(v)) => v,
          _ => return,
        };
      let host = sni.to_ascii_lowercase();
      let (key, terminate) = match core.route_for(&host).await {
        Some(v) => v,
        None => return, // 未知域直接断开，不泄露信息
      };
      if terminate {
        // 终结模式：服务端持有证书，TLS 在此结束，之后按明文 HTTP 处理。
        // 注意 read_sni 已消费 ClientHello，需用 ReplayStream 把缓冲字节回灌给接受器。
        let ip_allowed = core.visitor_ip_allowed(&key, peer.ip());
        let Some(acceptor) = core.terminator() else {
          return;
        };
        let replay = ReplayStream::new(socket, buf);
        let mut tls = match acceptor.accept(replay).await {
          Ok(t) => t,
          Err(e) => {
            tracing::warn!("tls accept for {host} failed: {e}");
            return;
          }
        };
        if !ip_allowed {
          core.record_access_denied(&key, peer.ip(), "ip");
          let _ = tls.write_all(RESPONSE_403).await;
          return;
        }
        let ip = peer.ip().to_string();
        let (head, rest) =
          match tokio::time::timeout(std::time::Duration::from_secs(10), read_head(&mut tls)).await
          {
            Ok(Ok(v)) => v,
            _ => return,
          };
        if !core.visitor_basic_auth_ok(&key, &head) {
          core.record_access_denied(&key, peer.ip(), "basic_auth");
          let _ = tls.write_all(RESPONSE_401).await;
          return;
        }
        if core.admission_denied(&key).await {
          let _ = tls
            .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")
            .await;
          return;
        }
        let mut prefix = inject_forwarded(&head, &ip, "https");
        prefix.extend_from_slice(&rest);
        core.handle_flow(key, tls, prefix).await;
      } else {
        // 透传模式：整段 TLS 字节原样转发；IP ACL 生效，Basic Auth 无法解析（需终结模式）。
        if !core.visitor_ip_allowed(&key, peer.ip()) {
          core.record_access_denied(&key, peer.ip(), "ip");
          return;
        }
        if core.admission_denied(&key).await {
          return;
        }
        core.handle_flow_tcp(key, socket, buf).await;
      }
    });
  }
}

/// 包装已消费过首段字节的 TCP 流：读端先回灌 `buf`（如已读的 ClientHello），再读原 socket；写端直通 socket。
struct ReplayStream {
  buf: Vec<u8>,
  pos: usize,
  inner: TcpStream,
}

impl ReplayStream {
  fn new(inner: TcpStream, buf: Vec<u8>) -> Self {
    Self { buf, pos: 0, inner }
  }
}

impl AsyncRead for ReplayStream {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    let me = self.get_mut();
    if me.pos < me.buf.len() {
      let n = std::cmp::min(buf.remaining(), me.buf.len() - me.pos);
      buf.put_slice(&me.buf[me.pos..me.pos + n]);
      me.pos += n;
      Poll::Ready(Ok(()))
    } else {
      Pin::new(&mut me.inner).poll_read(cx, buf)
    }
  }
}

impl AsyncWrite for ReplayStream {
  fn poll_write(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    data: &[u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
  }
  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_flush(cx)
  }
  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
  }
}

/// 累积读取直到能解析出 SNI，返回 (已读全部字节, SNI)。
async fn read_sni(socket: &mut TcpStream) -> Result<(Vec<u8>, String), IoError> {
  let mut buf: Vec<u8> = Vec::with_capacity(4096);
  let mut chunk = [0u8; 1024];
  loop {
    if let Some(sni) = parse_sni(&buf) {
      return Ok((buf, sni));
    }
    if buf.len() >= MAX_HELLO_SIZE {
      return Err(IoError::Closed);
    }
    let n = socket.read(&mut chunk).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    buf.extend_from_slice(&chunk[..n]);
  }
}

/// 从 TLS ClientHello 解析 SNI host_name。不完整则返回 None。
fn parse_sni(buf: &[u8]) -> Option<String> {
  if buf.len() < 5 || buf[0] != 0x16 {
    return None;
  }
  let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
  let total = 5 + rec_len;
  if buf.len() < total {
    return None;
  }
  let hs = &buf[5..total];
  if hs.len() < 4 || hs[0] != 0x01 {
    return None;
  }
  let mut p = 4 + 2 + 32; // handshake header + version + random
  if p >= hs.len() {
    return None;
  }
  let sid_len = hs[p] as usize;
  p += 1 + sid_len;
  if p + 2 > hs.len() {
    return None;
  }
  let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
  p += 2 + cs_len;
  if p >= hs.len() {
    return None;
  }
  let cm_len = hs[p] as usize;
  p += 1 + cm_len;
  if p + 2 > hs.len() {
    return None;
  }
  let ext_total = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
  p += 2;
  let ext_end = p + ext_total;
  if ext_end > hs.len() {
    return None;
  }
  while p + 4 <= ext_end {
    let etype = u16::from_be_bytes([hs[p], hs[p + 1]]);
    let elen = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
    let estart = p + 4;
    let eend = estart + elen;
    if eend > ext_end {
      return None;
    }
    if etype == 0x0000 {
      // server_name：list_len(2) | name_type(1) | name_len(2) | name
      let mut q = estart;
      if q + 2 > eend {
        return None;
      }
      q += 2; // 跳过 list_length
      if q >= eend {
        return None;
      }
      let name_type = hs[q];
      q += 1;
      if name_type != 0 {
        return None;
      }
      if q + 2 > eend {
        return None;
      }
      let name_len = u16::from_be_bytes([hs[q], hs[q + 1]]) as usize;
      q += 2;
      if q + name_len > eend {
        return None;
      }
      return std::str::from_utf8(&hs[q..q + name_len])
        .ok()
        .map(|s| s.to_string());
    }
    p = eend;
  }
  None
}

#[cfg(test)]
mod tests {
  use super::*;

  fn build_ext(etype: u16, sni: &[u8]) -> Vec<u8> {
    let mut name = vec![0x00]; // host_name type
    name.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    name.extend_from_slice(sni);
    let mut list = Vec::new();
    list.extend_from_slice(&(name.len() as u16).to_be_bytes());
    list.extend_from_slice(&name);
    let mut ext = Vec::new();
    ext.extend_from_slice(&etype.to_be_bytes());
    ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
    ext.extend_from_slice(&list);
    ext
  }

  fn client_hello_with_sni(sni: &str) -> Vec<u8> {
    let name_ext = build_ext(0x0000, sni.as_bytes());
    // ClientHello 体：version(2) + random(32) + session_id + cipher + compression + extensions
    let mut body = vec![0u8; 2 + 32];
    body[0] = 0x03;
    body[1] = 0x03;
    body.extend_from_slice(&[0x01, 0x00]); // session id len 1, one byte
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites len 2
    body.push(0x01);
    body.push(0x00); // compression methods len 1, null
    // extensions：先接总长度(2)，再接扩展
    let mut ext_block = Vec::new();
    ext_block.extend_from_slice(&(name_ext.len() as u16).to_be_bytes());
    ext_block.extend_from_slice(&name_ext);
    body.extend_from_slice(&ext_block);
    // 握手头（type + 3 字节长度）
    let mut handshake = Vec::new();
    handshake.push(0x01);
    let body_len = body.len() as u32;
    handshake.extend_from_slice(&[
      (body_len >> 16) as u8,
      (body_len >> 8) as u8,
      body_len as u8,
    ]);
    handshake.extend_from_slice(&body);
    // TLS 记录
    let mut record = vec![0x16, 0x03, 0x03];
    let rec_len = handshake.len() as u16;
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
  }

  #[test]
  fn parse_sni_extracts_hostname() {
    let hello = client_hello_with_sni("a.example.com");
    assert_eq!(parse_sni(&hello), Some("a.example.com".to_string()));
  }

  #[test]
  fn parse_sni_incomplete_returns_none() {
    assert_eq!(parse_sni(&[0x16]), None);
  }
}
