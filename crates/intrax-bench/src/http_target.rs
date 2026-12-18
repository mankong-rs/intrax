//! HTTP 目标端：同一端口按首字节分流——HTTP/2 client preface 走 h2c，其余按 HTTP/1.1 keep-alive。
//!
//! - 普通请求：`200` + `--body-size` 字节的确定性负载（与 TCP 负载同一模式）；
//! - gRPC（`content-type: application/grpc`）：按 5 字节帧前缀逐条回显消息，
//!   请求流结束时发送 `grpc-status: 0` trailer（unary 与双向流都适用）。

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use h2::server::{Connection, SendResponse};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Request, Response};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::pattern;

pub const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;
const SEND_CHUNK: usize = 16 * 1024;
const GRPC_CONTENT_TYPE: &str = "application/grpc";
/// gRPC 帧前缀：1 字节压缩标志 + 4 字节大端长度。
const GRPC_PREFIX: usize = 5;

/// 已经读过一段前缀的连接：读取时先吐出前缀，再透传内层连接。
struct Prefixed<T> {
  inner: T,
  prefix: Vec<u8>,
  pos: usize,
}

impl<T> Prefixed<T> {
  fn new(inner: T, prefix: Vec<u8>) -> Self {
    Self {
      inner,
      prefix,
      pos: 0,
    }
  }
}

impl<T: AsyncRead + Unpin> AsyncRead for Prefixed<T> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<std::io::Result<()>> {
    if self.pos < self.prefix.len() {
      let remaining = &self.prefix[self.pos..];
      let n = remaining.len().min(buf.remaining());
      buf.put_slice(&remaining[..n]);
      self.pos += n;
      return Poll::Ready(Ok(()));
    }
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Prefixed<T> {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.inner).poll_shutdown(cx)
  }
}

fn find(sub: &[u8], hay: &[u8], from: usize) -> Option<usize> {
  if hay.len() < sub.len() || from > hay.len() - sub.len() {
    return None;
  }
  (from..=hay.len() - sub.len()).find(|&i| &hay[i..i + sub.len()] == sub)
}

/// 持续读入直到 `done` 找到结果（返回其值）、连接结束或超过 `limit`（返回 `None`）。
async fn fill_until<T: AsyncRead + AsyncWrite + Unpin>(
  io: &mut Prefixed<T>,
  buf: &mut Vec<u8>,
  limit: usize,
  done: impl Fn(&[u8]) -> Option<usize>,
) -> Option<usize> {
  loop {
    if let Some(p) = done(buf) {
      return Some(p);
    }
    if buf.len() > limit {
      return None;
    }
    let mut tmp = [0u8; 16 * 1024];
    match io.read(&mut tmp).await {
      Ok(0) | Err(_) => return None,
      Ok(n) => buf.extend_from_slice(&tmp[..n]),
    }
  }
}

/// 处理一条到达 HTTP 目标端的连接。
pub async fn handle<T>(mut io: T, body_size: usize)
where
  T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let mut first = Vec::with_capacity(H2_PREFACE.len());
  while first.len() < H2_PREFACE.len() {
    let mut tmp = [0u8; 256];
    let n = match io.read(&mut tmp).await {
      Ok(0) | Err(_) => return,
      Ok(n) => n,
    };
    first.extend_from_slice(&tmp[..n]);
    if !H2_PREFACE.starts_with(&first) {
      break;
    }
  }
  if first.len() >= H2_PREFACE.len() && first.starts_with(H2_PREFACE) {
    // `h2::server::handshake` 自己读取 24 字节 preface：把读走的完整首包原样交回。
    let bridged = Prefixed::new(io, first);
    if let Ok(conn) = h2::server::handshake(bridged).await {
      serve_h2(conn, body_size).await;
    }
    return;
  }
  serve_h1(Prefixed::new(io, first), body_size).await
}

async fn serve_h1<T>(mut io: Prefixed<T>, body_size: usize)
where
  T: AsyncRead + AsyncWrite + Unpin,
{
  let mut body = vec![0u8; body_size];
  pattern::fill_block(&mut body, 0);
  let head = format!(
    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {body_size}\r\nConnection: keep-alive\r\nx-intrax-bench: 1\r\n\r\n"
  );
  let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
  loop {
    let Some(head_end) = fill_until(&mut io, &mut buf, MAX_HEAD, |b| find(b"\r\n\r\n", b, 0)).await
    else {
      return;
    };
    let head_text = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut content_length = 0usize;
    let mut chunked = false;
    for line in head_text.lines() {
      let Some((k, v)) = line.split_once(':') else {
        continue;
      };
      let key = k.trim().to_ascii_lowercase();
      if key == "content-length" {
        content_length = v.trim().parse().unwrap_or(0);
      } else if key == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
        chunked = true;
      }
    }
    let body_start = head_end + 4;
    let body_end = if chunked {
      // 读到结尾块（0\r\n\r\n）为止；不解析各 chunk，只为保持连接可复用。
      fill_until(&mut io, &mut buf, MAX_BODY, |b| {
        if b.len() >= body_start + 5 && &b[body_start..body_start + 5] == b"0\r\n\r\n" {
          return Some(body_start + 5);
        }
        find(b"\r\n0\r\n\r\n", b, body_start).map(|p| p + 7)
      })
      .await
    } else if content_length > 0 {
      fill_until(&mut io, &mut buf, MAX_BODY.max(content_length), |b| {
        (b.len() >= body_start + content_length).then_some(body_start + content_length)
      })
      .await
    } else {
      Some(body_start)
    };
    let Some(body_end) = body_end else {
      return;
    };
    buf.drain(..body_end);
    if io.write_all(head.as_bytes()).await.is_err() || io.write_all(&body).await.is_err() {
      return;
    }
  }
}

async fn serve_h2<T>(mut conn: Connection<Prefixed<T>, Bytes>, body_size: usize)
where
  T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  while let Some(item) = conn.accept().await {
    let (request, respond) = match item {
      Ok(v) => v,
      Err(_) => break,
    };
    tokio::spawn(async move {
      serve_h2_stream(request, respond, body_size).await;
    });
  }
}

/// 按 h2 流控等待发送容量并发送全部数据；`end` 为 true 时最后一帧带 END_STREAM。
async fn send_all(stream: &mut SendStream<Bytes>, data: Bytes, end: bool) -> Result<(), h2::Error> {
  let total = data.len();
  let mut offset = 0usize;
  while offset < total {
    let remaining = total - offset;
    stream.reserve_capacity(remaining);
    let cap = std::future::poll_fn(|cx| match stream.poll_capacity(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
      Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
      Poll::Ready(None) => Poll::Ready(Ok(0)),
    })
    .await?;
    if cap == 0 {
      return Err(h2::Error::from(h2::Reason::CANCEL));
    }
    let take = remaining.min(cap).min(SEND_CHUNK);
    stream.send_data(
      data.slice(offset..offset + take),
      end && offset + take == total,
    )?;
    offset += take;
  }
  Ok(())
}

async fn serve_h2_stream(
  request: Request<RecvStream>,
  mut respond: SendResponse<Bytes>,
  body_size: usize,
) {
  let (parts, mut body) = request.into_parts();
  let is_grpc = parts
    .headers
    .get("content-type")
    .is_some_and(|v| v.as_bytes().starts_with(GRPC_CONTENT_TYPE.as_bytes()));
  if is_grpc {
    let resp = match Response::builder()
      .status(200)
      .header("content-type", GRPC_CONTENT_TYPE)
      .body(())
    {
      Ok(r) => r,
      Err(_) => return,
    };
    let Ok(mut send) = respond.send_response(resp, false) else {
      return;
    };
    // 逐条回显 gRPC 帧（不带 END_STREAM，双向流才能继续）；请求流结束后发送 grpc-status trailer。
    let mut acc: Vec<u8> = Vec::with_capacity(16 * 1024);
    loop {
      let chunk = match body.data().await {
        Some(Ok(c)) => c,
        _ => break,
      };
      let _ = body.flow_control().release_capacity(chunk.len());
      acc.extend_from_slice(&chunk);
      while acc.len() >= GRPC_PREFIX {
        let msg_len = u32::from_be_bytes([acc[1], acc[2], acc[3], acc[4]]) as usize;
        let frame_len = GRPC_PREFIX + msg_len;
        if acc.len() < frame_len {
          break;
        }
        let frame = Bytes::copy_from_slice(&acc[..frame_len]);
        if send_all(&mut send, frame, false).await.is_err() {
          return;
        }
        acc.drain(..frame_len);
      }
    }
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    let _ = send.send_trailers(trailers);
    return;
  }
  loop {
    match body.data().await {
      Some(Ok(chunk)) => {
        let _ = body.flow_control().release_capacity(chunk.len());
      }
      Some(Err(_)) => return,
      None => break,
    }
  }
  let resp = match Response::builder()
    .status(200)
    .header("content-type", "application/octet-stream")
    .header("content-length", body_size.to_string())
    .header("x-intrax-bench", "1")
    .body(())
  {
    Ok(r) => r,
    Err(_) => return,
  };
  if body_size == 0 {
    let _ = respond.send_response(resp, true);
    return;
  }
  let Ok(mut send) = respond.send_response(resp, false) else {
    return;
  };
  let mut payload = vec![0u8; body_size];
  pattern::fill_block(&mut payload, 0);
  let _ = send_all(&mut send, Bytes::from(payload), true).await;
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::Duration;

  /// 在内存双工管道上启动目标端，返回 h2 客户端句柄。
  async fn h2_client() -> h2::client::SendRequest<Bytes> {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move { handle(server_io, 16384).await });
    let (send, conn) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(async move {
      let _ = conn.await;
    });
    send
  }

  fn grpc_request() -> Request<()> {
    Request::builder()
      .method("POST")
      .uri("http://bench.local/bench")
      .header("content-type", "application/grpc")
      .header("te", "trailers")
      .body(())
      .unwrap()
  }

  fn frame(payload: &[u8]) -> Bytes {
    let mut f = vec![0u8; GRPC_PREFIX];
    f[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    f.extend_from_slice(payload);
    Bytes::from(f)
  }

  async fn read_frame(recv: &mut h2::RecvStream) -> usize {
    let mut got = 0usize;
    loop {
      let chunk = tokio::time::timeout(Duration::from_secs(5), recv.data())
        .await
        .expect("echo frame timed out")
        .expect("stream ended before echo frame")
        .unwrap();
      let _ = recv.flow_control().release_capacity(chunk.len());
      got += chunk.len();
      if got >= GRPC_PREFIX {
        let n = u32::from_be_bytes([chunk[1], chunk[2], chunk[3], chunk[4]]) as usize;
        if got >= GRPC_PREFIX + n {
          return got;
        }
      }
    }
  }

  #[tokio::test]
  async fn grpc_unary_echoes_frame_and_status_trailer() {
    let mut ready = h2_client().await.ready().await.unwrap();
    let (resp_fut, mut body) = ready.send_request(grpc_request(), false).unwrap();
    body.send_data(frame(b"hello"), true).unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(resp.status(), 200);
    let mut recv = resp.into_body();
    assert_eq!(read_frame(&mut recv).await, GRPC_PREFIX + 5);
    let trailers = recv.trailers().await.unwrap();
    assert_eq!(
      trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status"))
        .map(|v| v.to_str().unwrap().to_string())
        .as_deref(),
      Some("0")
    );
  }

  #[tokio::test]
  async fn grpc_bidi_echoes_before_request_ends() {
    let mut ready = h2_client().await.ready().await.unwrap();
    let (resp_fut, mut body) = ready.send_request(grpc_request(), false).unwrap();
    body.send_data(frame(b"first"), false).unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(resp.status(), 200);
    let mut recv = resp.into_body();
    assert_eq!(read_frame(&mut recv).await, GRPC_PREFIX + 5);
    body.send_data(frame(b"second"), false).unwrap();
    assert_eq!(read_frame(&mut recv).await, GRPC_PREFIX + 6);
    body.send_data(Bytes::new(), true).unwrap();
    let trailers = recv.trailers().await.unwrap();
    assert_eq!(
      trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status"))
        .map(|v| v.to_str().unwrap().to_string())
        .as_deref(),
      Some("0")
    );
  }
}
