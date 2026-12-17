//! 共享监听端口上的 ClientHello 预读与字节前缀重放（M0 验证）。
//!
//! 不能等 tokio-rustls 完成握手后再换成 unbuffered 驱动作 kTLS 移交，因此服务端在握手前
//! 有界读取 ClientHello，保存原始字节，按 ALPN 分流到 unbuffered 数据驱动或 tokio-rustls
//! 控制通道（通过前缀重放流）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rustls::server::Acceptor;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::error::IoError;

pub const MAX_CLIENT_HELLO: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct SniffedClientHello {
  pub prefix: Vec<u8>,
  pub alpns: Vec<Vec<u8>>,
}

impl SniffedClientHello {
  pub fn offers(&self, proto: &[u8]) -> bool {
    self.alpns.iter().any(|p| p.as_slice() == proto)
  }
}

/// 从 TCP 流中有界预读完整 ClientHello，返回原始字节前缀与客户端提供的首个 ALPN。
/// 读出的字节不能丢失：调用方必须将 `prefix` 重放给最终选定的 TLS 实现。
pub async fn peek_client_hello(stream: &mut TcpStream) -> Result<SniffedClientHello, IoError> {
  let mut prefix = Vec::new();
  let mut chunk = [0u8; 4096];
  loop {
    let mut acceptor = Acceptor::default();
    let mut cursor: &[u8] = &prefix;
    loop {
      let n = acceptor.read_tls(&mut cursor).map_err(IoError::Io)?;
      if n == 0 {
        break;
      }
    }
    match acceptor.accept() {
      Ok(Some(accepted)) => {
        let alpns = accepted
          .client_hello()
          .alpn()
          .map(|it| it.map(|p| p.to_vec()).collect())
          .unwrap_or_default();
        return Ok(SniffedClientHello { prefix, alpns });
      }
      Ok(None) => {}
      Err((err, _alert)) => return Err(IoError::Tls(err.to_string())),
    }
    if prefix.len() >= MAX_CLIENT_HELLO {
      return Err(IoError::Tls(format!(
        "ClientHello exceeds {MAX_CLIENT_HELLO} bytes"
      )));
    }
    let n = stream.read(&mut chunk).await.map_err(IoError::Io)?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    prefix.extend_from_slice(&chunk[..n]);
  }
}

/// 先吐出已预读的 TLS 字节，再透传底层连接；用于把 ClientHello 无损交给 tokio-rustls。
pub struct PrefixedStream {
  prefix: Vec<u8>,
  pos: usize,
  inner: TcpStream,
}

impl PrefixedStream {
  pub fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
    Self {
      prefix,
      pos: 0,
      inner,
    }
  }
}

impl AsyncRead for PrefixedStream {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    if this.pos < this.prefix.len() {
      let remaining = this.prefix.len() - this.pos;
      let n = remaining.min(buf.remaining());
      buf.put_slice(&this.prefix[this.pos..this.pos + n]);
      this.pos += n;
      return Poll::Ready(Ok(()));
    }
    Pin::new(&mut this.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for PrefixedStream {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_flush(cx)
  }

  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
  }
}
