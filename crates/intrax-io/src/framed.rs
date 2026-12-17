use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use intrax_core::{Codec, Message, StreamDecoder};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::IoError;

pub struct FramedWriter<W: AsyncWrite + Unpin> {
  w: W,
}

impl<W: AsyncWrite + Unpin> FramedWriter<W> {
  pub fn new(w: W) -> Self {
    Self { w }
  }

  pub async fn send(&mut self, msg: &Message) -> Result<(), IoError> {
    let bytes = Codec::encode(msg)?;
    self.w.write_all(&bytes).await?;
    self.w.flush().await?;
    Ok(())
  }

  pub async fn shutdown(&mut self) -> Result<(), IoError> {
    self.w.shutdown().await?;
    Ok(())
  }

  pub fn into_inner(self) -> W {
    self.w
  }
}

pub struct FramedReader<R: AsyncRead + Unpin> {
  r: R,
  dec: StreamDecoder,
}

impl<R: AsyncRead + Unpin> FramedReader<R> {
  pub fn new(r: R) -> Self {
    Self {
      r,
      dec: StreamDecoder::new(),
    }
  }

  pub async fn recv(&mut self) -> Result<Message, IoError> {
    loop {
      if let Some(env) = self.dec.try_next()? {
        return Message::from_envelope(env).map_err(IoError::from);
      }
      let mut buf = [0u8; 4096];
      let n = self.r.read(&mut buf).await?;
      if n == 0 {
        return Err(IoError::Closed);
      }
      self.dec.push(&buf[..n]);
    }
  }

  pub fn into_inner(self) -> R {
    self.r
  }
}

pub struct PrefixReader<R> {
  prefix: Vec<u8>,
  pos: usize,
  inner: R,
}

impl<R> PrefixReader<R> {
  pub fn new(inner: R) -> Self {
    Self {
      prefix: Vec::new(),
      pos: 0,
      inner,
    }
  }

  pub fn with_prefix(prefix: Vec<u8>, inner: R) -> Self {
    Self {
      prefix,
      pos: 0,
      inner,
    }
  }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixReader<R> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    if self.pos < self.prefix.len() {
      let remaining = self.prefix.len() - self.pos;
      let n = remaining.min(buf.remaining());
      buf.put_slice(&self.prefix[self.pos..self.pos + n]);
      self.pos += n;
      return Poll::Ready(Ok(()));
    }
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::msg::{Hello, Message, Ping};
  use intrax_core::{Capabilities, ProtocolVersion};
  use tokio::io::duplex;

  #[tokio::test]
  async fn framed_round_trip_over_duplex() {
    let (a, b) = duplex(4096);
    let (_ra, wa) = tokio::io::split(a);
    let (rb, _wb) = tokio::io::split(b);

    let mut writer = FramedWriter::new(wa);
    let mut reader = FramedReader::new(rb);

    let hello = Message::Hello(Hello {
      version: ProtocolVersion::CURRENT,
      token: "t".into(),
      capabilities: Capabilities::default(),
      client_id: Some("client-a".into()),
      client_version: None,
      client_platform: None,
      client_transport: None,
    });
    writer.send(&hello).await.unwrap();

    let got = reader.recv().await.unwrap();
    assert_eq!(got, hello);
  }

  #[tokio::test]
  async fn framed_multiple_messages() {
    let (a, b) = duplex(4096);
    let (_, wa) = tokio::io::split(a);
    let (rb, _) = tokio::io::split(b);

    let mut writer = FramedWriter::new(wa);
    let mut reader = FramedReader::new(rb);

    writer.send(&Message::Ping(Ping { seq: 1 })).await.unwrap();
    writer.send(&Message::Ping(Ping { seq: 2 })).await.unwrap();
    assert_eq!(reader.recv().await.unwrap(), Message::Ping(Ping { seq: 1 }));
    assert_eq!(reader.recv().await.unwrap(), Message::Ping(Ping { seq: 2 }));
  }

  #[tokio::test]
  async fn prefix_reader_serves_prefix_then_inner() {
    let (mut a, b) = duplex(4096);
    tokio::spawn(async move {
      let _ = a.write_all(b"world").await;
    });
    let mut reader = PrefixReader::with_prefix(b"hello".to_vec(), b);
    let mut got = Vec::new();
    let mut buf = [0u8; 10];
    while got.len() < 10 {
      let n = reader.read(&mut buf).await.unwrap();
      assert!(n > 0);
      got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(&got[..], b"helloworld");
  }
}
