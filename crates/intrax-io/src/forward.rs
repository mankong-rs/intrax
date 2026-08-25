use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::IoError;
use crate::transport::{DataRead, DataStream, DataWrite};

pub const BUF_SIZE: usize = 16 * 1024;

/// 双向转发：DataStream ↔ TcpStream。任一端关闭即结束（另一侧被丢弃）。
/// 无共享锁：split 出读/写半部分后两方向独立 pump，杜绝互锁。
pub async fn relay(stream: Box<dyn DataStream>, socket: TcpStream) -> Result<(), IoError> {
  let (mut dr, mut dw) = stream.split();
  let (mut sr, mut sw) = tokio::io::split(socket);
  tokio::select! {
    r = stream_to_socket(&mut *dr, &mut sw) => r,
    r = socket_to_stream(&mut sr, &mut *dw) => r,
  }
}

async fn stream_to_socket(
  reader: &mut dyn DataRead,
  socket: &mut tokio::io::WriteHalf<TcpStream>,
) -> Result<(), IoError> {
  let mut buf = vec![0u8; BUF_SIZE];
  loop {
    let n = reader.read(&mut buf).await?;
    if n == 0 {
      break;
    }
    socket.write_all(&buf[..n]).await?;
  }
  socket.shutdown().await?;
  Ok(())
}

async fn socket_to_stream(
  socket: &mut tokio::io::ReadHalf<TcpStream>,
  writer: &mut dyn DataWrite,
) -> Result<(), IoError> {
  let mut buf = vec![0u8; BUF_SIZE];
  loop {
    let n = socket.read(&mut buf).await?;
    if n == 0 {
      break;
    }
    writer.write(&buf[..n]).await?;
  }
  writer.shutdown().await?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use async_trait::async_trait;
  use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
  use tokio::net::TcpListener;

  struct DuplexRead {
    r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
  }

  #[async_trait]
  impl DataRead for DuplexRead {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
      Ok(self.r.read(buf).await?)
    }
  }

  struct DuplexWrite {
    w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
  }

  #[async_trait]
  impl DataWrite for DuplexWrite {
    async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
      self.w.write_all(buf).await?;
      self.w.flush().await?;
      Ok(())
    }
    async fn shutdown(&mut self) -> Result<(), IoError> {
      self.w.shutdown().await?;
      Ok(())
    }
  }

  struct DuplexDataStream {
    read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
  }

  #[async_trait]
  impl DataStream for DuplexDataStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
      Ok(self.read.read(buf).await?)
    }
    async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
      self.write.write_all(buf).await?;
      self.write.flush().await?;
      Ok(())
    }
    async fn shutdown(&mut self) -> Result<(), IoError> {
      self.write.shutdown().await?;
      Ok(())
    }
    fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
      (
        Box::new(DuplexRead { r: self.read }),
        Box::new(DuplexWrite { w: self.write }),
      )
    }
  }

  #[tokio::test]
  async fn relay_forwards_both_directions() {
    let (a, mut b) = duplex(64 * 1024);
    let (ra, wa) = tokio::io::split(a);
    let ds = DuplexDataStream {
      read: ra,
      write: wa,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut external = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _) = listener.accept().await.unwrap();

    tokio::spawn(relay(Box::new(ds), server_sock));

    // 本地 → 外部：写入 duplex 的 b 端（流向 a 的 read → ds.read → relay → server_sock）
    b.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    external.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    // 外部 → 本地：external 写回，从 b 端读出
    external.write_all(b"pong").await.unwrap();
    let mut buf2 = [0u8; 4];
    b.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"pong");
  }
}
