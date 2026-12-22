use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::IoError;
use crate::transport::{DataRead, DataStream, DataWrite};

pub const BUF_SIZE: usize = 64 * 1024;

/// 对端在响应完成前关闭连接属于 TCP 转发的正常终止，不应升级为服务故障。
pub fn is_peer_disconnect(error: &IoError) -> bool {
  matches!(error, IoError::Io(io) if is_peer_disconnect_io(io))
}

/// 对 `std::io::Error` 使用与 [`is_peer_disconnect`] 相同的窄分类。
pub fn is_peer_disconnect_io(error: &std::io::Error) -> bool {
  matches!(
    error.kind(),
    std::io::ErrorKind::BrokenPipe
      | std::io::ErrorKind::ConnectionReset
      | std::io::ErrorKind::ConnectionAborted
      | std::io::ErrorKind::NotConnected
  )
}

/// 双向转发：DataStream ↔ TcpStream。任一端关闭即结束（另一侧被丢弃）。
/// 无共享锁：split 出读/写半部分后两方向独立 pump，杜绝互锁。
pub async fn relay(stream: Box<dyn DataStream>, socket: TcpStream) -> Result<(), IoError> {
  relay_with_prefix(stream, socket, Vec::new()).await
}

/// 双向转发，socket→stream 方向先发送 `prefix`（用于路由决策已消费的首包字节）。
pub async fn relay_with_prefix(
  stream: Box<dyn DataStream>,
  socket: TcpStream,
  prefix: Vec<u8>,
) -> Result<(), IoError> {
  let (dr, dw) = stream.split();
  relay_halves(dr, dw, socket, prefix).await
}

/// 使用已 split 的读/写半部转发（调用方可先行包装计数层）。
pub async fn relay_halves<S>(
  mut dr: Box<dyn DataRead>,
  mut dw: Box<dyn DataWrite>,
  socket: S,
  prefix: Vec<u8>,
) -> Result<(), IoError>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let (mut sr, mut sw) = tokio::io::split(socket);
  // 双向独立驱动：任一侧正常 EOF 时保留另一向完成半关闭；任一侧出错则立即取消另一向
  // （随后 drop 读/写半部触发 mux RESET，避免对端继续写入已放弃的流）。
  let r1;
  let r2;
  {
    let a = stream_to_socket(&mut *dr, &mut sw);
    let b = socket_to_stream_with_prefix(&mut sr, &mut *dw, prefix);
    tokio::pin!(a);
    tokio::pin!(b);
    let mut a_done: Option<Result<(), IoError>> = None;
    let mut b_done: Option<Result<(), IoError>> = None;
    while a_done.is_none() || b_done.is_none() {
      tokio::select! {
        res = &mut a, if a_done.is_none() => {
          match res {
            Ok(()) => a_done = Some(Ok(())),
            Err(e) if is_peer_disconnect(&e) => {
              a_done = Some(Ok(()));
              break;
            }
            Err(e) => {
              a_done = Some(Err(e));
              break;
            }
          }
        }
        res = &mut b, if b_done.is_none() => {
          match res {
            Ok(()) => b_done = Some(Ok(())),
            Err(e) if is_peer_disconnect(&e) => {
              b_done = Some(Ok(()));
              break;
            }
            Err(e) => {
              b_done = Some(Err(e));
              break;
            }
          }
        }
      }
    }
    r1 = a_done.unwrap_or(Ok(()));
    r2 = b_done.unwrap_or(Ok(()));
  }
  r1.and(r2)
}

async fn stream_to_socket<W>(reader: &mut dyn DataRead, socket: &mut W) -> Result<(), IoError>
where
  W: AsyncWrite + Unpin,
{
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

async fn socket_to_stream_with_prefix<R>(
  socket: &mut R,
  writer: &mut dyn DataWrite,
  prefix: Vec<u8>,
) -> Result<(), IoError>
where
  R: AsyncRead + Unpin,
{
  if !prefix.is_empty() {
    writer.write(&prefix).await?;
  }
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

  #[tokio::test]
  async fn relay_half_close_keeps_other_direction() {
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

    // external 关闭写方向（FIN），另一向仍应送达本地数据
    external.shutdown().await.unwrap();
    b.write_all(b"late").await.unwrap();
    let mut buf = [0u8; 4];
    external.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"late");
  }

  #[test]
  fn peer_disconnect_classification_is_narrow() {
    for kind in [
      std::io::ErrorKind::BrokenPipe,
      std::io::ErrorKind::ConnectionReset,
      std::io::ErrorKind::ConnectionAborted,
      std::io::ErrorKind::NotConnected,
    ] {
      let io = std::io::Error::from(kind);
      assert!(is_peer_disconnect_io(&io));
      assert!(is_peer_disconnect(&IoError::Io(io)));
    }
    assert!(!is_peer_disconnect(&IoError::Io(std::io::Error::from(
      std::io::ErrorKind::TimedOut
    ))));
    assert!(!is_peer_disconnect(&IoError::Protocol(
      intrax_core::IntraxError::InvalidData("bad frame".into())
    )));
  }

  #[tokio::test]
  async fn relay_with_prefix_sends_prefix_first() {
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

    tokio::spawn(relay_with_prefix(
      Box::new(ds),
      server_sock,
      b"PREFIX".to_vec(),
    ));

    // socket → stream 方向：external 写 BODY，b 端应读到 PREFIX 后跟 BODY
    external.write_all(b"BODY").await.unwrap();
    let mut buf = [0u8; 10];
    b.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"PREFIXBODY");
  }
}
