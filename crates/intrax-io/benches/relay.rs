use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};

use async_trait::async_trait;
use intrax_io::error::IoError;
use intrax_io::forward::relay;
use intrax_io::transport::{DataRead, DataStream, DataWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};

const MIB: usize = 1024 * 1024;
const CHUNK: usize = 16 * 1024;

struct DuplexReadStream {
  r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
}

#[async_trait]
impl DataRead for DuplexReadStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    Ok(self.r.read(buf).await?)
  }
}

struct DuplexWriteStream {
  w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

#[async_trait]
impl DataWrite for DuplexWriteStream {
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

struct BenchDataStream {
  read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
  write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

#[async_trait]
impl DataStream for BenchDataStream {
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
      Box::new(DuplexReadStream { r: self.read }),
      Box::new(DuplexWriteStream { w: self.write }),
    )
  }
}

fn bench_relay_echo_1mib(c: &mut Criterion) {
  let rt = tokio::runtime::Runtime::new().unwrap();

  // 连接与任务只建立一次：避免高频迭代耗尽临时端口（macOS TIME_WAIT 限制）
  let external = rt.block_on(async {
    let (a, mut remote) = duplex(512 * 1024);
    let (ra, wa) = tokio::io::split(a);
    let ds = BenchDataStream {
      read: ra,
      write: wa,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let external = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _) = listener.accept().await.unwrap();
    intrax_io::tcp::tune_socket(&external);
    intrax_io::tcp::tune_socket(&server_sock);

    tokio::spawn(relay(Box::new(ds), server_sock));

    // 远端回显
    tokio::spawn(async move {
      let mut buf = vec![0u8; CHUNK];
      loop {
        let n = match remote.read(&mut buf).await {
          Ok(0) | Err(_) => break,
          Ok(n) => n,
        };
        if remote.write_all(&buf[..n]).await.is_err() {
          break;
        }
      }
    });

    external
  });

  let mut group = c.benchmark_group("relay");
  let external = Arc::new(tokio::sync::Mutex::new(external));
  group.throughput(criterion::Throughput::Bytes(MIB as u64));
  group.sample_size(20);
  group.measurement_time(Duration::from_secs(15));
  group.bench_function("echo_1mib_loopback", |b| {
    b.to_async(&rt).iter(|| {
      let ext = external.clone();
      async move {
        let mut ext = ext.lock().await;
        let chunk = vec![7u8; CHUNK];
        for _ in 0..(MIB / CHUNK) {
          ext.write_all(&chunk).await.unwrap();
        }
        let mut total = 0usize;
        let mut rbuf = vec![0u8; CHUNK];
        while total < MIB {
          let n = ext.read(&mut rbuf).await.unwrap();
          black_box(n);
          total += n;
        }
        total
      }
    })
  });
  group.finish();
}

criterion_group!(benches, bench_relay_echo_1mib);
criterion_main!(benches);
