//! intrax-metrics：原子计数器采集、Prometheus 导出、字节计数装饰器。

pub mod ledger;
pub mod prometheus;
pub mod registry;
pub mod runtime;
pub mod storage;
pub mod system;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use intrax_io::error::IoError;
use intrax_io::transport::{DataRead, DataStream, DataWrite};

pub use registry::{ClientSnap, Counters, MetricsRegistry, Snapshot, TunnelSnap};
pub use runtime::{
  AdmissionDenied, HandshakeFailure, IdentityMismatchReason, LinuxFallbackReason,
  LinuxFastpathMode, LinuxFastpathSnapshot, RuntimeMetrics, RuntimeSnapshot,
};
pub use storage::{StorageEntry, StorageSnapshot, audit_storage, ledger_storage, storage_snapshot};
pub use system::{HostSnapshot, ProcessSnapshot, SystemSampler, SystemSnapshot};

/// 读半部字节计数装饰器（egress 方向：从隧道读到、写向访客）。
pub struct CountingRead {
  inner: Box<dyn DataRead>,
  targets: Vec<Arc<AtomicU64>>,
}

impl CountingRead {
  pub fn new(inner: Box<dyn DataRead>, targets: Vec<Arc<AtomicU64>>) -> Self {
    Self { inner, targets }
  }
}

#[async_trait]
impl DataRead for CountingRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    let n = self.inner.read(buf).await?;
    for t in &self.targets {
      t.fetch_add(n as u64, Ordering::Relaxed);
    }
    Ok(n)
  }
}

/// 写半部字节计数装饰器（ingress 方向：从访客读到、写向隧道）。
pub struct CountingWrite {
  inner: Box<dyn DataWrite>,
  targets: Vec<Arc<AtomicU64>>,
}

impl CountingWrite {
  pub fn new(inner: Box<dyn DataWrite>, targets: Vec<Arc<AtomicU64>>) -> Self {
    Self { inner, targets }
  }
}

#[async_trait]
impl DataWrite for CountingWrite {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.inner.write(buf).await?;
    for t in &self.targets {
      t.fetch_add(buf.len() as u64, Ordering::Relaxed);
    }
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.inner.shutdown().await
  }
}

/// split 后按方向包装计数（egress=读流，ingress=写流）。
pub fn counted_split(
  stream: Box<dyn DataStream>,
  egress: Vec<Arc<AtomicU64>>,
  ingress: Vec<Arc<AtomicU64>>,
) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
  let (dr, dw) = stream.split();
  (
    Box::new(CountingRead::new(dr, egress)),
    Box::new(CountingWrite::new(dw, ingress)),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  struct NullWrite;

  #[async_trait]
  impl DataWrite for NullWrite {
    async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
      let _ = buf;
      Ok(())
    }
    async fn shutdown(&mut self) -> Result<(), IoError> {
      Ok(())
    }
  }

  #[tokio::test]
  async fn counting_write_accumulates() {
    let counter = Arc::new(AtomicU64::new(0));
    let mut w = CountingWrite::new(Box::new(NullWrite), vec![counter.clone()]);
    w.write(b"hello").await.unwrap();
    w.write(b" world").await.unwrap();
    assert_eq!(counter.load(Ordering::Relaxed), 11);
  }
}
