use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

#[derive(Debug, Default)]
pub struct Counters {
  pub active_flows: Arc<AtomicU64>,
  pub total_flows: Arc<AtomicU64>,
  /// 服务端 → 外部访客（从隧道读到、写向访客 socket）= 计费 egress。
  pub bytes_egress: Arc<AtomicU64>,
  /// 外部访客 → 服务端（从访客 socket 读到、写向隧道）= ingress。
  pub bytes_ingress: Arc<AtomicU64>,
  pub errors: Arc<AtomicU64>,
}

impl Counters {
  pub fn flow_started(&self) {
    self.active_flows.fetch_add(1, Ordering::Relaxed);
    self.total_flows.fetch_add(1, Ordering::Relaxed);
  }

  pub fn flow_ended(&self, failed: bool) {
    self.active_flows.fetch_sub(1, Ordering::Relaxed);
    if failed {
      self.errors.fetch_add(1, Ordering::Relaxed);
    }
  }

  fn load(&self) -> (u64, u64, u64, u64, u64) {
    (
      self.active_flows.load(Ordering::Relaxed),
      self.total_flows.load(Ordering::Relaxed),
      self.bytes_egress.load(Ordering::Relaxed),
      self.bytes_ingress.load(Ordering::Relaxed),
      self.errors.load(Ordering::Relaxed),
    )
  }
}

#[derive(Serialize, Clone)]
pub struct TunnelSnap {
  pub id: String,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub errors: u64,
}

#[derive(Serialize, Clone)]
pub struct ClientSnap {
  pub id: String,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub errors: u64,
}

#[derive(Serialize, Clone)]
pub struct Snapshot {
  pub uptime_secs: u64,
  pub total_active_flows: u64,
  pub total_bytes_egress: u64,
  pub total_bytes_ingress: u64,
  pub tunnels: Vec<TunnelSnap>,
  pub clients: Vec<ClientSnap>,
}

#[derive(Debug, Clone)]
pub struct MetricsRegistry {
  started_at: Instant,
  tunnels: Arc<StdRwLock<BTreeMap<String, Arc<Counters>>>>,
  clients: Arc<StdRwLock<BTreeMap<String, Arc<Counters>>>>,
}

impl Default for MetricsRegistry {
  fn default() -> Self {
    Self::new()
  }
}

impl MetricsRegistry {
  pub fn new() -> Self {
    Self {
      started_at: Instant::now(),
      tunnels: Arc::new(StdRwLock::new(BTreeMap::new())),
      clients: Arc::new(StdRwLock::new(BTreeMap::new())),
    }
  }

  /// 注册隧道指标（重连重复注册保留累计值）。
  pub fn register_tunnel(&self, id: impl Into<String>) {
    self.tunnels.write().unwrap().entry(id.into()).or_default();
  }

  /// 从持久化账本恢复某隧道累计（active_flows 由流生命周期管理，保持 0）。
  pub fn restore_tunnel(&self, id: &str, egress: u64, ingress: u64, flows: u64, errors: u64) {
    let mut map = self.tunnels.write().unwrap();
    let c = map.entry(id.to_string()).or_default();
    c.bytes_egress.store(egress, Ordering::Relaxed);
    c.bytes_ingress.store(ingress, Ordering::Relaxed);
    c.total_flows.store(flows, Ordering::Relaxed);
    c.errors.store(errors, Ordering::Relaxed);
  }

  /// 标记隧道不再活跃。**不删除累计计数**，以保留跨重连的成本归因数据。
  pub fn unregister_tunnel(&self, _id: &str) {}

  pub fn tunnel(&self, id: &str) -> Option<Arc<Counters>> {
    self.tunnels.read().unwrap().get(id).cloned()
  }

  pub fn register_client(&self, id: impl Into<String>) {
    self.clients.write().unwrap().entry(id.into()).or_default();
  }

  /// 从持久化账本恢复某客户端累计。
  pub fn restore_client(&self, id: &str, egress: u64, ingress: u64, flows: u64, errors: u64) {
    let mut map = self.clients.write().unwrap();
    let c = map.entry(id.to_string()).or_default();
    c.bytes_egress.store(egress, Ordering::Relaxed);
    c.bytes_ingress.store(ingress, Ordering::Relaxed);
    c.total_flows.store(flows, Ordering::Relaxed);
    c.errors.store(errors, Ordering::Relaxed);
  }

  /// 标记客户端不再活跃。**不删除累计计数**。
  pub fn unregister_client(&self, _id: &str) {}

  pub fn client(&self, id: &str) -> Option<Arc<Counters>> {
    self.clients.read().unwrap().get(id).cloned()
  }

  pub fn snapshot(&self) -> Snapshot {
    let tunnels = self.tunnels.read().unwrap();
    let clients = self.clients.read().unwrap();
    let mut tsnaps = Vec::new();
    let (mut ta, mut te, mut ti) = (0u64, 0u64, 0u64);
    for (id, c) in tunnels.iter() {
      let (a, tf, eg, ing, er) = c.load();
      ta += a;
      te += eg;
      ti += ing;
      tsnaps.push(TunnelSnap {
        id: id.clone(),
        active_flows: a,
        total_flows: tf,
        bytes_egress: eg,
        bytes_ingress: ing,
        errors: er,
      });
    }
    let mut csnaps = Vec::new();
    for (id, c) in clients.iter() {
      let (a, tf, eg, ing, er) = c.load();
      csnaps.push(ClientSnap {
        id: id.clone(),
        active_flows: a,
        total_flows: tf,
        bytes_egress: eg,
        bytes_ingress: ing,
        errors: er,
      });
    }
    Snapshot {
      uptime_secs: self.started_at.elapsed().as_secs(),
      total_active_flows: ta,
      total_bytes_egress: te,
      total_bytes_ingress: ti,
      tunnels: tsnaps,
      clients: csnaps,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn register_and_snapshot() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    let c = reg.tunnel("tcp:2222").unwrap();
    c.flow_started();
    c.bytes_egress.fetch_add(5, Ordering::Relaxed);

    let snap = reg.snapshot();
    assert_eq!(snap.tunnels.len(), 1);
    assert_eq!(snap.total_active_flows, 1);
    assert_eq!(snap.total_bytes_egress, 5);

    reg.unregister_tunnel("tcp:2222");
    let snap = reg.snapshot();
    // 断连后累计保留（用于成本归因），仅活跃流随流生命周期归零。
    let t = snap.tunnels.iter().find(|t| t.id == "tcp:2222").unwrap();
    assert_eq!(t.total_flows, 1);
    assert_eq!(t.bytes_egress, 5);
  }

  #[test]
  fn restore_sets_cumulative_and_zero_active() {
    let reg = MetricsRegistry::new();
    reg.restore_tunnel("tcp:2222", 1000, 200, 7, 1);
    reg.restore_client("session-1", 900, 100, 7, 0);

    let snap = reg.snapshot();
    let t = snap.tunnels.iter().find(|t| t.id == "tcp:2222").unwrap();
    assert_eq!(t.bytes_egress, 1000);
    assert_eq!(t.bytes_ingress, 200);
    assert_eq!(t.total_flows, 7);
    assert_eq!(t.errors, 1);
    assert_eq!(t.active_flows, 0);
    let c = snap.clients.iter().find(|c| c.id == "session-1").unwrap();
    assert_eq!(c.bytes_egress, 900);
  }
}
