use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct Counters {
  pub active_flows: Arc<AtomicU64>,
  pub total_flows: Arc<AtomicU64>,
  /// 服务端 → 外部访客（从隧道读到、写向访客 socket）= 计费 egress。
  pub bytes_egress: Arc<AtomicU64>,
  /// 外部访客 → 服务端（从访客 socket 读到、写向隧道）= ingress。
  pub bytes_ingress: Arc<AtomicU64>,
  pub errors: Arc<AtomicU64>,
  /// 计数实例代号：同一 id 被回收后重新创建时变化，账本据此区分续接与重置。
  pub generation: u64,
}

impl Default for Counters {
  fn default() -> Self {
    Self {
      active_flows: Arc::new(AtomicU64::new(0)),
      total_flows: Arc::new(AtomicU64::new(0)),
      bytes_egress: Arc::new(AtomicU64::new(0)),
      bytes_ingress: Arc::new(AtomicU64::new(0)),
      errors: Arc::new(AtomicU64::new(0)),
      generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
    }
  }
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
  #[serde(skip_serializing)]
  pub generation: u64,
}

#[derive(Serialize, Clone)]
pub struct ClientSnap {
  pub id: String,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub errors: u64,
  #[serde(skip_serializing)]
  pub generation: u64,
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
  retired_tunnels: Arc<StdRwLock<BTreeMap<String, Arc<Counters>>>>,
  clients: Arc<StdRwLock<BTreeMap<String, Arc<Counters>>>>,
  retired_clients: Arc<StdRwLock<BTreeMap<String, Arc<Counters>>>>,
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
      retired_tunnels: Arc::new(StdRwLock::new(BTreeMap::new())),
      clients: Arc::new(StdRwLock::new(BTreeMap::new())),
      retired_clients: Arc::new(StdRwLock::new(BTreeMap::new())),
    }
  }

  /// 注册隧道指标；若同 id 处于待回收区则复活原计数器以延续累计值。
  pub fn register_tunnel(&self, id: impl Into<String>) {
    let id = id.into();
    let mut tunnels = self.tunnels.write().unwrap();
    if tunnels.contains_key(&id) {
      return;
    }
    let mut retired = self.retired_tunnels.write().unwrap();
    match retired.remove(&id) {
      Some(counters) => {
        tunnels.insert(id, counters);
      }
      None => {
        tunnels.entry(id).or_default();
      }
    }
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

  /// 立即回收隧道计数（不保留给账本；无账本或测试场景使用）。
  pub fn unregister_tunnel(&self, id: &str) {
    self.tunnels.write().unwrap().remove(id);
  }

  /// 将隧道计数移入待回收区：仍参与账本计量（含在途流），
  /// 账本成功 flush 且无在途流后由 `sweep_retired` 清理。
  pub fn retire_tunnel(&self, id: &str) {
    let mut tunnels = self.tunnels.write().unwrap();
    if let Some(counters) = tunnels.remove(id) {
      self
        .retired_tunnels
        .write()
        .unwrap()
        .insert(id.to_string(), counters);
    }
  }

  pub fn tunnel(&self, id: &str) -> Option<Arc<Counters>> {
    let tunnels = self.tunnels.read().unwrap();
    if let Some(c) = tunnels.get(id) {
      return Some(c.clone());
    }
    self.retired_tunnels.read().unwrap().get(id).cloned()
  }

  pub fn register_client(&self, id: impl Into<String>) {
    let id = id.into();
    let mut clients = self.clients.write().unwrap();
    if clients.contains_key(&id) {
      return;
    }
    let mut retired = self.retired_clients.write().unwrap();
    match retired.remove(&id) {
      Some(counters) => {
        clients.insert(id, counters);
      }
      None => {
        clients.entry(id).or_default();
      }
    }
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

  /// 立即回收客户端计数（不保留给账本；无账本或测试场景使用）。
  pub fn unregister_client(&self, id: &str) {
    self.clients.write().unwrap().remove(id);
  }

  /// 将客户端计数移入待回收区（保留给账本 flush 与在途流）。
  pub fn retire_client(&self, id: &str) {
    let mut clients = self.clients.write().unwrap();
    if let Some(counters) = clients.remove(id) {
      self
        .retired_clients
        .write()
        .unwrap()
        .insert(id.to_string(), counters);
    }
  }

  pub fn client(&self, id: &str) -> Option<Arc<Counters>> {
    let clients = self.clients.read().unwrap();
    if let Some(c) = clients.get(id) {
      return Some(c.clone());
    }
    self.retired_clients.read().unwrap().get(id).cloned()
  }

  /// 清理已成功落账且自快照后无变化的空闲待回收计数。
  ///
  /// 仅当待回收项在本次 `accounting_snapshot` 中且计数完全一致、`active_flows == 0`
  /// 时才回收；在途流在 flush 期间结束或产生字节时留待下次 flush 继续记账。
  pub fn sweep_retired(&self, snap: &Snapshot) {
    let tunnel_snaps: BTreeMap<&str, &TunnelSnap> =
      snap.tunnels.iter().map(|t| (t.id.as_str(), t)).collect();
    self.retired_tunnels.write().unwrap().retain(|id, c| {
      let Some(s) = tunnel_snaps.get(id.as_str()) else {
        return true;
      };
      let (a, tf, eg, ing, er) = c.load();
      let idle = a == 0
        && s.active_flows == 0
        && s.total_flows == tf
        && s.bytes_egress == eg
        && s.bytes_ingress == ing
        && s.errors == er;
      !(idle && s.generation == c.generation)
    });

    let client_snaps: BTreeMap<&str, &ClientSnap> =
      snap.clients.iter().map(|c| (c.id.as_str(), c)).collect();
    self.retired_clients.write().unwrap().retain(|id, c| {
      let Some(s) = client_snaps.get(id.as_str()) else {
        return true;
      };
      let (a, tf, eg, ing, er) = c.load();
      let idle = a == 0
        && s.active_flows == 0
        && s.total_flows == tf
        && s.bytes_egress == eg
        && s.bytes_ingress == ing
        && s.errors == er;
      !(idle && s.generation == c.generation)
    });
  }

  pub fn snapshot(&self) -> Snapshot {
    self.build_snapshot(false)
  }

  /// 账本视角快照：包含活跃与待回收计数，避免断线回收期间的用量丢失。
  pub fn accounting_snapshot(&self) -> Snapshot {
    self.build_snapshot(true)
  }

  fn build_snapshot(&self, include_retired: bool) -> Snapshot {
    let tunnels = self.tunnels.read().unwrap();
    let retired_tunnels = include_retired.then(|| self.retired_tunnels.read().unwrap());
    let clients = self.clients.read().unwrap();
    let retired_clients = include_retired.then(|| self.retired_clients.read().unwrap());

    let mut tsnaps = Vec::new();
    let (mut ta, mut te, mut ti) = (0u64, 0u64, 0u64);
    let tunnel_iter = tunnels
      .iter()
      .chain(retired_tunnels.iter().flat_map(|m| m.iter()));
    for (id, c) in tunnel_iter {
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
        generation: c.generation,
      });
    }
    let mut csnaps = Vec::new();
    let client_iter = clients
      .iter()
      .chain(retired_clients.iter().flat_map(|m| m.iter()));
    for (id, c) in client_iter {
      let (a, tf, eg, ing, er) = c.load();
      csnaps.push(ClientSnap {
        id: id.clone(),
        active_flows: a,
        total_flows: tf,
        bytes_egress: eg,
        bytes_ingress: ing,
        errors: er,
        generation: c.generation,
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
    assert!(snap.tunnels.is_empty());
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

  #[test]
  fn retire_keeps_accounting_until_idle_and_revives() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("http:a.test");
    let c = reg.tunnel("http:a.test").unwrap();
    c.flow_started();
    c.bytes_egress.fetch_add(50, Ordering::Relaxed);
    let generation = c.generation;

    reg.retire_tunnel("http:a.test");
    assert!(reg.snapshot().tunnels.is_empty());
    assert_eq!(reg.accounting_snapshot().tunnels.len(), 1);

    // 在途流未结束：sweep 不会回收。
    let active_snap = reg.accounting_snapshot();
    reg.sweep_retired(&active_snap);
    assert_eq!(reg.accounting_snapshot().tunnels.len(), 1);

    // 同名重新注册复活原计数器，保留累计与代次。
    reg.register_tunnel("http:a.test");
    let revived = reg.tunnel("http:a.test").unwrap();
    assert_eq!(revived.generation, generation);
    assert_eq!(revived.bytes_egress.load(Ordering::Relaxed), 50);

    // 快照之后仍有写入：即便 active_flows 归零也不能回收。
    let stale_snap = reg.accounting_snapshot();
    revived.flow_ended(false);
    revived.bytes_egress.fetch_add(1, Ordering::Relaxed);
    reg.retire_tunnel("http:a.test");
    reg.sweep_retired(&stale_snap);
    assert_eq!(reg.accounting_snapshot().tunnels.len(), 1);

    let idle_snap = reg.accounting_snapshot();
    reg.sweep_retired(&idle_snap);
    assert!(reg.accounting_snapshot().tunnels.is_empty());

    // 回收后重新注册得到新代次。
    reg.register_tunnel("http:a.test");
    let fresh = reg.tunnel("http:a.test").unwrap();
    assert_ne!(fresh.generation, generation);
    assert_eq!(fresh.bytes_egress.load(Ordering::Relaxed), 0);
  }
}
