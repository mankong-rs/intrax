//! 客户端运行时状态：连接信息、计量、事件环。

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use intrax_core::TunnelSpec;
use intrax_metrics::MetricsRegistry;
use serde::Serialize;

pub const EVENTS_MAX: usize = 500;

#[derive(Debug, Clone, Serialize, Default)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnectionState {
  #[default]
  Connecting,
  Connected {
    session_id: u64,
    since: u64,
  },
  Reconnecting {
    attempt: u32,
    next_in: u64,
  },
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
  pub ts: u64,
  pub level: String,
  pub target: String,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunnelStatus {
  pub id: String,
  pub tunnel_type: String,
  pub local_host: String,
  pub local_port: u16,
  pub public_port: Option<u16>,
  pub domain: Option<String>,
  pub tls_terminate: bool,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub errors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientStatus {
  pub client_id: Option<String>,
  pub connection: ConnectionState,
  pub heartbeat_rtt_ms: Option<u64>,
  pub reconnect_count: u64,
  pub server_addr: String,
  pub server_port: u16,
  pub transport: String,
  pub server_version: Option<String>,
  pub server_platform: Option<String>,
  pub protocol_version: Option<String>,
  pub tunnels: Vec<TunnelStatus>,
  pub events: Vec<LogEntry>,
}

pub fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

pub struct ClientState {
  client_id: RwLock<Option<String>>,
  connection: RwLock<ConnectionState>,
  heartbeat_rtt_ms: AtomicU64,
  reconnect_count: AtomicU64,
  server_addr: RwLock<String>,
  server_port: RwLock<u16>,
  transport: RwLock<String>,
  server_version: RwLock<Option<String>>,
  server_platform: RwLock<Option<String>>,
  protocol_version: RwLock<Option<String>>,
  specs: RwLock<BTreeMap<String, TunnelSpec>>,
  events: Mutex<VecDeque<LogEntry>>,
  metrics: Arc<MetricsRegistry>,
}

impl ClientState {
  pub fn new() -> Self {
    Self {
      client_id: RwLock::new(None),
      connection: RwLock::new(ConnectionState::default()),
      heartbeat_rtt_ms: AtomicU64::new(0),
      reconnect_count: AtomicU64::new(0),
      server_addr: RwLock::new(String::new()),
      server_port: RwLock::new(0),
      transport: RwLock::new("tcp".into()),
      server_version: RwLock::new(None),
      server_platform: RwLock::new(None),
      protocol_version: RwLock::new(None),
      specs: RwLock::new(BTreeMap::new()),
      events: Mutex::new(VecDeque::new()),
      metrics: Arc::new(MetricsRegistry::new()),
    }
  }

  pub fn metrics(&self) -> Arc<MetricsRegistry> {
    self.metrics.clone()
  }

  pub fn set_client_id(&self, client_id: Option<String>) {
    *self.client_id.write().unwrap_or_else(|e| e.into_inner()) = client_id;
  }

  pub fn set_endpoint(&self, addr: &str, port: u16, transport: &str) {
    *self.server_addr.write().unwrap_or_else(|e| e.into_inner()) = addr.to_string();
    *self.server_port.write().unwrap_or_else(|e| e.into_inner()) = port;
    *self.transport.write().unwrap_or_else(|e| e.into_inner()) = transport.to_string();
  }

  pub fn set_peer_info(
    &self,
    server_version: Option<String>,
    server_platform: Option<String>,
    protocol_version: Option<String>,
  ) {
    *self
      .server_version
      .write()
      .unwrap_or_else(|e| e.into_inner()) = server_version;
    *self
      .server_platform
      .write()
      .unwrap_or_else(|e| e.into_inner()) = server_platform;
    *self
      .protocol_version
      .write()
      .unwrap_or_else(|e| e.into_inner()) = protocol_version;
  }

  pub fn set_connection(&self, state: ConnectionState) {
    *self.connection.write().unwrap_or_else(|e| e.into_inner()) = state;
  }

  pub fn inc_reconnect(&self) {
    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
  }

  pub fn set_heartbeat_rtt(&self, ms: u64) {
    self.heartbeat_rtt_ms.store(ms, Ordering::Relaxed);
  }

  pub fn add_tunnel(&self, id: &str, spec: TunnelSpec) {
    self
      .specs
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .insert(id.to_string(), spec);
  }

  pub fn remove_tunnel(&self, id: &str) {
    self
      .specs
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .remove(id);
  }

  pub fn clear_tunnels(&self) {
    self
      .specs
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .clear();
  }

  pub fn push_event(&self, level: &str, target: &str, message: String) {
    let mut e = self.events.lock().unwrap_or_else(|e| e.into_inner());
    e.push_back(LogEntry {
      ts: now_unix(),
      level: level.to_string(),
      target: target.to_string(),
      message,
    });
    while e.len() > EVENTS_MAX {
      e.pop_front();
    }
  }

  pub fn events(&self, level: Option<&str>, limit: usize) -> Vec<LogEntry> {
    let e = self.events.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<LogEntry> = e
      .iter()
      .filter(|x| level.is_none_or(|l| x.level == l))
      .rev()
      .take(limit)
      .cloned()
      .collect();
    out.reverse();
    out
  }

  pub fn snapshot(&self) -> ClientStatus {
    let specs = self.specs.read().unwrap_or_else(|e| e.into_inner());
    let metrics = self.metrics.snapshot();
    let tunnels = specs
      .iter()
      .map(|(id, spec)| {
        let m = metrics.tunnels.iter().find(|t| &t.id == id);
        TunnelStatus {
          id: id.clone(),
          tunnel_type: match spec.tunnel_type {
            intrax_core::TunnelType::Tcp => "tcp",
            intrax_core::TunnelType::Udp => "udp",
            intrax_core::TunnelType::Http => "http",
            intrax_core::TunnelType::Https => "https",
            intrax_core::TunnelType::Ext(_) => "ext",
          }
          .to_string(),
          local_host: spec.local_host.clone(),
          local_port: spec.local_port,
          public_port: spec.public_port,
          domain: spec.domain.clone(),
          tls_terminate: spec.tls_terminate,
          active_flows: m.map(|t| t.active_flows).unwrap_or(0),
          total_flows: m.map(|t| t.total_flows).unwrap_or(0),
          bytes_egress: m.map(|t| t.bytes_egress).unwrap_or(0),
          bytes_ingress: m.map(|t| t.bytes_ingress).unwrap_or(0),
          errors: m.map(|t| t.errors).unwrap_or(0),
        }
      })
      .collect();
    let rtt = self.heartbeat_rtt_ms.load(Ordering::Relaxed);
    ClientStatus {
      client_id: self
        .client_id
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      connection: self
        .connection
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      heartbeat_rtt_ms: if rtt == 0 { None } else { Some(rtt) },
      reconnect_count: self.reconnect_count.load(Ordering::Relaxed),
      server_addr: self
        .server_addr
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      server_port: *self.server_port.read().unwrap_or_else(|e| e.into_inner()),
      transport: self
        .transport
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      server_version: self
        .server_version
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      server_platform: self
        .server_platform
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      protocol_version: self
        .protocol_version
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      tunnels,
      events: self.events(None, 100),
    }
  }
}

impl Default for ClientState {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::TunnelType;

  fn tcp_spec() -> TunnelSpec {
    TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      extra: vec![],
    }
  }

  #[test]
  fn snapshot_lists_tunnels_and_events() {
    let s = ClientState::new();
    s.set_endpoint("1.2.3.4", 7000, "tcp");
    s.set_connection(ConnectionState::Connected {
      session_id: 1,
      since: 100,
    });
    s.add_tunnel("tcp:2222", tcp_spec());
    s.push_event("warn", "client", "boom".into());
    s.metrics().register_tunnel("tcp:2222");
    s.metrics()
      .tunnel("tcp:2222")
      .unwrap()
      .bytes_egress
      .fetch_add(5, Ordering::Relaxed);

    let snap = s.snapshot();
    assert_eq!(snap.tunnels.len(), 1);
    assert_eq!(snap.tunnels[0].bytes_egress, 5);
    assert_eq!(snap.events.last().unwrap().message, "boom");
  }

  #[test]
  fn events_are_bounded() {
    let s = ClientState::new();
    for i in 0..(EVENTS_MAX + 20) {
      s.push_event("info", "t", format!("{i}"));
    }
    assert_eq!(s.events(None, EVENTS_MAX + 50).len(), EVENTS_MAX);
  }
}
