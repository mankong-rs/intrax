//! 客户端运行时状态：连接信息、计量、事件环。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use intrax_core::TunnelSpec;
use intrax_core::config::{LinuxConfig, RotationConfig, ServerEndpoint};
use intrax_io::cert::CertificateInfo;
use intrax_io::transport::MuxClientSnapshot;
use intrax_metrics::MetricsRegistry;
use serde::Serialize;

pub const EVENTS_MAX: usize = 500;
/// `/api/v1/status` 只返回最近事件摘要，完整日志走 `/api/v1/logs`。
const SNAPSHOT_EVENTS_LIMIT: usize = 20;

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

/// Linux 快路径探测与配置决策详情（仅用于观测展示，不参与启动安全判定）。
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct LinuxProbeDetail {
  pub basic_ktls: bool,
  pub online_rekey: bool,
  pub splice: bool,
  pub enabled_ktls: bool,
  pub enabled_splice: bool,
  pub disable_reason: Option<String>,
}

impl LinuxProbeDetail {
  /// 非 Linux 平台或未探测。
  pub fn not_applicable(reason: &str) -> Self {
    Self {
      disable_reason: Some(reason.to_string()),
      ..Default::default()
    }
  }

  /// 由探针报告 + 配置 + 传输方式推导展示状态。
  pub fn from_capabilities(
    basic_ktls: bool,
    online_rekey: bool,
    splice: bool,
    transport_tcp: bool,
    ktls_auto: bool,
    zero_copy_auto: bool,
  ) -> Self {
    let enabled_ktls = transport_tcp && ktls_auto && basic_ktls && online_rekey;
    let enabled_splice = enabled_ktls && zero_copy_auto && splice;
    let disable_reason = if !transport_tcp {
      Some("linux fastpath only applies to TCP data connections".into())
    } else if !ktls_auto {
      Some("disabled by config (linux.ktls=off)".into())
    } else if !basic_ktls {
      Some("kTLS basic handshake unsupported".into())
    } else if !online_rekey {
      Some("online key update unsupported (EBUSY/EKEYEXPIRED)".into())
    } else if zero_copy_auto && !splice {
      Some("splice unsupported; kTLS copy only".into())
    } else if !zero_copy_auto {
      Some("zero_copy off; kTLS copy only".into())
    } else {
      None
    };
    Self {
      basic_ktls,
      online_rekey,
      splice,
      enabled_ktls,
      enabled_splice,
      disable_reason,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientFastpathMode {
  Splice,
  KtlsCopy,
  Userspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientFastpathFallback {
  ZeroCopyOff,
  SpliceUnsupported,
  KtlsUnavailable,
}

#[derive(Debug, Clone, Copy, Serialize, Default, PartialEq, Eq)]
pub struct ClientFastpathFlows {
  pub splice: u64,
  pub ktls_copy: u64,
  pub userspace: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Default, PartialEq, Eq)]
pub struct ClientFastpathFallbacks {
  pub rate_limited: u64,
  pub zero_copy_off: u64,
  pub splice_unsupported: u64,
  pub ktls_unavailable: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Default, PartialEq, Eq)]
pub struct ClientFastpathSnapshot {
  pub flows: ClientFastpathFlows,
  pub fallbacks: ClientFastpathFallbacks,
}

/// 客户端数据面多路复用状态快照。
#[derive(Debug, Clone, Copy, Serialize, Default, PartialEq, Eq)]
pub struct MuxStatus {
  pub enabled: bool,
  pub connections: u64,
  pub streams_opened: u64,
  pub fallback_total: u64,
  pub open_timeouts_total: u64,
  pub queued_frames: u64,
  pub queued_bytes: u64,
  pub control_frames_total: u64,
  pub flow_control_stalls_total: u64,
  pub ping_timeouts_total: u64,
  pub connections_evicted_total: u64,
}

/// 多服务端条目运行态快照。
#[derive(Debug, Clone, Serialize)]
pub struct ServerStatus {
  pub name: String,
  pub addr: String,
  pub port: u16,
  pub priority: u32,
  pub transport: String,
  pub active: bool,
  pub status: String,
  pub last_error: Option<String>,
  pub last_success: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FailoverEvent {
  pub from: String,
  pub to: String,
  pub reason: String,
  pub at: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct FailoverStatus {
  pub total: u64,
  pub last: Option<FailoverEvent>,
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
  pub group: Option<String>,
  /// v0.19：auto|mux|direct。
  pub data_transport: String,
  /// v0.19：standard|interactive|bulk。
  pub traffic_class: String,
  /// v0.17：该隧道由服务端服务目录远程下发（不写入本地 client.toml）。
  pub managed: bool,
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
  pub session_id: Option<u64>,
  pub connected_since: Option<u64>,
  pub uptime_secs: u64,
  pub last_pong_at: Option<u64>,
  pub mux: MuxStatus,
  pub servers: Vec<ServerStatus>,
  pub failover: FailoverStatus,
  pub failover_history: Vec<FailoverEvent>,
  pub tunnels: Vec<TunnelStatus>,
  pub events: Vec<LogEntry>,
}

/// v0.15.1：客户端证书自动轮换配置与最近一次检查/续期状态（脱敏展示）。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RotationStatus {
  pub enabled: bool,
  pub port: Option<u16>,
  pub server_name: Option<String>,
  pub renew_before_days: u64,
  pub check_interval_secs: u64,
  pub last_check_at: Option<u64>,
  pub last_success_at: Option<u64>,
  pub last_error: Option<String>,
  pub last_cert_not_after: Option<i64>,
}

impl Default for RotationStatus {
  fn default() -> Self {
    let cfg = RotationConfig::default();
    Self {
      enabled: cfg.enabled,
      port: cfg.port,
      server_name: cfg.server_name,
      renew_before_days: cfg.renew_before_days,
      check_interval_secs: cfg.check_interval_secs,
      last_check_at: None,
      last_success_at: None,
      last_error: None,
      last_cert_not_after: None,
    }
  }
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
  started_at: u64,
  config_path: RwLock<Option<String>>,
  dashboard_bind: RwLock<Option<String>>,
  dashboard_port: RwLock<Option<u16>>,
  linux_config: RwLock<LinuxConfig>,
  linux_probe: RwLock<LinuxProbeDetail>,
  rotation: RwLock<RotationStatus>,
  certificates: RwLock<Vec<CertificateInfo>>,
  last_pong_at: AtomicU64,
  fastpath_splice: AtomicU64,
  fastpath_ktls_copy: AtomicU64,
  fastpath_userspace: AtomicU64,
  fastpath_zero_copy_off: AtomicU64,
  fastpath_splice_unsupported: AtomicU64,
  fastpath_ktls_unavailable: AtomicU64,
  mux_enabled: AtomicBool,
  mux_connections: AtomicU64,
  mux_streams_opened: AtomicU64,
  mux_fallback_total: AtomicU64,
  mux_open_timeouts_total: AtomicU64,
  mux_queued_frames: AtomicU64,
  mux_queued_bytes: AtomicU64,
  mux_control_frames_total: AtomicU64,
  mux_flow_control_stalls_total: AtomicU64,
  mux_ping_timeouts_total: AtomicU64,
  mux_connections_evicted_total: AtomicU64,
  mux_mode: RwLock<String>,
  mux_connections_limit: AtomicU64,
  mux_streams_limit: AtomicU64,
  servers: RwLock<Vec<ServerStatus>>,
  failover_total: AtomicU64,
  failover_last: RwLock<Option<FailoverEvent>>,
  failover_history: Mutex<VecDeque<FailoverEvent>>,
  failover_counts: Mutex<BTreeMap<(String, String, String), u64>>,
  specs: RwLock<BTreeMap<String, TunnelSpec>>,
  managed_tunnels: RwLock<BTreeSet<String>>,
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
      started_at: now_unix(),
      config_path: RwLock::new(None),
      dashboard_bind: RwLock::new(None),
      dashboard_port: RwLock::new(None),
      linux_config: RwLock::new(LinuxConfig::default()),
      linux_probe: RwLock::new(LinuxProbeDetail::default()),
      rotation: RwLock::new(RotationStatus::default()),
      certificates: RwLock::new(Vec::new()),
      last_pong_at: AtomicU64::new(0),
      fastpath_splice: AtomicU64::new(0),
      fastpath_ktls_copy: AtomicU64::new(0),
      fastpath_userspace: AtomicU64::new(0),
      fastpath_zero_copy_off: AtomicU64::new(0),
      fastpath_splice_unsupported: AtomicU64::new(0),
      fastpath_ktls_unavailable: AtomicU64::new(0),
      mux_enabled: AtomicBool::new(false),
      mux_connections: AtomicU64::new(0),
      mux_streams_opened: AtomicU64::new(0),
      mux_fallback_total: AtomicU64::new(0),
      mux_open_timeouts_total: AtomicU64::new(0),
      mux_queued_frames: AtomicU64::new(0),
      mux_queued_bytes: AtomicU64::new(0),
      mux_control_frames_total: AtomicU64::new(0),
      mux_flow_control_stalls_total: AtomicU64::new(0),
      mux_ping_timeouts_total: AtomicU64::new(0),
      mux_connections_evicted_total: AtomicU64::new(0),
      mux_mode: RwLock::new("off".into()),
      mux_connections_limit: AtomicU64::new(4),
      mux_streams_limit: AtomicU64::new(512),
      servers: RwLock::new(Vec::new()),
      failover_total: AtomicU64::new(0),
      failover_last: RwLock::new(None),
      failover_history: Mutex::new(VecDeque::new()),
      failover_counts: Mutex::new(BTreeMap::new()),
      specs: RwLock::new(BTreeMap::new()),
      managed_tunnels: RwLock::new(BTreeSet::new()),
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

  pub fn set_pong(&self, ms: u64) {
    self.heartbeat_rtt_ms.store(ms, Ordering::Relaxed);
    self.last_pong_at.store(now_unix(), Ordering::Relaxed);
  }

  pub fn record_fastpath_mode(&self, mode: ClientFastpathMode) {
    let c = match mode {
      ClientFastpathMode::Splice => &self.fastpath_splice,
      ClientFastpathMode::KtlsCopy => &self.fastpath_ktls_copy,
      ClientFastpathMode::Userspace => &self.fastpath_userspace,
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn record_fastpath_fallback(&self, reason: ClientFastpathFallback) {
    let c = match reason {
      ClientFastpathFallback::ZeroCopyOff => &self.fastpath_zero_copy_off,
      ClientFastpathFallback::SpliceUnsupported => &self.fastpath_splice_unsupported,
      ClientFastpathFallback::KtlsUnavailable => &self.fastpath_ktls_unavailable,
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn fastpath_snapshot(&self) -> ClientFastpathSnapshot {
    ClientFastpathSnapshot {
      flows: ClientFastpathFlows {
        splice: self.fastpath_splice.load(Ordering::Relaxed),
        ktls_copy: self.fastpath_ktls_copy.load(Ordering::Relaxed),
        userspace: self.fastpath_userspace.load(Ordering::Relaxed),
      },
      fallbacks: ClientFastpathFallbacks {
        rate_limited: 0,
        zero_copy_off: self.fastpath_zero_copy_off.load(Ordering::Relaxed),
        splice_unsupported: self.fastpath_splice_unsupported.load(Ordering::Relaxed),
        ktls_unavailable: self.fastpath_ktls_unavailable.load(Ordering::Relaxed),
      },
    }
  }

  pub fn set_mux_snapshot(&self, snapshot: &MuxClientSnapshot) {
    self.mux_enabled.store(snapshot.enabled, Ordering::Relaxed);
    self
      .mux_connections
      .store(snapshot.connections as u64, Ordering::Relaxed);
    self
      .mux_streams_opened
      .store(snapshot.streams_opened, Ordering::Relaxed);
    self
      .mux_fallback_total
      .store(snapshot.fallback_total, Ordering::Relaxed);
    self
      .mux_open_timeouts_total
      .store(snapshot.open_timeouts_total, Ordering::Relaxed);
    self
      .mux_queued_frames
      .store(snapshot.queued_frames, Ordering::Relaxed);
    self
      .mux_queued_bytes
      .store(snapshot.queued_bytes, Ordering::Relaxed);
    self
      .mux_control_frames_total
      .store(snapshot.control_frames_total, Ordering::Relaxed);
    self
      .mux_flow_control_stalls_total
      .store(snapshot.flow_control_stalls_total, Ordering::Relaxed);
    self
      .mux_ping_timeouts_total
      .store(snapshot.ping_timeouts_total, Ordering::Relaxed);
    self
      .mux_connections_evicted_total
      .store(snapshot.connections_evicted_total, Ordering::Relaxed);
  }

  /// 初始化多服务端状态列表（按 priority 顺序传入）。
  pub fn init_servers(&self, endpoints: &[ServerEndpoint]) {
    let list = endpoints
      .iter()
      .map(|e| ServerStatus {
        name: e.name.clone(),
        addr: e.addr.clone(),
        port: e.port,
        priority: e.priority,
        transport: match e.transport.unwrap_or(intrax_core::Transport::Tcp) {
          intrax_core::Transport::Tcp => "tcp",
          intrax_core::Transport::Quic => "quic",
        }
        .to_string(),
        active: false,
        status: "idle".into(),
        last_error: None,
        last_success: None,
      })
      .collect();
    *self.servers.write().unwrap_or_else(|e| e.into_inner()) = list;
  }

  pub fn set_server_connecting(&self, name: &str) {
    let mut list = self.servers.write().unwrap_or_else(|e| e.into_inner());
    for s in list.iter_mut() {
      if s.name == name {
        s.active = true;
        s.status = "connecting".into();
      } else {
        s.active = false;
      }
    }
  }

  pub fn mark_server_connected(&self, name: &str) {
    let now = now_unix();
    let mut list = self.servers.write().unwrap_or_else(|e| e.into_inner());
    for s in list.iter_mut() {
      if s.name == name {
        s.active = true;
        s.status = "connected".into();
        s.last_error = None;
        s.last_success = Some(now);
      } else {
        s.active = false;
      }
    }
  }

  pub fn mark_server_error(&self, name: &str, error: &str) {
    let mut list = self.servers.write().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = list.iter_mut().find(|s| s.name == name) {
      s.status = "failed".into();
      s.last_error = Some(error.to_string());
    }
  }

  pub fn mark_server_disconnected(&self, name: &str) {
    let mut list = self.servers.write().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = list.iter_mut().find(|s| s.name == name) {
      s.status = "disconnected".into();
    }
  }

  pub fn record_failover(&self, from: &str, to: &str, reason: &str) {
    let ev = FailoverEvent {
      from: from.to_string(),
      to: to.to_string(),
      reason: reason.to_string(),
      at: now_unix(),
    };
    self.failover_total.fetch_add(1, Ordering::Relaxed);
    *self
      .failover_last
      .write()
      .unwrap_or_else(|e| e.into_inner()) = Some(ev.clone());
    {
      let mut hist = self
        .failover_history
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      hist.push_back(ev.clone());
      while hist.len() > 20 {
        hist.pop_front();
      }
    }
    {
      let mut counts = self
        .failover_counts
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      *counts
        .entry((ev.from.clone(), ev.to.clone(), ev.reason.clone()))
        .or_default() += 1;
    }
    self.push_event(
      "warn",
      "failover",
      format!("server failover {} -> {} ({})", ev.from, ev.to, ev.reason),
    );
  }

  pub fn failover_metrics(&self) -> Vec<(String, String, String, u64)> {
    let counts = self
      .failover_counts
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    counts
      .iter()
      .map(|((from, to, reason), n)| (from.clone(), to.clone(), reason.clone(), *n))
      .collect()
  }

  pub fn set_mux_config(&self, mode: &str, connections: u32, streams: u32) {
    *self.mux_mode.write().unwrap_or_else(|e| e.into_inner()) = mode.to_string();
    self
      .mux_connections_limit
      .store(connections as u64, Ordering::Relaxed);
    self
      .mux_streams_limit
      .store(streams as u64, Ordering::Relaxed);
  }

  pub fn mux_config(&self) -> (String, u32, u32) {
    (
      self
        .mux_mode
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      self.mux_connections_limit.load(Ordering::Relaxed) as u32,
      self.mux_streams_limit.load(Ordering::Relaxed) as u32,
    )
  }

  pub fn mux_status(&self) -> MuxStatus {
    MuxStatus {
      enabled: self.mux_enabled.load(Ordering::Relaxed),
      connections: self.mux_connections.load(Ordering::Relaxed),
      streams_opened: self.mux_streams_opened.load(Ordering::Relaxed),
      fallback_total: self.mux_fallback_total.load(Ordering::Relaxed),
      open_timeouts_total: self.mux_open_timeouts_total.load(Ordering::Relaxed),
      queued_frames: self.mux_queued_frames.load(Ordering::Relaxed),
      queued_bytes: self.mux_queued_bytes.load(Ordering::Relaxed),
      control_frames_total: self.mux_control_frames_total.load(Ordering::Relaxed),
      flow_control_stalls_total: self.mux_flow_control_stalls_total.load(Ordering::Relaxed),
      ping_timeouts_total: self.mux_ping_timeouts_total.load(Ordering::Relaxed),
      connections_evicted_total: self.mux_connections_evicted_total.load(Ordering::Relaxed),
    }
  }

  pub fn started_at(&self) -> u64 {
    self.started_at
  }

  pub fn uptime_secs(&self) -> u64 {
    now_unix().saturating_sub(self.started_at)
  }

  pub fn set_config_path(&self, path: &str) {
    *self.config_path.write().unwrap_or_else(|e| e.into_inner()) = Some(path.to_string());
  }

  pub fn config_path(&self) -> Option<String> {
    self
      .config_path
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn set_dashboard(&self, bind: Option<&str>, port: Option<u16>) {
    *self
      .dashboard_bind
      .write()
      .unwrap_or_else(|e| e.into_inner()) = bind.map(str::to_string);
    *self
      .dashboard_port
      .write()
      .unwrap_or_else(|e| e.into_inner()) = port;
  }

  pub fn dashboard_bind(&self) -> Option<String> {
    self
      .dashboard_bind
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn dashboard_port(&self) -> Option<u16> {
    *self
      .dashboard_port
      .read()
      .unwrap_or_else(|e| e.into_inner())
  }

  pub fn set_linux_config(&self, cfg: LinuxConfig) {
    *self.linux_config.write().unwrap_or_else(|e| e.into_inner()) = cfg;
  }

  pub fn linux_config(&self) -> LinuxConfig {
    *self.linux_config.read().unwrap_or_else(|e| e.into_inner())
  }

  pub fn set_linux_probe(&self, probe: LinuxProbeDetail) {
    *self.linux_probe.write().unwrap_or_else(|e| e.into_inner()) = probe;
  }

  pub fn linux_probe(&self) -> LinuxProbeDetail {
    self
      .linux_probe
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn set_rotation_config(&self, cfg: &RotationConfig) {
    let mut r = self.rotation.write().unwrap_or_else(|e| e.into_inner());
    r.enabled = cfg.enabled;
    r.port = cfg.port;
    r.server_name = cfg.server_name.clone();
    r.renew_before_days = cfg.renew_before_days;
    r.check_interval_secs = cfg.check_interval_secs;
  }

  pub fn rotation_status(&self) -> RotationStatus {
    self
      .rotation
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn mark_rotation_check(&self, now: u64) {
    let mut r = self.rotation.write().unwrap_or_else(|e| e.into_inner());
    r.last_check_at = Some(now);
  }

  pub fn mark_rotation_success(&self, now: u64, not_after: i64) {
    let mut r = self.rotation.write().unwrap_or_else(|e| e.into_inner());
    r.last_check_at = Some(now);
    r.last_success_at = Some(now);
    r.last_cert_not_after = Some(not_after);
    r.last_error = None;
  }

  pub fn mark_rotation_error(&self, now: u64, error: &str) {
    let mut r = self.rotation.write().unwrap_or_else(|e| e.into_inner());
    r.last_check_at = Some(now);
    let sanitized: String = error
      .chars()
      .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
      .take(256)
      .collect();
    r.last_error = Some(sanitized);
  }

  pub fn set_certificates(&self, certs: Vec<CertificateInfo>) {
    *self.certificates.write().unwrap_or_else(|e| e.into_inner()) = certs;
  }

  pub fn certificates(&self) -> Vec<CertificateInfo> {
    self
      .certificates
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn add_tunnel(&self, id: &str, spec: TunnelSpec) {
    self
      .specs
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .insert(id.to_string(), spec);
    self
      .managed_tunnels
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .remove(id);
  }

  pub fn add_managed_tunnel(&self, id: &str, spec: TunnelSpec) {
    self
      .specs
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .insert(id.to_string(), spec);
    self
      .managed_tunnels
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .insert(id.to_string());
  }

  pub fn remove_tunnel(&self, id: &str) {
    self
      .specs
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .remove(id);
    self
      .managed_tunnels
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
    self
      .managed_tunnels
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
    let managed = self
      .managed_tunnels
      .read()
      .unwrap_or_else(|e| e.into_inner());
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
          group: spec.group.clone(),
          data_transport: spec.flow_policy().data_transport.as_str().to_string(),
          traffic_class: spec.flow_policy().traffic_class.as_str().to_string(),
          managed: managed.contains(id),
          active_flows: m.map(|t| t.active_flows).unwrap_or(0),
          total_flows: m.map(|t| t.total_flows).unwrap_or(0),
          bytes_egress: m.map(|t| t.bytes_egress).unwrap_or(0),
          bytes_ingress: m.map(|t| t.bytes_ingress).unwrap_or(0),
          errors: m.map(|t| t.errors).unwrap_or(0),
        }
      })
      .collect();
    let rtt = self.heartbeat_rtt_ms.load(Ordering::Relaxed);
    let connection = self
      .connection
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone();
    let (session_id, connected_since) = match &connection {
      ConnectionState::Connected { session_id, since } => (Some(*session_id), Some(*since)),
      _ => (None, None),
    };
    let last_pong_at = self.last_pong_at.load(Ordering::Relaxed);
    ClientStatus {
      client_id: self
        .client_id
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      connection,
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
      session_id,
      connected_since,
      uptime_secs: self.uptime_secs(),
      last_pong_at: if last_pong_at == 0 {
        None
      } else {
        Some(last_pong_at)
      },
      mux: self.mux_status(),
      servers: self
        .servers
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      failover: FailoverStatus {
        total: self.failover_total.load(Ordering::Relaxed),
        last: self
          .failover_last
          .read()
          .unwrap_or_else(|e| e.into_inner())
          .clone(),
      },
      failover_history: self
        .failover_history
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect(),
      tunnels,
      events: self.events(None, SNAPSHOT_EVENTS_LIMIT),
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
      group: None,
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
  fn linux_probe_detail_explains_old_kernel_fallback() {
    let d = LinuxProbeDetail::from_capabilities(true, false, true, true, true, true);
    assert!(d.basic_ktls && d.splice);
    assert!(!d.online_rekey && !d.enabled_ktls && !d.enabled_splice);
    assert!(d.disable_reason.unwrap().contains("online key update"));
    let off = LinuxProbeDetail::from_capabilities(true, true, true, true, false, false);
    assert!(!off.enabled_ktls);
    assert!(off.disable_reason.unwrap().contains("linux.ktls=off"));
    let ok = LinuxProbeDetail::from_capabilities(true, true, true, true, true, true);
    assert!(ok.enabled_ktls && ok.enabled_splice && ok.disable_reason.is_none());
    let na = LinuxProbeDetail::not_applicable("not linux");
    assert!(!na.enabled_ktls && na.disable_reason.as_deref() == Some("not linux"));
  }

  #[test]
  fn client_fastpath_snapshot_counts_modes_and_fallbacks() {
    let s = ClientState::new();
    s.record_fastpath_mode(ClientFastpathMode::Splice);
    s.record_fastpath_mode(ClientFastpathMode::KtlsCopy);
    s.record_fastpath_mode(ClientFastpathMode::Userspace);
    s.record_fastpath_mode(ClientFastpathMode::Userspace);
    s.record_fastpath_fallback(ClientFastpathFallback::ZeroCopyOff);
    s.record_fastpath_fallback(ClientFastpathFallback::SpliceUnsupported);
    s.record_fastpath_fallback(ClientFastpathFallback::KtlsUnavailable);
    let snap = s.fastpath_snapshot();
    assert_eq!(snap.flows.splice, 1);
    assert_eq!(snap.flows.ktls_copy, 1);
    assert_eq!(snap.flows.userspace, 2);
    assert_eq!(snap.fallbacks.rate_limited, 0);
    assert_eq!(snap.fallbacks.zero_copy_off, 1);
    assert_eq!(snap.fallbacks.splice_unsupported, 1);
    assert_eq!(snap.fallbacks.ktls_unavailable, 1);
  }

  #[test]
  fn rotation_status_tracks_config_check_success_and_error() {
    let s = ClientState::new();
    let def = s.rotation_status();
    assert!(!def.enabled);
    assert_eq!(def.renew_before_days, 14);
    assert_eq!(def.check_interval_secs, 3600);
    let cfg = RotationConfig {
      enabled: true,
      port: Some(7443),
      server_name: Some("localhost".into()),
      renew_before_days: 30,
      check_interval_secs: 600,
    };
    s.set_rotation_config(&cfg);
    let status = s.rotation_status();
    assert!(status.enabled);
    assert_eq!(status.port, Some(7443));
    assert_eq!(status.server_name.as_deref(), Some("localhost"));
    assert_eq!(status.renew_before_days, 30);
    assert_eq!(status.check_interval_secs, 600);
    s.mark_rotation_check(100);
    assert_eq!(s.rotation_status().last_check_at, Some(100));
    s.mark_rotation_error(110, "line1\nline2");
    let status = s.rotation_status();
    assert_eq!(status.last_check_at, Some(110));
    assert_eq!(status.last_error.as_deref(), Some("line1 line2"));
    s.mark_rotation_success(120, 1900000000);
    let status = s.rotation_status();
    assert_eq!(status.last_check_at, Some(120));
    assert_eq!(status.last_success_at, Some(120));
    assert_eq!(status.last_cert_not_after, Some(1900000000));
    assert!(status.last_error.is_none());
  }

  #[test]
  fn events_are_bounded() {
    let s = ClientState::new();
    for i in 0..(EVENTS_MAX + 20) {
      s.push_event("info", "t", format!("{i}"));
    }
    assert_eq!(s.events(None, EVENTS_MAX + 50).len(), EVENTS_MAX);
  }

  #[test]
  fn snapshot_events_are_capped_for_status_polling() {
    let s = ClientState::new();
    for i in 0..(SNAPSHOT_EVENTS_LIMIT + 15) {
      s.push_event("warn", "t", format!("e{i}"));
    }
    let events = s.snapshot().events;
    assert_eq!(events.len(), SNAPSHOT_EVENTS_LIMIT);
    assert_eq!(events.first().unwrap().message, "e15");
    assert_eq!(events.last().unwrap().message, "e34");
  }
}
