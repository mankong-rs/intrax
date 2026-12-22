//! 客户端面板：/api/v1/meta|status|tunnels|logs 与 /ws（含隧道增删改/重连）。

mod manager;
pub use manager::ClientManager;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use intrax_control::state::{
  ClientState, ClientStatus, LinuxProbeDetail, LogEntry, RotationStatus, TunnelStatus,
};
use intrax_control::telemetry::{TelemetryHandle, TelemetryStatusSnapshot};
use intrax_core::config::DashboardRole;
pub use intrax_dashboard_web::AuthState as ClientAuthState;
use intrax_dashboard_web::{AuthRole, AuthState, Principal, TokenSpec, with_assets, with_auth};
use intrax_metrics::{HostSnapshot, SystemSampler};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
struct AppState {
  client: Arc<ClientState>,
  manager: Option<Arc<ClientManager>>,
  sampler: SystemSampler,
  telemetry: Option<TelemetryHandle>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct BuildDto {
  version: String,
  protocol_version: String,
  git_sha: Option<String>,
  target: String,
  os: String,
  arch: String,
  profile: String,
  features: Vec<String>,
}

impl BuildDto {
  fn current() -> Self {
    let mut info = intrax_core::build_info::build_info();
    if intrax_io::IO_URING_COMPILED {
      info.push_feature("io-uring");
    }
    Self {
      version: info.version.to_string(),
      protocol_version: info.protocol_text(),
      git_sha: info.git_sha.map(str::to_string),
      target: info.target.to_string(),
      os: info.os.to_string(),
      arch: info.arch.to_string(),
      profile: info.profile.to_string(),
      features: info.features.into_iter().map(str::to_string).collect(),
    }
  }
}

#[derive(Serialize)]
struct Meta {
  role: &'static str,
  version: &'static str,
  protocol_version: String,
  build: BuildDto,
  started_at: u64,
  uptime_secs: u64,
}

#[derive(Deserialize)]
struct TunnelBody {
  r#type: String,
  local_host: String,
  local_port: u16,
  public_port: Option<u16>,
  domain: Option<String>,
  #[serde(default)]
  tls_terminate: bool,
  #[serde(default)]
  group: Option<String>,
  #[serde(default)]
  data_transport: Option<String>,
  #[serde(default)]
  traffic_class: Option<String>,
}

impl TunnelBody {
  fn to_spec(&self) -> Result<intrax_core::TunnelSpec, String> {
    let ty = match self.r#type.as_str() {
      "tcp" => intrax_core::TunnelType::Tcp,
      "udp" => intrax_core::TunnelType::Udp,
      "http" => intrax_core::TunnelType::Http,
      "https" => intrax_core::TunnelType::Https,
      other => return Err(format!("unknown type {other}")),
    };
    let data_transport = match self.data_transport.as_deref() {
      None => intrax_core::DataTransport::default(),
      Some(v) => intrax_core::DataTransport::parse(v)
        .ok_or_else(|| format!("invalid data_transport {v:?}"))?,
    };
    let traffic_class = match self.traffic_class.as_deref() {
      None => intrax_core::TrafficClass::default(),
      Some(v) => {
        intrax_core::TrafficClass::parse(v).ok_or_else(|| format!("invalid traffic_class {v:?}"))?
      }
    };
    Ok(
      intrax_core::TunnelSpec {
        tunnel_type: ty,
        local_host: self.local_host.clone(),
        local_port: self.local_port,
        public_port: self.public_port,
        domain: self.domain.clone(),
        tls_terminate: self.tls_terminate,
        group: self.group.clone(),
        extra: vec![],
      }
      .with_flow_policy(intrax_core::FlowRoutingPolicy {
        data_transport,
        traffic_class,
      }),
    )
  }
}

async fn add_tunnel_handler(State(s): State<AppState>, Json(body): Json<TunnelBody>) -> Response {
  let Some(m) = &s.manager else {
    return (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response();
  };
  match body.to_spec().and_then(|spec| m.add(spec)) {
    Ok(()) => StatusCode::NO_CONTENT.into_response(),
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

async fn remove_tunnel_handler(
  State(s): State<AppState>,
  AxumPath(id): AxumPath<String>,
) -> Response {
  let Some(m) = &s.manager else {
    return (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response();
  };
  match m.remove(&id) {
    Ok(()) => StatusCode::NO_CONTENT.into_response(),
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

async fn update_tunnel_handler(
  State(s): State<AppState>,
  AxumPath(id): AxumPath<String>,
  Json(body): Json<TunnelBody>,
) -> Response {
  let Some(m) = &s.manager else {
    return (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response();
  };
  match body.to_spec().and_then(|spec| m.update(&id, spec)) {
    Ok(()) => StatusCode::NO_CONTENT.into_response(),
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

async fn reconnect_handler(State(s): State<AppState>) -> Response {
  match &s.manager {
    Some(m) => {
      m.reconnect();
      StatusCode::NO_CONTENT.into_response()
    }
    None => (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response(),
  }
}

fn meta_payload(started_at: u64, uptime_secs: u64) -> Meta {
  let build = BuildDto::current();
  Meta {
    role: "client",
    version: env!("CARGO_PKG_VERSION"),
    protocol_version: build.protocol_version.clone(),
    build,
    started_at,
    uptime_secs,
  }
}

#[derive(Serialize)]
struct ReadyChecks {
  config: bool,
  endpoint: bool,
  certificates: bool,
}

#[derive(Serialize)]
struct ReadyResponse {
  ready: bool,
  checks: ReadyChecks,
  errors: Vec<String>,
}

async fn readyz_handler(State(s): State<AppState>) -> Response {
  let mut errors = Vec::new();
  let config_ok = match s.client.config_path() {
    None => true,
    Some(path) => match std::fs::File::open(&path) {
      Ok(_) => true,
      Err(e) => {
        errors.push(format!("config {path}: {e}"));
        false
      }
    },
  };
  let snap = s.client.snapshot();
  let endpoint_ok = !snap.server_addr.is_empty() && snap.server_port != 0;
  if !endpoint_ok {
    errors.push("server endpoint not configured".into());
  }
  let certs = s.client.certificates();
  let certificates_ok = certs.iter().all(|c| c.is_healthy());
  if !certificates_ok {
    for c in &certs {
      if let Some(err) = &c.error {
        errors.push(format!("certificate {}: {err}", c.kind));
      } else if c.expired {
        errors.push(format!("certificate {} expired", c.kind));
      }
    }
  }
  let ready = config_ok && endpoint_ok && certificates_ok;
  let status = if ready {
    StatusCode::OK
  } else {
    StatusCode::SERVICE_UNAVAILABLE
  };
  (
    status,
    Json(ReadyResponse {
      ready,
      checks: ReadyChecks {
        config: config_ok,
        endpoint: endpoint_ok,
        certificates: certificates_ok,
      },
      errors,
    }),
  )
    .into_response()
}

/// 从 ClientConfig 构造面板多身份 token 列表。
pub fn auth_tokens_from_config(cfg: &intrax_core::ClientConfig) -> Vec<TokenSpec> {
  let mut out = Vec::new();
  if let Some(t) = cfg.dashboard_token.as_deref().filter(|t| !t.is_empty()) {
    out.push(TokenSpec {
      scope: None,
      expires_at: None,
      name: "admin".into(),
      role: AuthRole::Admin,
      token: t.to_string(),
    });
  }
  for t in &cfg.dashboard_tokens {
    out.push(TokenSpec {
      scope: t.scope.clone(),
      expires_at: t.expires_at,
      name: t.name.clone(),
      role: match t.role {
        DashboardRole::Viewer => AuthRole::Viewer,
        DashboardRole::Operator => AuthRole::Operator,
        DashboardRole::Admin => AuthRole::Admin,
      },
      token: t.token.clone(),
    });
  }
  out
}

/// 从 ClientConfig 构造面板多身份鉴权状态（legacy dashboard_token 视作 admin）。
pub fn auth_state_from_config(cfg: &intrax_core::ClientConfig) -> AuthState {
  AuthState::with_tokens(auth_tokens_from_config(cfg))
}

async fn auth_handler(Extension(principal): Extension<Principal>) -> Json<Principal> {
  Json(principal)
}

async fn meta_handler(State(s): State<AppState>) -> Json<Meta> {
  Json(meta_payload(s.client.started_at(), s.client.uptime_secs()))
}

#[derive(Serialize)]
struct LinuxConfigView {
  ktls: String,
  zero_copy: String,
}

#[derive(Serialize)]
struct ClientConfigView {
  config_path: Option<String>,
  client_id: Option<String>,
  server_addr: String,
  server_port: u16,
  transport: String,
  dashboard_bind: String,
  dashboard_port: Option<u16>,
  tunnels: usize,
  data_mux: String,
  data_mux_connections: u32,
  data_mux_streams: u32,
  linux: LinuxConfigView,
}

#[derive(Serialize)]
struct ProcessView {
  pid: u32,
  started_at: u64,
  uptime_secs: u64,
  rss_bytes: Option<u64>,
  cpu_percent: Option<f32>,
  open_fds: Option<u32>,
}

#[derive(Serialize, Clone, Copy, Default)]
struct FlowsView {
  splice: u64,
  ktls_copy: u64,
  userspace: u64,
}

#[derive(Serialize, Clone, Copy, Default)]
struct FallbacksView {
  rate_limited: u64,
  zero_copy_off: u64,
  splice_unsupported: u64,
  ktls_unavailable: u64,
}

#[derive(Serialize)]
struct FastpathView {
  probe: LinuxProbeDetail,
  flows: FlowsView,
  fallbacks: FallbacksView,
}

#[derive(Serialize)]
struct PeerView {
  server_version: Option<String>,
  server_platform: Option<String>,
  protocol_version: Option<String>,
  session_id: Option<u64>,
  connected_since: Option<u64>,
  last_pong_at: Option<u64>,
}

#[derive(Serialize)]
struct MuxView {
  enabled: bool,
  connections: u64,
  streams_opened: u64,
  fallback_total: u64,
  open_timeouts_total: u64,
  queued_frames: u64,
  queued_bytes: u64,
  control_frames_total: u64,
  flow_control_stalls_total: u64,
  ping_timeouts_total: u64,
  connections_evicted_total: u64,
}

#[derive(Serialize)]
struct SystemView {
  build: BuildDto,
  host: HostSnapshot,
  process: ProcessView,
  config: ClientConfigView,
  fastpath: FastpathView,
  mux: MuxView,
  servers: Vec<intrax_control::state::ServerStatus>,
  failover: intrax_control::state::FailoverStatus,
  peer: PeerView,
  certificates: Vec<intrax_io::cert::CertificateInfo>,
  telemetry: Option<TelemetryStatusSnapshot>,
  http3: Option<intrax_control::http3::Http3Status>,
  rotation: RotationStatus,
}

async fn system_handler(State(s): State<AppState>) -> Json<SystemView> {
  let snap = s.client.snapshot();
  let sample = s.sampler.snapshot();
  let linux = s.client.linux_config();
  let started_at = s.client.started_at();
  let fp = s.client.fastpath_snapshot();
  let (mux_mode, mux_connections_limit, mux_streams_limit) = s.client.mux_config();
  let mux = snap.mux;
  Json(SystemView {
    build: BuildDto::current(),
    host: sample.host,
    process: ProcessView {
      pid: sample.process.pid,
      started_at,
      uptime_secs: s.client.uptime_secs(),
      rss_bytes: sample.process.rss_bytes,
      cpu_percent: sample.process.cpu_percent,
      open_fds: sample.process.open_fds,
    },
    config: ClientConfigView {
      config_path: s.client.config_path(),
      client_id: snap.client_id.clone(),
      server_addr: snap.server_addr.clone(),
      server_port: snap.server_port,
      transport: snap.transport.clone(),
      dashboard_bind: s
        .client
        .dashboard_bind()
        .unwrap_or_else(|| "127.0.0.1".to_string()),
      dashboard_port: s.client.dashboard_port(),
      tunnels: snap.tunnels.len(),
      data_mux: mux_mode,
      data_mux_connections: mux_connections_limit,
      data_mux_streams: mux_streams_limit,
      linux: LinuxConfigView {
        ktls: linux.ktls.as_str().to_string(),
        zero_copy: linux.zero_copy.as_str().to_string(),
      },
    },
    fastpath: FastpathView {
      probe: s.client.linux_probe(),
      flows: FlowsView {
        splice: fp.flows.splice,
        ktls_copy: fp.flows.ktls_copy,
        userspace: fp.flows.userspace,
      },
      fallbacks: FallbacksView {
        rate_limited: fp.fallbacks.rate_limited,
        zero_copy_off: fp.fallbacks.zero_copy_off,
        splice_unsupported: fp.fallbacks.splice_unsupported,
        ktls_unavailable: fp.fallbacks.ktls_unavailable,
      },
    },
    mux: MuxView {
      enabled: mux.enabled,
      connections: mux.connections,
      streams_opened: mux.streams_opened,
      fallback_total: mux.fallback_total,
      open_timeouts_total: mux.open_timeouts_total,
      queued_frames: mux.queued_frames,
      queued_bytes: mux.queued_bytes,
      control_frames_total: mux.control_frames_total,
      flow_control_stalls_total: mux.flow_control_stalls_total,
      ping_timeouts_total: mux.ping_timeouts_total,
      connections_evicted_total: mux.connections_evicted_total,
    },
    servers: snap.servers,
    failover: snap.failover,
    peer: PeerView {
      server_version: snap.server_version,
      server_platform: snap.server_platform,
      protocol_version: snap.protocol_version,
      session_id: snap.session_id,
      connected_since: snap.connected_since,
      last_pong_at: snap.last_pong_at,
    },
    certificates: s.client.certificates(),
    telemetry: s.telemetry.as_ref().map(|t| t.snapshot()),
    http3: None,
    rotation: s.client.rotation_status(),
  })
}

#[derive(Deserialize)]
struct SwitchServerBody {
  name: String,
}

async fn switch_server_handler(
  State(s): State<AppState>,
  Json(body): Json<SwitchServerBody>,
) -> Response {
  let Some(manager) = &s.manager else {
    return (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response();
  };
  match manager.switch_server(&body.name) {
    Ok(()) => {
      s.client.push_event(
        "info",
        "dashboard",
        format!("manual switch server requested: {}", body.name),
      );
      StatusCode::NO_CONTENT.into_response()
    }
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

async fn status_handler(State(s): State<AppState>) -> Json<ClientStatus> {
  Json(s.client.snapshot())
}

fn type_str(t: intrax_core::TunnelType) -> String {
  match t {
    intrax_core::TunnelType::Tcp => "tcp",
    intrax_core::TunnelType::Udp => "udp",
    intrax_core::TunnelType::Http => "http",
    intrax_core::TunnelType::Https => "https",
    intrax_core::TunnelType::Ext(_) => "ext",
  }
  .to_string()
}

async fn tunnels_handler(State(s): State<AppState>) -> Json<Vec<TunnelStatus>> {
  let snap = s.client.snapshot();
  let list = match &s.manager {
    Some(m) => {
      let mut list: Vec<TunnelStatus> = m
        .list()
        .into_iter()
        .map(|(id, spec)| {
          let met = snap.tunnels.iter().find(|t| t.id == id);
          TunnelStatus {
            id,
            tunnel_type: type_str(spec.tunnel_type),
            local_host: spec.local_host.clone(),
            local_port: spec.local_port,
            public_port: spec.public_port,
            domain: spec.domain.clone(),
            tls_terminate: spec.tls_terminate,
            group: spec.group.clone(),
            data_transport: spec.flow_policy().data_transport.as_str().to_string(),
            traffic_class: spec.flow_policy().traffic_class.as_str().to_string(),
            managed: false,
            active_flows: met.map(|x| x.active_flows).unwrap_or(0),
            total_flows: met.map(|x| x.total_flows).unwrap_or(0),
            bytes_egress: met.map(|x| x.bytes_egress).unwrap_or(0),
            bytes_ingress: met.map(|x| x.bytes_ingress).unwrap_or(0),
            errors: met.map(|x| x.errors).unwrap_or(0),
          }
        })
        .collect();
      // v0.17：远程托管隧道不出现在本地 client.toml 中，但对面板可见且只读。
      for t in &snap.tunnels {
        if t.managed && !list.iter().any(|x| x.id == t.id) {
          list.push(t.clone());
        }
      }
      list
    }
    None => snap.tunnels,
  };
  Json(list)
}

#[derive(Deserialize)]
struct LogQuery {
  level: Option<String>,
  limit: Option<usize>,
}

async fn logs_handler(State(s): State<AppState>, Query(q): Query<LogQuery>) -> Json<Vec<LogEntry>> {
  Json(
    s.client
      .events(q.level.as_deref(), q.limit.unwrap_or(100).min(500)),
  )
}

async fn metrics_handler(State(s): State<AppState>) -> impl IntoResponse {
  let metrics = s.client.metrics();
  let mut text = intrax_metrics::prometheus::render(&metrics);
  text.push_str(&intrax_metrics::prometheus::render_build_info());
  let snap = s.client.snapshot();
  let state_name = match snap.connection {
    intrax_control::state::ConnectionState::Connected { .. } => "connected",
    intrax_control::state::ConnectionState::Reconnecting { .. } => "reconnecting",
    intrax_control::state::ConnectionState::Connecting => "connecting",
  };
  text.push_str("# TYPE intrax_client_connected gauge\n");
  text.push_str(&format!(
    "intrax_client_connected{{state=\"{state_name}\"}} 1\n"
  ));
  text.push_str("# TYPE intrax_client_reconnects_total counter\n");
  text.push_str(&format!(
    "intrax_client_reconnects_total {}\n",
    snap.reconnect_count
  ));
  if let Some(rtt) = snap.heartbeat_rtt_ms {
    text.push_str("# TYPE intrax_client_heartbeat_rtt_ms gauge\n");
    text.push_str(&format!("intrax_client_heartbeat_rtt_ms {rtt}\n"));
  }
  text.push_str("# TYPE intrax_client_uptime_seconds gauge\n");
  text.push_str(&format!(
    "intrax_client_uptime_seconds {}\n",
    snap.uptime_secs
  ));
  text.push_str("# TYPE intrax_client_failover_total counter\n");
  for (from, to, reason, count) in s.client.failover_metrics() {
    text.push_str(&format!(
      "intrax_client_failover_total{{from=\"{from}\",to=\"{to}\",reason=\"{reason}\"}} {count}\n"
    ));
  }
  text.push_str("# TYPE intrax_mux_enabled gauge\n");
  text.push_str(&format!(
    "intrax_mux_enabled {}\n",
    if snap.mux.enabled { 1 } else { 0 }
  ));
  text.push_str("# TYPE intrax_mux_connections_active gauge\n");
  text.push_str(&format!(
    "intrax_mux_connections_active {}\n",
    snap.mux.connections
  ));
  text.push_str("# TYPE intrax_mux_streams_total counter\n");
  text.push_str(&format!(
    "intrax_mux_streams_total {}\n",
    snap.mux.streams_opened
  ));
  text.push_str("# TYPE intrax_mux_fallbacks_total counter\n");
  text.push_str(&format!(
    "intrax_mux_fallbacks_total {}\n",
    snap.mux.fallback_total
  ));
  text.push_str("# TYPE intrax_mux_open_timeout_total counter\n");
  text.push_str(&format!(
    "intrax_mux_open_timeout_total {}\n",
    snap.mux.open_timeouts_total
  ));
  text.push_str("# TYPE intrax_mux_queue_depth gauge\n");
  text.push_str(&format!(
    "intrax_mux_queue_depth{{mode=\"frames\"}} {}\n",
    snap.mux.queued_frames
  ));
  text.push_str(&format!(
    "intrax_mux_queue_depth{{mode=\"bytes\"}} {}\n",
    snap.mux.queued_bytes
  ));
  text.push_str("# TYPE intrax_mux_control_frames_total counter\n");
  text.push_str(&format!(
    "intrax_mux_control_frames_total {}\n",
    snap.mux.control_frames_total
  ));
  text.push_str("# TYPE intrax_mux_flow_control_stalls_total counter\n");
  text.push_str(&format!(
    "intrax_mux_flow_control_stalls_total {}\n",
    snap.mux.flow_control_stalls_total
  ));
  let mux_runtime = intrax_io::mux::runtime_snapshot();
  text.push_str("# TYPE intrax_mux_ping_timeout_total counter\n");
  text.push_str(&format!(
    "intrax_mux_ping_timeout_total {}\n",
    mux_runtime.ping_timeouts_total
  ));
  text.push_str("# TYPE intrax_mux_connections_evicted_total counter\n");
  text.push_str(&format!(
    "intrax_mux_connections_evicted_total {}\n",
    mux_runtime.connections_evicted_total
  ));
  let fp = s.client.fastpath_snapshot();
  text.push_str("# TYPE intrax_linux_fastpath_flows_total counter\n");
  for (mode, v) in [
    ("splice", fp.flows.splice),
    ("ktls_copy", fp.flows.ktls_copy),
    ("userspace", fp.flows.userspace),
  ] {
    text.push_str(&format!(
      "intrax_linux_fastpath_flows_total{{mode=\"{mode}\"}} {v}\n"
    ));
  }
  text.push_str("# TYPE intrax_linux_fastpath_fallbacks_total counter\n");
  for (reason, v) in [
    ("rate_limited", fp.fallbacks.rate_limited),
    ("zero_copy_off", fp.fallbacks.zero_copy_off),
    ("splice_unsupported", fp.fallbacks.splice_unsupported),
    ("ktls_unavailable", fp.fallbacks.ktls_unavailable),
  ] {
    text.push_str(&format!(
      "intrax_linux_fastpath_fallbacks_total{{reason=\"{reason}\"}} {v}\n"
    ));
  }
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  text.push_str(&intrax_metrics::prometheus::render_certificate_metrics(
    &s.client.certificates(),
    now,
  ));
  let rotation = s.client.rotation_status();
  text.push_str("# TYPE intrax_client_cert_rotation_enabled gauge\n");
  text.push_str(&format!(
    "intrax_client_cert_rotation_enabled {}\n",
    if rotation.enabled { 1 } else { 0 }
  ));
  text.push_str("# TYPE intrax_client_cert_rotation_failed gauge\n");
  text.push_str(&format!(
    "intrax_client_cert_rotation_failed {}\n",
    if rotation.last_error.is_some() { 1 } else { 0 }
  ));
  if let Some(ts) = rotation.last_check_at {
    text.push_str("# TYPE intrax_client_cert_rotation_last_check_timestamp_seconds gauge\n");
    text.push_str(&format!(
      "intrax_client_cert_rotation_last_check_timestamp_seconds {ts}\n"
    ));
  }
  if let Some(ts) = rotation.last_success_at {
    text.push_str("# TYPE intrax_client_cert_rotation_last_success_timestamp_seconds gauge\n");
    text.push_str(&format!(
      "intrax_client_cert_rotation_last_success_timestamp_seconds {ts}\n"
    ));
  }
  if let Some(not_after) = rotation.last_cert_not_after
    && not_after >= 0
  {
    text.push_str("# TYPE intrax_client_cert_rotation_cert_not_after_timestamp_seconds gauge\n");
    text.push_str(&format!(
      "intrax_client_cert_rotation_cert_not_after_timestamp_seconds {not_after}\n"
    ));
  }
  if let Some(telemetry) = &s.telemetry {
    text.push_str(&telemetry.render_prometheus());
  }
  ([("content-type", "text/plain; version=0.0.4")], text)
}

async fn ws_handler(ws: WebSocketUpgrade, State(s): State<AppState>) -> Response {
  ws.on_upgrade(move |mut socket| async move {
    loop {
      tokio::time::sleep(std::time::Duration::from_secs(1)).await;
      let snap = s.client.snapshot();
      let Ok(text) = serde_json::to_string(&snap) else {
        break;
      };
      if socket.send(Message::Text(text.into())).await.is_err() {
        break;
      }
    }
  })
}

/// 启动客户端面板（阻塞）。
pub async fn serve(
  bind: &str,
  port: u16,
  state: Arc<ClientState>,
  auth: AuthState,
  manager: Option<Arc<ClientManager>>,
  telemetry: Option<TelemetryHandle>,
  mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
  let sampler: SystemSampler = tokio::task::spawn_blocking(SystemSampler::new)
    .await
    .unwrap_or_default();
  let sampler_bg = sampler.clone();
  tokio::spawn(async move {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
    tick.tick().await;
    loop {
      tick.tick().await;
      let s = sampler_bg.clone();
      let _ = tokio::task::spawn_blocking(move || s.refresh()).await;
    }
  });
  let app_state = AppState {
    client: state,
    manager,
    sampler,
    telemetry,
  };
  let app = with_auth(
    with_assets(
      Router::new()
        .route("/api/v1/meta", get(meta_handler))
        .route("/api/v1/auth", get(auth_handler))
        .route("/api/v1/system", get(system_handler))
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(readyz_handler))
        .route("/api/v1/status", get(status_handler))
        .route(
          "/api/v1/tunnels",
          get(tunnels_handler).post(add_tunnel_handler),
        )
        .route(
          "/api/v1/tunnels/{id}",
          put(update_tunnel_handler).delete(remove_tunnel_handler),
        )
        .route("/api/v1/reconnect", post(reconnect_handler))
        .route("/api/v1/logs", get(logs_handler))
        .route("/api/v1/switch-server", post(switch_server_handler))
        .route("/ws", get(ws_handler)),
    ),
    auth,
  )
  .with_state(app_state);

  let addr = format!("{bind}:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  tracing::info!("intrax-client dashboard listening on http://{addr}");
  axum::serve(
    listener,
    app.into_make_service_with_connect_info::<SocketAddr>(),
  )
  .with_graceful_shutdown(async move {
    let _ = shutdown_rx.changed().await;
  })
  .await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn meta_declares_client_role() {
    let m = meta_payload(100, 5);
    assert_eq!(m.role, "client");
    assert_eq!(m.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(m.protocol_version, "1.4");
    assert_eq!(m.started_at, 100);
    assert_eq!(m.uptime_secs, 5);
  }

  #[tokio::test]
  async fn readyz_reports_config_and_endpoint() {
    let state = Arc::new(ClientState::new());
    let app = AppState {
      client: state.clone(),
      manager: None,
      sampler: SystemSampler::default(),
      telemetry: None,
    };
    let resp = readyz_handler(State(app)).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    state.set_endpoint("127.0.0.1", 7000, "tcp");
    let app = AppState {
      client: state.clone(),
      manager: None,
      sampler: SystemSampler::default(),
      telemetry: None,
    };
    let resp = readyz_handler(State(app)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    state.set_certificates(vec![intrax_io::cert::CertificateInfo {
      kind: "client".into(),
      expired: true,
      ..Default::default()
    }]);
    let app = AppState {
      client: state,
      manager: None,
      sampler: SystemSampler::default(),
      telemetry: None,
    };
    let resp = readyz_handler(State(app)).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
  }

  #[tokio::test]
  async fn system_includes_build_config_and_peer() {
    let state = Arc::new(ClientState::new());
    state.set_endpoint("127.0.0.1", 7000, "tcp");
    state.set_config_path("/tmp/client.toml");
    state.set_dashboard(Some("127.0.0.1"), Some(7600));
    state.set_peer_info(
      Some("0.4.0".into()),
      Some("linux/x86_64".into()),
      Some("1.2".into()),
    );
    state.set_rotation_config(&intrax_core::config::RotationConfig {
      enabled: true,
      port: Some(7443),
      server_name: Some("enroll.example.com".into()),
      renew_before_days: 14,
      check_interval_secs: 3600,
    });
    state.set_mux_snapshot(&intrax_io::transport::MuxClientSnapshot {
      enabled: true,
      ping_timeouts_total: 2,
      connections_evicted_total: 3,
      ..Default::default()
    });
    state.mark_rotation_success(1_800_000_000, 1_800_700_000);
    state.set_certificates(vec![intrax_io::cert::CertificateInfo {
      kind: "client".into(),
      subject: Some("CN=client".into()),
      not_after: Some(1_800_000_000),
      days_remaining: Some(42),
      ..Default::default()
    }]);
    let app = AppState {
      client: state,
      manager: None,
      sampler: SystemSampler::default(),
      telemetry: None,
    };
    let Json(view) = system_handler(State(app)).await;
    let text = serde_json::to_string(&view).unwrap();
    assert!(text.contains("\"protocol_version\":\"1.2\""));
    assert!(text.contains("\"/tmp/client.toml\""));
    assert!(text.contains("\"server_version\":\"0.4.0\""));
    assert!(text.contains("\"probe\""));
    assert!(text.contains("\"certificates\""));
    assert!(text.contains("\"kind\":\"client\""));
    assert!(text.contains("\"rotation\""));
    assert!(text.contains("\"enabled\":true"));
    assert!(text.contains("\"port\":7443"));
    assert!(text.contains("\"renew_before_days\":14"));
    assert!(text.contains("\"last_success_at\":1800000000"));
    assert!(text.contains("\"ping_timeouts_total\":2"));
    assert!(text.contains("\"connections_evicted_total\":3"));
  }
  #[tokio::test]
  async fn metrics_include_certificate_rotation_status() {
    let state = Arc::new(ClientState::new());
    state.set_rotation_config(&intrax_core::config::RotationConfig {
      enabled: true,
      port: Some(7443),
      server_name: Some("localhost".into()),
      renew_before_days: 14,
      check_interval_secs: 60,
    });
    state.mark_rotation_success(100, 200);
    state.mark_rotation_error(150, "boom");
    let app = AppState {
      client: state,
      manager: None,
      sampler: SystemSampler::default(),
      telemetry: None,
    };
    let resp = metrics_handler(State(app)).await.into_response();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("intrax_client_cert_rotation_enabled 1"));
    assert!(text.contains("intrax_client_cert_rotation_failed 1"));
    assert!(text.contains("intrax_client_cert_rotation_last_check_timestamp_seconds 150"));
    assert!(text.contains("intrax_client_cert_rotation_last_success_timestamp_seconds 100"));
    assert!(text.contains("intrax_client_cert_rotation_cert_not_after_timestamp_seconds 200"));
  }
}
