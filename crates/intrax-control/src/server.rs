#[path = "service_health_server.rs"]
mod service_health_server;
#[path = "service_publication_server.rs"]
mod service_publication_server;
use service_health_server::ProbePendingGuard;
pub use service_publication_server::{
  DnsAdoptionPreview, DnsAdoptionRequest, DnsAdoptionResult, DnsCleanupCandidate, DnsCleanupList,
  DnsCleanupPending, DnsCleanupRequest, DnsCleanupResult, DnsPreprovisionRequest,
  DnsRecordInventory,
};

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use intrax_core::capability::{
  EXT_DATA_MUX, EXT_FLOW_ROUTING, EXT_REMOTE_CONFIG, EXT_TUNNEL_GROUP,
};
use intrax_core::config::{
  AccessConfig, AuthMode, DataMuxMode, Http2Config, Http3Config, IdentityBind, IdentityConfig,
  LbConfig, LbStrategy, LinuxConfig, LinuxToggle, ServerConfig, TraceContextMode,
};
use intrax_core::msg::{
  FlowClosed, HelloResponse, OpError, OpenFlow, OpenTunnel, Ping, Pong, RemoteConfig, TunnelClosed,
  TunnelOpened,
};
use intrax_core::mux::{
  MUX_ERR_AUTH, MUX_ERR_CANCELLED, MUX_ERR_UNKNOWN_STREAM, MUX_INITIAL_CONNECTION_WINDOW,
  MUX_INITIAL_STREAM_WINDOW, MUX_TOKEN_LEN,
};
use intrax_core::{
  ERR_AUTH_RATE_LIMITED, ERR_CLIENT_TAKEOVER_TIMEOUT, ERR_IDENTITY_MISMATCH, ERR_INVALID_CLIENT_ID,
  ERR_TUNNEL_ACL, ERR_TUNNEL_GROUP, FlowTransportHint, IntraxError, Message, ProtocolVersion,
  TunnelKey, TunnelSelector, TunnelType, constant_time_eq, validate_client_id,
};
use intrax_io::error::IoError;
#[cfg(target_os = "linux")]
use intrax_io::forward::is_peer_disconnect;
use intrax_io::forward::relay_halves;
use intrax_io::limiter::{LimitedRead, Limiter, now_unix};
use intrax_io::mux::{MuxOptions, MuxServerHandshake};
use intrax_io::transport::{
  ControlAcceptor, ControlChannel, DataAcceptor, DataIncoming, DataRead, DataStream, DataWrite,
};
use intrax_metrics::ledger::Ledger;
use intrax_metrics::{
  AdmissionDenied, CountingRead, CountingWrite, HandshakeFailure, IdentityMismatchReason,
  LinuxFallbackReason, LinuxFastpathMode, MetricsRegistry, RuntimeMetrics,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;

use crate::access::{self, HttpRequestRateLimiter};
use crate::acme::AcmeChallengeStore;
use crate::audit::{AuditEvent, AuditLog};
use crate::client_auth::{AuthRegistry, ClientRecord};
use crate::handshake::{negotiate_hello, negotiate_hello_no_token};
use crate::inspector::{FlowObservation, Inspector};
use crate::lb::{HealthTransition, LbRuntime};
use crate::oidc::OidcService;
use crate::registry::{TunnelRegistry, TunnelState};
use crate::router::Router;
use crate::share::ShareService;
use crate::telemetry::TelemetryHandle;
use crate::udp::udp_tunnel_server;

pub fn metrics_id(key: &TunnelKey) -> String {
  let t = match key.tunnel_type {
    TunnelType::Tcp => "tcp",
    TunnelType::Udp => "udp",
    TunnelType::Http => "http",
    TunnelType::Https => "https",
    TunnelType::Ext(v) => return format!("ext:{v}"),
  };
  match &key.selector {
    TunnelSelector::Port(p) => format!("{t}:{p}"),
    TunnelSelector::Domain(d) => format!("{t}:{d}"),
  }
}

fn tunnel_type_str(t: TunnelType) -> &'static str {
  match t {
    TunnelType::Tcp => "tcp",
    TunnelType::Udp => "udp",
    TunnelType::Http => "http",
    TunnelType::Https => "https",
    TunnelType::Ext(_) => "ext",
  }
}

fn client_actor(client_id: Option<&str>) -> String {
  client_id
    .map(|id| format!("client:{id}"))
    .unwrap_or_else(|| "system".into())
}

/// 收集一条流需要累加计数的目标（隧道 + 客户端）。
fn count_targets(
  tunnel: Option<&intrax_metrics::Counters>,
  client: Option<&intrax_metrics::Counters>,
) -> (Vec<Arc<AtomicU64>>, Vec<Arc<AtomicU64>>) {
  let mut egress = Vec::new();
  let mut ingress = Vec::new();
  for c in [tunnel, client].into_iter().flatten() {
    egress.push(c.bytes_egress.clone());
    ingress.push(c.bytes_ingress.clone());
  }
  (egress, ingress)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectError {
  NotRegistered,
  NoHealthy,
  ClientQuota,
}

struct PendingFlow {
  owner: String,
  key: TunnelKey,
  tx: oneshot::Sender<Box<dyn DataStream>>,
}
type PendingFlows = Arc<Mutex<HashMap<u32, PendingFlow>>>;

/// 已协商 mux 的会话绑定状态：mux_token + 会话结束广播关闭。
struct MuxSessionInfo {
  owner: String,
  token: [u8; MUX_TOKEN_LEN],
  close: tokio::sync::watch::Sender<bool>,
}
type Routes = Arc<RwLock<Router>>;

trait FlowIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> FlowIo for T {}

enum FlowSocket {
  Tcp(tokio::net::TcpStream),
  Other(Box<dyn FlowIo>),
}

/// 一个在线客户端会话。
pub struct Session {
  pub session_id: u64,
  /// 稳定客户端身份（未配置则为 None，属遗留会话）。
  pub client_id: Option<String>,
  /// 计量/配额使用的客户端 key：稳定 client_id 或遗留 owner。
  pub client_key: String,
  pub protocol_version: ProtocolVersion,
  pub client_version: Option<String>,
  pub client_platform: Option<String>,
  pub client_transport: Option<String>,
  /// TLS 对端客户端叶子证书 SHA-256 指纹（mTLS 服务端可见；warn 模式可能为不匹配值）。
  pub client_cert_fingerprint: Option<String>,
  /// 本会话协商到 EXT_REMOTE_CONFIG（仅新客户端可接收服务目录下发）。
  pub supports_remote_config: bool,
  /// 本会话协商到 EXT_FLOW_ROUTING（可接收 OpenFlow.transport_hint）。
  pub supports_flow_routing: bool,
  pub connected_since: u64,
  pub outbound: mpsc::UnboundedSender<Message>,
  pub kick: Arc<tokio::sync::Notify>,
  /// 会话清理完成后置 true（供同 client_id 接管等待）。
  pub done: tokio::sync::watch::Sender<bool>,
}
type Clients = Arc<RwLock<HashMap<String, Arc<Session>>>>;

const CLIENT_TAKEOVER_TIMEOUT: Duration = Duration::from_secs(5);

/// 等待旧会话完成清理（返回 false 表示超时）。
async fn wait_session_done(session: &Session, timeout: Duration) -> bool {
  let mut done = session.done.subscribe();
  tokio::time::timeout(timeout, async {
    if *done.borrow() {
      return true;
    }
    while done.changed().await.is_ok() {
      if *done.borrow() {
        return true;
      }
    }
    false
  })
  .await
  .unwrap_or(false)
}

/// 会话快照（面板用）。
#[derive(serde::Serialize)]
pub struct SessionInfo {
  pub owner: String,
  pub session_id: u64,
  pub client_id: Option<String>,
  pub protocol_version: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub client_version: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub client_platform: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub client_transport: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub client_cert_fingerprint: Option<String>,
  pub connected_since: u64,
  pub tunnels: Vec<String>,
}

const HANDSHAKE_AUTH_WINDOW: Duration = Duration::from_secs(60);
const HANDSHAKE_AUTH_LIMIT: u32 = 10;
const HANDSHAKE_AUTH_BLOCK: Duration = Duration::from_secs(60);

#[derive(Default)]
struct AuthFailureState {
  window_start: Option<Instant>,
  failures: u32,
  blocked_until: Option<Instant>,
}

/// 控制面握手 token 失败限速（按对端 IP）：60s 内 10 次失败后封禁 60s。
#[derive(Clone, Default)]
struct HandshakeAuthLimiter {
  inner: Arc<std::sync::Mutex<HashMap<IpAddr, AuthFailureState>>>,
}

impl HandshakeAuthLimiter {
  fn blocked_for(&self, ip: IpAddr) -> Option<Duration> {
    let now = Instant::now();
    let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let st = map.get_mut(&ip)?;
    if let Some(until) = st.blocked_until {
      if until > now {
        return Some(until - now);
      }
      st.blocked_until = None;
      st.failures = 0;
      st.window_start = None;
    }
    if let Some(start) = st.window_start
      && now.duration_since(start) > HANDSHAKE_AUTH_WINDOW
    {
      *st = AuthFailureState::default();
    }
    None
  }

  fn record_failure(&self, ip: IpAddr) {
    let now = Instant::now();
    let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 4096 {
      map.retain(|_, st| {
        st.blocked_until.is_some_and(|until| until > now)
          || st
            .window_start
            .is_some_and(|start| now.duration_since(start) <= HANDSHAKE_AUTH_WINDOW)
      });
    }
    let st = map.entry(ip).or_default();
    let within_window = st
      .window_start
      .is_some_and(|start| now.duration_since(start) <= HANDSHAKE_AUTH_WINDOW);
    if !within_window {
      st.window_start = Some(now);
      st.failures = 0;
    }
    st.failures = st.failures.saturating_add(1);
    if st.failures >= HANDSHAKE_AUTH_LIMIT {
      st.blocked_until = Some(now + HANDSHAKE_AUTH_BLOCK);
      st.failures = 0;
      st.window_start = None;
    }
  }

  fn record_success(&self, ip: IpAddr) {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(&ip);
  }
}

/// HTTPS 终结 TLS  acceptor 热替换容器（HTTPS 路由任务每次读取最新快照）。
#[derive(Clone)]
pub struct ReloadableTerminator {
  inner: Arc<std::sync::RwLock<Arc<TlsAcceptor>>>,
}

impl ReloadableTerminator {
  pub fn new(acceptor: TlsAcceptor) -> Self {
    Self {
      inner: Arc::new(std::sync::RwLock::new(Arc::new(acceptor))),
    }
  }

  pub fn replace(&self, acceptor: TlsAcceptor) {
    *self.inner.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(acceptor);
  }

  pub fn snapshot(&self) -> Arc<TlsAcceptor> {
    self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
  }
}

/// 服务端控制面可热更新凭据（注册 token + 客户端身份绑定）。
#[derive(Clone)]
pub struct ControlReload {
  token: Arc<std::sync::RwLock<String>>,
  identity: Arc<std::sync::RwLock<IdentityConfig>>,
}

impl ControlReload {
  pub fn new(token: String, identity: IdentityConfig) -> Self {
    Self {
      token: Arc::new(std::sync::RwLock::new(token)),
      identity: Arc::new(std::sync::RwLock::new(identity)),
    }
  }

  pub fn from_config(config: &ServerConfig) -> Self {
    Self::new(config.token.clone(), config.identity.clone())
  }

  pub fn token(&self) -> String {
    self.token.read().unwrap_or_else(|e| e.into_inner()).clone()
  }

  pub fn set_token(&self, token: String) {
    *self.token.write().unwrap_or_else(|e| e.into_inner()) = token;
  }

  pub fn identity(&self) -> IdentityConfig {
    self
      .identity
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn set_identity(&self, identity: IdentityConfig) {
    *self.identity.write().unwrap_or_else(|e| e.into_inner()) = identity;
  }
}

fn identity_mismatch_reason(
  identity: &IdentityConfig,
  client_id: Option<&str>,
  peer_fingerprint: Option<&str>,
) -> Option<IdentityMismatchReason> {
  if identity.bind == IdentityBind::Off {
    return None;
  }
  let Some(client_id) = client_id else {
    return Some(IdentityMismatchReason::MissingClientId);
  };
  let Some(expected) = identity.clients.get(client_id) else {
    return Some(IdentityMismatchReason::NotRegistered);
  };
  let Some(actual) = peer_fingerprint else {
    return Some(IdentityMismatchReason::MissingCert);
  };
  if actual.eq_ignore_ascii_case(expected) {
    None
  } else {
    Some(IdentityMismatchReason::FingerprintMismatch)
  }
}

fn random_mux_token() -> Option<[u8; MUX_TOKEN_LEN]> {
  use ring::rand::{SecureRandom, SystemRandom};
  let mut token = [0u8; MUX_TOKEN_LEN];
  SystemRandom::new().fill(&mut token).ok()?;
  Some(token)
}

fn health_status_result(
  head: &[u8],
  cfg: &intrax_core::config::LbTunnelHealthConfig,
) -> (bool, Option<String>) {
  let text = String::from_utf8_lossy(head);
  let status = text
    .lines()
    .next()
    .and_then(|l| l.split_whitespace().nth(1))
    .and_then(|s| s.parse::<u16>().ok());
  match status {
    Some(code)
      if code >= cfg.health_expected_status_min && code <= cfg.health_expected_status_max =>
    {
      (true, None)
    }
    Some(code) => (
      false,
      Some(format!(
        "unexpected status {code} (expected {}..={})",
        cfg.health_expected_status_min, cfg.health_expected_status_max
      )),
    ),
    None => (false, Some("invalid HTTP status line".into())),
  }
}

#[derive(Clone)]
pub struct ServerCore {
  control: ControlReload,
  registry: Arc<RwLock<TunnelRegistry>>,
  pending: PendingFlows,
  stream_id: Arc<AtomicU64>,
  session_id: Arc<AtomicU64>,
  clients: Clients,
  /// client_id -> 当前会话 owner（仅稳定身份会话）。
  client_index: Arc<Mutex<HashMap<String, String>>>,
  /// 串行化同/跨 client_id 的握手接管窗口（不用于清理路径）。
  client_attach: Arc<Mutex<()>>,
  routes: Routes,
  http_port: Option<u16>,
  https_port: Option<u16>,
  https_cert_path: String,
  https_key_path: String,
  metrics: Option<Arc<MetricsRegistry>>,
  /// 持久化账本；存在时断线回收会先把计数落账再清理。
  ledger: Option<Arc<Ledger>>,
  /// 审计日志（可选）。
  audit: Option<AuditLog>,
  /// 运行态指标。
  runtime: Arc<RuntimeMetrics>,
  /// HTTPS 终结模式的 TLS 接受器（公网访客无客户端证书，独立于控制面配置）。
  terminator: Option<ReloadableTerminator>,
  limiter: Option<Arc<Limiter>>,
  listeners: Arc<Mutex<HashMap<TunnelKey, tokio::task::AbortHandle>>>,
  http_bind: String,
  https_bind: String,
  tunnel_bind: String,
  client_slots: Arc<tokio::sync::Semaphore>,
  max_flows_per_client: usize,
  active_flows: Arc<std::sync::Mutex<HashMap<String, u32>>>,
  linux: LinuxConfig,
  handshake_auth: HandshakeAuthLimiter,
  auth_registry: Option<AuthRegistry>,
  access: Arc<std::sync::RwLock<AccessConfig>>,
  data_mux: DataMuxMode,
  data_mux_connections: u32,
  data_mux_streams: u32,
  mux_sessions: Arc<RwLock<HashMap<u64, Arc<MuxSessionInfo>>>>,
  mux_conn_counts: Arc<std::sync::Mutex<HashMap<u64, u32>>>,
  mux_next_conn_id: Arc<AtomicU64>,
  acme_challenges: AcmeChallengeStore,
  telemetry: Option<TelemetryHandle>,
  shares: Option<Arc<ShareService>>,
  inspector: Arc<Inspector>,
  http_rate: Arc<HttpRequestRateLimiter>,
  oidc: Option<OidcService>,
  http2: Http2Config,
  /// v0.13：HTTP/3 终结配置与运行态（默认关闭）。
  http3: Http3Config,
  http3_state: Arc<crate::http3::Http3State>,
  lb: Arc<LbConfig>,
  lb_runtime: Arc<std::sync::Mutex<LbRuntime>>,
  trace_context: TraceContextMode,
  /// v0.12：上游 TLS 客户端配置缓存（access 热加载时清空）。
  upstream_tls_cache: Arc<crate::upstream::UpstreamTlsCache>,
  /// v0.12：`intrax_http_upstream_alpn_mismatch_total{tunnel}` 计数。
  upstream_alpn_mismatch: Arc<std::sync::Mutex<std::collections::BTreeMap<String, u64>>>,
  /// v0.12：上游连接复用池（`[upstream_pool]` + 规则 `upstream_pool = "on"`）。
  upstream_pool: Arc<crate::upstream_pool::UpstreamPool>,
  /// v0.12：WebSocket 流指标（h2 Extended CONNECT / HTTP1.1 转换）。
  websocket_metrics: Arc<crate::websocket::WebsocketMetrics>,
  /// v0.12：LB 健康转换告警分发器（未启用告警时 None）。
  alerts: Option<crate::alerts::AlertDispatcher>,
  /// v0.17：服务目录（None 表示未启用服务目录下发/合并）。
  publication_config: intrax_core::publication::ServicePublicationConfig,
  services: Option<Arc<crate::services::ServiceCatalog>>,
}

/// 会话活跃流计数守卫：Drop 时递减。
struct FlowGuard {
  map: Arc<std::sync::Mutex<HashMap<String, u32>>>,
  owner: String,
}

impl Drop for FlowGuard {
  fn drop(&mut self) {
    if let Ok(mut m) = self.map.lock()
      && let Some(n) = m.get_mut(&self.owner)
    {
      *n = n.saturating_sub(1);
    }
  }
}

/// v0.10：HTTP 逐请求代理的 flow 回收守卫：Drop 时结算 flow 计数/span 并通知客户端关闭流。
pub(crate) struct FlowCleanup {
  _guard: FlowGuard,
  outbound: mpsc::UnboundedSender<Message>,
  sid: u32,
  failed: Arc<std::sync::atomic::AtomicBool>,
  tcounters: Option<Arc<intrax_metrics::Counters>>,
  ccounters: Option<Arc<intrax_metrics::Counters>>,
  span: Option<crate::telemetry::TelemetrySpanGuard>,
  lb_runtime: Arc<std::sync::Mutex<LbRuntime>>,
  lb_cfg: Arc<LbConfig>,
  lb_key: TunnelKey,
  lb_owner: String,
  audit: Option<AuditLog>,
  /// v0.12：健康转换通知回调（由 ServerCore 构造：记录事件环形与告警）。
  on_transition: Option<Arc<dyn Fn(HealthTransition) + Send + Sync>>,
}

impl FlowCleanup {
  pub(crate) fn mark_failed(&self) {
    self.failed.store(true, Ordering::Relaxed);
  }

  pub(crate) fn is_failed(&self) -> bool {
    self.failed.load(Ordering::Relaxed)
  }

  pub(crate) fn owner(&self) -> &str {
    &self.lb_owner
  }
}

impl Drop for FlowCleanup {
  fn drop(&mut self) {
    let failed = self.failed.load(Ordering::Relaxed);
    if let Some(span) = self.span.as_mut() {
      span.set_failed(failed);
    }
    if let Some(c) = &self.tcounters {
      c.flow_ended(failed);
    }
    if let Some(c) = &self.ccounters {
      c.flow_ended(failed);
    }
    let _ = self.outbound.send(Message::FlowClosed(FlowClosed {
      stream_id: self.sid,
    }));
    let now = now_unix();
    let transition = {
      let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      if failed {
        rt.record_failure(
          &self.lb_key,
          &self.lb_owner,
          now,
          "flow failed",
          &self.lb_cfg,
        )
      } else {
        rt.record_flow_success(&self.lb_key, &self.lb_owner, now)
      }
    };
    if let Some(t) = transition {
      audit_lb_transition(self.audit.as_ref(), &self.lb_key, &t);
      if let Some(cb) = &self.on_transition {
        cb(t);
      }
    }
  }
}

fn audit_lb_transition(audit: Option<&AuditLog>, key: &TunnelKey, t: &HealthTransition) {
  let action = if t.to == "healthy" {
    "lb.member_recovered"
  } else {
    "lb.member_unhealthy"
  };
  if let Some(log) = audit {
    let event = AuditEvent::new(
      action,
      "system",
      format!("tunnel:{}", metrics_id(key)),
      if t.to == "healthy" { "ok" } else { "error" },
    )
    .with_detail(serde_json::json!({
      "owner": t.owner,
      "from": t.from,
      "to": t.to,
      "reason": t.reason,
      "at": t.at,
    }));
    let _ = log.record(event);
  }
  if t.to != "healthy" {
    tracing::warn!(
      "tunnel {} member {} became {} ({}); consecutive failures threshold/cooldown applied",
      t.tunnel,
      t.owner,
      t.to,
      t.reason.clone().unwrap_or_default()
    );
  }
}

/// v0.10：一条 HTTP 请求对应的上游数据流（读写半部 + 回收守卫）。
pub(crate) struct FlowExchange {
  pub(crate) reader: Box<dyn DataRead>,
  pub(crate) writer: Box<dyn DataWrite>,
  pub(crate) cleanup: FlowCleanup,
}

impl FlowExchange {
  pub(crate) fn mark_failed(&self) {
    self.cleanup.mark_failed();
  }

  pub(crate) fn into_halves(self) -> (Box<dyn DataRead>, Box<dyn DataWrite>, FlowCleanup) {
    (self.reader, self.writer, self.cleanup)
  }
}

impl ServerCore {
  pub(crate) fn audit(
    &self,
    action: &str,
    actor: impl Into<String>,
    target: impl Into<String>,
    outcome: &str,
    detail: Option<serde_json::Value>,
  ) {
    if let Some(log) = &self.audit {
      let mut event = AuditEvent::new(action, actor, target, outcome);
      if let Some(detail) = detail {
        event = event.with_detail(detail);
      }
      let _ = log.record(event);
    }
  }

  /// 回收隧道指标：有账本时先移入待回收区并由账本 flush 落账，无账本时直接移除。
  fn retire_tunnel_metrics(&self, key: &TunnelKey) {
    let id = metrics_id(key);
    let Some(metrics) = &self.metrics else {
      return;
    };
    if self.ledger.is_some() {
      metrics.retire_tunnel(&id);
    } else {
      metrics.unregister_tunnel(&id);
    }
  }

  /// 回收客户端会话指标（同上）。
  fn retire_client_metrics(&self, owner: &str) {
    let Some(metrics) = &self.metrics else {
      return;
    };
    if self.ledger.is_some() {
      metrics.retire_client(owner);
    } else {
      metrics.unregister_client(owner);
    }
  }

  /// 断线回收时立即落账；失败时计数留在待回收区，后续定时 flush 会重试。
  fn flush_ledger_after_retire(&self) {
    if let (Some(ledger), Some(metrics)) = (&self.ledger, &self.metrics)
      && let Err(e) = ledger.flush(metrics, now_unix())
    {
      tracing::error!("ledger flush on disconnect failed; retired counters kept for retry: {e}");
    }
  }

  /// 取终结接受器的克隆快照供路由任务使用。
  pub(crate) fn terminator(&self) -> Option<Arc<TlsAcceptor>> {
    self.terminator.as_ref().map(|t| t.snapshot())
  }

  /// ACME HTTP-01 挑战响应：仅匹配 `/.well-known/acme-challenge/<token>`；其它路径返回 None。
  pub fn acme_challenge_response(&self, head: &[u8]) -> Option<Vec<u8>> {
    self.acme_challenges.response_for_head(head)
  }

  /// 按域名查 7 层路由（兼容查询，跨 http/https 取最佳），返回 (隧道键, 是否 TLS 终结)。
  pub async fn route_for(&self, host: &str) -> Option<(TunnelKey, bool)> {
    self
      .routes
      .read()
      .await
      .route_any(host)
      .map(|m| (m.key, m.terminate))
  }

  /// 仅按 scheme + Host 选路（不做路径前缀匹配；用于 SNI/终结判定）。
  pub async fn route_for_host(&self, scheme: &str, host: &str) -> Option<(TunnelKey, bool)> {
    let ty = if scheme == "https" {
      TunnelType::Https
    } else {
      TunnelType::Http
    };
    self
      .routes
      .read()
      .await
      .route_host(ty, host)
      .map(|m| (m.key, m.terminate))
  }

  /// 按 scheme + Host + path 选择最具体路由（精确 host 优先、通配符最长后缀、最长路径前缀）。
  pub async fn route_for_request(
    &self,
    scheme: &str,
    host: &str,
    path: &str,
  ) -> Option<(TunnelKey, bool)> {
    let ty = if scheme == "https" {
      TunnelType::Https
    } else {
      TunnelType::Http
    };
    self
      .routes
      .read()
      .await
      .route_request(ty, host, path)
      .map(|m| (m.key, m.terminate))
  }

  /// 该隧道是否因配额被拒（隧道 + 稳定客户端双作用域），并记录拒绝原因指标。
  pub async fn admission_denied(&self, key: &TunnelKey) -> bool {
    let Some(l) = &self.limiter else {
      return false;
    };
    let now = now_unix();
    if l.handle_tunnel(&metrics_id(key), now).over_quota(now) {
      self.runtime.admission_denied(AdmissionDenied::TunnelQuota);
      return true;
    }
    let members = self.registry.read().await.members(key);
    if members.is_empty() {
      return false;
    }
    // 任一成员（无 client_id 的遗留成员视为不受客户端配额限制）未超额则放行；
    // 组内全部成员客户端配额超额时才拒绝。
    let any_ok = members.iter().any(|m| match m.client_id.as_deref() {
      None => true,
      Some(cid) => !l.handle_client(cid, now).over_quota(now),
    });
    if !any_ok {
      self.runtime.admission_denied(AdmissionDenied::ClientQuota);
      true
    } else {
      false
    }
  }

  /// v0.11：按 LB 策略/健康状态/客户端配额选择成员（非组单成员保持旧行为）。
  pub(crate) async fn select_flow_target(
    &self,
    key: &TunnelKey,
    now: u64,
  ) -> Result<TunnelState, SelectError> {
    let members = self.registry.read().await.members(key);
    if members.is_empty() {
      return Err(SelectError::NotRegistered);
    }
    if members.len() == 1 && members[0].spec.group.is_none() {
      return Ok(members[0].clone());
    }
    let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
    let active = self.active_flows.lock().unwrap_or_else(|e| e.into_inner());
    let mut eligible: Vec<usize> = Vec::new();
    let mut any_health = false;
    for (idx, m) in members.iter().enumerate() {
      if !rt.selectable(key, &m.owner, now) {
        continue;
      }
      any_health = true;
      if let Some(l) = &self.limiter
        && let Some(cid) = m.client_id.as_deref()
        && l.handle_client(cid, now).over_quota(now)
      {
        continue;
      }
      eligible.push(idx);
    }
    if eligible.is_empty() {
      let err = if any_health {
        SelectError::ClientQuota
      } else {
        SelectError::NoHealthy
      };
      rt.record_selection(
        key,
        match err {
          SelectError::ClientQuota => "client_quota",
          _ => "no_healthy",
        },
      );
      return Err(err);
    }
    let idx = match self.lb.strategy {
      LbStrategy::RoundRobin => {
        let start = rt.next_rr_index(key, members.len());
        let mut picked = eligible[0];
        for off in 0..members.len() {
          let i = (start + off) % members.len();
          if eligible.contains(&i) {
            picked = i;
            break;
          }
        }
        picked
      }
      LbStrategy::LeastConnections => *eligible
        .iter()
        .min_by_key(|&&i| (active.get(&members[i].owner).copied().unwrap_or(0), i))
        .unwrap_or(&eligible[0]),
    };
    let chosen = members[idx].clone();
    rt.claim_selection(key, &chosen.owner, now);
    rt.record_selection(key, "ok");
    Ok(chosen)
  }

  /// 分配流 ID、登记 pending、经指定成员 outbound 发 OpenFlow。
  async fn begin_flow_for(
    &self,
    key: &TunnelKey,
    owner: &str,
  ) -> Result<
    (
      u32,
      mpsc::UnboundedSender<Message>,
      oneshot::Receiver<Box<dyn DataStream>>,
    ),
    IoError,
  > {
    self.begin_flow_for_routed(key, owner, false).await
  }

  /// v0.19：结合服务路由策略与请求特征，向支持能力协商的客户端下发传输提示。
  async fn begin_flow_for_routed(
    &self,
    key: &TunnelKey,
    owner: &str,
    request_prefers_direct: bool,
  ) -> Result<
    (
      u32,
      mpsc::UnboundedSender<Message>,
      oneshot::Receiver<Box<dyn DataStream>>,
    ),
    IoError,
  > {
    let session = self
      .clients
      .read()
      .await
      .get(owner)
      .cloned()
      .ok_or(IoError::Closed)?;
    let policy = self
      .registry
      .read()
      .await
      .member(key, owner)
      .map(|member| member.spec.flow_policy())
      .unwrap_or_default();
    let transport_hint = session
      .supports_flow_routing
      .then(|| policy.transport_hint(request_prefers_direct));
    let outbound = session.outbound.clone();
    let sid = self.stream_id.fetch_add(1, Ordering::Relaxed) as u32;
    let (tx, rx) = oneshot::channel();
    self.pending.lock().await.insert(
      sid,
      PendingFlow {
        owner: owner.to_string(),
        key: key.clone(),
        tx,
      },
    );
    let _ = outbound.send(Message::OpenFlow(OpenFlow {
      stream_id: sid,
      tunnel_key: key.clone(),
      transport_hint,
    }));
    Ok((sid, outbound, rx))
  }

  /// 兼容旧调用：取首成员打开流（UDP 等非分组路径）。
  async fn begin_flow(
    &self,
    key: &TunnelKey,
  ) -> Result<
    (
      u32,
      mpsc::UnboundedSender<Message>,
      oneshot::Receiver<Box<dyn DataStream>>,
    ),
    IoError,
  > {
    let owner = self
      .registry
      .read()
      .await
      .get(key)
      .map(|s| s.owner.clone())
      .ok_or(IoError::Protocol(IntraxError::TunnelNotFound))?;
    self.begin_flow_for(key, &owner).await
  }

  /// v0.11：主动健康探测专用内部 flow（直接指定成员 owner，绕过路由/策略/配额/限速/账本/Inspector/连接指标）。
  pub(crate) async fn open_raw_member_flow(
    &self,
    key: &TunnelKey,
    owner: &str,
    timeout_secs: u64,
  ) -> Result<Box<dyn DataStream>, String> {
    let exists = self.registry.read().await.member(key, owner).is_some();
    if !exists {
      return Err("member not registered".into());
    }
    let session = self
      .clients
      .read()
      .await
      .get(owner)
      .cloned()
      .ok_or_else(|| "client offline".to_string())?;
    let outbound = session.outbound.clone();
    let sid = self.stream_id.fetch_add(1, Ordering::Relaxed) as u32;
    let (tx, rx) = oneshot::channel();
    self.pending.lock().await.insert(
      sid,
      PendingFlow {
        owner: owner.to_string(),
        key: key.clone(),
        tx,
      },
    );
    let _cleanup = ProbePendingGuard {
      pending: self.pending.clone(),
      stream_id: sid,
      outbound: outbound.clone(),
    };
    let _ = outbound.send(Message::OpenFlow(OpenFlow {
      stream_id: sid,
      tunnel_key: key.clone(),
      transport_hint: session
        .supports_flow_routing
        .then_some(FlowTransportHint::Direct),
    }));
    match tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), rx).await {
      Ok(Ok(stream)) => Ok(stream),
      Ok(Err(_)) => {
        self.pending.lock().await.remove(&sid);
        Err("data stream cancelled".into())
      }
      Err(_) => {
        self.pending.lock().await.remove(&sid);
        Err("data stream timeout".into())
      }
    }
  }

  fn active_probe_enabled(&self, key: &TunnelKey, spec: &intrax_core::TunnelSpec) -> bool {
    match spec.tunnel_type {
      TunnelType::Tcp => true,
      TunnelType::Http | TunnelType::Https => self
        .lb
        .tunnels
        .get(&metrics_id(key))
        .and_then(|c| c.health_path.as_deref())
        .is_some(),
      _ => false,
    }
  }

  async fn probe_member_once(
    &self,
    key: &TunnelKey,
    member: &TunnelState,
  ) -> (bool, Option<String>) {
    match member.spec.tunnel_type {
      TunnelType::Tcp => {
        let mut stream = match self
          .open_raw_member_flow(key, &member.owner, self.lb.health_timeout_secs)
          .await
        {
          Ok(s) => s,
          Err(e) => return (false, Some(format!("tcp open: {e}"))),
        };
        let mut buf = [0u8; 1];
        let outcome = tokio::time::timeout(Duration::from_millis(150), stream.read(&mut buf)).await;
        let _ = stream.shutdown().await;
        match outcome {
          Ok(Ok(0)) => (false, Some("local service closed".into())),
          Ok(Ok(_)) => (true, None),
          Ok(Err(e)) => (false, Some(format!("tcp read: {e}"))),
          Err(_) => (true, None),
        }
      }
      TunnelType::Http | TunnelType::Https => {
        let id = metrics_id(key);
        let Some(cfg) = self.lb.tunnels.get(&id) else {
          return (true, None);
        };
        let Some(path) = cfg.health_path.as_deref() else {
          return (true, None);
        };
        let host = cfg
          .health_host
          .clone()
          .unwrap_or_else(|| match &key.selector {
            TunnelSelector::Domain(d) => d.clone(),
            _ => "localhost".to_string(),
          });
        let rule = self.access_rule(key);
        let grpc = cfg.health_grpc_service.is_some();
        let want_h2 = match cfg.health_http_version {
          intrax_core::config::HealthHttpVersion::Auto => rule.upstream_http2 || grpc,
          intrax_core::config::HealthHttpVersion::Http1 => false,
          intrax_core::config::HealthHttpVersion::H2 => true,
        };
        let mut raw = match self
          .open_raw_member_flow(key, &member.owner, self.lb.health_timeout_secs)
          .await
        {
          Ok(s) => s,
          Err(e) => return (false, Some(format!("http open: {e}"))),
        };
        let tls = if cfg.health_scheme == intrax_core::config::HealthScheme::Https {
          match crate::upstream::resolve_probe_tls(
            &self.upstream_tls_cache,
            &rule,
            key,
            cfg.health_host.as_deref(),
            want_h2,
          ) {
            Ok(t) => Some(t),
            Err(e) => return (false, Some(format!("probe tls config: {}", e.message()))),
          }
        } else {
          None
        };
        if !want_h2 && tls.is_none() {
          // v0.11 明文 HTTP/1.1 探测路径（GET/HEAD）。
          let req = format!(
            "{} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: intrax-health\r\nConnection: close\r\n\r\n",
            cfg.health_method.as_str()
          );
          if let Err(e) = raw.write(req.as_bytes()).await {
            return (false, Some(format!("http write: {e}")));
          }
          let mut head = Vec::new();
          let mut tmp = [0u8; 512];
          loop {
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
              break;
            }
            if head.len() >= 8192 {
              return (false, Some("response header too large".into()));
            }
            match raw.read(&mut tmp).await {
              Ok(0) => return (false, Some("response closed early".into())),
              Ok(n) => head.extend_from_slice(&tmp[..n]),
              Err(e) => return (false, Some(format!("http read: {e}"))),
            }
          }
          let _ = raw.shutdown().await;
          return health_status_result(&head, cfg);
        }
        if want_h2 {
          return self.probe_h2_request(raw, tls, cfg, &host, path).await;
        }
        // HTTPS + HTTP/1.1 探测：经上游 TLS 连接执行与明文相同的请求/状态检查。
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut io =
          match crate::upstream::open_probe_io(raw, tls, self.upstream_handshake_timeout()).await {
            Ok(io) => io,
            Err(e) => return (false, Some(format!("probe tls: {}", e.message()))),
          };
        let req = format!(
          "{} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: intrax-health\r\nConnection: close\r\n\r\n",
          cfg.health_method.as_str()
        );
        if let Err(e) = io.write_all(req.as_bytes()).await {
          return (false, Some(format!("http write: {e}")));
        }
        let mut head = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
          if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
          }
          if head.len() >= 8192 {
            return (false, Some("response header too large".into()));
          }
          match io.read(&mut tmp).await {
            Ok(0) => return (false, Some("response closed early".into())),
            Ok(n) => head.extend_from_slice(&tmp[..n]),
            Err(e) => return (false, Some(format!("http read: {e}"))),
          }
        }
        let _ = io.shutdown().await;
        health_status_result(&head, cfg)
      }
      _ => (true, None),
    }
  }

  /// v0.12：h2/h2c（含 gRPC Health/Check）主动探测。
  async fn probe_h2_request(
    &self,
    raw: Box<dyn intrax_io::transport::DataStream>,
    tls: Option<crate::upstream::UpstreamTls>,
    cfg: &intrax_core::config::LbTunnelHealthConfig,
    host: &str,
    path: &str,
  ) -> (bool, Option<String>) {
    let io = match crate::upstream::open_probe_io(raw, tls, self.upstream_handshake_timeout()).await
    {
      Ok(io) => io,
      Err(e) => return (false, Some(format!("probe tls: {}", e.message()))),
    };
    let timeout = Duration::from_secs(self.lb.health_timeout_secs.max(1));
    let (send, conn) = match tokio::time::timeout(timeout, h2::client::handshake(io)).await {
      Ok(Ok(v)) => v,
      Ok(Err(e)) => return (false, Some(format!("h2 handshake: {e}"))),
      Err(_) => return (false, Some("h2 handshake timeout".into())),
    };
    let conn_task = tokio::spawn(async move {
      let _ = conn.await;
    });
    let grpc = cfg.health_grpc_service.is_some();
    let scheme = if cfg.health_scheme == intrax_core::config::HealthScheme::Https {
      "https"
    } else {
      "http"
    };
    let uri = format!("{scheme}://{host}{path}");
    let mut builder = http::Request::builder()
      .method(if grpc {
        "POST"
      } else {
        cfg.health_method.as_str()
      })
      .uri(uri)
      .version(http::Version::HTTP_2);
    if grpc {
      builder = builder
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    }
    let req = match builder.body(()) {
      Ok(r) => r,
      Err(e) => {
        conn_task.abort();
        return (false, Some(format!("probe request: {e}")));
      }
    };
    let mut ready = match tokio::time::timeout(timeout, send.ready()).await {
      Ok(Ok(r)) => r,
      Ok(Err(e)) => {
        conn_task.abort();
        return (false, Some(format!("h2 ready: {e}")));
      }
      Err(_) => {
        conn_task.abort();
        return (false, Some("h2 ready timeout".into()));
      }
    };
    let (resp_fut, mut body_stream) = match ready.send_request(req, !grpc) {
      Ok(v) => v,
      Err(e) => {
        conn_task.abort();
        return (false, Some(format!("h2 send: {e}")));
      }
    };
    if grpc {
      // gRPC HealthCheckRequest{service}: protobuf 字段 1（wire type 2）。
      let svc = cfg.health_grpc_service.as_deref().unwrap_or("");
      let mut payload = Vec::new();
      if !svc.is_empty() {
        payload.push(0x0a);
        payload.push(svc.len() as u8);
        payload.extend_from_slice(svc.as_bytes());
      }
      let mut frame = Vec::with_capacity(5 + payload.len());
      frame.push(0);
      frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
      frame.extend_from_slice(&payload);
      if let Err(e) = body_stream.send_data(bytes::Bytes::from(frame), true) {
        conn_task.abort();
        return (false, Some(format!("h2 grpc send: {e}")));
      }
    }
    let resp = match tokio::time::timeout(timeout, resp_fut).await {
      Ok(Ok(r)) => r,
      Ok(Err(e)) => {
        conn_task.abort();
        return (false, Some(format!("h2 response: {e}")));
      }
      Err(_) => {
        conn_task.abort();
        return (false, Some("h2 response timeout".into()));
      }
    };
    let status = resp.status().as_u16();
    let mut recv = resp.into_body();
    while let Some(chunk) = recv.data().await {
      match chunk {
        Ok(c) => {
          let _ = recv.flow_control().release_capacity(c.len());
        }
        Err(e) => {
          conn_task.abort();
          return (false, Some(format!("h2 body: {e}")));
        }
      }
    }
    let trailers = recv.trailers().await.ok().flatten();
    conn_task.abort();
    if status >= cfg.health_expected_status_min && status <= cfg.health_expected_status_max {
      if grpc {
        let ok = trailers
          .as_ref()
          .and_then(|t| t.get("grpc-status"))
          .and_then(|v| v.to_str().ok())
          == Some("0");
        if ok {
          (true, None)
        } else {
          (
            false,
            Some("grpc health check failed (grpc-status != 0)".into()),
          )
        }
      } else {
        (true, None)
      }
    } else {
      (
        false,
        Some(format!(
          "unexpected status {status} (expected {}..={})",
          cfg.health_expected_status_min, cfg.health_expected_status_max
        )),
      )
    }
  }

  async fn run_health_probe(&self, key: TunnelKey, member: TunnelState) {
    let started = Instant::now();
    let timeout = Duration::from_secs(self.lb.health_timeout_secs.max(1));
    let (ok, reason) =
      match tokio::time::timeout(timeout, self.probe_member_once(&key, &member)).await {
        Ok(v) => v,
        Err(_) => (false, Some("health probe timeout".into())),
      };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let now = now_unix();
    let transition = {
      let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      rt.record_probe(
        &key,
        &member.owner,
        now,
        ok,
        reason.as_deref(),
        elapsed_ms,
        &self.lb,
      )
    };
    if ok {
      tracing::debug!(
        "health probe ok tunnel={} owner={} latency_ms={}",
        metrics_id(&key),
        member.owner,
        elapsed_ms
      );
    } else {
      tracing::warn!(
        "health probe failed tunnel={} owner={} latency_ms={} reason={}",
        metrics_id(&key),
        member.owner,
        elapsed_ms,
        reason.clone().unwrap_or_default()
      );
    }
    if let Some(t) = transition {
      audit_lb_transition(self.audit.as_ref(), &key, &t);
      self.notify_lb_transition(&key, "probe", t).await;
    }
  }

  pub(crate) async fn health_tick(&self) {
    let interval = self.lb.health_interval_secs;
    if interval == 0 {
      return;
    }
    let now = now_unix();
    let groups = self.registry.read().await.groups_snapshot();
    let mut due: Vec<(TunnelKey, TunnelState)> = Vec::new();
    {
      let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      for (key, members) in groups {
        for m in members {
          if !self.active_probe_enabled(&key, &m.spec) {
            continue;
          }
          if rt.due_for_probe(&key, &m.owner, now, interval) {
            due.push((key.clone(), m.clone()));
          }
        }
      }
    }
    for (key, member) in due {
      let core = self.clone();
      tokio::spawn(async move {
        core.run_health_probe(key, member).await;
      });
    }
  }

  /// 完整流生命周期：OpenFlow → 等待数据流 → 前缀转发 → FlowClosed。
  pub async fn handle_flow<S>(&self, key: TunnelKey, socket: S, prefix: Vec<u8>)
  where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
  {
    self
      .handle_flow_socket(key, FlowSocket::Other(Box::new(socket)), prefix, None)
      .await;
  }

  pub async fn handle_flow_observed<S>(
    &self,
    key: TunnelKey,
    socket: S,
    prefix: Vec<u8>,
    observation: Option<FlowObservation>,
  ) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
  {
    self
      .handle_flow_socket(
        key,
        FlowSocket::Other(Box::new(socket)),
        prefix,
        observation,
      )
      .await;
  }

  /// 普通 TCP 业务 socket 入口（可走 Linux kTLS + splice 快速路径）。
  pub async fn handle_flow_tcp(
    &self,
    key: TunnelKey,
    socket: tokio::net::TcpStream,
    prefix: Vec<u8>,
  ) {
    self
      .handle_flow_socket(key, FlowSocket::Tcp(socket), prefix, None)
      .await;
  }

  pub async fn handle_flow_tcp_observed(
    &self,
    key: TunnelKey,
    socket: tokio::net::TcpStream,
    prefix: Vec<u8>,
    observation: Option<FlowObservation>,
  ) {
    self
      .handle_flow_socket(key, FlowSocket::Tcp(socket), prefix, observation)
      .await;
  }

  /// v0.10：为单次 HTTP 请求打开上游 flow（不做字节 relay，由代理按 HTTP 分帧读写）。
  pub(crate) async fn open_http_flow(
    &self,
    key: &TunnelKey,
    request_id: Option<&str>,
    trace_id: Option<&str>,
    request_prefers_direct: bool,
  ) -> Result<FlowExchange, String> {
    let id = metrics_id(key);
    let target = match self.select_flow_target(key, now_unix()).await {
      Ok(t) => t,
      Err(SelectError::NotRegistered) => return Err("tunnel not registered".into()),
      Err(SelectError::NoHealthy) => {
        let _ = &id;
        self.audit_no_healthy(key);
        return Err("no healthy member".into());
      }
      Err(SelectError::ClientQuota) => {
        self.runtime.admission_denied(AdmissionDenied::ClientQuota);
        return Err("client quota exceeded".into());
      }
    };
    let (owner, client_key, client_id) = (target.owner, target.client_key, target.client_id);
    if owner.is_empty() {
      return Err("tunnel not registered".into());
    }
    self
      .lb_runtime
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .register_member(key, &owner);
    {
      let mut a = self.active_flows.lock().unwrap_or_else(|e| e.into_inner());
      let n = a.entry(owner.clone()).or_insert(0);
      if *n as usize >= self.max_flows_per_client {
        self.runtime.admission_denied(AdmissionDenied::FlowCap);
        return Err("flow cap reached".into());
      }
      *n += 1;
    }
    let guard = FlowGuard {
      map: self.active_flows.clone(),
      owner: owner.clone(),
    };
    let mut flow_span = self.telemetry.as_ref().and_then(|t| t.span("flow.relay"));
    if let Some(span) = flow_span.as_mut() {
      span.add_attr("tunnel", id.clone());
      span.add_attr("owner", owner.clone());
      if let Some(cid) = &client_id {
        span.add_attr("client_id", cid.clone());
      }
      if let Some(rid) = request_id {
        span.add_attr("request_id", rid.to_string());
      }
      if let Some(tid) = trace_id {
        span.set_trace_id(tid.to_string());
        span.add_attr("trace_id", tid.to_string());
      }
    }
    let (sid, outbound, rx) = match self
      .begin_flow_for_routed(key, &owner, request_prefers_direct)
      .await
    {
      Ok(v) => v,
      Err(e) => {
        if let Some(span) = flow_span.as_mut() {
          span.set_failed(true);
        }
        self.mark_member_failure(key, &owner, &format!("begin flow failed: {e}"));
        return Err(format!("begin flow failed: {e}"));
      }
    };
    let (tcounters, ccounters) = match self.metrics.as_ref() {
      Some(m) => (m.tunnel(&id), m.client(&client_key)),
      None => (None, None),
    };
    if let Some(c) = &tcounters {
      c.flow_started();
    }
    if let Some(c) = &ccounters {
      c.flow_started();
    }
    let stream = match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
      Ok(Ok(s)) => s,
      failed => {
        let reason = match failed {
          Ok(Err(_)) => "flow closed by client (local dial failed)",
          Err(_) => "data stream timeout",
          Ok(Ok(_)) => unreachable!(),
        };
        if let Some(c) = &tcounters {
          c.flow_ended(true);
        }
        if let Some(c) = &ccounters {
          c.flow_ended(true);
        }
        if let Some(span) = flow_span.as_mut() {
          span.set_failed(true);
        }
        self.pending.lock().await.remove(&sid);
        self.mark_member_failure(key, &owner, reason);
        return Err(reason.into());
      }
    };
    let (egress_targets, ingress_targets) =
      count_targets(tcounters.as_deref(), ccounters.as_deref());
    let limit_handles = match &self.limiter {
      Some(l) => {
        let now = now_unix();
        let mut handles = vec![l.handle_tunnel(&id, now)];
        if let Some(cid) = client_id.as_deref() {
          handles.push(l.handle_client(cid, now));
        }
        handles
      }
      None => Vec::new(),
    };
    let (dr, dw) = stream.split();
    let dr: Box<dyn DataRead> = if limit_handles.is_empty() {
      Box::new(CountingRead::new(dr, egress_targets))
    } else {
      Box::new(LimitedRead::new(dr, limit_handles, egress_targets))
    };
    let dw: Box<dyn DataWrite> = Box::new(CountingWrite::new(dw, ingress_targets));
    let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cb_core = self.clone();
    let cb_key = key.clone();
    let on_transition: Arc<dyn Fn(HealthTransition) + Send + Sync> =
      Arc::new(move |t: HealthTransition| {
        let core = cb_core.clone();
        let key = cb_key.clone();
        tokio::spawn(async move {
          core.notify_lb_transition(&key, "passive", t).await;
        });
      });
    let cleanup = FlowCleanup {
      _guard: guard,
      outbound,
      sid,
      failed,
      tcounters,
      ccounters,
      span: flow_span,
      lb_runtime: self.lb_runtime.clone(),
      lb_cfg: self.lb.clone(),
      lb_key: key.clone(),
      lb_owner: owner.clone(),
      audit: self.audit.clone(),
      on_transition: Some(on_transition),
    };
    Ok(FlowExchange {
      reader: dr,
      writer: dw,
      cleanup,
    })
  }

  async fn handle_flow_socket(
    &self,
    key: TunnelKey,
    socket: FlowSocket,
    prefix: Vec<u8>,
    mut observation: Option<FlowObservation>,
  ) {
    let id = metrics_id(&key);
    if self.admission_denied(&key).await {
      if let Some(obs) = observation.take() {
        obs.fail("admission denied (quota)".into());
      }
      tracing::warn!("admission denied (quota) for {id}");
      return;
    }
    let target = match self.select_flow_target(&key, now_unix()).await {
      Ok(t) => t,
      Err(e) => {
        if matches!(e, SelectError::NoHealthy) {
          self.audit_no_healthy(&key);
        }
        if let Some(obs) = observation.take() {
          obs.fail(format!("member selection failed: {e:?}"));
        }
        tracing::warn!("flow for tunnel {id} member selection failed: {e:?}");
        return;
      }
    };
    let (owner, client_key, client_id) = (target.owner, target.client_key, target.client_id);
    if owner.is_empty() {
      if let Some(obs) = observation.take() {
        obs.fail("tunnel not registered".into());
      }
      tracing::warn!("flow for unregistered tunnel {id}");
      return;
    }
    {
      let mut a = self.active_flows.lock().unwrap();
      let n = a.entry(owner.clone()).or_insert(0);
      if *n as usize >= self.max_flows_per_client {
        if let Some(obs) = observation.take() {
          obs.fail("flow cap reached".into());
        }
        tracing::warn!("flow cap reached for {owner}");
        self.runtime.admission_denied(AdmissionDenied::FlowCap);
        return;
      }
      *n += 1;
    }
    let _guard = FlowGuard {
      map: self.active_flows.clone(),
      owner: owner.clone(),
    };
    let mut flow_span = self.telemetry.as_ref().and_then(|t| t.span("flow.relay"));
    if let Some(span) = flow_span.as_mut() {
      span.add_attr("tunnel", id.clone());
      span.add_attr("owner", owner.clone());
      if let Some(cid) = &client_id {
        span.add_attr("client_id", cid.clone());
      }
      if let Some(obs) = &observation {
        span.add_attr("request_id", obs.request_id.clone());
      }
    }
    let (sid, outbound, rx) = match self.begin_flow_for(&key, &owner).await {
      Ok(v) => v,
      Err(e) => {
        if let Some(span) = flow_span.as_mut() {
          span.set_failed(true);
        }
        self.mark_member_failure(&key, &owner, &format!("begin flow failed: {e}"));
        if let Some(obs) = observation.take() {
          obs.fail(format!("begin flow failed: {e}"));
        }
        tracing::warn!("begin flow for {key:?} failed: {e}");
        return;
      }
    };
    let (tcounters, ccounters) = match self.metrics.as_ref() {
      Some(m) => (m.tunnel(&id), m.client(&client_key)),
      None => (None, None),
    };
    if let Some(c) = &tcounters {
      c.flow_started();
    }
    if let Some(c) = &ccounters {
      c.flow_started();
    }
    #[allow(unused_mut)]
    let mut stream = match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
      Ok(Ok(s)) => s,
      _ => {
        if let Some(c) = &tcounters {
          c.flow_ended(true);
        }
        if let Some(c) = &ccounters {
          c.flow_ended(true);
        }
        if let Some(span) = flow_span.as_mut() {
          span.set_failed(true);
        }
        self.pending.lock().await.remove(&sid);
        self.mark_member_failure(&key, &owner, "data stream timeout");
        if let Some(obs) = observation.take() {
          obs.fail("data stream timeout".into());
        }
        tracing::warn!("flow {sid} timed out waiting data stream");
        return;
      }
    };
    let (egress_targets, ingress_targets) =
      count_targets(tcounters.as_deref(), ccounters.as_deref());
    let limit_handles = match &self.limiter {
      Some(l) => {
        let now = now_unix();
        let mut handles = vec![l.handle_tunnel(&id, now)];
        if let Some(cid) = client_id.as_deref() {
          handles.push(l.handle_client(cid, now));
        }
        handles
      }
      None => Vec::new(),
    };
    let zero_copy_auto = self.linux.zero_copy == LinuxToggle::Auto;
    let rate_limited = limit_handles.iter().any(|h| h.has_rate_limit());
    #[cfg(target_os = "linux")]
    let is_ktls = stream.ktls_stream().is_some();
    #[cfg(not(target_os = "linux"))]
    let is_ktls = false;
    let fallback_socket: Box<dyn FlowIo> = match socket {
      FlowSocket::Tcp(tcp_socket) => {
        #[cfg(target_os = "linux")]
        if zero_copy_auto
          && !rate_limited
          && observation.is_none()
          && let Some(ktls) = stream.ktls_stream()
        {
          self.runtime.linux_fastpath_flow(LinuxFastpathMode::Splice);
          let meters = intrax_io::linux::splice_relay::SpliceMeters {
            tunnel_to_socket: egress_targets,
            socket_to_tunnel: ingress_targets,
            egress_handles: limit_handles,
          };
          let res =
            intrax_io::linux::splice_relay::relay_splice(ktls, tcp_socket, prefix, meters).await;
          let fell_back = matches!(&res, Ok(outcome) if outcome.fell_back);
          let failed = matches!(&res, Err(e) if !is_peer_disconnect(e));
          if fell_back {
            self
              .runtime
              .linux_fastpath_fallback(LinuxFallbackReason::SpliceUnsupported);
          }
          if let Some(span) = flow_span.as_mut() {
            span.add_attr("fastpath", "splice");
            span.set_failed(failed);
          }
          if let Some(c) = &tcounters {
            c.flow_ended(failed);
          }
          if let Some(c) = &ccounters {
            c.flow_ended(failed);
          }
          if failed {
            self.mark_member_failure(&key, &owner, "splice relay failed");
          } else {
            self.mark_member_success(&key, &owner);
          }
          let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
          return;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = zero_copy_auto;
        Box::new(tcp_socket)
      }
      FlowSocket::Other(boxed) => {
        #[cfg(not(target_os = "linux"))]
        let _ = zero_copy_auto;
        boxed
      }
    };
    if let Some(span) = flow_span.as_mut() {
      span.add_attr("fastpath", if is_ktls { "ktls_copy" } else { "userspace" });
    }
    if is_ktls {
      self
        .runtime
        .linux_fastpath_flow(LinuxFastpathMode::KtlsCopy);
      if rate_limited {
        self
          .runtime
          .linux_fastpath_fallback(LinuxFallbackReason::RateLimited);
      } else if !zero_copy_auto {
        self
          .runtime
          .linux_fastpath_fallback(LinuxFallbackReason::ZeroCopyOff);
      }
    } else {
      self
        .runtime
        .linux_fastpath_flow(LinuxFastpathMode::Userspace);
    }
    let (dr, dw) = stream.split();
    let dr: Box<dyn DataRead> = if limit_handles.is_empty() {
      Box::new(CountingRead::new(dr, egress_targets))
    } else {
      Box::new(LimitedRead::new(dr, limit_handles, egress_targets))
    };
    let dw: Box<dyn DataWrite> = Box::new(CountingWrite::new(dw, ingress_targets));
    let (dr, dw, completion) = match observation.take() {
      Some(obs) => {
        let (r, w, c) = obs.wrap(dr, dw);
        (r, w, Some(c))
      }
      None => (dr, dw, None),
    };
    let res = relay_halves(dr, dw, fallback_socket, prefix).await;
    if let Some(completion) = completion {
      completion.finish(res.as_ref().err().map(|e| e.to_string()));
    }
    if let Some(span) = flow_span.as_mut() {
      span.set_failed(res.is_err());
    }
    if let Some(c) = &tcounters {
      c.flow_ended(res.is_err());
    }
    if let Some(c) = &ccounters {
      c.flow_ended(res.is_err());
    }
    if res.is_err() {
      self.mark_member_failure(&key, &owner, "relay failed");
    } else {
      self.mark_member_success(&key, &owner);
    }
    let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
  }

  /// v0.16：指定 TCP 隧道是否要求可信代理 PROXY protocol（v1/v2，按隧道规则覆盖全局）。
  pub(crate) fn tunnel_proxy_protocol_enabled(&self, key: &TunnelKey) -> bool {
    let global = self
      .access
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .proxy_protocol;
    self.access_rule(key).proxy_protocol_enabled(global)
  }

  /// v0.16：直连对端是否属于可信代理。
  pub(crate) fn is_trusted_proxy_ip(&self, ip: IpAddr) -> bool {
    let access_cfg = self.access.read().unwrap_or_else(|e| e.into_inner());
    access::is_trusted_proxy(&access_cfg.trusted_proxies, ip)
  }

  /// v0.16：按可信代理边界解析有效外部协议（`http`/`https`）；非可信来源回退监听器协议。
  pub(crate) fn effective_scheme(
    &self,
    listener_scheme: &'static str,
    peer: IpAddr,
    head: &[u8],
  ) -> &'static str {
    let access_cfg = self.access.read().unwrap_or_else(|e| e.into_inner());
    access::resolve_forwarded_scheme(&access_cfg.trusted_proxies, peer, listener_scheme, head)
  }

  /// v0.16：解析可信代理传入的合法 `X-Request-Id`；非可信/非法返回 None。
  pub(crate) fn trusted_request_id(&self, peer: IpAddr, head: &[u8]) -> Option<String> {
    let access_cfg = self.access.read().unwrap_or_else(|e| e.into_inner());
    access::resolve_request_id(&access_cfg.trusted_proxies, peer, head)
  }

  /// 访客 IP CIDR 策略（服务目录/静态规则按隧道键查找；无规则默认允许）。
  pub fn visitor_ip_allowed(&self, key: &TunnelKey, ip: IpAddr) -> bool {
    access::ip_allowed(&self.access_rule(key), ip)
  }

  /// HTTP/HTTPS 终结模式访客 Basic Auth 策略（透传 HTTPS 无法解析，不调用）。
  pub fn visitor_basic_auth_ok(&self, key: &TunnelKey, head: &[u8]) -> bool {
    access::basic_auth_ok(&self.access_rule(key), head)
  }

  pub fn visitor_basic_auth_enabled(&self, key: &TunnelKey) -> bool {
    access::basic_auth_enabled(&self.access_rule(key))
  }

  pub fn record_access_denied(&self, key: &TunnelKey, peer: IpAddr, reason: &str) {
    let id = metrics_id(key);
    self.runtime.access_denied(&id, reason);
    self.audit(
      "access.denied",
      "system",
      format!("tunnel:{id}"),
      "denied",
      Some(serde_json::json!({"reason": reason, "peer": peer.to_string()})),
    );
  }

  pub fn auth_registry_handle(&self) -> Option<AuthRegistry> {
    self.auth_registry.clone()
  }

  pub fn access_config(&self) -> AccessConfig {
    self
      .access
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  /// v0.19：服务级 HTTP 滚动吞吐/TTFB 观测快照。
  pub fn http_tunnel_metrics(&self) -> Vec<crate::inspector::HttpTunnelMetricsView> {
    self.inspector.http.tunnel_stats()
  }

  pub fn mux_runtime_snapshot(&self) -> intrax_io::mux::MuxRuntimeSnapshot {
    intrax_io::mux::runtime_snapshot()
  }

  /// 按隧道键读取当前访问规则（服务目录规则优先，其次静态 [access.tunnels]；无规则返回默认放行）。
  pub fn access_rule(&self, key: &TunnelKey) -> intrax_core::config::TunnelAccessRule {
    let id = metrics_id(key);
    if let Some(services) = &self.services
      && let Some(rule) = services.access_rule_for_key(&id)
    {
      return rule;
    }
    self
      .access
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .tunnels
      .get(&id)
      .cloned()
      .unwrap_or_default()
  }

  /// v0.17：当前服务目录句柄（供面板/CLI 使用）。
  pub fn services_handle(&self) -> Option<Arc<crate::services::ServiceCatalog>> {
    self.services.clone()
  }

  fn remote_config_message(&self, client_id: &str) -> Option<Message> {
    let services = self.services.as_ref()?;
    let (revision, services) = services.remote_config_for(client_id);
    Some(Message::RemoteConfig(RemoteConfig { revision, services }))
  }

  /// v0.17：向指定 client_id 的在线会话推送当前服务目录（离线时重连握手会重新下发）。
  pub async fn push_service_config(&self, client_id: &str) {
    let Some(owner) = self.client_index.lock().await.get(client_id).cloned() else {
      return;
    };
    let Some(msg) = self.remote_config_message(client_id) else {
      return;
    };
    let session = self.clients.read().await.get(&owner).cloned();
    if let Some(session) = session
      && session.supports_remote_config
    {
      let _ = session.outbound.send(msg);
    }
  }

  /// v0.17：向所有在线且支持远程配置的稳定客户端推送最新服务目录。
  pub async fn push_all_service_configs(&self) {
    let peers: Vec<(String, mpsc::UnboundedSender<Message>)> = {
      let clients = self.clients.read().await;
      clients
        .values()
        .filter(|s| s.supports_remote_config)
        .filter_map(|s| s.client_id.clone().map(|cid| (cid, s.outbound.clone())))
        .collect()
    };
    for (cid, outbound) in peers {
      if let Some(msg) = self.remote_config_message(&cid) {
        let _ = outbound.send(msg);
      }
    }
  }

  pub fn share_service_handle(&self) -> Option<Arc<ShareService>> {
    self.shares.clone()
  }

  pub fn inspector_handle(&self) -> Arc<Inspector> {
    self.inspector.clone()
  }

  pub fn oidc_service_handle(&self) -> Option<OidcService> {
    self.oidc.clone()
  }

  pub fn http2_config(&self) -> Http2Config {
    self.http2.clone()
  }

  pub fn http3_config(&self) -> Http3Config {
    self.http3.clone()
  }

  pub fn http3_state(&self) -> Arc<crate::http3::Http3State> {
    self.http3_state.clone()
  }

  pub fn http3_status(&self) -> crate::http3::Http3Status {
    self.http3_state.status()
  }

  /// v0.13：Alt-Svc 注入值（仅 HTTPS、已监听且 advertise_alt_svc；respect remove_response_headers）。
  pub(crate) fn alt_svc_header(
    &self,
    scheme: &str,
    rule: Option<&intrax_core::config::TunnelAccessRule>,
  ) -> Option<String> {
    if scheme != "https" {
      return None;
    }
    let value = self.http3_state.alt_svc_value()?;
    if let Some(rule) = rule
      && rule
        .remove_response_headers
        .iter()
        .any(|h| h.eq_ignore_ascii_case("alt-svc"))
    {
      return None;
    }
    Some(value)
  }

  /// 绑定 HTTP/3 UDP 端点（幂等）；失败返回启动错误。
  pub(crate) async fn ensure_http3_bound(&self) -> Result<(), IoError> {
    if !self.http3.enabled || self.http3_state.is_listening() {
      return Ok(());
    }
    crate::http3::bind_http3_endpoint(
      &self.http3_state,
      &self.https_bind,
      &self.https_cert_path,
      &self.https_key_path,
    )
  }

  pub fn lb_config(&self) -> LbConfig {
    (*self.lb).clone()
  }

  pub fn trace_context(&self) -> TraceContextMode {
    self.trace_context
  }

  pub(crate) fn mark_member_failure(&self, key: &TunnelKey, owner: &str, reason: &str) {
    let now = now_unix();
    let transition = {
      let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      rt.record_failure(key, owner, now, reason, &self.lb)
    };
    if let Some(t) = transition {
      audit_lb_transition(self.audit.as_ref(), key, &t);
      let core = self.clone();
      let key = key.clone();
      tokio::spawn(async move {
        core.notify_lb_transition(&key, "passive", t).await;
      });
    }
  }

  pub(crate) fn mark_member_success(&self, key: &TunnelKey, owner: &str) {
    let now = now_unix();
    let transition = {
      let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      rt.record_flow_success(key, owner, now)
    };
    if let Some(t) = transition {
      audit_lb_transition(self.audit.as_ref(), key, &t);
      let core = self.clone();
      let key = key.clone();
      tokio::spawn(async move {
        core.notify_lb_transition(&key, "passive", t).await;
      });
    }
  }

  /// v0.12：记录健康转换事件（`/api/v1/lb/events`）并在启用时发送告警。
  async fn notify_lb_transition(&self, key: &TunnelKey, source: &str, t: HealthTransition) {
    let id = metrics_id(key);
    let members = self.registry.read().await.members(key);
    let members_total = members.len();
    let group = members
      .iter()
      .find(|m| m.owner == t.owner)
      .and_then(|m| m.spec.group.clone())
      .or_else(|| members.first().and_then(|m| m.spec.group.clone()));
    let client_id = members
      .iter()
      .find(|m| m.owner == t.owner)
      .and_then(|m| m.client_id.clone());
    let (members_healthy, consecutive_failures) = {
      let rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      let mut healthy = 0usize;
      for m in &members {
        if rt.view(key, &m.owner, t.at).status == "healthy" {
          healthy += 1;
        }
      }
      (healthy, rt.view(key, &t.owner, t.at).consecutive_failures)
    };
    let ev = crate::lb::LbEvent {
      at: t.at,
      tunnel: id.clone(),
      group: group.clone(),
      owner: t.owner.clone(),
      client_id: client_id.clone(),
      from: t.from.to_string(),
      to: t.to.to_string(),
      reason: t.reason.clone(),
      source: source.to_string(),
      consecutive_failures,
      members_total,
      members_healthy,
    };
    {
      let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      rt.push_event(ev);
    }
    let Some(alerts) = &self.alerts else {
      return;
    };
    if !alerts.config_snapshot().lb_transitions {
      return;
    }
    let (event, severity, message) = if t.to == "healthy" {
      (
        "lb.member_recovered",
        "info",
        format!("LB member recovered on {id}: {}", t.owner),
      )
    } else {
      (
        "lb.member_unhealthy",
        "error",
        format!(
          "LB member unhealthy on {id}: {} ({})",
          t.owner,
          t.reason.clone().unwrap_or_default()
        ),
      )
    };
    let direction = if t.to == "healthy" {
      "healthy"
    } else {
      "unhealthy"
    };
    let details = serde_json::json!({
      "tunnel": id,
      "group": group,
      "owner": t.owner,
      "client_id": client_id,
      "from": t.from,
      "to": t.to,
      "reason": t.reason,
      "source": source,
      "consecutive_failures": consecutive_failures,
      "members_total": members_total,
      "members_healthy": members_healthy,
      "dedupe": format!("{id}/{}/{direction}", t.owner),
    });
    alerts.dispatch(crate::alerts::Alert::new(event, severity, message).with_details(details));
  }

  async fn alert_no_healthy(&self, key: &TunnelKey) {
    let Some(alerts) = &self.alerts else {
      return;
    };
    if !alerts.config_snapshot().lb_transitions {
      return;
    }
    let members = self.registry.read().await.members(key);
    let id = metrics_id(key);
    let details = serde_json::json!({
      "tunnel": id,
      "members_total": members.len(),
      "members_healthy": 0,
      "dedupe": format!("{id}//no_healthy"),
    });
    alerts.dispatch(
      crate::alerts::Alert::new(
        "lb.no_healthy_member",
        "error",
        format!("no healthy LB member available for tunnel {id}"),
      )
      .with_details(details),
    );
  }

  fn audit_no_healthy(&self, key: &TunnelKey) {
    let now = now_unix();
    let allow = {
      let mut rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
      rt.should_audit_no_healthy(key, now, 5)
    };
    if allow {
      let id = metrics_id(key);
      self.audit(
        "lb.no_healthy_member",
        "system",
        format!("tunnel:{id}"),
        "denied",
        Some(serde_json::json!({"tunnel": id})),
      );
      if self.alerts.is_some() {
        let core = self.clone();
        let key = key.clone();
        tokio::spawn(async move {
          core.alert_no_healthy(&key).await;
        });
      }
    }
  }

  /// v0.12：最近健康转换事件（`GET /api/v1/lb/events`）。
  pub fn lb_events(&self, limit: usize) -> Vec<crate::lb::LbEvent> {
    let rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
    rt.events_snapshot(limit)
  }

  /// v0.12：LB OTLP 指标（intrax.lb.*），供遥测导出器使用。
  pub fn lb_otlp_metrics(&self, now: u64) -> Vec<crate::telemetry::TelemetryMetric> {
    let rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
    crate::lb::otlp_metrics(&rt, now)
  }

  /// v0.11：某隧道当前各成员健康快照（含未注册但保留状态的 owner，按 owner 排序）。
  pub fn lb_health_views(&self, key: &TunnelKey) -> Vec<(String, crate::lb::MemberHealthView)> {
    let now = now_unix();
    self
      .lb_runtime
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .members_health(key, now)
  }

  pub async fn tunnel_members(&self, key: &TunnelKey) -> Vec<TunnelState> {
    self.registry.read().await.members(key)
  }

  pub fn member_active_flows(&self, owner: &str) -> u64 {
    self
      .active_flows
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .get(owner)
      .copied()
      .unwrap_or(0) as u64
  }

  /// v0.11：LB Prometheus 指标（members/healthy/health_checks/selections）。
  pub fn lb_prometheus(&self) -> String {
    let rt = self.lb_runtime.lock().unwrap_or_else(|e| e.into_inner());
    crate::lb::render_prometheus(&rt, now_unix())
  }

  pub fn check_http_rate_limit(&self, tunnel: &str, ip: IpAddr, rps: u32, burst: u32) -> bool {
    self.http_rate.check(tunnel, ip, rps, burst, Instant::now())
  }

  /// 解析 HTTP(S) 终结请求的有效访客 IP（仅在可信代理后信任 X-Forwarded-For）。
  pub fn resolve_visitor_ip(&self, peer: IpAddr, head: &[u8]) -> IpAddr {
    let trusted = self
      .access
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .trusted_proxies
      .clone();
    access::resolve_visitor_ip(&trusted, peer, head)
  }

  pub fn set_access_config(&self, cfg: AccessConfig) {
    *self.access.write().unwrap_or_else(|e| e.into_inner()) = cfg;
    // 上游 TLS 配置（CA/SNI/ALPN）随访问规则变化，清空缓存以便重新读取 CA 文件。
    self.upstream_tls_cache.clear();
    // 池化连接绑定旧规则（scheme/SNI/CA/pool 开关），规则热更新后全部排空。
    self.upstream_pool.drain(None, None);
  }

  pub(crate) fn upstream_pool(&self) -> &Arc<crate::upstream_pool::UpstreamPool> {
    &self.upstream_pool
  }

  pub(crate) fn websocket_metrics(&self) -> &Arc<crate::websocket::WebsocketMetrics> {
    &self.websocket_metrics
  }

  /// v0.12：该隧道键是否仍有已注册成员（CONNECT 404 判定）。
  pub(crate) async fn tunnel_registered(&self, key: &TunnelKey) -> bool {
    !self.registry.read().await.members(key).is_empty()
  }

  /// v0.12：池化连接复用前确认成员仍注册且当前可被选择（不修改 half-open 名额）。
  pub(crate) async fn pool_owner_available(&self, key: &TunnelKey, owner: &str, now: u64) -> bool {
    if self.registry.read().await.member(key, owner).is_none() {
      return false;
    }
    self
      .lb_runtime
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .selectable(key, owner, now)
  }

  /// v0.12：按访问规则解析上游 TLS 参数（`upstream_scheme = https` 时返回 Some）。
  pub(crate) fn upstream_tls(
    &self,
    rule: &intrax_core::config::TunnelAccessRule,
    key: &TunnelKey,
    request_host: Option<&str>,
  ) -> Result<Option<crate::upstream::UpstreamTls>, crate::upstream::UpstreamError> {
    crate::upstream::resolve_tls(&self.upstream_tls_cache, rule, key, request_host)
  }

  /// 上游连接/握手超时（复用 `[http2] upstream_handshake_timeout_secs`）。
  pub(crate) fn upstream_handshake_timeout(&self) -> Duration {
    Duration::from_secs(self.http2.upstream_handshake_timeout_secs.max(1))
  }

  /// v0.12：上游 ALPN 不匹配计数（`upstream_http2=true` 但对端未协商到 h2）。
  pub(crate) fn record_upstream_alpn_mismatch(&self, tunnel: &str) {
    let mut map = self
      .upstream_alpn_mismatch
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    *map.entry(tunnel.to_string()).or_insert(0) += 1;
  }

  /// v0.12：上游 HTTP 指标（ALPN 不匹配）。
  pub fn http_upstream_prometheus(&self) -> String {
    let map = self
      .upstream_alpn_mismatch
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let mut out = String::new();
    out.push_str("# TYPE intrax_http_upstream_alpn_mismatch_total counter\n");
    for (tunnel, n) in map.iter() {
      out.push_str(&format!(
        "intrax_http_upstream_alpn_mismatch_total{{tunnel=\"{}\", protocol=\"h2\"}} {}\n",
        tunnel.replace('\\', "\\\\").replace('"', "\\\""),
        n
      ));
    }
    out.push_str(&self.upstream_pool.render_prometheus());
    out.push_str(&self.websocket_metrics.render_prometheus());
    out.push_str(&self.http3_state.render_prometheus());
    out.push_str(&intrax_io::mux::render_runtime_prometheus());
    out
  }

  /// v0.13：HTTP/3 OTLP 指标（与 Prometheus 同口径）。
  pub fn http3_otlp_metrics(&self) -> Vec<crate::telemetry::TelemetryMetric> {
    self.http3_state.otlp_metrics()
  }

  pub fn registry_path(&self) -> Option<std::path::PathBuf> {
    self.auth_registry.as_ref().map(|r| r.path().to_path_buf())
  }

  pub fn registry_clients(&self) -> Option<Vec<ClientRecord>> {
    self.auth_registry.as_ref().map(|r| r.snapshot())
  }

  pub fn registry_is_active(&self, client_id: &str) -> bool {
    self
      .auth_registry
      .as_ref()
      .is_some_and(|r| r.is_active_at(client_id, now_unix()))
  }

  /// 重载注册表并立即断开已吊销/禁用/过期的在线会话（面板 CRUD 后调用）。
  pub async fn reload_auth_registry(&self) -> Result<(), String> {
    let Some(reg) = &self.auth_registry else {
      return Ok(());
    };
    reg.reload()?;
    self.kick_inactive_sessions().await;
    Ok(())
  }

  pub async fn kick_client_sessions(&self, client_id: &str, reason: &str) {
    let targets: Vec<(String, Arc<tokio::sync::Notify>)> = {
      let map = self.clients.read().await;
      map
        .iter()
        .filter(|(_, s)| s.client_id.as_deref() == Some(client_id))
        .map(|(owner, s)| (owner.clone(), s.kick.clone()))
        .collect()
    };
    for (owner, kick) in targets {
      kick.notify_one();
      self.audit(
        "session.kick",
        "system",
        format!("session:{owner}"),
        "ok",
        Some(serde_json::json!({"reason": reason, "client_id": client_id})),
      );
    }
  }

  pub async fn kick_inactive_sessions(&self) {
    let Some(reg) = &self.auth_registry else {
      return;
    };
    let now = now_unix();
    let targets: Vec<(String, Option<String>)> = {
      let map = self.clients.read().await;
      map
        .iter()
        .map(|(owner, s)| (owner.clone(), s.client_id.clone()))
        .collect()
    };
    for (owner, cid) in targets {
      let Some(cid) = cid else { continue };
      let reason = match reg.get(&cid) {
        None => Some("removed"),
        Some(rec) if !rec.is_active_at(now) => Some(if rec.revoked_at.is_some() {
          "revoked"
        } else if !rec.enabled {
          "disabled"
        } else {
          "expired"
        }),
        Some(_) => None,
      };
      if let Some(reason) = reason
        && let Some(session) = self.clients.read().await.get(&owner)
      {
        session.kick.notify_one();
        self.audit(
          "session.kick",
          "system",
          format!("session:{owner}"),
          "ok",
          Some(serde_json::json!({"reason": reason, "client_id": cid})),
        );
      }
    }
  }

  /// 校验并接管一条 mux 数据连接，把入站逻辑流按 pending stream_id 路由给业务流程。
  async fn handle_mux_incoming(&self, incoming: MuxServerHandshake) {
    let mut mux_span = self
      .telemetry
      .as_ref()
      .and_then(|t| t.span("mux.connection"));
    let session_id = incoming.bind.session_id;
    if let Some(span) = mux_span.as_mut() {
      span.add_attr("session_id", session_id.to_string());
    }
    let session = self.mux_sessions.read().await.get(&session_id).cloned();
    let authorized = match &session {
      Some(info) => {
        constant_time_eq(&info.token, &incoming.bind.token)
          && self.clients.read().await.contains_key(&info.owner)
      }
      None => false,
    };
    let Some(session) = session.filter(|_| authorized) else {
      self.runtime.mux_auth_failure();
      if let Some(span) = mux_span.as_mut() {
        span.set_failed(true);
        span.add_attr("reason", "auth");
      }
      tracing::warn!(
        "mux bind rejected: unknown session or invalid token (session_id={session_id})"
      );
      incoming.reject(MUX_ERR_AUTH).await;
      return;
    };
    let over_limit = {
      let mut counts = self
        .mux_conn_counts
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      let count = counts.entry(session_id).or_insert(0);
      if *count >= self.data_mux_connections {
        true
      } else {
        *count += 1;
        false
      }
    };
    if over_limit {
      if let Some(span) = mux_span.as_mut() {
        span.set_failed(true);
        span.add_attr("reason", "connection_limit");
      }
      tracing::warn!("mux bind rejected: connection limit reached (session_id={session_id})");
      incoming.reject(MUX_ERR_CANCELLED).await;
      return;
    }
    let conn_id = self.mux_next_conn_id.fetch_add(1, Ordering::Relaxed) as u32;
    let options = MuxOptions {
      max_streams: incoming.bind.max_streams.min(self.data_mux_streams).max(1),
      initial_stream_window: MUX_INITIAL_STREAM_WINDOW,
      initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
      auto_ack_open: false,
    };
    let mut conn = match incoming.accept(conn_id, options).await {
      Ok(c) => c,
      Err(e) => {
        if let Some(span) = mux_span.as_mut() {
          span.set_failed(true);
          span.add_attr("reason", "accept");
        }
        tracing::warn!("mux bind accept failed (session_id={session_id}): {e}");
        self.dec_mux_connections(session_id);
        return;
      }
    };
    self.runtime.mux_connection_opened();
    let mut close_rx = session.close.subscribe();
    loop {
      tokio::select! {
        changed = close_rx.changed() => {
          if changed.is_err() || *close_rx.borrow() {
            break;
          }
        }
        incoming_stream = conn.accept() => {
          let Some(inc) = incoming_stream else { break };
          let stream_id = inc.stream_id;
          let tx = {
            let mut pending = self.pending.lock().await;
            match pending.get(&stream_id) {
              Some(p) if p.owner == session.owner && p.key == inc.tunnel_key => {
                pending.remove(&stream_id).map(|p| p.tx)
              }
              _ => None,
            }
          };
          match tx {
            Some(tx) => {
              if let Err(e) = inc.stream.accept_open().await {
                tracing::warn!("mux OpenAck send failed for stream_id={stream_id}: {e}");
                continue;
              }
              self.runtime.mux_stream_opened();
              let _ = tx.send(Box::new(inc.stream));
            }
            None => {
              tracing::warn!(
                "mux OPEN rejected: unknown/mismatched pending stream_id={stream_id} session_id={session_id}"
              );
              inc.stream.reject_open(MUX_ERR_UNKNOWN_STREAM).await;
            }
          }
        }
      }
    }
    conn.shutdown(MUX_ERR_CANCELLED).await;
    self.runtime.mux_connection_closed();
    self.dec_mux_connections(session_id);
  }

  fn dec_mux_connections(&self, session_id: u64) {
    let mut counts = self
      .mux_conn_counts
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    if let Some(n) = counts.get_mut(&session_id) {
      *n = n.saturating_sub(1);
      if *n == 0 {
        counts.remove(&session_id);
      }
    }
  }

  async fn handle_control(self, mut control: Box<dyn ControlChannel>) -> Result<(), IoError> {
    let mut session_span = self.telemetry.as_ref().and_then(|t| t.span("session"));
    let peer_ip = control.peer_addr().map(|a| a.ip());
    let peer_fingerprint = control.peer_cert_fingerprint();
    if let Some(ip) = peer_ip
      && let Some(remaining) = self.handshake_auth.blocked_for(ip)
    {
      self.runtime.handshake_failure(HandshakeFailure::RateLimit);
      tracing::warn!("handshake rate limited from {ip}");
      let _ = control
        .send(&Message::HelloResponse(HelloResponse {
          negotiated_version: ProtocolVersion::CURRENT,
          session_id: 0,
          error: Some(OpError {
            code: ERR_AUTH_RATE_LIMITED,
            message: format!(
              "too many authentication failures; retry in {}s",
              remaining.as_secs().max(1)
            ),
          }),
          server_version: None,
          server_platform: None,
          mux_token: None,
        }))
        .await;
      return Ok(());
    }
    let hello = match control.recv().await? {
      Message::Hello(h) => h,
      _ => {
        return Err(IoError::Protocol(IntraxError::InvalidData(
          "expected Hello".into(),
        )));
      }
    };
    let control_token = self.control.token();
    let (version, caps) = if let Some(registry) = &self.auth_registry {
      let negotiated = match negotiate_hello_no_token(&hello) {
        Ok(r) => r,
        Err(e) => {
          self.runtime.handshake_failure(HandshakeFailure::Version);
          let _ = control
            .send(&Message::HelloResponse(HelloResponse {
              negotiated_version: ProtocolVersion::CURRENT,
              session_id: 0,
              error: Some(OpError {
                code: e.code(),
                message: e.to_string(),
              }),
              server_version: None,
              server_platform: None,
              mux_token: None,
            }))
            .await;
          return Ok(());
        }
      };
      match registry.authenticate(
        hello.client_id.as_deref(),
        &hello.token,
        peer_fingerprint.as_deref(),
        crate::state::now_unix(),
      ) {
        Ok(outcome) => {
          if let Some(ip) = peer_ip {
            self.handshake_auth.record_success(ip);
          }
          if outcome.tofu_bound {
            self.audit(
              "client.cert_bound",
              client_actor(Some(&outcome.record.client_id)),
              format!("client:{}", outcome.record.client_id),
              "ok",
              Some(serde_json::json!({
                "fingerprint": outcome.record.fingerprint_sha256
              })),
            );
          }
          (negotiated.version, negotiated.capabilities)
        }
        Err(reason) => {
          if let Some(ip) = peer_ip {
            self.handshake_auth.record_failure(ip);
          }
          self.runtime.handshake_failure(HandshakeFailure::Auth);
          self.audit(
            "session.auth_failed",
            client_actor(hello.client_id.as_deref()),
            "session",
            "denied",
            Some(serde_json::json!({"reason": reason.as_str()})),
          );
          let _ = control
            .send(&Message::HelloResponse(HelloResponse {
              negotiated_version: ProtocolVersion::CURRENT,
              session_id: 0,
              error: Some(OpError {
                code: IntraxError::AuthFailed.code(),
                message: "authentication failed".into(),
              }),
              server_version: None,
              server_platform: None,
              mux_token: None,
            }))
            .await;
          return Ok(());
        }
      }
    } else {
      match negotiate_hello(&control_token, &hello) {
        Ok(r) => {
          if let Some(ip) = peer_ip {
            self.handshake_auth.record_success(ip);
          }
          (r.version, r.capabilities)
        }
        Err(e) => {
          let reason = match e {
            IntraxError::VersionMismatch { .. } => HandshakeFailure::Version,
            _ => HandshakeFailure::Auth,
          };
          if matches!(e, IntraxError::AuthFailed)
            && let Some(ip) = peer_ip
          {
            self.handshake_auth.record_failure(ip);
          }
          self.runtime.handshake_failure(reason);
          let _ = control
            .send(&Message::HelloResponse(HelloResponse {
              negotiated_version: ProtocolVersion::CURRENT,
              session_id: 0,
              error: Some(OpError {
                code: e.code(),
                message: e.to_string(),
              }),
              server_version: None,
              server_platform: None,
              mux_token: None,
            }))
            .await;
          return Ok(());
        }
      }
    };
    if let Some(cid) = &hello.client_id
      && let Err(e) = validate_client_id(cid)
    {
      self.runtime.handshake_failure(HandshakeFailure::ClientId);
      let _ = control
        .send(&Message::HelloResponse(HelloResponse {
          negotiated_version: ProtocolVersion::CURRENT,
          session_id: 0,
          error: Some(OpError {
            code: ERR_INVALID_CLIENT_ID,
            message: e.to_string(),
          }),
          server_version: None,
          server_platform: None,
          mux_token: None,
        }))
        .await;
      return Ok(());
    }
    let identity = self.control.identity();
    if let Some(reason) = identity_mismatch_reason(
      &identity,
      hello.client_id.as_deref(),
      peer_fingerprint.as_deref(),
    ) {
      self.runtime.identity_mismatch(reason);
      let denied = identity.bind == IdentityBind::Enforce;
      self.audit(
        "session.identity_mismatch",
        client_actor(hello.client_id.as_deref()),
        "session",
        if denied { "denied" } else { "warn" },
        Some(serde_json::json!({"reason": reason.as_str()})),
      );
      if denied {
        self.runtime.handshake_failure(HandshakeFailure::Identity);
        let _ = control
          .send(&Message::HelloResponse(HelloResponse {
            negotiated_version: ProtocolVersion::CURRENT,
            session_id: 0,
            error: Some(OpError {
              code: ERR_IDENTITY_MISMATCH,
              message: "client identity binding failed".into(),
            }),
            server_version: None,
            server_platform: None,
            mux_token: None,
          }))
          .await;
        return Ok(());
      }
      tracing::warn!(
        "client identity mismatch (warn mode): client_id={:?} reason={}",
        hello.client_id,
        reason.as_str()
      );
    }
    let client_id = hello.client_id.clone();
    let client_version = hello.client_version.clone();
    let client_platform = hello.client_platform.clone();
    let client_transport = hello.client_transport.clone();
    let attach_guard = if client_id.is_some() {
      Some(self.client_attach.lock().await)
    } else {
      None
    };
    let mut takeover_from = None;
    if let Some(cid) = &client_id {
      let old_owner = self.client_index.lock().await.get(cid).cloned();
      if let Some(old_owner) = old_owner {
        let old = self.clients.read().await.get(&old_owner).cloned();
        if let Some(old) = old {
          old.kick.notify_one();
          if !wait_session_done(&old, CLIENT_TAKEOVER_TIMEOUT).await {
            self.runtime.handshake_failure(HandshakeFailure::Limit);
            let _ = control
              .send(&Message::HelloResponse(HelloResponse {
                negotiated_version: ProtocolVersion::CURRENT,
                session_id: 0,
                error: Some(OpError {
                  code: ERR_CLIENT_TAKEOVER_TIMEOUT,
                  message: "client takeover timeout: old session did not close".into(),
                }),
                server_version: None,
                server_platform: None,
                mux_token: None,
              }))
              .await;
            return Ok(());
          }
          takeover_from = Some(old_owner.clone());
        }
        let mut index = self.client_index.lock().await;
        if index.get(cid).map(String::as_str) == Some(old_owner.as_str())
          && !self.clients.read().await.contains_key(&old_owner)
        {
          index.remove(cid);
        }
      }
    }
    let session_id = self.session_id.fetch_add(1, Ordering::Relaxed);
    let permit = self.client_slots.clone().try_acquire_owned();
    if permit.is_err() {
      self.runtime.handshake_failure(HandshakeFailure::Limit);
      let _ = control
        .send(&Message::HelloResponse(HelloResponse {
          negotiated_version: ProtocolVersion::CURRENT,
          session_id: 0,
          error: Some(OpError {
            code: 6,
            message: "too many clients".into(),
          }),
          server_version: None,
          server_platform: None,
          mux_token: None,
        }))
        .await;
      return Ok(());
    }
    let client_slot = permit.map_err(|_| IoError::Closed)?;
    let owner = format!("session-{session_id}");
    let client_key = client_id.clone().unwrap_or_else(|| owner.clone());
    let build = intrax_core::build_info::build_info();
    let mux_negotiated = self.data_mux == DataMuxMode::Auto
      && version.minor >= 3
      && caps.supports_extension(EXT_DATA_MUX)
      && hello.client_transport.as_deref() != Some("quic");
    let mut mux_token = None;
    if mux_negotiated && let Some(token) = random_mux_token() {
      let (close_tx, _close_rx) = tokio::sync::watch::channel(false);
      self.mux_sessions.write().await.insert(
        session_id,
        Arc::new(MuxSessionInfo {
          owner: owner.clone(),
          token,
          close: close_tx,
        }),
      );
      mux_token = Some(token);
    }
    if let Err(e) = control
      .send(&Message::HelloResponse(HelloResponse {
        negotiated_version: version,
        session_id,
        error: None,
        server_version: Some(build.version.to_string()),
        server_platform: Some(build.platform()),
        mux_token,
      }))
      .await
    {
      self.mux_sessions.write().await.remove(&session_id);
      return Err(e);
    }

    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel();
    let kick = Arc::new(tokio::sync::Notify::new());
    let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
    if let Some(cid) = &client_id {
      self
        .client_index
        .lock()
        .await
        .insert(cid.clone(), owner.clone());
    }
    self.clients.write().await.insert(
      owner.clone(),
      Arc::new(Session {
        session_id,
        client_id: client_id.clone(),
        client_key: client_key.clone(),
        protocol_version: version,
        client_version,
        client_platform,
        client_transport,
        client_cert_fingerprint: peer_fingerprint.clone(),
        supports_remote_config: caps.supports_extension(EXT_REMOTE_CONFIG),
        supports_flow_routing: caps.supports_extension(EXT_FLOW_ROUTING),
        connected_since: crate::state::now_unix(),
        outbound: outbound_tx.clone(),
        kick: kick.clone(),
        done: done_tx.clone(),
      }),
    );
    if let Some(m) = &self.metrics {
      m.register_client(client_key.clone());
    }
    self.runtime.session_online(1);
    let actor = client_actor(client_id.as_deref());
    self.audit(
      "session.connect",
      actor.clone(),
      format!("session:{owner}"),
      "ok",
      Some(serde_json::json!({"legacy": client_id.is_none()})),
    );
    if let Some(old_owner) = &takeover_from {
      self.runtime.session_takeover();
      self.audit(
        "session.takeover",
        actor.clone(),
        format!("session:{owner}"),
        "ok",
        Some(serde_json::json!({"old_owner": old_owner})),
      );
    }
    // v0.17：协商到 EXT_REMOTE_CONFIG 的稳定身份客户端在会话建立后立即收到当前服务目录。
    if caps.supports_extension(EXT_REMOTE_CONFIG)
      && let Some(cid) = client_id.as_deref()
      && let Some(msg) = self.remote_config_message(cid)
    {
      let _ = outbound_tx.send(msg);
    }
    drop(attach_guard);

    let mut kicked = false;
    let result: Result<(), IoError> = async {
      loop {
        tokio::select! {
          incoming = control.recv() => {
            let msg = match incoming { Ok(m) => m, Err(_) => break };
            match msg {
              Message::OpenTunnel(OpenTunnel { spec }) => {
                let ty = tunnel_type_str(spec.tunnel_type);
                let acl_denied = if let (Some(registry), Some(cid)) =
                  (&self.auth_registry, client_id.as_deref())
                {
                  let now = crate::state::now_unix();
                  !registry
                    .get(cid)
                    .is_some_and(|rec| rec.is_active_at(now) && rec.allow_tunnel(&spec))
                } else {
                  false
                };
                if acl_denied {
                  self.runtime.tunnel_reject_acl();
                  self.audit(
                    "tunnel.reject",
                    actor.clone(),
                    format!("tunnel:{ty}"),
                    "denied",
                    Some(serde_json::json!({"reason": "acl"})),
                  );
                  control
                    .send(&Message::TunnelOpened(TunnelOpened {
                      tunnel_key: None,
                      error: Some(OpError {
                        code: ERR_TUNNEL_ACL,
                        message: "tunnel rejected by client access policy".into(),
                      }),
                    }))
                    .await?;
                  continue;
                }
                if spec.tunnel_type == TunnelType::Https && !spec.tls_terminate {
                  let preview = TunnelKey {
                    tunnel_type: spec.tunnel_type,
                    selector: TunnelSelector::Domain(
                      spec.domain.clone().unwrap_or_default().to_ascii_lowercase(),
                    ),
                  };
                  if self.access_rule(&preview).has_http_policy() {
                    let err = IntraxError::InvalidData(
                      "https passthrough tunnel cannot use HTTP-only access policy (allow_methods/rate_limit_*/require_share); enable tls_terminate=true".into(),
                    );
                    self.audit(
                      "tunnel.reject",
                      actor.clone(),
                      format!("tunnel:{ty}"),
                      "denied",
                      Some(serde_json::json!({"reason": "access_policy", "message": err.to_string()})),
                    );
                    control
                      .send(&Message::TunnelOpened(TunnelOpened {
                        tunnel_key: None,
                        error: Some(OpError {
                          code: err.code(),
                          message: err.to_string(),
                        }),
                      }))
                      .await?;
                    continue;
                  }
                }
                if spec.group.is_some()
                  && (version.minor < 4 || !caps.supports_extension(EXT_TUNNEL_GROUP))
                {
                  let err = IntraxError::TunnelGroup(
                    "tunnel group requires protocol v1.4 + EXT_TUNNEL_GROUP".into(),
                  );
                  self.audit(
                    "tunnel.reject",
                    actor.clone(),
                    format!("tunnel:{ty}"),
                    "denied",
                    Some(serde_json::json!({
                      "reason": "protocol_group_unsupported",
                      "code": err.code(),
                      "message": err.to_string(),
                    })),
                  );
                  control
                    .send(&Message::TunnelOpened(TunnelOpened {
                      tunnel_key: None,
                      error: Some(OpError {
                        code: ERR_TUNNEL_GROUP,
                        message: err.to_string(),
                      }),
                    }))
                    .await?;
                  continue;
                }
                let outcome = self.registry.write().await.register_managed(
                  &spec,
                  &owner,
                  &client_key,
                  client_id.as_deref(),
                  self.lb.max_members,
                );
                match outcome {
                  Ok(outcome) => {
                    let key = outcome.key;
                    let group_created = outcome.group_created;
                    if !group_created {
                      self
                        .lb_runtime
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .register_member(&key, &owner);
                      self.audit(
                        "lb.member_join",
                        actor.clone(),
                        format!("tunnel:{}", metrics_id(&key)),
                        "ok",
                        Some(serde_json::json!({
                          "type": ty,
                          "group": spec.group,
                          "member_count": outcome.member_count,
                        })),
                      );
                      control
                        .send(&Message::TunnelOpened(TunnelOpened {
                          tunnel_key: Some(key),
                          error: None,
                        }))
                        .await?;
                      continue;
                    }
                    self
                      .lb_runtime
                      .lock()
                      .unwrap_or_else(|e| e.into_inner())
                      .register_member(&key, &owner);
                    let mut route_inserted = false;
                    if matches!(key.selector, TunnelSelector::Domain(_)) {
                      match self.routes.write().await.insert(&key, spec.tls_terminate) {
                        Ok(()) => route_inserted = true,
                        Err(msg) => {
                          self
                            .registry
                            .write()
                            .await
                            .unregister_member(&key, &owner);
                          self
                            .lb_runtime
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove_member(&key, &owner);
                          self.upstream_pool.drain(Some(&key), Some(&owner));
                          self.audit(
                            "tunnel.reject",
                            actor.clone(),
                            format!("tunnel:{}", metrics_id(&key)),
                            "denied",
                            Some(serde_json::json!({"code": 5, "message": msg})),
                          );
                          control
                            .send(&Message::TunnelOpened(TunnelOpened {
                              tunnel_key: None,
                              error: Some(OpError {
                                code: 5,
                                message: msg,
                              }),
                            }))
                            .await?;
                          continue;
                        }
                      }
                    }
                    let spawn: Result<(), IoError> = match &key.selector {
                      TunnelSelector::Port(port) => {
                        if spec.tunnel_type == TunnelType::Udp {
                          self.spawn_udp_listener(key.clone(), *port).await
                        } else {
                          self.spawn_tcp_listener(key.clone(), *port).await
                        }
                      }
                      TunnelSelector::Domain(_) => Ok(()),
                    };
                    match spawn {
                      Ok(()) => {
                        if let Some(m) = &self.metrics {
                          m.register_tunnel(metrics_id(&key));
                        }
                        self.audit(
                          "tunnel.open",
                          actor.clone(),
                          format!("tunnel:{}", metrics_id(&key)),
                          "ok",
                          Some(serde_json::json!({"type": ty, "group": spec.group})),
                        );
                        control
                          .send(&Message::TunnelOpened(TunnelOpened {
                            tunnel_key: Some(key),
                            error: None,
                          }))
                          .await?;
                      }
                      Err(e) => {
                        if route_inserted {
                          self.routes.write().await.remove(&key);
                        }
                        self
                          .registry
                          .write()
                          .await
                          .unregister_member(&key, &owner);
                        self
                          .lb_runtime
                          .lock()
                          .unwrap_or_else(|e| e.into_inner())
                          .remove_member(&key, &owner);
                        self.upstream_pool.drain(Some(&key), Some(&owner));
                        self.audit(
                          "tunnel.reject",
                          actor.clone(),
                          format!("tunnel:{}", metrics_id(&key)),
                          "denied",
                          Some(serde_json::json!({"code": 5, "message": e.to_string()})),
                        );
                        control
                          .send(&Message::TunnelOpened(TunnelOpened {
                            tunnel_key: None,
                            error: Some(OpError {
                              code: 5,
                              message: e.to_string(),
                            }),
                          }))
                          .await?;
                      }
                    }
                  }
                  Err(e) => {
                    self.audit(
                      "tunnel.reject",
                      actor.clone(),
                      format!("tunnel:{ty}"),
                      "denied",
                      Some(serde_json::json!({"code": e.code(), "message": e.to_string()})),
                    );
                    control.send(&Message::TunnelOpened(TunnelOpened {
                      tunnel_key: None,
                      error: Some(OpError { code: e.code(), message: e.to_string() }),
                    })).await?;
                  }
                }
              }
              Message::TunnelClosed(TunnelClosed { tunnel_key }) => {
                let owns = self
                  .registry
                  .read()
                  .await
                  .member(&tunnel_key, &owner)
                  .is_some();
                if !owns {
                  tracing::warn!("tunnel close ignored: owner mismatch {tunnel_key:?}");
                } else {
                  let removed = self
                    .registry
                    .write()
                    .await
                    .unregister_member(&tunnel_key, &owner);
                  self
                    .lb_runtime
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove_member(&tunnel_key, &owner);
                  self.upstream_pool.drain(Some(&tunnel_key), Some(&owner));
                  match removed {
                    Some((_member, false)) => {
                      let remaining = self.registry.read().await.members(&tunnel_key).len();
                      self.audit(
                        "lb.member_leave",
                        actor.clone(),
                        format!("tunnel:{}", metrics_id(&tunnel_key)),
                        "ok",
                        Some(serde_json::json!({
                          "reason": "client_close",
                          "remaining_members": remaining,
                        })),
                      );
                    }
                    Some((_member, true)) => {
                      self.routes.write().await.remove(&tunnel_key);
                      self.abort_listener(&tunnel_key).await;
                      self.audit(
                        "tunnel.close",
                        actor.clone(),
                        format!("tunnel:{}", metrics_id(&tunnel_key)),
                        "ok",
                        None,
                      );
                      self.retire_tunnel_metrics(&tunnel_key);
                      self.flush_ledger_after_retire();
                    }
                    None => {}
                  }
                }
              }
              Message::Ping(Ping { seq }) => {
                control.send(&Message::Pong(Pong { seq })).await?;
              }
              // v0.12：客户端本地拨号失败时直接告知服务端结束 pending flow（不再建立数据连接）。
              // 移除 PendingFlow 会丢弃 oneshot 发送端，等待方立即得到失败并按被动失败结算。
              Message::FlowClosed(FlowClosed { stream_id }) => {
                let removed = self.pending.lock().await.remove(&stream_id);
                match removed {
                  Some(p) if p.owner == owner => {
                    tracing::debug!("client reported local dial failure for flow {stream_id}");
                  }
                  Some(p) => {
                    self.pending.lock().await.insert(stream_id, p);
                    tracing::warn!(
                      "flow closed message ignored: stream {stream_id} belongs to another owner"
                    );
                  }
                  None => {}
                }
              }
              Message::RemoteConfigResult(result) => {
                if let Some(cid) = client_id.as_deref()
                  && let Some(services) = self.services.as_ref()
                {
                  let rejected_count = result.rejected.len();
                  {
                    let index = self.client_index.lock().await;
                    if index.get(cid).is_some_and(|current| current == &owner) {
                      services.record_session_result(cid, Some(&owner), &result);
                    }
                  }
                  self.audit(
                    "service.config.result",
                    actor.clone(),
                    format!("client:{cid}"),
                    if rejected_count == 0 { "ok" } else { "warn" },
                    Some(serde_json::json!({
                      "revision": result.revision,
                      "applied": result.applied.len(),
                      "rejected": rejected_count,
                    })),
                  );
                }
              }
              _ => {}
            }
          }
          outbound = outbound_rx.recv() => {
            match outbound {
              Some(msg) => control.send(&msg).await?,
              None => break,
            }
          }
          _ = kick.notified() => {
            tracing::info!("session {owner} kicked by admin");
            kicked = true;
            break;
          }
        }
      }
      Ok(())
    }
    .await;

    // 会话断连：清理 clients / pending / 注册表 / 路由表
    self.clients.write().await.remove(&owner);
    if let Some(cid) = &client_id {
      let mut index = self.client_index.lock().await;
      if index.get(cid).map(String::as_str) == Some(owner.as_str()) {
        index.remove(cid);
      }
    }
    self.pending.lock().await.retain(|_, p| p.owner != owner);
    if let Some(info) = self.mux_sessions.write().await.remove(&session_id) {
      let _ = info.close.send(true);
    }
    self
      .mux_conn_counts
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(&session_id);
    let removed_members = self.registry.write().await.unregister_owner_members(&owner);
    self
      .lb_runtime
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove_owner(&owner);
    self.upstream_pool.drain(None, Some(&owner));
    for (key, _member, empty) in removed_members {
      if empty {
        self.routes.write().await.remove(&key);
        self.abort_listener(&key).await;
        self.audit(
          "tunnel.close",
          actor.clone(),
          format!("tunnel:{}", metrics_id(&key)),
          "ok",
          Some(serde_json::json!({"reason": "session_disconnect"})),
        );
        self.retire_tunnel_metrics(&key);
      } else {
        let remaining = self.registry.read().await.members(&key).len();
        self.audit(
          "lb.member_leave",
          actor.clone(),
          format!("tunnel:{}", metrics_id(&key)),
          "ok",
          Some(serde_json::json!({
            "reason": "session_disconnect",
            "remaining_members": remaining,
          })),
        );
      }
    }
    self.retire_client_metrics(&client_key);
    self.flush_ledger_after_retire();
    self.runtime.session_online(-1);
    let reason = if kicked {
      "kicked"
    } else if result.is_err() {
      "error"
    } else {
      "eof"
    };
    if let Some(span) = session_span.as_mut() {
      span.add_attr("session_id", session_id.to_string());
      if let Some(cid) = &client_id {
        span.add_attr("client_id", cid.clone());
      }
      span.add_attr("reason", reason);
      span.set_failed(result.is_err());
    }
    self.audit(
      "session.disconnect",
      "system",
      format!("session:{owner}"),
      "ok",
      Some(serde_json::json!({"reason": reason})),
    );
    drop(client_slot);
    let _ = done_tx.send(true);
    result
  }

  /// 当前已注册隧道元数据（供面板 /api/v1/tunnels 使用）。
  pub async fn tunnels(&self) -> Vec<crate::registry::TunnelState> {
    self.registry.read().await.states()
  }

  /// 在线会话快照。
  pub async fn sessions(&self) -> Vec<SessionInfo> {
    let clients = self.clients.read().await;
    let registry = self.registry.read().await;
    clients
      .iter()
      .map(|(owner, s)| SessionInfo {
        owner: owner.clone(),
        session_id: s.session_id,
        client_id: s.client_id.clone(),
        protocol_version: format!("{}.{}", s.protocol_version.major, s.protocol_version.minor),
        client_version: s.client_version.clone(),
        client_platform: s.client_platform.clone(),
        client_transport: s.client_transport.clone(),
        client_cert_fingerprint: s.client_cert_fingerprint.clone(),
        connected_since: s.connected_since,
        tunnels: registry.tunnels_of(owner).iter().map(metrics_id).collect(),
      })
      .collect()
  }

  /// 通知某会话断开（由会话循环清理）。
  pub async fn disconnect_session(&self, owner: &str) {
    if let Some(s) = self.clients.read().await.get(owner) {
      s.kick.notify_one();
    }
  }

  async fn abort_listener(&self, key: &TunnelKey) {
    if let Some(h) = self.listeners.lock().await.remove(key) {
      h.abort();
    }
  }

  async fn spawn_tcp_listener(&self, key: TunnelKey, port: u16) -> Result<(), IoError> {
    let listener = TcpListener::bind((self.tunnel_bind.as_str(), port))
      .await
      .map_err(|e| {
        tracing::warn!(
          "bind tunnel port {port} on {} failed: {e}",
          self.tunnel_bind
        );
        IoError::Io(e)
      })?;
    let core = self.clone();
    let k = key.clone();
    let handle = tokio::spawn(async move {
      loop {
        let (socket, peer) = match listener.accept().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        let core = core.clone();
        let key = k.clone();
        tokio::spawn(async move {
          let mut socket = socket;
          // 与 HTTP/HTTPS 入口一致：访客侧小帧（请求-应答）不被 Nagle 延迟。
          let _ = socket.set_nodelay(true);
          let visitor_ip = if core.tunnel_proxy_protocol_enabled(&key) {
            if !core.is_trusted_proxy_ip(peer.ip()) {
              core.record_access_denied(&key, peer.ip(), "proxy_protocol");
              return;
            }
            match tokio::time::timeout(
              Duration::from_secs(5),
              crate::proxy_protocol::read_proxy_header(&mut socket, peer.ip()),
            )
            .await
            {
              Ok(Ok(ip)) => ip,
              _ => {
                core.record_access_denied(&key, peer.ip(), "proxy_protocol");
                return;
              }
            }
          } else {
            peer.ip()
          };
          if !core.visitor_ip_allowed(&key, visitor_ip) {
            core.record_access_denied(&key, visitor_ip, "ip");
            return;
          }
          core.handle_flow_tcp(key, socket, Vec::new()).await;
        });
      }
    })
    .abort_handle();
    self.listeners.lock().await.insert(key, handle);
    Ok(())
  }

  async fn spawn_udp_listener(&self, key: TunnelKey, port: u16) -> Result<(), IoError> {
    let udp = UdpSocket::bind((self.tunnel_bind.as_str(), port))
      .await
      .map_err(|e| {
        tracing::warn!("bind udp port {port} on {} failed: {e}", self.tunnel_bind);
        IoError::Io(e)
      })?;
    let core = self.clone();
    let k = key.clone();
    let join = tokio::spawn(async move {
      let (sid, outbound, rx) = match core.begin_flow(&k).await {
        Ok(v) => v,
        Err(e) => {
          tracing::warn!("begin flow for {k:?} failed: {e}");
          return;
        }
      };
      let (client_key, client_id) = core
        .registry
        .read()
        .await
        .get(&k)
        .map(|s| (s.client_key.clone(), s.client_id.clone()))
        .unwrap_or((String::new(), None));
      let (tcounters, ccounters) = match core.metrics.as_ref() {
        Some(m) => (
          m.tunnel(&metrics_id(&k)),
          (!client_key.is_empty())
            .then(|| m.client(&client_key))
            .flatten(),
        ),
        None => (None, None),
      };
      if let Some(c) = &tcounters {
        c.flow_started();
      }
      if let Some(c) = &ccounters {
        c.flow_started();
      }
      let stream = match rx.await {
        Ok(s) => s,
        Err(_) => {
          if let Some(c) = &tcounters {
            c.flow_ended(true);
          }
          if let Some(c) = &ccounters {
            c.flow_ended(true);
          }
          return;
        }
      };
      let (dr, dw) = stream.split();
      let (egress_targets, ingress_targets) =
        count_targets(tcounters.as_deref(), ccounters.as_deref());
      let (dr, dw) = (
        Box::new(CountingRead::new(dr, egress_targets)) as Box<dyn DataRead>,
        Box::new(CountingWrite::new(dw, ingress_targets)) as Box<dyn DataWrite>,
      );
      let limit_handles = match core.limiter.as_ref() {
        Some(l) => {
          let now = now_unix();
          let mut handles = vec![l.handle_tunnel(&metrics_id(&k), now)];
          if let Some(cid) = client_id.as_deref() {
            handles.push(l.handle_client(cid, now));
          }
          handles
        }
        None => Vec::new(),
      };
      let core_filter = core.clone();
      let key_filter = k.clone();
      let peer_filter: Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync> = Arc::new(move |ip| {
        let allowed = core_filter.visitor_ip_allowed(&key_filter, ip);
        if !allowed {
          core_filter.record_access_denied(&key_filter, ip, "ip");
        }
        allowed
      });
      let res = udp_tunnel_server(udp, dr, dw, limit_handles, Some(peer_filter)).await;
      if let Some(c) = &tcounters {
        c.flow_ended(res.is_err());
      }
      if let Some(c) = &ccounters {
        c.flow_ended(res.is_err());
      }
      let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
    });
    self.listeners.lock().await.insert(key, join.abort_handle());
    Ok(())
  }
}

pub struct Server {
  core: ServerCore,
}

impl Server {
  pub fn new(config: ServerConfig) -> Self {
    Self::try_new(config).unwrap_or_else(|e| panic!("invalid server config: {e}"))
  }

  /// 校验并构造服务端（registry 模式会加载 clients.json；格式错误则启动失败）。
  pub fn try_new(config: ServerConfig) -> Result<Self, IoError> {
    let auth_registry = match config.auth.mode {
      AuthMode::Legacy => None,
      AuthMode::Registry => {
        let path = config.auth.registry_file.clone().ok_or_else(|| {
          IoError::Protocol(IntraxError::InvalidData(
            "auth.registry_file required for registry mode".into(),
          ))
        })?;
        Some(AuthRegistry::open(path).map_err(|e| {
          IoError::Protocol(IntraxError::InvalidData(format!(
            "auth registry load failed: {e}"
          )))
        })?)
      }
    };
    let access = Arc::new(std::sync::RwLock::new(config.access.clone()));
    let config_max_clients = config.max_clients;
    let config_max_flows = config.max_connections_per_client;
    let https_cert_path = config.effective_https_cert_path();
    let https_key_path = config.effective_https_key_path();
    let http_bind = config.effective_http_bind().to_string();
    let https_bind = config.effective_https_bind().to_string();
    let tunnel_bind = config.effective_tunnel_bind().to_string();
    Ok(Self {
      core: ServerCore {
        control: ControlReload::new(config.token, config.identity),
        registry: Arc::new(RwLock::new(TunnelRegistry::new())),
        pending: Arc::new(Mutex::new(HashMap::new())),
        stream_id: Arc::new(AtomicU64::new(1)),
        session_id: Arc::new(AtomicU64::new(1)),
        clients: Arc::new(RwLock::new(HashMap::new())),
        client_index: Arc::new(Mutex::new(HashMap::new())),
        client_attach: Arc::new(Mutex::new(())),
        routes: Arc::new(RwLock::new(Router::default())),
        http_port: config.http_port,
        https_port: config.https_port,
        https_cert_path,
        https_key_path,
        metrics: None,
        ledger: None,
        audit: None,
        runtime: Arc::new(RuntimeMetrics::new()),
        terminator: None,
        limiter: None,
        listeners: Arc::new(Mutex::new(HashMap::new())),
        http_bind,
        https_bind,
        tunnel_bind,
        client_slots: Arc::new(tokio::sync::Semaphore::new(config_max_clients)),
        max_flows_per_client: config_max_flows,
        active_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
        linux: config.linux,
        handshake_auth: HandshakeAuthLimiter::default(),
        auth_registry,
        access,
        data_mux: config.data_mux,
        data_mux_connections: config.data_mux_connections,
        data_mux_streams: config.data_mux_streams,
        mux_sessions: Arc::new(RwLock::new(HashMap::new())),
        mux_conn_counts: Arc::new(std::sync::Mutex::new(HashMap::new())),
        mux_next_conn_id: Arc::new(AtomicU64::new(1)),
        acme_challenges: AcmeChallengeStore::new(),
        telemetry: None,
        shares: None,
        inspector: Arc::new(Inspector::new(config.inspector.clone())),
        http_rate: Arc::new(HttpRequestRateLimiter::new()),
        oidc: None,
        http2: config.http2.clone(),
        http3: config.http3.clone(),
        http3_state: crate::http3::Http3State::new(config.http3.clone()),
        lb: Arc::new(config.lb.clone()),
        lb_runtime: Arc::new(std::sync::Mutex::new(LbRuntime::default())),
        upstream_tls_cache: Arc::new(crate::upstream::UpstreamTlsCache::default()),
        upstream_alpn_mismatch: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        upstream_pool: crate::upstream_pool::UpstreamPool::new(config.upstream_pool.clone()),
        websocket_metrics: Arc::new(crate::websocket::WebsocketMetrics::default()),
        alerts: None,
        trace_context: config.telemetry.trace_context,
        publication_config: config.service_publication,
        services: None,
      },
    })
  }

  /// v0.17：挂载服务目录（与面板共享同一实例）。
  pub fn with_services(mut self, services: Arc<crate::services::ServiceCatalog>) -> Self {
    services
      .publication
      .configure(self.core.publication_config.clone())
      .expect("validated publication config");
    self.core.services = Some(services);
    self
  }

  /// 挂载可选 OpenTelemetry span 导出句柄。
  pub fn with_telemetry(mut self, telemetry: TelemetryHandle) -> Self {
    self.core.telemetry = Some(telemetry);
    self
  }

  /// 挂载分享服务（与面板共享同一实例）。
  pub fn with_share_service(mut self, shares: Arc<ShareService>) -> Self {
    self.core.shares = Some(shares);
    self
  }

  /// 挂载共享 Inspector 实例（与面板共享同一观测缓冲）。
  pub fn with_inspector(mut self, inspector: Arc<Inspector>) -> Self {
    self.core.inspector = inspector;
    self
  }

  /// 挂载访客 OIDC 服务（与面板共享同一会话/状态）。
  pub fn with_oidc_service(mut self, oidc: OidcService) -> Self {
    self.core.oidc = Some(oidc);
    self
  }

  pub fn share_service_handle(&self) -> Option<Arc<ShareService>> {
    self.core.shares.clone()
  }

  pub fn inspector_handle(&self) -> Arc<Inspector> {
    self.core.inspector.clone()
  }

  /// 共享 ACME HTTP-01 挑战表（后台续期任务写入、HTTP 路由读取）。
  pub fn acme_challenges(&self) -> AcmeChallengeStore {
    self.core.acme_challenges.clone()
  }

  /// 使用共享的可热更新控制面凭据（token + identity bindings）。
  pub fn with_control_reload(mut self, control: ControlReload) -> Self {
    self.core.control = control;
    self
  }

  /// 分享控制面凭据热更新句柄。
  pub fn control_reload(&self) -> ControlReload {
    self.core.control.clone()
  }

  /// 分享 HTTPS 终结 acceptor 热更新句柄（未启用时为 None）。
  pub fn terminator_reload(&self) -> Option<ReloadableTerminator> {
    self.core.terminator.clone()
  }

  /// 挂载指标注册表（流生命周期与字节计数埋点）。
  pub fn with_metrics(mut self, metrics: Arc<MetricsRegistry>) -> Self {
    self.core.metrics = Some(metrics);
    self
  }

  /// 挂载配额/限速器。
  pub fn with_limiter(mut self, limiter: Arc<Limiter>) -> Self {
    self.core.limiter = Some(limiter);
    self
  }

  /// 挂载持久化账本；断线/关闭隧道回收指标前会触发 flush。
  pub fn with_ledger(mut self, ledger: Arc<Ledger>) -> Self {
    self.core.ledger = Some(ledger);
    self
  }

  /// 挂载审计日志。
  pub fn with_audit(mut self, audit: AuditLog) -> Self {
    self.core.audit = Some(audit);
    self
  }

  /// 挂载运行态指标（与 dashboard 共享同一实例）。
  pub fn with_runtime_metrics(mut self, runtime: Arc<RuntimeMetrics>) -> Self {
    self.core.runtime = runtime;
    self
  }

  /// 分享核心持有的运行态指标句柄。
  pub fn runtime_metrics(&self) -> Arc<RuntimeMetrics> {
    self.core.runtime.clone()
  }

  /// 暴露核心句柄（供面板读取/操作会话）。
  pub fn core_handle(&self) -> ServerCore {
    self.core.clone()
  }

  /// 挂载 HTTPS 终结模式的 TLS 接受器（面向公网访客，不要求客户端证书）。
  /// v0.12：挂载告警分发器（LB 健康转换告警；未启用告警时传 None）。
  pub fn with_alerts_opt(mut self, alerts: Option<crate::alerts::AlertDispatcher>) -> Self {
    self.core.alerts = alerts;
    self
  }

  pub fn with_tls_terminator(mut self, acceptor: TlsAcceptor) -> Self {
    self.core.terminator = Some(ReloadableTerminator::new(acceptor));
    self
  }

  pub fn with_reloadable_terminator(mut self, terminator: ReloadableTerminator) -> Self {
    self.core.terminator = Some(terminator);
    self
  }

  /// v0.13：绑定 HTTP/3 UDP 端点（默认关闭时 no-op；失败返回明确错误，不静默禁用）。
  pub async fn bind_http3(&self) -> Result<(), IoError> {
    self.core.ensure_http3_bound().await
  }

  pub fn http3_reload(&self) -> Option<intrax_io::quic::ReloadableHttp3Config> {
    self.core.http3_state().reload_handle()
  }

  pub fn http3_state(&self) -> Arc<crate::http3::Http3State> {
    self.core.http3_state()
  }

  /// 返回 (https 端口, 终结证书路径, 终结私钥路径)，供二进制层构建访客 TLS 接受器。
  pub fn https_termination_params(&self) -> (Option<u16>, String, String) {
    (
      self.core.https_port,
      self.core.https_cert_path.clone(),
      self.core.https_key_path.clone(),
    )
  }

  pub async fn run(
    self,
    control_accept: Box<dyn ControlAcceptor>,
    data_accept: Box<dyn DataAcceptor>,
  ) -> Result<(), IoError> {
    let (_tx, rx) = tokio::sync::watch::channel(false);
    self
      .run_with_shutdown(control_accept, data_accept, rx)
      .await
  }

  pub async fn run_with_shutdown(
    self,
    mut control_accept: Box<dyn ControlAcceptor>,
    mut data_accept: Box<dyn DataAcceptor>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
  ) -> Result<(), IoError> {
    self.core.ensure_http3_bound().await?;
    if self.core.http3.enabled {
      let endpoint = self.core.http3_state.take_endpoint().ok_or_else(|| {
        IoError::Protocol(IntraxError::InvalidData(
          "http3 enabled but UDP endpoint was not bound".into(),
        ))
      })?;
      crate::http3::spawn_http3_listener(self.core.clone(), endpoint, shutdown_rx.clone());
    }
    let core = self.core.clone();
    tokio::spawn(async move {
      loop {
        let incoming = match data_accept.accept_incoming().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        match incoming {
          DataIncoming::Stream {
            stream_id: sid,
            tunnel_key: key,
            stream,
          } => {
            let entry = core.pending.lock().await.remove(&sid);
            if let Some(entry) = entry {
              let owned = entry.key == key
                && core
                  .registry
                  .read()
                  .await
                  .member(&key, &entry.owner)
                  .is_some();
              if owned {
                let _ = entry.tx.send(stream);
              } else {
                tracing::warn!("data stream {sid} owner or tunnel mismatch; dropped");
              }
            }
          }
          DataIncoming::Mux(handshake) => {
            let core = core.clone();
            tokio::spawn(async move {
              core.handle_mux_incoming(handshake).await;
            });
          }
        }
      }
    });

    if let Some(reg) = self.core.auth_registry.clone() {
      let core = self.core.clone();
      let mut sr = shutdown_rx.clone();
      tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
          tokio::select! {
            _ = tick.tick() => {
              if let Some(result) = reg.reload_if_changed() {
                match result {
                  Ok(()) => {
                    core.audit("registry.reload", "system", "clients", "ok", None);
                    core.kick_inactive_sessions().await;
                  }
                  Err(e) => {
                    core.audit(
                      "registry.reload",
                      "system",
                      "clients",
                      "error",
                      Some(serde_json::json!({"error": e})),
                    );
                    tracing::warn!("auth registry reload failed (keeping old): {e}");
                  }
                }
              }
            }
            _ = sr.changed() => {
              if *sr.borrow() { break; }
            }
          }
        }
      });
    }
    if let Some(port) = self.core.http_port {
      let core = self.core.clone();
      let bind = self.core.http_bind.clone();
      tokio::spawn(async move {
        crate::http::http_router(port, bind, core).await;
      });
    }
    if let Some(port) = self.core.https_port {
      let core = self.core.clone();
      let bind = self.core.https_bind.clone();
      tokio::spawn(async move {
        crate::https::https_router(port, bind, core).await;
      });
    }
    if self.core.lb.health_interval_secs > 0 || self.core.services.is_some() {
      let core = self.core.clone();
      let mut sr = shutdown_rx.clone();
      tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
          tokio::select! {
            _ = tick.tick() => { core.health_tick().await; core.managed_health_tick().await; core.managed_publication_tick().await; },
            changed = sr.changed() => {
              if changed.is_err() || *sr.borrow() {
                break;
              }
            }
          }
        }
      });
    }

    loop {
      tokio::select! {
        _ = shutdown_rx.changed() => {
          tracing::info!("server shutting down");
          break;
        }
        res = control_accept.accept_control() => {
          let control = match res {
            Ok(c) => c,
            Err(_) => continue,
          };
          let core = self.core.clone();
          tokio::spawn(core.handle_control(control));
        }
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod session_tests {
  use super::*;
  use intrax_core::TunnelSpec;
  use std::net::SocketAddr;
  use tokio::sync::mpsc;

  fn test_core() -> ServerCore {
    ServerCore {
      control: ControlReload::new("t".into(), IdentityConfig::default()),
      registry: Arc::new(RwLock::new(TunnelRegistry::new())),
      pending: Arc::new(Mutex::new(HashMap::new())),
      stream_id: Arc::new(AtomicU64::new(1)),
      session_id: Arc::new(AtomicU64::new(1)),
      clients: Arc::new(RwLock::new(HashMap::new())),
      client_index: Arc::new(Mutex::new(HashMap::new())),
      client_attach: Arc::new(Mutex::new(())),
      routes: Arc::new(RwLock::new(Router::default())),
      http_port: None,
      https_port: None,
      https_cert_path: String::new(),
      https_key_path: String::new(),
      metrics: None,
      ledger: None,
      audit: None,
      runtime: Arc::new(RuntimeMetrics::new()),
      terminator: None,
      limiter: None,
      listeners: Arc::new(Mutex::new(HashMap::new())),
      http_bind: "0.0.0.0".into(),
      https_bind: "0.0.0.0".into(),
      tunnel_bind: "0.0.0.0".into(),
      client_slots: Arc::new(tokio::sync::Semaphore::new(1000)),
      max_flows_per_client: 10_000,
      active_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
      linux: LinuxConfig::default(),
      handshake_auth: HandshakeAuthLimiter::default(),
      auth_registry: None,
      access: Arc::new(std::sync::RwLock::new(AccessConfig::default())),
      data_mux: DataMuxMode::Off,
      data_mux_connections: 4,
      data_mux_streams: 512,
      mux_sessions: Arc::new(RwLock::new(HashMap::new())),
      mux_conn_counts: Arc::new(std::sync::Mutex::new(HashMap::new())),
      mux_next_conn_id: Arc::new(AtomicU64::new(1)),
      acme_challenges: AcmeChallengeStore::new(),
      telemetry: None,
      shares: None,
      inspector: Arc::new(Inspector::new(Default::default())),
      http_rate: Arc::new(HttpRequestRateLimiter::new()),
      oidc: None,
      http2: Http2Config::default(),
      http3: Http3Config::default(),
      http3_state: crate::http3::Http3State::new(Http3Config::default()),
      lb: Arc::new(LbConfig::default()),
      lb_runtime: Arc::new(std::sync::Mutex::new(LbRuntime::default())),
      upstream_tls_cache: Arc::new(crate::upstream::UpstreamTlsCache::default()),
      upstream_alpn_mismatch: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
      upstream_pool: crate::upstream_pool::UpstreamPool::new(Default::default()),
      websocket_metrics: Arc::new(crate::websocket::WebsocketMetrics::default()),
      alerts: None,
      trace_context: TraceContextMode::Off,
      publication_config: Default::default(),
      services: None,
    }
  }

  struct AdmissionChannel {
    hello: bool,
    barrier: Arc<tokio::sync::Barrier>,
    results: mpsc::UnboundedSender<bool>,
  }

  #[async_trait::async_trait]
  impl ControlChannel for AdmissionChannel {
    async fn send(&mut self, message: &Message) -> Result<(), IoError> {
      if let Message::HelloResponse(response) = message {
        // Hold all responses until every connection has attempted admission.
        self.barrier.wait().await;
        self.results.send(response.error.is_none()).unwrap();
      }
      Ok(())
    }
    async fn recv(&mut self) -> Result<Message, IoError> {
      if self.hello {
        return std::future::pending().await;
      }
      self.hello = true;
      Ok(Message::Hello(intrax_core::msg::Hello {
        version: ProtocolVersion::CURRENT,
        token: "t".into(),
        capabilities: crate::handshake::client_capabilities(),
        client_id: None,
        client_version: None,
        client_platform: None,
        client_transport: None,
      }))
    }
    async fn open_data(
      &mut self,
      _: u32,
      _: &TunnelKey,
      _: TunnelType,
    ) -> Result<Box<dyn DataStream>, IoError> {
      Err(IoError::Closed)
    }
    async fn close(&mut self) -> Result<(), IoError> {
      Ok(())
    }
  }

  #[tokio::test]
  async fn concurrent_handshakes_respect_client_limit_and_release_slots() {
    let mut core = test_core();
    core.client_slots = Arc::new(tokio::sync::Semaphore::new(1));
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut tasks = Vec::new();
    for _ in 0..8 {
      let core = core.clone();
      let channel = AdmissionChannel {
        hello: false,
        barrier: barrier.clone(),
        results: tx.clone(),
      };
      tasks.push(tokio::spawn(async move {
        core.handle_control(Box::new(channel)).await
      }));
    }
    let mut accepted = 0;
    for _ in 0..8 {
      accepted += usize::from(
        tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
          .await
          .unwrap()
          .unwrap(),
      );
    }
    assert_eq!(accepted, 1);
    for task in tasks {
      task.abort();
      let _ = task.await;
    }
    assert_eq!(core.client_slots.available_permits(), 1);
  }

  struct ScriptedChannel {
    incoming: mpsc::UnboundedReceiver<Message>,
    outgoing: mpsc::UnboundedSender<Message>,
    peer: Option<SocketAddr>,
    fingerprint: Option<String>,
  }

  #[async_trait::async_trait]
  impl ControlChannel for ScriptedChannel {
    fn peer_addr(&self) -> Option<SocketAddr> {
      self.peer
    }

    fn peer_cert_fingerprint(&self) -> Option<String> {
      self.fingerprint.clone()
    }

    async fn send(&mut self, message: &Message) -> Result<(), IoError> {
      self
        .outgoing
        .send(message.clone())
        .map_err(|_| IoError::Closed)
    }
    async fn recv(&mut self) -> Result<Message, IoError> {
      self.incoming.recv().await.ok_or(IoError::Closed)
    }
    async fn open_data(
      &mut self,
      _: u32,
      _: &TunnelKey,
      _: TunnelType,
    ) -> Result<Box<dyn DataStream>, IoError> {
      Err(IoError::Closed)
    }
    async fn close(&mut self) -> Result<(), IoError> {
      Ok(())
    }
  }

  fn spawn_session(
    core: &ServerCore,
  ) -> (
    mpsc::UnboundedSender<Message>,
    mpsc::UnboundedReceiver<Message>,
    tokio::task::JoinHandle<Result<(), IoError>>,
  ) {
    spawn_session_with_peer(core, None)
  }

  fn spawn_session_with_peer(
    core: &ServerCore,
    peer: Option<SocketAddr>,
  ) -> (
    mpsc::UnboundedSender<Message>,
    mpsc::UnboundedReceiver<Message>,
    tokio::task::JoinHandle<Result<(), IoError>>,
  ) {
    spawn_session_with_peer_fp(core, peer, None)
  }

  fn spawn_session_with_peer_fp(
    core: &ServerCore,
    peer: Option<SocketAddr>,
    fingerprint: Option<String>,
  ) -> (
    mpsc::UnboundedSender<Message>,
    mpsc::UnboundedReceiver<Message>,
    tokio::task::JoinHandle<Result<(), IoError>>,
  ) {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let channel = ScriptedChannel {
      incoming: in_rx,
      outgoing: out_tx,
      peer,
      fingerprint,
    };
    let core = core.clone();
    let task = tokio::spawn(async move { core.handle_control(Box::new(channel)).await });
    (in_tx, out_rx, task)
  }

  fn hello_with_token(token: &str) -> Message {
    Message::Hello(intrax_core::msg::Hello {
      version: ProtocolVersion::CURRENT,
      token: token.into(),
      capabilities: crate::handshake::client_capabilities(),
      client_id: None,
      client_version: None,
      client_platform: None,
      client_transport: None,
    })
  }

  fn hello_with_client_id(client_id: Option<&str>) -> Message {
    Message::Hello(intrax_core::msg::Hello {
      version: ProtocolVersion::CURRENT,
      token: "t".into(),
      capabilities: crate::handshake::client_capabilities(),
      client_id: client_id.map(str::to_string),
      client_version: None,
      client_platform: None,
      client_transport: None,
    })
  }

  fn hello() -> Message {
    hello_with_client_id(None)
  }

  #[tokio::test]
  async fn disconnect_flushes_accounting_and_reclaims_metrics() {
    use std::sync::atomic::Ordering;
    let dir = std::env::temp_dir().join(format!(
      "intrax-disconnect-accounting-{}",
      std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let metrics = Arc::new(MetricsRegistry::new());
    let ledger = Arc::new(Ledger::open(&dir).unwrap());
    let mut core = test_core();
    core.metrics = Some(metrics.clone());
    core.ledger = Some(ledger.clone());

    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port: None,
      domain: Some("disc.test".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };

    let (tx, mut rx, task) = spawn_session(&core);
    tx.send(hello()).unwrap();
    match rx.recv().await.unwrap() {
      Message::HelloResponse(r) => assert!(r.error.is_none()),
      other => panic!("unexpected {other:?}"),
    }
    tx.send(Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
      .unwrap();
    let key = match rx.recv().await.unwrap() {
      Message::TunnelOpened(t) => {
        assert!(t.error.is_none(), "tunnel error: {:?}", t.error);
        t.tunnel_key.unwrap()
      }
      other => panic!("unexpected {other:?}"),
    };
    let tunnel_id = metrics_id(&key);
    let owner = core.sessions().await[0].owner.clone();

    let t = metrics.tunnel(&tunnel_id).unwrap();
    t.flow_started();
    t.bytes_egress.fetch_add(4096, Ordering::Relaxed);
    t.bytes_ingress.fetch_add(1024, Ordering::Relaxed);
    t.flow_ended(false);
    let c = metrics.client(&owner).unwrap();
    c.flow_started();
    c.bytes_egress.fetch_add(4096, Ordering::Relaxed);
    c.bytes_ingress.fetch_add(1024, Ordering::Relaxed);
    c.flow_ended(false);

    // 模拟断线：关闭控制通道，不等待定时 flush。
    drop(tx);
    task.await.unwrap().unwrap();

    assert!(metrics.snapshot().tunnels.is_empty());
    assert!(metrics.snapshot().clients.is_empty());
    assert_eq!(ledger.totals().tunnels[&tunnel_id].egress, 4096);
    assert_eq!(ledger.totals().clients[&owner].egress, 4096);
    assert_eq!(
      ledger.aggregate(0, 4_000_000_000).unwrap().tunnels[&tunnel_id].egress,
      4096
    );

    // 使用同一隧道 id 重连并产生新流量：历史累计不丢失、不重复。
    let (tx2, mut rx2, task2) = spawn_session(&core);
    tx2.send(hello()).unwrap();
    match rx2.recv().await.unwrap() {
      Message::HelloResponse(r) => assert!(r.error.is_none()),
      other => panic!("unexpected {other:?}"),
    }
    tx2.send(Message::OpenTunnel(OpenTunnel { spec })).unwrap();
    match rx2.recv().await.unwrap() {
      Message::TunnelOpened(t) => {
        assert!(t.error.is_none(), "tunnel error: {:?}", t.error);
        assert_eq!(t.tunnel_key.unwrap(), key);
      }
      other => panic!("unexpected {other:?}"),
    }
    let owner2 = core.sessions().await[0].owner.clone();
    assert_ne!(owner, owner2);
    metrics
      .tunnel(&tunnel_id)
      .unwrap()
      .bytes_egress
      .fetch_add(100, Ordering::Relaxed);
    metrics
      .client(&owner2)
      .unwrap()
      .bytes_egress
      .fetch_add(100, Ordering::Relaxed);
    drop(tx2);
    task2.await.unwrap().unwrap();

    assert_eq!(ledger.totals().tunnels[&tunnel_id].egress, 4196);
    assert_eq!(
      ledger.aggregate(0, 4_000_000_000).unwrap().tunnels[&tunnel_id].egress,
      4196
    );
    assert!(metrics.snapshot().tunnels.is_empty());
    assert!(metrics.accounting_snapshot().tunnels.is_empty());
    assert!(metrics.accounting_snapshot().clients.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[tokio::test]
  async fn client_id_metrics_are_stable_across_reconnect() {
    use std::sync::atomic::Ordering;
    let dir = std::env::temp_dir().join(format!("intrax-client-id-metrics-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let metrics = Arc::new(MetricsRegistry::new());
    let ledger = Arc::new(Ledger::open(&dir).unwrap());
    let mut core = test_core();
    core.metrics = Some(metrics.clone());
    core.ledger = Some(ledger.clone());

    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port: None,
      domain: Some("stable.test".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };

    let (tx, mut rx, task) = spawn_session(&core);
    tx.send(hello_with_client_id(Some("office-nas"))).unwrap();
    match rx.recv().await.unwrap() {
      Message::HelloResponse(r) => assert!(r.error.is_none(), "error={:?}", r.error),
      other => panic!("unexpected {other:?}"),
    }
    tx.send(Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
      .unwrap();
    assert!(matches!(rx.recv().await.unwrap(), Message::TunnelOpened(t) if t.error.is_none()));
    let owner1 = core.sessions().await[0].owner.clone();
    assert_eq!(
      core.sessions().await[0].client_id.as_deref(),
      Some("office-nas")
    );
    assert!(metrics.client("office-nas").is_some());
    assert!(metrics.client(&owner1).is_none());
    metrics
      .client("office-nas")
      .unwrap()
      .bytes_egress
      .fetch_add(100, Ordering::Relaxed);

    drop(tx);
    task.await.unwrap().unwrap();
    assert_eq!(ledger.totals().clients["office-nas"].egress, 100);

    let (tx2, mut rx2, task2) = spawn_session(&core);
    tx2.send(hello_with_client_id(Some("office-nas"))).unwrap();
    match rx2.recv().await.unwrap() {
      Message::HelloResponse(r) => assert!(r.error.is_none(), "error={:?}", r.error),
      other => panic!("unexpected {other:?}"),
    }
    tx2.send(Message::OpenTunnel(OpenTunnel { spec })).unwrap();
    assert!(matches!(rx2.recv().await.unwrap(), Message::TunnelOpened(t) if t.error.is_none()));
    let owner2 = core.sessions().await[0].owner.clone();
    assert_ne!(owner1, owner2);
    metrics
      .client("office-nas")
      .unwrap()
      .bytes_egress
      .fetch_add(50, Ordering::Relaxed);
    drop(tx2);
    task2.await.unwrap().unwrap();

    assert_eq!(ledger.totals().clients["office-nas"].egress, 150);
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[tokio::test]
  async fn client_id_takeover_kicks_old_and_cleans_before_accepting() {
    let metrics = Arc::new(MetricsRegistry::new());
    let mut core = test_core();
    core.metrics = Some(metrics);
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port: None,
      domain: Some("takeover.test".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };

    let (tx1, mut rx1, task1) = spawn_session(&core);
    tx1.send(hello_with_client_id(Some("node-a"))).unwrap();
    match rx1.recv().await.unwrap() {
      Message::HelloResponse(r) => assert!(r.error.is_none()),
      other => panic!("unexpected {other:?}"),
    }
    tx1
      .send(Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
      .unwrap();
    let key = match rx1.recv().await.unwrap() {
      Message::TunnelOpened(t) => {
        assert!(t.error.is_none(), "error={:?}", t.error);
        t.tunnel_key.unwrap()
      }
      other => panic!("unexpected {other:?}"),
    };
    let owner1 = core.sessions().await[0].owner.clone();

    let (tx2, mut rx2, task2) = spawn_session(&core);
    tx2.send(hello_with_client_id(Some("node-a"))).unwrap();
    let resp2 = tokio::time::timeout(std::time::Duration::from_secs(2), rx2.recv())
      .await
      .expect("takeover response timeout")
      .unwrap();
    match resp2 {
      Message::HelloResponse(r) => assert!(r.error.is_none(), "error={:?}", r.error),
      other => panic!("unexpected {other:?}"),
    }
    task1.await.unwrap().unwrap();
    let list = core.sessions().await;
    assert_eq!(list.len(), 1);
    assert_ne!(list[0].owner, owner1);
    assert_eq!(list[0].client_id.as_deref(), Some("node-a"));
    assert!(core.registry.read().await.get(&key).is_none());

    // 旧会话清理完成后，新会话可立即复用同一隧道键。
    tx2.send(Message::OpenTunnel(OpenTunnel { spec })).unwrap();
    let opened = tokio::time::timeout(std::time::Duration::from_secs(2), rx2.recv())
      .await
      .expect("tunnel open timeout")
      .unwrap();
    assert!(matches!(opened, Message::TunnelOpened(t) if t.error.is_none()));
    drop(tx1);
    drop(tx2);
    task2.await.unwrap().unwrap();
  }

  #[tokio::test]
  async fn invalid_client_id_returns_stable_error_code() {
    let mut core = test_core();
    core.metrics = Some(Arc::new(MetricsRegistry::new()));
    let (tx, mut rx, task) = spawn_session(&core);
    tx.send(hello_with_client_id(Some("bad id"))).unwrap();
    match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
      .await
      .expect("error response timeout")
      .unwrap()
    {
      Message::HelloResponse(r) => {
        assert_eq!(
          r.error.as_ref().map(|e| e.code),
          Some(ERR_INVALID_CLIENT_ID)
        );
      }
      other => panic!("unexpected {other:?}"),
    }
    task.await.unwrap().unwrap();
    drop(tx);
  }

  #[tokio::test]
  async fn wait_session_done_reports_timeout_and_completion() {
    let (out_tx, _out_rx) = mpsc::unbounded_channel();
    let kick = Arc::new(tokio::sync::Notify::new());
    let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
    let session = Session {
      session_id: 9,
      client_id: Some("node-x".into()),
      client_key: "node-x".into(),
      protocol_version: ProtocolVersion::CURRENT,
      client_version: None,
      client_platform: None,
      client_transport: None,
      client_cert_fingerprint: None,
      supports_remote_config: false,
      supports_flow_routing: false,
      connected_since: 0,
      outbound: out_tx,
      kick,
      done: done_tx.clone(),
    };
    assert!(!wait_session_done(&session, Duration::from_millis(20)).await);
    done_tx.send(true).unwrap();
    assert!(wait_session_done(&session, Duration::from_millis(20)).await);
  }

  #[tokio::test]
  async fn flow_routing_hint_requires_negotiated_capability_and_follows_service_policy() {
    let core = test_core();
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 9000,
      public_port: None,
      domain: Some("media.route.test".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }
    .with_flow_policy(intrax_core::FlowRoutingPolicy {
      data_transport: intrax_core::DataTransport::Auto,
      traffic_class: intrax_core::TrafficClass::Bulk,
    });
    let key = core
      .registry
      .write()
      .await
      .register(&spec, "owner")
      .unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (done_tx, _) = tokio::sync::watch::channel(false);
    core.clients.write().await.insert(
      "owner".into(),
      Arc::new(Session {
        session_id: 1,
        client_id: None,
        client_key: "owner".into(),
        protocol_version: ProtocolVersion::CURRENT,
        client_version: None,
        client_platform: None,
        client_transport: Some("tcp".into()),
        client_cert_fingerprint: None,
        supports_remote_config: true,
        supports_flow_routing: true,
        connected_since: 0,
        outbound: tx,
        kick: Arc::new(tokio::sync::Notify::new()),
        done: done_tx,
      }),
    );
    let (_sid, _out, pending) = core
      .begin_flow_for_routed(&key, "owner", false)
      .await
      .unwrap();
    let msg = rx.recv().await.unwrap();
    assert!(
      matches!(
        msg,
        Message::OpenFlow(OpenFlow {
          transport_hint: Some(FlowTransportHint::Direct),
          ..
        })
      ),
      "unexpected OpenFlow: {msg:?}"
    );
    drop(pending);
    let (_sid, _out, pending) = core
      .begin_flow_for_routed(&key, "owner", true)
      .await
      .unwrap();
    let msg = rx.recv().await.unwrap();
    assert!(matches!(
      msg,
      Message::OpenFlow(OpenFlow {
        transport_hint: Some(FlowTransportHint::Direct),
        ..
      })
    ));
    drop(pending);

    // 未协商 EXT_FLOW_ROUTING 的旧会话不会收到未知 TLV。
    let (legacy_tx, mut legacy_rx) = mpsc::unbounded_channel();
    let (legacy_done, _) = tokio::sync::watch::channel(false);
    core.clients.write().await.insert(
      "owner".into(),
      Arc::new(Session {
        session_id: 2,
        client_id: None,
        client_key: "owner".into(),
        protocol_version: ProtocolVersion::CURRENT,
        client_version: None,
        client_platform: None,
        client_transport: Some("tcp".into()),
        client_cert_fingerprint: None,
        supports_remote_config: false,
        supports_flow_routing: false,
        connected_since: 0,
        outbound: legacy_tx,
        kick: Arc::new(tokio::sync::Notify::new()),
        done: legacy_done,
      }),
    );
    let (_sid, _out, pending) = core
      .begin_flow_for_routed(&key, "owner", true)
      .await
      .unwrap();
    assert!(matches!(
      legacy_rx.recv().await.unwrap(),
      Message::OpenFlow(OpenFlow {
        transport_hint: None,
        ..
      })
    ));
    drop(pending);
  }

  #[tokio::test]
  async fn audit_and_runtime_metrics_track_lifecycle() {
    let dir = std::env::temp_dir().join(format!("intrax-audit-lifecycle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let audit = AuditLog::open(dir.join("audit.jsonl"), None).unwrap();
    let runtime = Arc::new(RuntimeMetrics::new());
    let mut core = test_core();
    core.metrics = Some(Arc::new(MetricsRegistry::new()));
    core.audit = Some(audit.clone());
    core.runtime = runtime.clone();
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port: None,
      domain: Some("audit.test".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };

    // 握手鉴权失败
    let (bad_tx, mut bad_rx, bad_task) = spawn_session(&core);
    bad_tx
      .send(Message::Hello(intrax_core::msg::Hello {
        version: ProtocolVersion::CURRENT,
        token: "bad".into(),
        capabilities: crate::handshake::client_capabilities(),
        client_id: None,
        client_version: None,
        client_platform: None,
        client_transport: None,
      }))
      .unwrap();
    match bad_rx.recv().await.unwrap() {
      Message::HelloResponse(r) => assert_eq!(r.error.unwrap().code, 1),
      other => panic!("unexpected {other:?}"),
    }
    bad_task.await.unwrap().unwrap();
    // 非法 client_id 错误码 8
    let (id_tx, mut id_rx, id_task) = spawn_session(&core);
    id_tx.send(hello_with_client_id(Some("bad id"))).unwrap();
    match id_rx.recv().await.unwrap() {
      Message::HelloResponse(r) => assert_eq!(r.error.unwrap().code, ERR_INVALID_CLIENT_ID),
      other => panic!("unexpected {other:?}"),
    }
    id_task.await.unwrap().unwrap();
    let snap = runtime.snapshot();
    assert_eq!(snap.handshake_failures_total, 2);
    let rendered = runtime.render_prometheus();
    assert!(rendered.contains("intrax_handshake_failures_total{reason=\"auth\"} 1"));
    assert!(rendered.contains("intrax_handshake_failures_total{reason=\"client_id\"} 1"));

    // 会话 + 隧道生命周期
    let (tx, mut rx, task) = spawn_session(&core);
    tx.send(hello_with_client_id(Some("node-a"))).unwrap();
    assert!(matches!(rx.recv().await.unwrap(), Message::HelloResponse(r) if r.error.is_none()));
    assert_eq!(runtime.snapshot().sessions_online, 1);
    tx.send(Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
      .unwrap();
    assert!(matches!(rx.recv().await.unwrap(), Message::TunnelOpened(t) if t.error.is_none()));
    drop(tx);
    task.await.unwrap().unwrap();
    assert_eq!(runtime.snapshot().sessions_online, 0);
    let actions: Vec<String> = audit
      .query(None, None, 100)
      .into_iter()
      .map(|e| e.action)
      .collect();
    for expected in [
      "session.connect",
      "tunnel.open",
      "tunnel.close",
      "session.disconnect",
    ] {
      assert!(
        actions.iter().any(|a| a == expected),
        "missing {expected}: {actions:?}"
      );
    }

    // 同 client_id 接管
    let (tx1, mut rx1, task1) = spawn_session(&core);
    tx1.send(hello_with_client_id(Some("node-b"))).unwrap();
    assert!(matches!(rx1.recv().await.unwrap(), Message::HelloResponse(r) if r.error.is_none()));
    let (tx2, mut rx2, task2) = spawn_session(&core);
    tx2.send(hello_with_client_id(Some("node-b"))).unwrap();
    match tokio::time::timeout(std::time::Duration::from_secs(2), rx2.recv())
      .await
      .expect("takeover timeout")
      .unwrap()
    {
      Message::HelloResponse(r) => assert!(r.error.is_none()),
      other => panic!("unexpected {other:?}"),
    }
    task1.await.unwrap().unwrap();
    assert_eq!(runtime.snapshot().sessions_online, 1);
    assert_eq!(runtime.snapshot().session_takeovers_total, 1);
    let takeover = audit.query(Some("session.takeover"), None, 10);
    assert_eq!(takeover.len(), 1);
    let disconnect = audit.query(Some("session.disconnect"), None, 10);
    assert!(
      disconnect
        .iter()
        .any(|e| e.detail.as_ref().unwrap()["reason"] == "kicked")
    );
    drop(tx2);
    task2.await.unwrap().unwrap();
    assert_eq!(runtime.snapshot().sessions_online, 0);
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[tokio::test]
  async fn admission_denied_records_quota_reason_metrics() {
    let runtime = Arc::new(RuntimeMetrics::new());
    let limiter = Arc::new(Limiter::from_limits(intrax_core::config::LimitsConfig {
      default: intrax_core::config::LimitSpec {
        daily_egress_bytes: 1,
        ..Default::default()
      },
      client_default: intrax_core::config::LimitSpec::default(),
      clients: [(
        "node-q".to_string(),
        intrax_core::config::LimitSpec {
          daily_egress_bytes: 1,
          ..Default::default()
        },
      )]
      .into_iter()
      .collect(),
      ..Default::default()
    }));
    let mut core = test_core();
    core.limiter = Some(limiter.clone());
    core.runtime = runtime.clone();
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port: None,
      domain: Some("quota.test".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    let (tx, mut rx, task) = spawn_session(&core);
    tx.send(hello_with_client_id(Some("node-q"))).unwrap();
    assert!(matches!(rx.recv().await.unwrap(), Message::HelloResponse(r) if r.error.is_none()));
    tx.send(Message::OpenTunnel(OpenTunnel { spec })).unwrap();
    let key = match rx.recv().await.unwrap() {
      Message::TunnelOpened(t) => t.tunnel_key.unwrap(),
      other => panic!("unexpected {other:?}"),
    };
    let now = now_unix();
    let tunnel_handle = limiter.handle_tunnel(&metrics_id(&key), now);
    assert_eq!(tunnel_handle.status(now).used_today, 0);
    tunnel_handle.record_egress(1, now);
    assert!(core.admission_denied(&key).await);
    let text = runtime.render_prometheus();
    assert!(text.contains("intrax_admission_denied_total{reason=\"tunnel_quota\"} 1"));
    // 客户端配额单独命中（隧道仍有额度时由客户端默认/覆盖限制）
    limiter.set_tunnel(&metrics_id(&key), intrax_core::config::LimitSpec::default());
    let client_handle = limiter.handle_client("node-q", now);
    client_handle.record_egress(1, now);
    assert!(core.admission_denied(&key).await);
    let text = runtime.render_prometheus();
    assert!(text.contains("intrax_admission_denied_total{reason=\"client_quota\"} 1"));
    drop(tx);
    task.await.unwrap().unwrap();
  }

  #[tokio::test]
  async fn legacy_v1_1_session_registers_without_metadata() {
    let core = test_core();
    let (tx, mut rx, task) = spawn_session(&core);
    tx.send(Message::Hello(intrax_core::msg::Hello {
      version: ProtocolVersion { major: 1, minor: 1 },
      token: "t".into(),
      capabilities: crate::handshake::client_capabilities(),
      client_id: None,
      client_version: None,
      client_platform: None,
      client_transport: None,
    }))
    .unwrap();
    match rx.recv().await.unwrap() {
      Message::HelloResponse(r) => {
        assert!(r.error.is_none(), "error={:?}", r.error);
        assert_eq!(r.negotiated_version, ProtocolVersion { major: 1, minor: 1 });
        assert!(r.server_version.is_some());
      }
      other => panic!("unexpected {other:?}"),
    }
    let list = core.sessions().await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].protocol_version, "1.1");
    assert!(list[0].client_version.is_none());
    assert!(list[0].client_platform.is_none());
    assert!(list[0].client_transport.is_none());
    drop(tx);
    task.await.unwrap().unwrap();
  }

  #[tokio::test]
  async fn handshake_auth_failure_rate_limits_by_peer_ip() {
    let core = test_core();
    let ip1 = SocketAddr::from(([10, 0, 0, 1], 40001));
    let ip2 = SocketAddr::from(([10, 0, 0, 2], 40002));
    let auth_error_code = |msg: Message| match msg {
      Message::HelloResponse(r) => r.error.map(|e| e.code),
      other => panic!("unexpected {other:?}"),
    };
    for _ in 0..HANDSHAKE_AUTH_LIMIT {
      let (tx, mut rx, task) = spawn_session_with_peer(&core, Some(ip1));
      tx.send(hello_with_token("bad")).unwrap();
      assert_eq!(auth_error_code(rx.recv().await.unwrap()), Some(1));
      drop(tx);
      task.await.unwrap().unwrap();
    }
    // 封禁后即使 token 正确也返回限速错误码 10
    let (tx, mut rx, task) = spawn_session_with_peer(&core, Some(ip1));
    tx.send(hello_with_token("t")).unwrap();
    assert_eq!(
      auth_error_code(rx.recv().await.unwrap()),
      Some(ERR_AUTH_RATE_LIMITED)
    );
    drop(tx);
    task.await.unwrap().unwrap();
    // 其他 IP 不受影响
    let (tx2, mut rx2, task2) = spawn_session_with_peer(&core, Some(ip2));
    tx2.send(hello_with_token("bad")).unwrap();
    assert_eq!(auth_error_code(rx2.recv().await.unwrap()), Some(1));
    drop(tx2);
    task2.await.unwrap().unwrap();
    let (tx3, mut rx3, task3) = spawn_session_with_peer(&core, Some(ip2));
    tx3.send(hello_with_token("t")).unwrap();
    assert_eq!(auth_error_code(rx3.recv().await.unwrap()), None);
    drop(tx3);
    task3.await.unwrap().unwrap();
    let rendered = core.runtime.render_prometheus();
    assert!(
      rendered.contains("intrax_handshake_failures_total{reason=\"rate_limit\"} 1"),
      "rendered={rendered}"
    );
  }

  #[tokio::test]
  async fn identity_binding_warn_and_enforce_reject_mismatch() {
    use intrax_core::config::{IdentityBind, IdentityConfig};
    let fp = "a".repeat(64);
    let mut core = test_core();
    core.control = ControlReload::new(
      "t".into(),
      IdentityConfig {
        bind: IdentityBind::Warn,
        clients: [("office-nas".to_string(), fp.clone())]
          .into_iter()
          .collect(),
      },
    );
    // warn: 指纹不匹配仍建立会话，记指标
    let (tx, mut rx, task) = spawn_session_with_peer_fp(&core, None, Some("b".repeat(64)));
    tx.send(hello_with_client_id(Some("office-nas"))).unwrap();
    assert!(matches!(rx.recv().await.unwrap(), Message::HelloResponse(r) if r.error.is_none()));
    drop(tx);
    task.await.unwrap().unwrap();
    assert_eq!(core.runtime.snapshot().identity_mismatches_total, 1);
    assert!(
      core
        .runtime
        .render_prometheus()
        .contains("intrax_identity_mismatches_total{reason=\"fingerprint_mismatch\"} 1")
    );

    core.control.set_identity(IdentityConfig {
      bind: IdentityBind::Enforce,
      clients: [("office-nas".to_string(), fp.clone())]
        .into_iter()
        .collect(),
    });
    let (tx, mut rx, task) = spawn_session_with_peer_fp(&core, None, Some("b".repeat(64)));
    tx.send(hello_with_client_id(Some("office-nas"))).unwrap();
    match rx.recv().await.unwrap() {
      Message::HelloResponse(r) => assert_eq!(
        r.error.map(|e| e.code),
        Some(intrax_core::ERR_IDENTITY_MISMATCH)
      ),
      other => panic!("unexpected {other:?}"),
    }
    task.await.unwrap().unwrap();
    // 匹配指纹通过且 SessionInfo 暴露指纹
    let (tx2, mut rx2, task2) = spawn_session_with_peer_fp(&core, None, Some(fp.clone()));
    tx2.send(hello_with_client_id(Some("office-nas"))).unwrap();
    assert!(matches!(rx2.recv().await.unwrap(), Message::HelloResponse(r) if r.error.is_none()));
    let list = core.sessions().await;
    assert_eq!(list.len(), 1);
    assert_eq!(
      list[0].client_cert_fingerprint.as_deref(),
      Some(fp.as_str())
    );
    drop(tx2);
    task2.await.unwrap().unwrap();
    let rendered = core.runtime.render_prometheus();
    assert!(rendered.contains("intrax_handshake_failures_total{reason=\"identity\"} 1"));
  }

  #[tokio::test]
  async fn sessions_list_and_disconnect_notifies() {
    let core = test_core();
    let (tx, _rx) = mpsc::unbounded_channel();
    let kick = Arc::new(tokio::sync::Notify::new());
    let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
    core.clients.write().await.insert(
      "session-1".into(),
      Arc::new(Session {
        session_id: 1,
        client_id: None,
        client_key: "session-1".into(),
        protocol_version: ProtocolVersion::CURRENT,
        client_version: None,
        client_platform: None,
        client_transport: None,
        client_cert_fingerprint: None,
        supports_remote_config: false,
        supports_flow_routing: false,
        connected_since: 0,
        outbound: tx,
        kick: kick.clone(),
        done: done_tx,
      }),
    );
    let list = core.sessions().await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].owner, "session-1");
    assert_eq!(list[0].client_id, None);

    let notified = kick.notified();
    tokio::pin!(notified);
    core.disconnect_session("session-1").await;
    tokio::select! {
      _ = &mut notified => {}
      _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => panic!("kick not notified"),
    }
  }
}
