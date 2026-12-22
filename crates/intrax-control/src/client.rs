use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use intrax_core::capability::EXT_DATA_MUX;
use intrax_core::config::{DataMuxMode, FailbackMode, ServerEndpoint};
use intrax_core::msg::{
  FlowClosed, Hello, OpenFlow, OpenTunnel, Ping, Pong, RemoteConfig, RemoteConfigRejection,
  RemoteConfigResult, TunnelClosed, valid_remote_service_id,
};
use intrax_core::{
  ClientConfig, FlowTransportHint, IntraxError, Message, ProtocolVersion, TunnelKey,
  TunnelSelector, TunnelSpec, TunnelType,
};
use intrax_io::error::IoError;
#[cfg(target_os = "linux")]
use intrax_io::forward::is_peer_disconnect;
use intrax_io::forward::relay_halves;
use intrax_io::transport::{
  ControlChannel, DataOpener, DataRead, DataWrite, Dialer, MuxClientSnapshot,
};
use intrax_metrics::{CountingRead, CountingWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::handshake::client_capabilities;
use crate::server::metrics_id;
use crate::state::{ClientState, ConnectionState, now_unix};
use crate::telemetry::{TelemetryHandle, TelemetrySpanGuard};
use crate::udp::udp_client_bridge;

const REGISTER_RETRIES: u32 = 10;
const REGISTER_RETRY_DELAY: Duration = Duration::from_millis(200);
/// 与 IntraxError::PortConflict 对应的控制面错误码。
const PORT_CONFLICT_CODE: u16 = 4;
/// 同时进行的数据流握手上限（v0.12 并发打开数据流）；超出的打开请求排队等待。
const MAX_CONCURRENT_OPENS: usize = 64;

/// v0.11.3：本地拨号任务的结果。拨号在独立任务中完成，由控制循环在拨号结束后再打开数据流，
/// 因此服务端“数据流已打开”即表示本地目标已接受连接（TCP 主动健康探测依赖这一点）。
/// 拨号成功时交给转发任务的三元组：(本地 socket, 隧道计数, 流守卫)。
type DialConnected = (
  TcpStream,
  Option<Arc<intrax_metrics::Counters>>,
  ClientFlowGuard,
);

struct LocalDial {
  stream_id: u32,
  tunnel_key: TunnelKey,
  tunnel_type: TunnelType,
  transport_hint: Option<FlowTransportHint>,
  /// 成功：见 `DialConnected`；失败：(原因, 流守卫)。
  result: Result<DialConnected, (String, ClientFlowGuard)>,
}

/// v0.12：服务端是否支持客户端发来的 `FlowClosed`（本地拨号失败时免建数据连接）。
///
/// 设计 §2 约定 M1–M4 协议保持 v1.4、不新增 TLV 与能力位，因此按 `HelloResponse.server_version`
/// 判定：`0.12.0+` 视为支持；缺失/无法解析/旧版本一律按旧服务端行为（开流即关传 EOF）。
pub(crate) fn supports_flow_closed(server_version: Option<&str>) -> bool {
  let Some(v) = server_version else {
    return false;
  };
  let mut parts = v.trim().trim_start_matches('v').split('.');
  let major = parts.next().and_then(|p| p.parse::<u64>().ok());
  let minor = parts.next().and_then(|p| p.parse::<u64>().ok());
  match (major, minor) {
    (Some(maj), _) if maj >= 1 => true,
    (Some(0), Some(min)) => min >= 12,
    _ => false,
  }
}

/// v0.11.3：在独立任务中拨号本地目标，结果经通道交回控制循环（不阻塞控制循环）。
#[allow(clippy::too_many_arguments)]
fn spawn_local_dial(
  tx: mpsc::UnboundedSender<LocalDial>,
  stream_id: u32,
  tunnel_key: TunnelKey,
  tunnel_type: TunnelType,
  spec: &TunnelSpec,
  counters: Option<Arc<intrax_metrics::Counters>>,
  guard: ClientFlowGuard,
  timeout: Duration,
  transport_hint: Option<FlowTransportHint>,
) {
  let host = spec.local_host.clone();
  let port = spec.local_port;
  tokio::spawn(async move {
    let outcome = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port))).await;
    let (socket, reason) = match outcome {
      Ok(Ok(socket)) => {
        // 交互式/请求-应答流量（gRPC 双向流、小请求）在本地链路上不要被 Nagle 延迟。
        let _ = socket.set_nodelay(true);
        (Some(socket), None)
      }
      Ok(Err(e)) => (
        None,
        Some(format!("connect local {host}:{port} failed: {e}")),
      ),
      Err(_) => (
        None,
        Some(format!(
          "connect local {host}:{port} timed out after {}s",
          timeout.as_secs()
        )),
      ),
    };
    let result = match socket {
      Some(socket) => Ok((socket, counters, guard)),
      None => Err((reason.unwrap_or_default(), guard)),
    };
    let _ = tx.send(LocalDial {
      stream_id,
      tunnel_key,
      tunnel_type,
      transport_hint,
      result,
    });
  });
}

/// 为数据流读写半部挂上隧道字节计数。
fn counted_halves(
  dr: Box<dyn DataRead>,
  dw: Box<dyn DataWrite>,
  counters: &Option<Arc<intrax_metrics::Counters>>,
) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
  match counters {
    Some(c) => (
      Box::new(CountingRead::new(dr, vec![c.bytes_ingress.clone()])) as Box<dyn DataRead>,
      Box::new(CountingWrite::new(dw, vec![c.bytes_egress.clone()])) as Box<dyn DataWrite>,
    ),
    None => (dr, dw),
  }
}

/// v0.11.3：本地 socket 已连接，启动 tunnel ↔ socket 转发（Linux 上优先 splice 快路径）。
fn spawn_connected_relay(
  stream: Box<dyn intrax_io::transport::DataStream>,
  socket: TcpStream,
  counters: Option<Arc<intrax_metrics::Counters>>,
  flow_guard: ClientFlowGuard,
  fastpath_state: Option<Arc<ClientState>>,
  zero_copy_auto: bool,
  ktls_auto: bool,
) {
  #[allow(unused_mut)]
  let mut stream = stream;
  #[cfg(target_os = "linux")]
  let is_ktls = stream.ktls_stream().is_some();
  #[cfg(not(target_os = "linux"))]
  let is_ktls = false;
  #[cfg(not(target_os = "linux"))]
  let _ = (zero_copy_auto, ktls_auto);
  if let Some(st) = &fastpath_state {
    if is_ktls {
      #[cfg(target_os = "linux")]
      if zero_copy_auto {
        st.record_fastpath_mode(crate::state::ClientFastpathMode::Splice);
      } else {
        #[cfg(target_os = "linux")]
        {
          st.record_fastpath_mode(crate::state::ClientFastpathMode::KtlsCopy);
          st.record_fastpath_fallback(crate::state::ClientFastpathFallback::ZeroCopyOff);
        }
      }
    } else {
      st.record_fastpath_mode(crate::state::ClientFastpathMode::Userspace);
      #[cfg(target_os = "linux")]
      if ktls_auto && st.linux_probe().enabled_ktls {
        st.record_fastpath_fallback(crate::state::ClientFastpathFallback::KtlsUnavailable);
      }
    }
  }
  #[cfg(target_os = "linux")]
  let task_state = fastpath_state;
  tokio::spawn(async move {
    let mut flow_guard = flow_guard;
    #[cfg(target_os = "linux")]
    if zero_copy_auto && let Some(ktls) = stream.ktls_stream() {
      let meters = intrax_io::linux::splice_relay::SpliceMeters {
        tunnel_to_socket: counters
          .as_ref()
          .map(|c| vec![c.bytes_ingress.clone()])
          .unwrap_or_default(),
        socket_to_tunnel: counters
          .as_ref()
          .map(|c| vec![c.bytes_egress.clone()])
          .unwrap_or_default(),
        egress_handles: Vec::new(),
      };
      match intrax_io::linux::splice_relay::relay_splice(ktls, socket, Vec::new(), meters).await {
        Ok(outcome) => {
          if outcome.fell_back
            && let Some(st) = &task_state
          {
            st.record_fastpath_fallback(crate::state::ClientFastpathFallback::SpliceUnsupported);
          }
          flow_guard.succeed();
        }
        Err(e) if is_peer_disconnect(&e) => flow_guard.succeed(),
        Err(e) => tracing::warn!("splice relay failed: {e}"),
      }
      return;
    }
    let (dr, dw) = stream.split();
    let (dr, dw) = counted_halves(dr, dw, &counters);
    match relay_halves(dr, dw, socket, Vec::new()).await {
      Ok(()) => flow_guard.succeed(),
      Err(e) => tracing::warn!("relay failed: {e}"),
    }
  });
}

/// 由 spec 预计算隧道键（与 server 的 metrics_id 对齐）。
pub fn spec_id(spec: &TunnelSpec) -> Option<TunnelKey> {
  let selector = match spec.tunnel_type {
    TunnelType::Tcp | TunnelType::Udp => TunnelSelector::Port(spec.public_port?),
    TunnelType::Http | TunnelType::Https => {
      let raw = spec.domain.as_ref()?;
      let normalized = intrax_core::tunnel::normalize_route_domain(raw).ok()?;
      TunnelSelector::Domain(normalized)
    }
    TunnelType::Ext(_) => return None,
  };
  Some(TunnelKey {
    tunnel_type: spec.tunnel_type,
    selector,
  })
}

/// 面板下发给客户端运行时的命令。
pub enum ClientCommand {
  AddTunnel(TunnelSpec),
  RemoveTunnel(TunnelKey),
  UpdateTunnel(TunnelKey, TunnelSpec),
  Reconnect,
  SwitchServer(String),
}

/// 命令发送句柄。
#[derive(Clone)]
pub struct ClientHandle {
  tx: mpsc::UnboundedSender<ClientCommand>,
}

impl ClientHandle {
  pub fn new(tx: mpsc::UnboundedSender<ClientCommand>) -> Self {
    Self { tx }
  }
  pub fn ensure_running(&self) -> Result<(), String> {
    if self.tx.is_closed() {
      Err("client not running".into())
    } else {
      Ok(())
    }
  }
  pub fn send(&self, command: ClientCommand) -> Result<(), String> {
    self
      .tx
      .send(command)
      .map_err(|_| "client not running".to_string())
  }
  pub fn add_tunnel(&self, spec: TunnelSpec) -> Result<(), String> {
    self.send(ClientCommand::AddTunnel(spec))
  }
  pub fn remove_tunnel(&self, key: TunnelKey) -> Result<(), String> {
    self.send(ClientCommand::RemoveTunnel(key))
  }
  pub fn reconnect(&self) {
    let _ = self.tx.send(ClientCommand::Reconnect);
  }
  pub fn switch_server(&self, name: impl Into<String>) -> Result<(), String> {
    self.send(ClientCommand::SwitchServer(name.into()))
  }
}

/// 客户端流级计数守卫：进入 OpenFlow 时开始，任务结束时写回成功/失败并释放 active_flows。
struct ClientFlowGuard {
  counters: Option<Arc<intrax_metrics::Counters>>,
  failed: bool,
  span: Option<TelemetrySpanGuard>,
}

impl ClientFlowGuard {
  fn start(
    counters: Option<Arc<intrax_metrics::Counters>>,
    span: Option<TelemetrySpanGuard>,
  ) -> Self {
    if let Some(c) = &counters {
      c.flow_started();
    }
    Self {
      counters,
      failed: true,
      span,
    }
  }

  fn succeed(&mut self) {
    self.failed = false;
    if let Some(span) = self.span.as_mut() {
      span.set_failed(false);
    }
  }
}

impl Drop for ClientFlowGuard {
  fn drop(&mut self) {
    if let Some(c) = &self.counters {
      c.flow_ended(self.failed);
    }
    if let Some(mut span) = self.span.take() {
      span.set_failed(self.failed);
    }
  }
}

/// 单次会话结束原因。
enum SessionExit {
  Failback(String),
  Switch(String),
}

fn transport_name(t: intrax_core::Transport) -> &'static str {
  match t {
    intrax_core::Transport::Tcp => "tcp",
    intrax_core::Transport::Quic => "quic",
  }
}

const DEFAULT_FAILBACK_STABLE: Duration = Duration::from_secs(60);

pub struct Client {
  config: ClientConfig,
  config_handle: Option<Arc<std::sync::RwLock<ClientConfig>>>,
  token: Arc<std::sync::RwLock<String>>,
  heartbeat_interval: Duration,
  heartbeat_timeout: Duration,
  failback_after: Duration,
  state: Option<Arc<ClientState>>,
  cmd_rx: Option<mpsc::UnboundedReceiver<ClientCommand>>,
  telemetry: Option<TelemetryHandle>,
  /// 当前期望配置；面板修改和删除在重连后仍然有效。
  desired_specs: std::sync::Mutex<Vec<TunnelSpec>>,
}

impl Client {
  pub fn new(config: ClientConfig) -> Self {
    let desired_specs = config.tunnels.clone();
    let token = Arc::new(std::sync::RwLock::new(config.token.clone()));
    Self {
      config,
      config_handle: None,
      token,
      heartbeat_interval: Duration::from_secs(30),
      heartbeat_timeout: Duration::from_secs(90),
      failback_after: DEFAULT_FAILBACK_STABLE,
      state: None,
      cmd_rx: None,
      telemetry: None,
      desired_specs: std::sync::Mutex::new(desired_specs),
    }
  }

  /// 挂载可选 OpenTelemetry span 导出句柄。
  pub fn with_telemetry(mut self, telemetry: TelemetryHandle) -> Self {
    self.telemetry = Some(telemetry);
    self
  }

  /// 使用共享 token 句柄（客户端 SIGHUP 热轮换注册 token 后新会话生效）。
  pub fn with_token_handle(mut self, token: Arc<std::sync::RwLock<String>>) -> Self {
    self.token = token;
    self
  }

  /// 使用共享配置句柄（SIGHUP 更新多服务端列表/token/data_mux 后下一轮重连生效）。
  pub fn with_config_handle(mut self, config: Arc<std::sync::RwLock<ClientConfig>>) -> Self {
    self.config_handle = Some(config);
    self
  }

  fn current_config(&self) -> ClientConfig {
    self
      .config_handle
      .as_ref()
      .map(|h| h.read().unwrap_or_else(|e| e.into_inner()).clone())
      .unwrap_or_else(|| self.config.clone())
  }

  /// 挂载共享客户端状态（面板可读）。
  pub fn with_state(mut self, state: Arc<ClientState>) -> Self {
    self.state = Some(state);
    self
  }

  /// 挂载命令通道（面板可管理隧道/重连）。
  pub fn with_commands(mut self, rx: mpsc::UnboundedReceiver<ClientCommand>) -> Self {
    self.cmd_rx = Some(rx);
    self
  }

  /// 心跳参数：每 interval 发一次 Ping；timeout 内未收到对端任何消息则断线重连。
  pub fn with_heartbeat(mut self, interval: Duration, timeout: Duration) -> Self {
    self.heartbeat_interval = interval;
    self.heartbeat_timeout = timeout;
    self
  }

  /// 回切稳定探测间隔（默认 60s；测试可缩短）。
  pub fn with_failback_after(mut self, delay: Duration) -> Self {
    self.failback_after = delay;
    self
  }

  fn token_for_server(&self, server: &ServerEndpoint) -> String {
    server
      .token
      .clone()
      .filter(|t| !t.is_empty())
      .unwrap_or_else(|| self.token.read().unwrap_or_else(|e| e.into_inner()).clone())
  }

  fn hello_message(
    &self,
    cfg: &ClientConfig,
    transport: intrax_core::Transport,
    token: String,
  ) -> Message {
    let build = intrax_core::build_info::build_info();
    let mut capabilities = client_capabilities();
    if cfg.data_mux == DataMuxMode::Auto && matches!(transport, intrax_core::Transport::Tcp) {
      capabilities.extensions.insert(EXT_DATA_MUX);
    }
    Message::Hello(Hello {
      version: ProtocolVersion::CURRENT,
      token,
      capabilities,
      client_id: cfg.client_id.clone(),
      client_version: Some(build.version.to_string()),
      client_platform: Some(build.platform()),
      client_transport: Some(transport_name(transport).to_string()),
    })
  }

  #[allow(clippy::too_many_arguments)]
  async fn handle_open_flow(
    &self,
    control: &mut dyn ControlChannel,
    specs: &HashMap<TunnelKey, TunnelSpec>,
    open: OpenFlow,
    dial_tx: &mpsc::UnboundedSender<LocalDial>,
    local_dial_timeout: Duration,
    data_opener: Option<&Arc<dyn DataOpener>>,
    open_limit: &Arc<tokio::sync::Semaphore>,
    mux_refresh_tx: &mpsc::UnboundedSender<()>,
  ) {
    let OpenFlow {
      stream_id,
      tunnel_key,
      transport_hint,
    } = open;
    let Some(spec) = specs.get(&tunnel_key) else {
      tracing::warn!("OpenFlow for unknown tunnel: {tunnel_key:?}");
      return;
    };
    let counters = self
      .state
      .as_ref()
      .and_then(|s| s.metrics().tunnel(&metrics_id(&tunnel_key)));
    let mut flow_span = self.telemetry.as_ref().and_then(|t| t.span("flow.relay"));
    if let Some(span) = flow_span.as_mut() {
      span.add_attr("tunnel", metrics_id(&tunnel_key));
      span.add_attr("stream_id", stream_id.to_string());
    }
    let flow_guard = ClientFlowGuard::start(counters.clone(), flow_span);
    if spec.tunnel_type == TunnelType::Udp {
      // UDP 本地无 TCP 拨号：先开数据流、再桥接（通道提供打开句柄时同样并发打开）。
      let host = spec.local_host.clone();
      let port = spec.local_port;
      if let Some(opener) = data_opener {
        let opener = opener.clone();
        let open_limit = open_limit.clone();
        let mux_refresh = mux_refresh_tx.clone();
        let tunnel_type = spec.tunnel_type;
        tokio::spawn(async move {
          let _permit = open_limit.acquire().await.ok();
          let opened = opener
            .open(stream_id, &tunnel_key, tunnel_type, transport_hint)
            .await;
          let _ = mux_refresh.send(());
          match opened {
            Ok(stream) => {
              let (dr, dw) = stream.split();
              let (dr, dw) = counted_halves(dr, dw, &counters);
              let mut flow_guard = flow_guard;
              if udp_client_bridge(dr, dw, (host.as_str(), port))
                .await
                .is_ok()
              {
                flow_guard.succeed();
              }
            }
            Err(e) => tracing::warn!("open data stream failed: {e}"),
          }
        });
      } else {
        match control
          .open_data(stream_id, &tunnel_key, spec.tunnel_type)
          .await
        {
          Ok(stream) => {
            let (dr, dw) = stream.split();
            let (dr, dw) = counted_halves(dr, dw, &counters);
            tokio::spawn(async move {
              let mut flow_guard = flow_guard;
              if udp_client_bridge(dr, dw, (host.as_str(), port))
                .await
                .is_ok()
              {
                flow_guard.succeed();
              }
            });
          }
          Err(e) => tracing::warn!("open data stream failed: {e}"),
        }
      }
    } else {
      // v0.11.3：先完成本地拨号，拨号结束后由控制循环打开数据流（见 LocalDial）。
      spawn_local_dial(
        dial_tx.clone(),
        stream_id,
        tunnel_key,
        spec.tunnel_type,
        spec,
        counters,
        flow_guard,
        local_dial_timeout,
        transport_hint,
      );
    }
  }

  /// 轻量探测更高优先级 server：仅完成 TLS/Hello 握手后关闭，不影响当前会话。
  async fn probe_server(
    &self,
    cfg: &ClientConfig,
    dialer: &dyn Dialer,
    server: &ServerEndpoint,
  ) -> Result<(), IoError> {
    let transport = cfg.transport_for(server);
    let token = self.token_for_server(server);
    let mut control = dialer.connect_server(server).await?;
    control
      .send(&self.hello_message(cfg, transport, token))
      .await?;
    match control.recv().await? {
      Message::HelloResponse(r) => {
        if let Some(e) = r.error {
          return Err(IoError::Protocol(IntraxError::InvalidData(format!(
            "probe rejected: code={} msg={}",
            e.code, e.message
          ))));
        }
        Ok(())
      }
      _ => Err(IoError::Protocol(IntraxError::InvalidData(
        "probe expected HelloResponse".into(),
      ))),
    }
  }

  /// 永不放弃的运行循环：多服务端按 priority 顺序尝试，连续失败达到阈值后故障转移，
  /// 会话失败后指数退避重连（封顶 failover_backoff_max_secs），握手成功即重置。
  pub async fn run(mut self, dialer: Box<dyn Dialer>) -> Result<(), IoError> {
    if self.current_config().client_id.is_none() {
      tracing::warn!(
        "client_id 未配置：重连后计量将按 session 分段，建议在 client.toml 设置稳定 client_id"
      );
    }
    let mut servers: Vec<ServerEndpoint> = Vec::new();
    let mut current_name: Option<String> = None;
    let mut backoff = Duration::from_secs(1);
    let mut cmd_rx = self.cmd_rx.take();
    let connected = Arc::new(AtomicBool::new(false));
    let mut attempt: u32 = 0;
    let mut fail_streak: u32 = 0;
    loop {
      let cfg = self.current_config();
      let next_servers = cfg.effective_servers();
      if next_servers != servers {
        if let Some(s) = &self.state {
          s.init_servers(&next_servers);
        }
        servers = next_servers;
        if current_name
          .as_ref()
          .is_none_or(|n| !servers.iter().any(|s| &s.name == n))
        {
          current_name = servers.first().map(|s| s.name.clone());
        }
      }
      let max_backoff = Duration::from_secs(cfg.failover_backoff_max_secs.max(1));
      let failover_after = cfg.failover_after_failures.max(1);
      let current_idx = servers
        .iter()
        .position(|s| Some(&s.name) == current_name.as_ref())
        .unwrap_or(0);
      let server = servers[current_idx].clone();
      let better_servers: Vec<ServerEndpoint> = servers[..current_idx]
        .iter()
        .filter(|s| s.priority < server.priority)
        .cloned()
        .collect();
      if let Some(s) = &self.state {
        s.set_server_connecting(&server.name);
        s.set_connection(ConnectionState::Connecting);
      }
      let token = self.token_for_server(&server);
      let result = self
        .session(
          dialer.as_ref(),
          &server,
          &token,
          &mut cmd_rx,
          &connected,
          &better_servers,
        )
        .await;
      let handshake_ok = connected.swap(false, Ordering::Relaxed);
      if let Ok(SessionExit::Failback(name) | SessionExit::Switch(name)) = &result {
        current_name = Some(name.clone());
        attempt = 0;
        fail_streak = 0;
        backoff = Duration::from_secs(1);
        if let Some(s) = &self.state {
          s.clear_tunnels();
          s.inc_reconnect();
          s.set_connection(ConnectionState::Connecting);
        }
        tokio::task::yield_now().await;
        continue;
      }
      if handshake_ok {
        if let Some(s) = &self.state {
          s.mark_server_disconnected(&server.name);
        }
        backoff = Duration::from_secs(1);
        attempt = 0;
        fail_streak = 0;
        if let Err(e) = &result {
          tracing::warn!("session ended: {e}; reconnecting in {backoff:?}");
        }
      } else {
        let err_msg = match &result {
          Ok(SessionExit::Failback(_)) | Ok(SessionExit::Switch(_)) => "switch".to_string(),
          Err(e) => e.to_string(),
        };
        tracing::warn!("connect/session failed: {err_msg}; retry in {backoff:?}");
        attempt = attempt.saturating_add(1);
        fail_streak = fail_streak.saturating_add(1);
        if let Some(s) = &self.state {
          s.mark_server_error(&server.name, &err_msg);
        }
        if servers.len() > 1 && fail_streak >= failover_after {
          let next = (current_idx + 1) % servers.len();
          if let Some(s) = &self.state {
            s.record_failover(&server.name, &servers[next].name, "connect_failed");
          }
          if let Some(mut span) = self.telemetry.as_ref().and_then(|t| t.span("failover")) {
            span.add_attr("from", server.name.clone());
            span.add_attr("to", servers[next].name.clone());
            span.add_attr("reason", "connect_failed");
          }
          tracing::warn!(
            "failover server {} -> {} after {fail_streak} consecutive failures",
            server.name,
            servers[next].name
          );
          current_name = Some(servers[next].name.clone());
          attempt = 0;
          fail_streak = 0;
          backoff = Duration::from_secs(1);
        }
      }
      if let Some(s) = &self.state {
        s.clear_tunnels();
        s.inc_reconnect();
        s.set_connection(ConnectionState::Reconnecting {
          attempt,
          next_in: backoff.as_secs(),
        });
      }
      tokio::time::sleep(backoff).await;
      backoff = (backoff * 2).min(max_backoff);
    }
  }

  async fn session(
    &self,
    dialer: &dyn Dialer,
    server: &ServerEndpoint,
    token: &str,
    cmd_rx: &mut Option<mpsc::UnboundedReceiver<ClientCommand>>,
    connected: &AtomicBool,
    better_servers: &[ServerEndpoint],
  ) -> Result<SessionExit, IoError> {
    let mut session_span = self.telemetry.as_ref().and_then(|t| t.span("session"));
    if let Some(span) = session_span.as_mut() {
      span.add_attr("server", server.name.clone());
      span.add_attr("addr", server.addr.clone());
      span.add_attr("port", server.port.to_string());
    }
    let cfg = self.current_config();
    let transport = cfg.transport_for(server);
    let linux_cfg = cfg.linux;
    let _ = linux_cfg;
    let mut control = dialer.connect_server(server).await?;
    control
      .send(&self.hello_message(&cfg, transport, token.to_string()))
      .await?;
    let resp = match control.recv().await? {
      Message::HelloResponse(r) => r,
      _ => {
        return Err(IoError::Protocol(IntraxError::InvalidData(
          "expected HelloResponse".into(),
        )));
      }
    };
    let session_id = resp.session_id;
    if let Some(span) = session_span.as_mut() {
      span.add_attr("session_id", session_id.to_string());
      span.add_attr("transport", transport_name(transport));
    }
    if let Some(e) = resp.error {
      return Err(IoError::Protocol(IntraxError::InvalidData(format!(
        "handshake rejected: code={} msg={}",
        e.code, e.message
      ))));
    }
    let supports_groups = resp.negotiated_version.minor >= 4;
    // v0.12：服务端 >= 0.12.0 才处理客户端发来的 FlowClosed（不新增协议能力位，按版本判定）。
    let flow_closed_supported = supports_flow_closed(resp.server_version.as_deref());
    let local_dial_timeout = Duration::from_secs(cfg.local_dial_timeout_secs.max(1));
    if let Some(st) = &self.state {
      st.set_mux_snapshot(&MuxClientSnapshot::default());
    }
    if let Some(token) = resp.mux_token
      && cfg.data_mux == DataMuxMode::Auto
      && matches!(transport, intrax_core::Transport::Tcp)
    {
      match control
        .enable_data_mux(
          session_id,
          token,
          cfg.data_mux_connections,
          cfg.data_mux_streams,
        )
        .await
      {
        Ok(()) => tracing::info!("TCP data mux enabled for session {session_id}"),
        Err(e) => {
          tracing::warn!("enable data mux failed: {e}; falling back to per-flow data connections")
        }
      }
    }
    if let Some(st) = &self.state
      && let Some(m) = control.mux_snapshot()
    {
      st.set_mux_snapshot(&m);
    }
    tracing::info!("session established");
    connected.store(true, Ordering::Relaxed);
    if let Some(s) = &self.state {
      s.clear_tunnels();
      s.set_endpoint(&server.addr, server.port, transport_name(transport));
      s.set_peer_info(
        resp.server_version,
        resp.server_platform,
        Some(format!(
          "{}.{}",
          resp.negotiated_version.major, resp.negotiated_version.minor
        )),
      );
      s.mark_server_connected(&server.name);
      s.set_connection(ConnectionState::Connected {
        session_id,
        since: now_unix(),
      });
    }

    let mut specs: HashMap<TunnelKey, TunnelSpec> = HashMap::new();
    let all_specs = self.desired_specs.lock().unwrap().clone();
    let mut remote_pending: Vec<RemoteConfig> = Vec::new();
    let mut pending_open_flows: Vec<OpenFlow> = Vec::new();
    for spec in &all_specs {
      if spec.group.is_some() && !supports_groups {
        tracing::warn!(
          "tunnel group {:?} skipped: server negotiated protocol v1.3 (requires v1.4 + EXT_TUNNEL_GROUP)",
          spec.group
        );
        if let Some(s) = &self.state {
          s.push_event(
            "error",
            "tunnel",
            format!(
              "tunnel group {:?} requires server protocol v1.4+; tunnel not registered",
              spec.group
            ),
          );
        }
        continue;
      }
      control
        .send(&Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
        .await?;
      let mut key_opt = None;
      // 端口冲突（旧会话清理竞态）时退避重试
      for _ in 0..REGISTER_RETRIES {
        match control.recv().await? {
          Message::TunnelOpened(t) => match (t.tunnel_key, t.error) {
            (Some(key), None) => {
              key_opt = Some(key);
              break;
            }
            (None, Some(e)) if e.code == PORT_CONFLICT_CODE => {
              tracing::warn!("port conflict, retrying in {REGISTER_RETRY_DELAY:?}");
              tokio::time::sleep(REGISTER_RETRY_DELAY).await;
              control
                .send(&Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
                .await?;
            }
            (None, Some(e)) => {
              tracing::warn!("tunnel rejected: code={} msg={}", e.code, e.message);
              break;
            }
            _ => {}
          },
          // 注册窗口内仍须回应心跳，避免被对端判定超时
          Message::Ping(Ping { seq }) => {
            control.send(&Message::Pong(Pong { seq })).await?;
          }
          // v0.17：服务端可能在本地隧道注册完成前下发 RemoteConfig，暂存后统一应用。
          Message::RemoteConfig(rc) => {
            remote_pending.push(rc);
          }
          // UDP listener 建好后服务端会立即下发展开流；注册尚未结束，先按序缓存。
          Message::OpenFlow(flow) => {
            pending_open_flows.push(flow);
          }
          _ => {}
        }
      }
      if let Some(key) = key_opt {
        specs.insert(key.clone(), spec.clone());
        if let Some(s) = &self.state {
          let id = metrics_id(&key);
          s.metrics().register_tunnel(&id);
          s.add_tunnel(&id, spec.clone());
        }
        tracing::info!("tunnel registered: {key:?}");
      }
    }

    // 主循环：心跳保活 + 消息处理
    let mut hb = tokio::time::interval(self.heartbeat_interval);
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_seen = tokio::time::Instant::now();
    let mut seq = 0u64;
    let mut ping_at: Option<tokio::time::Instant> = None;
    let mut pending_specs: HashMap<TunnelKey, TunnelSpec> = HashMap::new();
    let local_keys: HashSet<TunnelKey> = all_specs.iter().filter_map(spec_id).collect();
    let mut remote_specs: BTreeMap<String, TunnelSpec> = BTreeMap::new();
    for rc in remote_pending {
      let result = apply_remote_config(
        &mut control,
        rc,
        &mut remote_specs,
        &local_keys,
        &mut specs,
        &mut pending_specs,
        &self.state,
      )
      .await?;
      control.send(&Message::RemoteConfigResult(result)).await?;
    }
    let mut next_failback_at = tokio::time::Instant::now() + self.failback_after;
    // v0.11.3：本地拨号结果通道；发送端随会话存活，任务句柄克隆给每个拨号任务。
    let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<LocalDial>();
    // v0.12：并发打开数据流的句柄。TCP/QUIC 通道返回 Some，打开动作（含 TLS 握手）在独立任务里
    // 进行，会话循环不再被单条 flow 的握手阻塞；没有句柄的通道退回串行打开。
    let data_opener = control.data_opener();
    let open_limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_OPENS));
    // 打开任务完成后通知循环刷新 mux 统计（连接数/已开流数/回退数）；任务本身不能再借用控制通道。
    let (mux_refresh_tx, mut mux_refresh_rx) = mpsc::unbounded_channel::<()>();
    for flow in pending_open_flows {
      self
        .handle_open_flow(
          control.as_mut(),
          &specs,
          flow,
          &dial_tx,
          local_dial_timeout,
          data_opener.as_ref(),
          &open_limit,
          &mux_refresh_tx,
        )
        .await;
    }

    loop {
      let cmd_fut = async {
        match cmd_rx.as_mut() {
          Some(rx) => rx.recv().await,
          None => std::future::pending().await,
        }
      };
      tokio::select! {
        _ = hb.tick() => {
          if last_seen.elapsed() > self.heartbeat_timeout {
            tracing::warn!("heartbeat timeout, reconnecting");
            return Err(IoError::Closed);
          }
          seq += 1;
          ping_at = Some(tokio::time::Instant::now());
          control.send(&Message::Ping(Ping { seq })).await?;
        }
        _ = tokio::time::sleep_until(next_failback_at), if !better_servers.is_empty() && cfg.failback == FailbackMode::Auto => {
          let mut target_ok = None;
          for target in better_servers {
            match tokio::time::timeout(
              Duration::from_secs(10),
              self.probe_server(&cfg, dialer, target),
            )
            .await
            {
              Ok(Ok(())) => {
                target_ok = Some(target.clone());
                break;
              }
              Ok(Err(e)) => tracing::debug!("failback probe {} failed: {e}", target.name),
              Err(_) => tracing::debug!("failback probe {} timed out", target.name),
            }
          }
          if let Some(target) = target_ok {
            if let Some(st) = &self.state {
              st.record_failover(&server.name, &target.name, "failback");
            }
            tracing::info!("failback to higher priority server {}", target.name);
            return Ok(SessionExit::Failback(target.name));
          }
          next_failback_at = tokio::time::Instant::now() + self.failback_after;
        }
        incoming = control.recv() => {
          let msg = match incoming { Ok(m) => m, Err(_) => return Err(IoError::Closed) };
          last_seen = tokio::time::Instant::now();
          match msg {
            Message::OpenFlow(open) => {
              self
                .handle_open_flow(
                  control.as_mut(),
                  &specs,
                  open,
                  &dial_tx,
                  local_dial_timeout,
                  data_opener.as_ref(),
                  &open_limit,
                  &mux_refresh_tx,
                )
                .await;
            }
            Message::Pong(_) => {
              if let Some(t) = ping_at.take()
                && let Some(s) = &self.state
              {
                s.set_pong(t.elapsed().as_millis() as u64);
              }
            }
            Message::TunnelOpened(t) => match (t.tunnel_key, t.error) {
              (Some(key), None) => {
                if let Some(spec) = pending_specs
                  .remove(&key)
                  .or_else(|| specs.get(&key).cloned())
                {
                  specs.insert(key.clone(), spec.clone());
                  if let Some(s) = &self.state {
                    let id = metrics_id(&key);
                    s.metrics().register_tunnel(&id);
                    if remote_specs
                      .values()
                      .any(|rs| spec_id(rs).as_ref() == Some(&key))
                    {
                      s.add_managed_tunnel(&id, spec);
                    } else {
                      s.add_tunnel(&id, spec);
                    }
                  }
                }
                tracing::info!("tunnel registered: {key:?}");
              }
              (_, Some(e)) => {
                tracing::warn!("tunnel open rejected: code={} msg={}", e.code, e.message);
              }
              _ => {}
            },
            Message::Ping(ping) => {
              control.send(&Message::Pong(Pong { seq: ping.seq })).await?;
            }
            Message::RemoteConfig(rc) => {
              let result = apply_remote_config(
                &mut control,
                rc,
                &mut remote_specs,
                &local_keys,
                &mut specs,
                &mut pending_specs,
                &self.state,
              )
              .await?;
              control.send(&Message::RemoteConfigResult(result)).await?;
            }
            _ => {}
          }
        }
        Some(dial) = dial_rx.recv() => {
          // v0.11.3：本地拨号结束后才打开数据流。拨号失败时仍然打开并立即关闭，
          // 用旧版服务端也能识别的 EOF 传递“本地目标不可达”，线协议保持 v1.4 不变。
          let LocalDial {
            stream_id,
            tunnel_key,
            tunnel_type,
            transport_hint,
            result,
          } = dial;
          // mux 状态只能在循环里刷新：打开任务不能再借用控制通道。
          if let Some(st) = &self.state
            && let Some(m) = control.mux_snapshot()
          {
            st.set_mux_snapshot(&m);
          }
          // v0.12：拨号失败且服务端 >= 0.12.0 时直接发送 FlowClosed 结束 pending flow，
          // 不再为失败拨号建立数据连接（旧服务端保持 v0.11.3 的“开流后立即关闭”以传 EOF）。
          let result = match result {
            Err((reason, guard)) if flow_closed_supported => {
              if let Err(e) = control
                .send(&Message::FlowClosed(FlowClosed { stream_id }))
                .await
              {
                tracing::warn!("send flow closed failed: {e}");
              }
              tracing::warn!("{reason}");
              drop(guard);
              continue;
            }
            other => other,
          };
          if let Some(opener) = &data_opener {
            let opener = opener.clone();
            let state = self.state.clone();
            let zero_copy_auto = linux_cfg.zero_copy == intrax_core::config::LinuxToggle::Auto;
            let ktls_auto = linux_cfg.ktls == intrax_core::config::LinuxToggle::Auto;
            let open_limit = open_limit.clone();
            let mux_refresh = mux_refresh_tx.clone();
            tokio::spawn(async move {
              // 并发握手数封顶：突发短连接/HTTP 请求不会同时发起无限多个 TLS 握手。
              let _permit = open_limit.acquire().await.ok();
              let opened = opener
                .open(stream_id, &tunnel_key, tunnel_type, transport_hint)
                .await;
              // 打开后让会话循环读取最新 mux 统计（连接数/已开流数/回退数）。
              let _ = mux_refresh.send(());
              let stream = match opened {
                Ok(stream) => stream,
                Err(e) => {
                  tracing::warn!("open data stream failed: {e}");
                  return;
                }
              };
              match result {
                Ok((socket, counters, guard)) => spawn_connected_relay(
                  stream,
                  socket,
                  counters,
                  guard,
                  state,
                  zero_copy_auto,
                  ktls_auto,
                ),
                // 数据流随作用域结束被关闭（对端读到 EOF），流守卫按失败结算。
                Err((reason, _guard)) => tracing::warn!("{reason}"),
              }
            });
          } else {
            match control.open_data(stream_id, &tunnel_key, tunnel_type).await {
              Ok(stream) => match result {
                Ok((socket, counters, guard)) => spawn_connected_relay(
                  stream,
                  socket,
                  counters,
                  guard,
                  self.state.clone(),
                  linux_cfg.zero_copy == intrax_core::config::LinuxToggle::Auto,
                  linux_cfg.ktls == intrax_core::config::LinuxToggle::Auto,
                ),
                // 数据流随作用域结束被关闭（对端读到 EOF），流守卫按失败结算。
                Err((reason, _guard)) => tracing::warn!("{reason}"),
              },
              Err(e) => tracing::warn!("open data stream failed: {e}"),
            }
          }
        }
        Some(()) = mux_refresh_rx.recv() => {
          if let Some(st) = &self.state
            && let Some(m) = control.mux_snapshot()
          {
            st.set_mux_snapshot(&m);
          }
        }
        maybe = cmd_fut => {
          match maybe {
            Some(ClientCommand::Reconnect) => {
              tracing::info!("reconnect requested by panel");
              return Err(IoError::Closed);
            }
            Some(ClientCommand::SwitchServer(name)) => {
              let cfg = self.current_config();
              if !cfg.effective_servers().iter().any(|s| s.name == name) {
                tracing::warn!("switch server ignored: unknown server {name}");
                continue;
              }
              if let Some(st) = &self.state
                && name != server.name
              {
                st.record_failover(&server.name, &name, "manual");
              }
              tracing::info!("manual switch server {} -> {name}", server.name);
              return Ok(SessionExit::Switch(name));
            }
            Some(ClientCommand::AddTunnel(spec)) => {
              if spec.group.is_some() && !supports_groups {
                tracing::warn!("AddTunnel rejected: tunnel group requires protocol v1.4 server");
                if let Some(s) = &self.state {
                  s.push_event(
                    "error",
                    "tunnel",
                    format!(
                      "tunnel group {:?} requires server protocol v1.4+; tunnel not registered",
                      spec.group
                    ),
                  );
                }
                continue;
              }
              if let Some(k) = spec_id(&spec)
                && remote_specs.values().any(|s| spec_id(s).as_ref() == Some(&k))
              {
                tracing::warn!("AddTunnel rejected: tunnel {} is managed by server", metrics_id(&k));
                if let Some(s) = &self.state {
                  s.push_event(
                    "error",
                    "tunnel",
                    format!("tunnel {} is managed by server service catalog", metrics_id(&k)),
                  );
                }
                continue;
              }
              if let Some(k) = spec_id(&spec) {
                pending_specs.insert(k.clone(), spec.clone());
                let mut desired = self.desired_specs.lock().unwrap();
                desired.retain(|s| spec_id(s).as_ref() != Some(&k));
                desired.push(spec.clone());
              }
              control.send(&Message::OpenTunnel(OpenTunnel { spec })).await?;
            }
            Some(ClientCommand::RemoveTunnel(key)) => {
              if remote_specs.values().any(|s| spec_id(s).as_ref() == Some(&key)) {
                tracing::warn!("RemoveTunnel ignored: tunnel {} is managed by server", metrics_id(&key));
                if let Some(s) = &self.state {
                  s.push_event(
                    "error",
                    "tunnel",
                    format!("tunnel {} is managed by server service catalog", metrics_id(&key)),
                  );
                }
                continue;
              }
              self.desired_specs.lock().unwrap().retain(|s| spec_id(s).as_ref() != Some(&key));
              control
                .send(&Message::TunnelClosed(TunnelClosed {
                  tunnel_key: key.clone(),
                }))
                .await?;
              specs.remove(&key);
              pending_specs.remove(&key);
              if let Some(s) = &self.state {
                s.remove_tunnel(&metrics_id(&key));
              }
            }
            Some(ClientCommand::UpdateTunnel(key, spec)) => {
              if remote_specs.values().any(|s| spec_id(s).as_ref() == Some(&key)) {
                tracing::warn!("UpdateTunnel ignored: tunnel {} is managed by server", metrics_id(&key));
                if let Some(s) = &self.state {
                  s.push_event(
                    "error",
                    "tunnel",
                    format!("tunnel {} is managed by server service catalog", metrics_id(&key)),
                  );
                }
                continue;
              }
              if spec.group.is_some() && !supports_groups {
                tracing::warn!("UpdateTunnel rejected: tunnel group requires protocol v1.4 server");
                if let Some(s) = &self.state {
                  s.push_event(
                    "error",
                    "tunnel",
                    format!(
                      "tunnel group {:?} requires server protocol v1.4+; tunnel not updated",
                      spec.group
                    ),
                  );
                }
                continue;
              }
              {
                let mut desired = self.desired_specs.lock().unwrap();
                desired.retain(|s| spec_id(s).as_ref() != Some(&key));
                desired.push(spec.clone());
              }
              control.send(&Message::TunnelClosed(TunnelClosed { tunnel_key: key.clone() })).await?;
              specs.remove(&key);
              pending_specs.remove(&key);
              if let Some(s) = &self.state { s.remove_tunnel(&metrics_id(&key)); }
              if let Some(next_key) = spec_id(&spec) { pending_specs.insert(next_key, spec.clone()); }
              control.send(&Message::OpenTunnel(OpenTunnel { spec })).await?;
            }
            None => return Err(IoError::Closed),
          }
        }
      }
    }
  }
}

/// v0.17：应用服务端下发的 RemoteConfig，返回 applied/rejected 结果。
/// 远程托管隧道与本地 client.toml 隧道并存；冲突条目整条拒绝且不影响其他条目。
async fn apply_remote_config(
  control: &mut Box<dyn ControlChannel>,
  rc: RemoteConfig,
  remote_specs: &mut BTreeMap<String, TunnelSpec>,
  local_keys: &HashSet<TunnelKey>,
  specs: &mut HashMap<TunnelKey, TunnelSpec>,
  pending_specs: &mut HashMap<TunnelKey, TunnelSpec>,
  state: &Option<Arc<ClientState>>,
) -> Result<RemoteConfigResult, IoError> {
  let revision = rc.revision;
  let mut desired: BTreeMap<String, (TunnelSpec, TunnelKey)> = BTreeMap::new();
  let mut rejected: Vec<RemoteConfigRejection> = Vec::new();
  let mut seen_keys: HashMap<TunnelKey, String> = HashMap::new();
  for entry in rc.services {
    let id = entry.service_id;
    if !valid_remote_service_id(&id) {
      rejected.push(RemoteConfigRejection {
        service_id: id,
        reason: "invalid service id".into(),
      });
      continue;
    }
    if desired.contains_key(&id) {
      rejected.push(RemoteConfigRejection {
        service_id: id,
        reason: "duplicate service id".into(),
      });
      continue;
    }
    if let Err(e) = entry.spec.validate() {
      rejected.push(RemoteConfigRejection {
        service_id: id,
        reason: e.to_string().chars().take(256).collect(),
      });
      continue;
    }
    if !matches!(
      entry.spec.tunnel_type,
      TunnelType::Tcp | TunnelType::Http | TunnelType::Https
    ) {
      rejected.push(RemoteConfigRejection {
        service_id: id,
        reason: "unsupported tunnel type for managed service".into(),
      });
      continue;
    }
    let Some(key) = spec_id(&entry.spec) else {
      rejected.push(RemoteConfigRejection {
        service_id: id,
        reason: "invalid tunnel route (missing public_port/domain)".into(),
      });
      continue;
    };
    if local_keys.contains(&key) {
      rejected.push(RemoteConfigRejection {
        service_id: id,
        reason: format!("conflicts with local tunnel {}", metrics_id(&key)),
      });
      continue;
    }
    if let Some(other) = seen_keys.get(&key) {
      rejected.push(RemoteConfigRejection {
        service_id: id,
        reason: format!("tunnel key conflicts with service {other}"),
      });
      continue;
    }
    seen_keys.insert(key.clone(), id.clone());
    desired.insert(id, (entry.spec, key));
  }

  let mut applied = Vec::new();
  // 删除已不在期望列表中的旧远程服务。
  let old_ids: Vec<String> = remote_specs.keys().cloned().collect();
  for id in old_ids {
    if desired.contains_key(&id) {
      continue;
    }
    if let Some(old_spec) = remote_specs.remove(&id)
      && let Some(old_key) = spec_id(&old_spec)
    {
      control
        .send(&Message::TunnelClosed(TunnelClosed {
          tunnel_key: old_key.clone(),
        }))
        .await?;
      specs.remove(&old_key);
      pending_specs.remove(&old_key);
      if let Some(st) = state {
        st.remove_tunnel(&metrics_id(&old_key));
      }
    }
  }
  for (id, (spec, key)) in desired {
    let unchanged = remote_specs
      .get(&id)
      .is_some_and(|old| old == &spec && spec_id(old).as_ref() == Some(&key));
    if unchanged {
      applied.push(id);
      continue;
    }
    if let Some(old_spec) = remote_specs.remove(&id)
      && let Some(old_key) = spec_id(&old_spec)
    {
      control
        .send(&Message::TunnelClosed(TunnelClosed {
          tunnel_key: old_key.clone(),
        }))
        .await?;
      specs.remove(&old_key);
      pending_specs.remove(&old_key);
      if let Some(st) = state {
        st.remove_tunnel(&metrics_id(&old_key));
      }
    }
    control
      .send(&Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
      .await?;
    specs.insert(key.clone(), spec.clone());
    pending_specs.insert(key.clone(), spec.clone());
    remote_specs.insert(id.clone(), spec.clone());
    if let Some(st) = state {
      let id_key = metrics_id(&key);
      st.metrics().register_tunnel(&id_key);
      st.add_managed_tunnel(&id_key, spec);
    }
    applied.push(id);
  }
  tracing::info!(
    "remote config applied revision={revision} applied={} rejected={}",
    applied.len(),
    rejected.len()
  );
  Ok(RemoteConfigResult {
    revision,
    applied,
    rejected,
  })
}

#[cfg(test)]
mod cmd_tests {
  use super::*;

  #[test]
  fn startup_configuration_keeps_auto_port_tunnels_and_order() {
    let mut automatic = TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: None,
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    let first = automatic.clone();
    automatic.local_port = 80;
    let configured = vec![first, automatic];
    let client = Client::new(ClientConfig {
      tunnels: configured.clone(),
      ..ClientConfig::default()
    });
    assert_eq!(*client.desired_specs.lock().unwrap(), configured);
  }

  #[test]
  fn spec_id_matches_metrics_id() {
    let tcp = TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    let k = spec_id(&tcp).unwrap();
    assert_eq!(metrics_id(&k), "tcp:2222");
  }

  #[test]
  fn handle_sends_commands() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let h = ClientHandle::new(tx);
    h.reconnect();
    assert!(matches!(rx.try_recv(), Ok(ClientCommand::Reconnect)));
    h.switch_server("primary").unwrap();
    assert!(matches!(
      rx.try_recv(),
      Ok(ClientCommand::SwitchServer(name)) if name == "primary"
    ));
  }
}

/// v0.12：数据流并发打开的回归测试。
///
/// 旧实现在会话循环里逐个 `await open_data()`：每条新 flow 的 TLS 握手都排在前一条之后，
/// 握手期间循环既不能处理下一个 OpenFlow，也不能回应服务端 Ping。这里的打开句柄被闸门挂起，
/// 只有全部 flow 同时处于“打开中”且循环已回 Pong 才放行；串行实现永远达不到该条件。
#[cfg(test)]
mod flow_open_tests {
  use super::*;
  use intrax_core::ProtocolVersion;
  use intrax_core::msg::{HelloResponse, OpenFlow, TunnelOpened};
  use intrax_core::tunnel::TunnelSelector;
  use intrax_io::transport::{ControlChannel, DataOpener, DataRead, DataStream, DataWrite};
  use std::collections::VecDeque;
  use std::sync::atomic::{AtomicBool, AtomicUsize};

  /// 打开动作被闸门挂起的句柄，统计同时在进行的打开数。
  struct GatedOpener {
    in_flight: AtomicUsize,
    gate: tokio::sync::watch::Receiver<bool>,
  }

  #[async_trait::async_trait]
  impl DataOpener for GatedOpener {
    async fn open(
      &self,
      _: u32,
      _: &TunnelKey,
      _: TunnelType,
      _: Option<FlowTransportHint>,
    ) -> Result<Box<dyn DataStream>, IoError> {
      self.in_flight.fetch_add(1, Ordering::SeqCst);
      let mut gate = self.gate.clone();
      while !*gate.borrow() {
        if gate.changed().await.is_err() {
          return Err(IoError::Closed);
        }
      }
      Ok(Box::new(EmptyStream))
    }
  }

  /// 立即 EOF 的数据流：中继任务随即正常结束。
  struct EmptyStream;

  #[async_trait::async_trait]
  impl DataStream for EmptyStream {
    async fn read(&mut self, _: &mut [u8]) -> Result<usize, IoError> {
      Ok(0)
    }
    async fn write(&mut self, _: &[u8]) -> Result<(), IoError> {
      Ok(())
    }
    async fn shutdown(&mut self) -> Result<(), IoError> {
      Ok(())
    }

    fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
      (Box::new(EmptyStream), Box::new(EmptyStream))
    }
  }

  #[async_trait::async_trait]
  impl DataRead for EmptyStream {
    async fn read(&mut self, _: &mut [u8]) -> Result<usize, IoError> {
      Ok(0)
    }
  }

  #[async_trait::async_trait]
  impl DataWrite for EmptyStream {
    async fn write(&mut self, _: &[u8]) -> Result<(), IoError> {
      Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), IoError> {
      Ok(())
    }
  }

  /// 脚本化服务端：握手 → 注册隧道 → N 个 OpenFlow → Ping，然后保持连接。
  struct ScriptedControl {
    incoming: VecDeque<Message>,
    outgoing: mpsc::UnboundedSender<Message>,
    opener: Arc<GatedOpener>,
    serial_opens: Arc<AtomicUsize>,
  }

  #[async_trait::async_trait]
  impl ControlChannel for ScriptedControl {
    async fn send(&mut self, msg: &Message) -> Result<(), IoError> {
      self.outgoing.send(msg.clone()).map_err(|_| IoError::Closed)
    }

    async fn recv(&mut self) -> Result<Message, IoError> {
      match self.incoming.pop_front() {
        Some(m) => Ok(m),
        None => std::future::pending().await,
      }
    }

    async fn open_data(
      &mut self,
      _: u32,
      _: &TunnelKey,
      _: TunnelType,
    ) -> Result<Box<dyn DataStream>, IoError> {
      // 通道提供了打开句柄时，会话循环不应再走串行路径。
      self.serial_opens.fetch_add(1, Ordering::SeqCst);
      Err(IoError::Unsupported)
    }

    async fn close(&mut self) -> Result<(), IoError> {
      Ok(())
    }

    fn data_opener(&self) -> Option<Arc<dyn DataOpener>> {
      Some(self.opener.clone())
    }
  }

  struct ScriptedDialer {
    opener: Arc<GatedOpener>,
    serial_opens: Arc<AtomicUsize>,
    outgoing: mpsc::UnboundedSender<Message>,
    key: TunnelKey,
    flows: u32,
    server_version: Option<String>,
  }

  #[async_trait::async_trait]
  impl Dialer for ScriptedDialer {
    async fn connect_control(&self) -> Result<Box<dyn ControlChannel>, IoError> {
      Err(IoError::Unsupported)
    }

    async fn connect_server(&self, _: &ServerEndpoint) -> Result<Box<dyn ControlChannel>, IoError> {
      let mut incoming = VecDeque::new();
      incoming.push_back(Message::HelloResponse(HelloResponse {
        negotiated_version: ProtocolVersion::CURRENT,
        session_id: 1,
        error: None,
        server_version: self.server_version.clone(),
        server_platform: None,
        mux_token: None,
      }));
      incoming.push_back(Message::TunnelOpened(TunnelOpened {
        tunnel_key: Some(self.key.clone()),
        error: None,
      }));
      for stream_id in 1..=self.flows {
        incoming.push_back(Message::OpenFlow(OpenFlow {
          stream_id,
          tunnel_key: self.key.clone(),
          transport_hint: None,
        }));
      }
      incoming.push_back(Message::Ping(Ping { seq: 7 }));
      Ok(Box::new(ScriptedControl {
        incoming,
        outgoing: self.outgoing.clone(),
        opener: self.opener.clone(),
        serial_opens: self.serial_opens.clone(),
      }))
    }
  }

  #[tokio::test]
  async fn data_streams_open_concurrently_without_blocking_the_session_loop() {
    const FLOWS: usize = 8;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = listener.local_addr().unwrap().port();
    // 本地目标：接受连接后立即关闭（拨号成功即可，中继随即 EOF 结束）。
    let accept_task = tokio::spawn(async move { while listener.accept().await.is_ok() {} });

    let client = Client::new(ClientConfig {
      tunnels: vec![TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "127.0.0.1".into(),
        local_port,
        public_port: Some(40000),
        domain: None,
        tls_terminate: false,
        group: None,
        extra: vec![],
      }],
      ..ClientConfig::default()
    });
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let opener = Arc::new(GatedOpener {
      in_flight: AtomicUsize::new(0),
      gate: gate_rx,
    });
    let serial_opens = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let dialer = ScriptedDialer {
      opener: opener.clone(),
      serial_opens: serial_opens.clone(),
      outgoing: tx,
      key: TunnelKey {
        tunnel_type: TunnelType::Tcp,
        selector: TunnelSelector::Port(40000),
      },
      flows: FLOWS as u32,
      server_version: None,
    };
    let server = ServerEndpoint {
      name: "primary".into(),
      addr: "127.0.0.1".into(),
      port: 1,
      priority: 0,
      transport: None,
      token: None,
    };
    let connected = AtomicBool::new(false);
    let session = tokio::spawn(async move {
      let mut cmd_rx = None;
      client
        .session(&dialer, &server, "token", &mut cmd_rx, &connected, &[])
        .await
    });

    // 全部 flow 同时在打开中，且循环在打开被挂起期间已经回应了服务端 Ping。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut ponged = false;
    loop {
      if ponged && opener.in_flight.load(Ordering::SeqCst) >= FLOWS {
        break;
      }
      assert!(
        tokio::time::Instant::now() < deadline,
        "flows did not open concurrently (in_flight={}, ponged={ponged})",
        opener.in_flight.load(Ordering::SeqCst)
      );
      tokio::select! {
        m = rx.recv() => {
          if matches!(m, Some(Message::Pong(p)) if p.seq == 7) {
            ponged = true;
          }
        }
        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
      }
    }
    assert_eq!(serial_opens.load(Ordering::SeqCst), 0);
    let _ = gate_tx.send(true);
    session.abort();
    accept_task.abort();
  }

  struct RecordingUdpOpener {
    opened: std::sync::Arc<std::sync::Mutex<Vec<u32>>>,
    hints: std::sync::Arc<std::sync::Mutex<Vec<Option<FlowTransportHint>>>>,
  }

  #[async_trait::async_trait]
  impl DataOpener for RecordingUdpOpener {
    async fn open(
      &self,
      stream_id: u32,
      _: &TunnelKey,
      _: TunnelType,
      transport_hint: Option<FlowTransportHint>,
    ) -> Result<Box<dyn DataStream>, IoError> {
      self
        .opened
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(stream_id);
      self
        .hints
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(transport_hint);
      Ok(Box::new(EmptyStream))
    }
  }

  struct MultiTunnelControl {
    incoming: VecDeque<Message>,
    opener: Arc<RecordingUdpOpener>,
  }

  #[async_trait::async_trait]
  impl ControlChannel for MultiTunnelControl {
    async fn send(&mut self, _: &Message) -> Result<(), IoError> {
      Ok(())
    }

    async fn recv(&mut self) -> Result<Message, IoError> {
      match self.incoming.pop_front() {
        Some(msg) => Ok(msg),
        None => std::future::pending().await,
      }
    }

    async fn open_data(
      &mut self,
      _: u32,
      _: &TunnelKey,
      _: TunnelType,
    ) -> Result<Box<dyn DataStream>, IoError> {
      Err(IoError::Unsupported)
    }

    async fn close(&mut self) -> Result<(), IoError> {
      Ok(())
    }

    fn data_opener(&self) -> Option<Arc<dyn DataOpener>> {
      Some(self.opener.clone())
    }
  }

  struct RegistrationOpenFlowDialer {
    incoming: Vec<Message>,
    opener: Arc<RecordingUdpOpener>,
  }

  #[async_trait::async_trait]
  impl Dialer for RegistrationOpenFlowDialer {
    async fn connect_control(&self) -> Result<Box<dyn ControlChannel>, IoError> {
      Err(IoError::Unsupported)
    }

    async fn connect_server(&self, _: &ServerEndpoint) -> Result<Box<dyn ControlChannel>, IoError> {
      Ok(Box::new(MultiTunnelControl {
        incoming: self.incoming.iter().cloned().collect(),
        opener: self.opener.clone(),
      }))
    }
  }

  #[tokio::test]
  async fn udp_open_flows_arriving_during_registration_are_buffered() {
    const TUNNELS: usize = 16;
    const RECONNECTS: usize = 30;

    let specs: Vec<TunnelSpec> = (0..TUNNELS)
      .map(|i| TunnelSpec {
        tunnel_type: TunnelType::Udp,
        local_host: "127.0.0.1".into(),
        local_port: 9,
        public_port: Some(41000 + i as u16),
        domain: None,
        tls_terminate: false,
        group: None,
        extra: vec![],
      })
      .collect();
    let keys: Vec<TunnelKey> = (0..TUNNELS)
      .map(|i| TunnelKey {
        tunnel_type: TunnelType::Udp,
        selector: TunnelSelector::Port(41000 + i as u16),
      })
      .collect();

    let mut incoming = vec![Message::HelloResponse(HelloResponse {
      negotiated_version: ProtocolVersion::CURRENT,
      session_id: 1,
      error: None,
      server_version: Some("0.19.0".into()),
      server_platform: None,
      mux_token: None,
    })];
    // T0、T1 先完成；之后每次注册下一个 UDP 隧道时都会夹带前一条隧道的 OpenFlow。
    for i in 0..TUNNELS {
      incoming.push(Message::TunnelOpened(TunnelOpened {
        tunnel_key: Some(keys[i].clone()),
        error: None,
      }));
      if i >= 1 {
        incoming.push(Message::OpenFlow(OpenFlow {
          stream_id: (i - 1) as u32,
          tunnel_key: keys[i - 1].clone(),
          transport_hint: None,
        }));
      }
    }
    incoming.push(Message::OpenFlow(OpenFlow {
      stream_id: (TUNNELS - 1) as u32,
      tunnel_key: keys[TUNNELS - 1].clone(),
      transport_hint: None,
    }));

    for _ in 0..RECONNECTS {
      let opened = Arc::new(std::sync::Mutex::new(Vec::new()));
      let opener = Arc::new(RecordingUdpOpener {
        opened: opened.clone(),
        hints: Arc::new(std::sync::Mutex::new(Vec::new())),
      });
      let client = Client::new(ClientConfig {
        tunnels: specs.clone(),
        ..ClientConfig::default()
      });
      let dialer = RegistrationOpenFlowDialer {
        incoming: incoming.clone(),
        opener,
      };
      let server = ServerEndpoint {
        name: "primary".into(),
        addr: "127.0.0.1".into(),
        port: 1,
        priority: 0,
        transport: None,
        token: None,
      };
      let connected = AtomicBool::new(false);
      let session = tokio::spawn(async move {
        let mut cmd_rx = None;
        client
          .session(&dialer, &server, "token", &mut cmd_rx, &connected, &[])
          .await
      });
      let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
      loop {
        if opened.lock().unwrap_or_else(|e| e.into_inner()).len() == TUNNELS {
          break;
        }
        assert!(
          tokio::time::Instant::now() < deadline,
          "UDP OpenFlow buffered during registration was lost"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
      }
      let mut ids = opened.lock().unwrap_or_else(|e| e.into_inner()).clone();
      ids.sort_unstable();
      assert_eq!(ids, (0..TUNNELS as u32).collect::<Vec<_>>());
      session.abort();
    }
  }

  #[tokio::test]
  async fn open_flow_transport_hint_is_forwarded_to_data_opener() {
    let key = TunnelKey {
      tunnel_type: TunnelType::Udp,
      selector: TunnelSelector::Port(41100),
    };
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Udp,
      local_host: "127.0.0.1".into(),
      local_port: 9,
      public_port: Some(41100),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    let specs = HashMap::from([(key.clone(), spec)]);
    let hints = Arc::new(std::sync::Mutex::new(Vec::new()));
    let opener = Arc::new(RecordingUdpOpener {
      opened: Arc::new(std::sync::Mutex::new(Vec::new())),
      hints: hints.clone(),
    });
    let mut control = MultiTunnelControl {
      incoming: VecDeque::new(),
      opener: opener.clone(),
    };
    let client = Client::new(ClientConfig::default());
    let (dial_tx, _dial_rx) = mpsc::unbounded_channel();
    let (mux_tx, _mux_rx) = mpsc::unbounded_channel();
    let open_limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_OPENS));
    let data_opener: Arc<dyn DataOpener> = opener;
    client
      .handle_open_flow(
        &mut control,
        &specs,
        OpenFlow {
          stream_id: 7,
          tunnel_key: key,
          transport_hint: Some(FlowTransportHint::MuxBulk),
        },
        &dial_tx,
        Duration::from_secs(1),
        Some(&data_opener),
        &open_limit,
        &mux_tx,
      )
      .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    loop {
      if !hints.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
        break;
      }
      assert!(tokio::time::Instant::now() < deadline);
      tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
      *hints.lock().unwrap_or_else(|e| e.into_inner()),
      vec![Some(FlowTransportHint::MuxBulk)]
    );
  }

  #[test]
  fn flow_closed_supported_only_for_v012_plus() {
    assert!(!supports_flow_closed(None));
    assert!(!supports_flow_closed(Some("")));
    assert!(!supports_flow_closed(Some("garbage")));
    assert!(!supports_flow_closed(Some("0.11.3")));
    assert!(!supports_flow_closed(Some("0.11.99")));
    assert!(supports_flow_closed(Some("0.12.0")));
    assert!(supports_flow_closed(Some("0.12.5")));
    assert!(supports_flow_closed(Some("v0.12.0")));
    assert!(supports_flow_closed(Some("1.0.0")));
  }

  /// 拨号失败场景：本地目标指向不可达的 TEST-NET-1（192.0.2.1:9，1 秒超时即失败）。
  async fn run_dial_failure(
    server_version: Option<&str>,
  ) -> (
    Vec<Message>,
    Arc<GatedOpener>,
    tokio::task::JoinHandle<Result<SessionExit, IoError>>,
    mpsc::UnboundedReceiver<Message>,
  ) {
    let client = Client::new(ClientConfig {
      tunnels: vec![TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "192.0.2.1".into(),
        local_port: 9,
        public_port: Some(40001),
        domain: None,
        tls_terminate: false,
        group: None,
        extra: vec![],
      }],
      local_dial_timeout_secs: 1,
      ..ClientConfig::default()
    });
    let (_gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let opener = Arc::new(GatedOpener {
      in_flight: AtomicUsize::new(0),
      gate: gate_rx,
    });
    let serial_opens = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let dialer = ScriptedDialer {
      opener: opener.clone(),
      serial_opens: serial_opens.clone(),
      outgoing: tx,
      key: TunnelKey {
        tunnel_type: TunnelType::Tcp,
        selector: TunnelSelector::Port(40001),
      },
      flows: 1,
      server_version: server_version.map(str::to_string),
    };
    let server = ServerEndpoint {
      name: "primary".into(),
      addr: "127.0.0.1".into(),
      port: 1,
      priority: 0,
      transport: None,
      token: None,
    };
    let connected = AtomicBool::new(false);
    let session = tokio::spawn(async move {
      let mut cmd_rx = None;
      client
        .session(&dialer, &server, "token", &mut cmd_rx, &connected, &[])
        .await
    });
    let mut msgs = Vec::new();
    // 收集握手阶段消息（Hello/OpenTunnel）；随后拨号 1 秒超时。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
      match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
        Ok(Some(m)) => {
          let done = matches!(m, Message::FlowClosed(_));
          msgs.push(m);
          if done {
            break;
          }
        }
        Ok(None) => break,
        Err(_) => {
          if opener.in_flight.load(Ordering::SeqCst) > 0 {
            // 旧服务端路径：已开始打开数据流（opener 被调用）。
            break;
          }
        }
      }
    }
    (msgs, opener, session, rx)
  }

  #[tokio::test]
  async fn dial_failure_sends_flow_closed_to_v012_server_without_data_stream() {
    let (msgs, opener, session, _rx) = run_dial_failure(Some(env!("CARGO_PKG_VERSION"))).await;
    assert!(
      msgs
        .iter()
        .any(|m| matches!(m, Message::FlowClosed(fc) if fc.stream_id == 1)),
      "expected FlowClosed(1), got {msgs:?}"
    );
    assert_eq!(
      opener.in_flight.load(Ordering::SeqCst),
      0,
      "data stream must not be opened on dial failure with v0.12+ server"
    );
    session.abort();
  }

  #[tokio::test]
  async fn dial_failure_keeps_open_then_close_for_old_server() {
    let (msgs, opener, session, _rx) = run_dial_failure(Some("0.11.3")).await;
    assert!(
      !msgs.iter().any(|m| matches!(m, Message::FlowClosed(_))),
      "old server must not receive client FlowClosed, got {msgs:?}"
    );
    assert_eq!(
      opener.in_flight.load(Ordering::SeqCst),
      1,
      "old server keeps v0.11.3 open-then-close data stream behavior"
    );
    session.abort();
  }
}
