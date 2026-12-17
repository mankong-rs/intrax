use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use intrax_core::msg::{
  FlowClosed, HelloResponse, OpError, OpenFlow, OpenTunnel, Ping, Pong, TunnelClosed, TunnelOpened,
};
use intrax_core::{
  IntraxError, Message, ProtocolVersion, ServerConfig, TunnelKey, TunnelSelector, TunnelType,
};
use intrax_io::error::IoError;
use intrax_io::forward::relay_halves;
use intrax_io::limiter::{Admission, LimitedRead, Limiter, now_unix};
use intrax_io::transport::{
  ControlAcceptor, ControlChannel, DataAcceptor, DataRead, DataStream, DataWrite,
};
use intrax_metrics::ledger::Ledger;
use intrax_metrics::{CountingRead, CountingWrite, MetricsRegistry};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;

use crate::handshake::negotiate_hello;
use crate::registry::TunnelRegistry;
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

type PendingFlows = Arc<Mutex<HashMap<u32, (String, oneshot::Sender<Box<dyn DataStream>>)>>>;
type Routes = Arc<RwLock<HashMap<String, (TunnelKey, bool)>>>;

/// 一个在线客户端会话。
pub struct Session {
  pub session_id: u64,
  pub connected_since: u64,
  pub outbound: mpsc::UnboundedSender<Message>,
  pub kick: Arc<tokio::sync::Notify>,
}
type Clients = Arc<RwLock<HashMap<String, Arc<Session>>>>;

/// 会话快照（面板用）。
#[derive(serde::Serialize)]
pub struct SessionInfo {
  pub owner: String,
  pub session_id: u64,
  pub connected_since: u64,
  pub tunnels: Vec<String>,
}

#[derive(Clone)]
pub struct ServerCore {
  token: String,
  registry: Arc<RwLock<TunnelRegistry>>,
  pending: PendingFlows,
  stream_id: Arc<AtomicU64>,
  session_id: Arc<AtomicU64>,
  clients: Clients,
  routes: Routes,
  http_port: Option<u16>,
  https_port: Option<u16>,
  https_cert_path: String,
  https_key_path: String,
  metrics: Option<Arc<MetricsRegistry>>,
  /// 持久化账本；存在时断线回收会先把计数落账再清理。
  ledger: Option<Arc<Ledger>>,
  /// HTTPS 终结模式的 TLS 接受器（公网访客无客户端证书，独立于控制面配置）。
  terminator: Option<Arc<TlsAcceptor>>,
  limiter: Option<Arc<Limiter>>,
  listeners: Arc<Mutex<HashMap<TunnelKey, tokio::task::AbortHandle>>>,
  bind: String,
  client_slots: Arc<tokio::sync::Semaphore>,
  max_flows_per_client: usize,
  active_flows: Arc<std::sync::Mutex<HashMap<String, u32>>>,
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

impl ServerCore {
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
    self.terminator.clone()
  }

  /// 按域名查 7 层路由，返回 (隧道键, 是否 TLS 终结)。
  pub async fn route_for(&self, host: &str) -> Option<(TunnelKey, bool)> {
    self.routes.read().await.get(host).cloned()
  }

  /// 该隧道是否因配额被拒。
  pub fn admission_denied(&self, key: &TunnelKey) -> bool {
    match &self.limiter {
      Some(l) => matches!(
        l.check_admission(&metrics_id(key), now_unix()),
        Admission::DenyQuota
      ),
      None => false,
    }
  }

  /// 分配流 ID、登记 pending、经客户端 outbound 发 OpenFlow，返回 (sid, outbound, rx)。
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
    let outbound = self
      .clients
      .read()
      .await
      .get(&owner)
      .map(|s| s.outbound.clone())
      .ok_or(IoError::Closed)?;
    let sid = self.stream_id.fetch_add(1, Ordering::Relaxed) as u32;
    let (tx, rx) = oneshot::channel();
    self.pending.lock().await.insert(sid, (owner.clone(), tx));
    let _ = outbound.send(Message::OpenFlow(OpenFlow {
      stream_id: sid,
      tunnel_key: key.clone(),
    }));
    Ok((sid, outbound, rx))
  }

  /// 完整流生命周期：OpenFlow → 等待数据流 → 前缀转发 → FlowClosed。
  pub async fn handle_flow<S>(&self, key: TunnelKey, socket: S, prefix: Vec<u8>)
  where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
  {
    let id = metrics_id(&key);
    if self.admission_denied(&key) {
      tracing::warn!("admission denied (quota) for {id}");
      return;
    }
    let owner = self
      .registry
      .read()
      .await
      .get(&key)
      .map(|s| s.owner.clone());
    let Some(owner) = owner else {
      tracing::warn!("flow for unregistered tunnel {id}");
      return;
    };
    {
      let mut a = self.active_flows.lock().unwrap();
      let n = a.entry(owner.clone()).or_insert(0);
      if *n as usize >= self.max_flows_per_client {
        tracing::warn!("flow cap reached for {owner}");
        return;
      }
      *n += 1;
    }
    let _guard = FlowGuard {
      map: self.active_flows.clone(),
      owner: owner.clone(),
    };
    let (sid, outbound, rx) = match self.begin_flow(&key).await {
      Ok(v) => v,
      Err(e) => {
        tracing::warn!("begin flow for {key:?} failed: {e}");
        return;
      }
    };
    let (tcounters, ccounters) = match self.metrics.as_ref() {
      Some(m) => (m.tunnel(&id), m.client(&owner)),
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
      _ => {
        if let Some(c) = &tcounters {
          c.flow_ended(true);
        }
        if let Some(c) = &ccounters {
          c.flow_ended(true);
        }
        self.pending.lock().await.remove(&sid);
        tracing::warn!("flow {sid} timed out waiting data stream");
        return;
      }
    };
    let (dr, dw) = stream.split();
    let (egress_targets, ingress_targets) =
      count_targets(tcounters.as_deref(), ccounters.as_deref());
    let dr: Box<dyn DataRead> = match &self.limiter {
      Some(l) => Box::new(LimitedRead::new(
        dr,
        l.handle(&id, now_unix()),
        egress_targets,
      )),
      None => Box::new(CountingRead::new(dr, egress_targets)),
    };
    let dw: Box<dyn DataWrite> = Box::new(CountingWrite::new(dw, ingress_targets));
    let res = relay_halves(dr, dw, socket, prefix).await;
    if let Some(c) = &tcounters {
      c.flow_ended(res.is_err());
    }
    if let Some(c) = &ccounters {
      c.flow_ended(res.is_err());
    }
    let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
  }

  async fn handle_control(self, mut control: Box<dyn ControlChannel>) -> Result<(), IoError> {
    let hello = match control.recv().await? {
      Message::Hello(h) => h,
      _ => {
        return Err(IoError::Protocol(IntraxError::InvalidData(
          "expected Hello".into(),
        )));
      }
    };
    let (version, _caps) = match negotiate_hello(&self.token, &hello) {
      Ok(r) => (r.version, r.capabilities),
      Err(e) => {
        let _ = control
          .send(&Message::HelloResponse(HelloResponse {
            negotiated_version: ProtocolVersion::CURRENT,
            session_id: 0,
            error: Some(OpError {
              code: e.code(),
              message: e.to_string(),
            }),
          }))
          .await;
        return Ok(());
      }
    };
    let session_id = self.session_id.fetch_add(1, Ordering::Relaxed);
    let permit = self.client_slots.clone().try_acquire_owned();
    if permit.is_err() {
      let _ = control
        .send(&Message::HelloResponse(HelloResponse {
          negotiated_version: ProtocolVersion::CURRENT,
          session_id: 0,
          error: Some(OpError {
            code: 6,
            message: "too many clients".into(),
          }),
        }))
        .await;
      return Ok(());
    }
    let _client_slot = permit.map_err(|_| IoError::Closed)?;
    control
      .send(&Message::HelloResponse(HelloResponse {
        negotiated_version: version,
        session_id,
        error: None,
      }))
      .await?;

    let owner = format!("session-{session_id}");
    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel();
    let kick = Arc::new(tokio::sync::Notify::new());
    self.clients.write().await.insert(
      owner.clone(),
      Arc::new(Session {
        session_id,
        connected_since: crate::state::now_unix(),
        outbound: outbound_tx.clone(),
        kick: kick.clone(),
      }),
    );
    if let Some(m) = &self.metrics {
      m.register_client(owner.clone());
    }

    let result: Result<(), IoError> = async {
      loop {
        tokio::select! {
          incoming = control.recv() => {
            let msg = match incoming { Ok(m) => m, Err(_) => break };
            match msg {
              Message::OpenTunnel(OpenTunnel { spec }) => {
                match self.registry.write().await.register(&spec, &owner) {
                  Ok(key) => {
                    let spawn: Result<(), IoError> = match &key.selector {
                      TunnelSelector::Port(port) => {
                        if spec.tunnel_type == TunnelType::Udp {
                          self.spawn_udp_listener(key.clone(), *port).await
                        } else {
                          self.spawn_tcp_listener(key.clone(), *port).await
                        }
                      }
                      TunnelSelector::Domain(d) => {
                        self
                          .routes
                          .write()
                          .await
                          .insert(d.to_ascii_lowercase(), (key.clone(), spec.tls_terminate));
                        Ok(())
                      }
                    };
                    match spawn {
                      Ok(()) => {
                        if let Some(m) = &self.metrics {
                          m.register_tunnel(metrics_id(&key));
                        }
                        control
                          .send(&Message::TunnelOpened(TunnelOpened {
                            tunnel_key: Some(key),
                            error: None,
                          }))
                          .await?;
                      }
                      Err(e) => {
                        if let TunnelSelector::Domain(d) = &key.selector {
                          self.routes.write().await.remove(&d.to_ascii_lowercase());
                        }
                        self.registry.write().await.unregister(&key);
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
                  .get(&tunnel_key)
                  .map(|s| s.owner == owner)
                  .unwrap_or(false);
                if !owns {
                  tracing::warn!("tunnel close ignored: owner mismatch {tunnel_key:?}");
                } else {
                  if let TunnelSelector::Domain(d) = &tunnel_key.selector {
                    self.routes.write().await.remove(&d.to_ascii_lowercase());
                  }
                  self.abort_listener(&tunnel_key).await;
                  self.registry.write().await.unregister(&tunnel_key);
                  self.retire_tunnel_metrics(&tunnel_key);
                  self.flush_ledger_after_retire();
                }
              }
              Message::Ping(Ping { seq }) => {
                control.send(&Message::Pong(Pong { seq })).await?;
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
            break;
          }
        }
      }
      Ok(())
    }
    .await;

    // 会话断连：清理 clients / pending / 注册表 / 路由表
    self.clients.write().await.remove(&owner);
    self.pending.lock().await.retain(|_, (o, _)| o != &owner);
    let removed = self.registry.write().await.unregister_owner(&owner);
    for key in removed {
      if let TunnelSelector::Domain(d) = &key.selector {
        let lower = d.to_ascii_lowercase();
        let mut routes = self.routes.write().await;
        if let Some((k, _)) = routes.get(&lower)
          && k == &key
        {
          routes.remove(&lower);
        }
      }
      self.abort_listener(&key).await;
      self.retire_tunnel_metrics(&key);
    }
    self.retire_client_metrics(&owner);
    self.flush_ledger_after_retire();
    result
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
    let listener = TcpListener::bind(("0.0.0.0", port)).await.map_err(|e| {
      tracing::warn!("bind tunnel port {port} failed: {e}");
      IoError::Io(e)
    })?;
    let core = self.clone();
    let k = key.clone();
    let handle = tokio::spawn(async move {
      loop {
        let (socket, _) = match listener.accept().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        let core = core.clone();
        let key = k.clone();
        tokio::spawn(async move {
          core.handle_flow(key, socket, Vec::new()).await;
        });
      }
    })
    .abort_handle();
    self.listeners.lock().await.insert(key, handle);
    Ok(())
  }

  async fn spawn_udp_listener(&self, key: TunnelKey, port: u16) -> Result<(), IoError> {
    let udp = UdpSocket::bind(("0.0.0.0", port)).await.map_err(|e| {
      tracing::warn!("bind udp port {port} failed: {e}");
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
      let owner = core.registry.read().await.get(&k).map(|s| s.owner.clone());
      let (tcounters, ccounters) = match core.metrics.as_ref() {
        Some(m) => (
          m.tunnel(&metrics_id(&k)),
          owner.as_deref().and_then(|o| m.client(o)),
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
      let limit_handle = core
        .limiter
        .as_ref()
        .map(|l| l.handle(&metrics_id(&k), now_unix()));
      let res = udp_tunnel_server(udp, dr, dw, limit_handle).await;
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
    let config_max_clients = config.max_clients;
    let config_max_flows = config.max_connections_per_client;
    Self {
      core: ServerCore {
        token: config.token,
        registry: Arc::new(RwLock::new(TunnelRegistry::new())),
        pending: Arc::new(Mutex::new(HashMap::new())),
        stream_id: Arc::new(AtomicU64::new(1)),
        session_id: Arc::new(AtomicU64::new(1)),
        clients: Arc::new(RwLock::new(HashMap::new())),
        routes: Arc::new(RwLock::new(HashMap::new())),
        http_port: config.http_port,
        https_port: config.https_port,
        https_cert_path: config.https_cert_path,
        https_key_path: config.https_key_path,
        metrics: None,
        ledger: None,
        terminator: None,
        limiter: None,
        listeners: Arc::new(Mutex::new(HashMap::new())),
        bind: config.bind.clone(),
        client_slots: Arc::new(tokio::sync::Semaphore::new(config_max_clients)),
        max_flows_per_client: config_max_flows,
        active_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
      },
    }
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

  /// 暴露核心句柄（供面板读取/操作会话）。
  pub fn core_handle(&self) -> ServerCore {
    self.core.clone()
  }

  /// 挂载 HTTPS 终结模式的 TLS 接受器（面向公网访客，不要求客户端证书）。
  pub fn with_tls_terminator(mut self, acceptor: TlsAcceptor) -> Self {
    self.core.terminator = Some(Arc::new(acceptor));
    self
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
    let core = self.core.clone();
    tokio::spawn(async move {
      loop {
        let (sid, key, stream) = match data_accept.accept_data().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        let entry = core.pending.lock().await.remove(&sid);
        if let Some((owner, tx)) = entry {
          let owned = core
            .registry
            .read()
            .await
            .get(&key)
            .map(|s| s.owner == owner)
            .unwrap_or(false);
          if owned {
            let _ = tx.send(stream);
          } else {
            tracing::warn!("data stream {sid} owner mismatch; dropped");
          }
        }
      }
    });

    if let Some(port) = self.core.http_port {
      let core = self.core.clone();
      let bind = self.core.bind.clone();
      tokio::spawn(async move {
        crate::http::http_router(port, bind, core).await;
      });
    }
    if let Some(port) = self.core.https_port {
      let core = self.core.clone();
      let bind = self.core.bind.clone();
      tokio::spawn(async move {
        crate::https::https_router(port, bind, core).await;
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
  use tokio::sync::mpsc;

  fn test_core() -> ServerCore {
    ServerCore {
      token: "t".into(),
      registry: Arc::new(RwLock::new(TunnelRegistry::new())),
      pending: Arc::new(Mutex::new(HashMap::new())),
      stream_id: Arc::new(AtomicU64::new(1)),
      session_id: Arc::new(AtomicU64::new(1)),
      clients: Arc::new(RwLock::new(HashMap::new())),
      routes: Arc::new(RwLock::new(HashMap::new())),
      http_port: None,
      https_port: None,
      https_cert_path: String::new(),
      https_key_path: String::new(),
      metrics: None,
      ledger: None,
      terminator: None,
      limiter: None,
      listeners: Arc::new(Mutex::new(HashMap::new())),
      bind: "0.0.0.0".into(),
      client_slots: Arc::new(tokio::sync::Semaphore::new(1000)),
      max_flows_per_client: 10_000,
      active_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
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
  }

  #[async_trait::async_trait]
  impl ControlChannel for ScriptedChannel {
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
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let channel = ScriptedChannel {
      incoming: in_rx,
      outgoing: out_tx,
    };
    let core = core.clone();
    let task = tokio::spawn(async move { core.handle_control(Box::new(channel)).await });
    (in_tx, out_rx, task)
  }

  fn hello() -> Message {
    Message::Hello(intrax_core::msg::Hello {
      version: ProtocolVersion::CURRENT,
      token: "t".into(),
      capabilities: crate::handshake::client_capabilities(),
    })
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
  async fn sessions_list_and_disconnect_notifies() {
    let core = test_core();
    let (tx, _rx) = mpsc::unbounded_channel();
    let kick = Arc::new(tokio::sync::Notify::new());
    core.clients.write().await.insert(
      "session-1".into(),
      Arc::new(Session {
        session_id: 1,
        connected_since: 0,
        outbound: tx,
        kick: kick.clone(),
      }),
    );
    let list = core.sessions().await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].owner, "session-1");

    let notified = kick.notified();
    tokio::pin!(notified);
    core.disconnect_session("session-1").await;
    tokio::select! {
      _ = &mut notified => {}
      _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => panic!("kick not notified"),
    }
  }
}
