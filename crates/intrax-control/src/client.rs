use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use intrax_core::msg::{Hello, OpenFlow, OpenTunnel, Ping, Pong};
use intrax_core::{
  ClientConfig, IntraxError, Message, ProtocolVersion, TunnelKey, TunnelSpec, TunnelType,
};
use intrax_io::error::IoError;
use intrax_io::forward::relay_halves;
use intrax_io::transport::{DataRead, DataWrite, Dialer};
use intrax_metrics::{CountingRead, CountingWrite};
use tokio::net::TcpStream;

use crate::handshake::client_capabilities;
use crate::server::metrics_id;
use crate::state::{ClientState, ConnectionState, now_unix};
use crate::udp::udp_client_bridge;

const REGISTER_RETRIES: u32 = 10;
const REGISTER_RETRY_DELAY: Duration = Duration::from_millis(200);
/// 与 IntraxError::PortConflict 对应的控制面错误码。
const PORT_CONFLICT_CODE: u16 = 4;

pub struct Client {
  config: ClientConfig,
  heartbeat_interval: Duration,
  heartbeat_timeout: Duration,
  state: Option<Arc<ClientState>>,
}

impl Client {
  pub fn new(config: ClientConfig) -> Self {
    Self {
      config,
      heartbeat_interval: Duration::from_secs(30),
      heartbeat_timeout: Duration::from_secs(90),
      state: None,
    }
  }

  /// 挂载共享客户端状态（面板可读）。
  pub fn with_state(mut self, state: Arc<ClientState>) -> Self {
    self.state = Some(state);
    self
  }

  /// 心跳参数：每 interval 发一次 Ping；timeout 内未收到对端任何消息则断线重连。
  pub fn with_heartbeat(mut self, interval: Duration, timeout: Duration) -> Self {
    self.heartbeat_interval = interval;
    self.heartbeat_timeout = timeout;
    self
  }

  /// 永不放弃的运行循环：会话失败后指数退避重连（1s→2s→…→30s 封顶），握手成功即重置。
  pub async fn run(self, dialer: Box<dyn Dialer>) -> Result<(), IoError> {
    let mut backoff = Duration::from_secs(1);
    loop {
      if let Some(s) = &self.state {
        s.set_connection(ConnectionState::Connecting);
      }
      match self.session(dialer.as_ref()).await {
        Ok(()) => backoff = Duration::from_secs(1),
        Err(e) => tracing::warn!("session ended: {e}; reconnecting in {backoff:?}"),
      }
      if let Some(s) = &self.state {
        s.clear_tunnels();
        s.inc_reconnect();
        s.set_connection(ConnectionState::Reconnecting {
          attempt: 0,
          next_in: backoff.as_secs(),
        });
      }
      tokio::time::sleep(backoff).await;
      backoff = (backoff * 2).min(Duration::from_secs(30));
    }
  }

  async fn session(&self, dialer: &dyn Dialer) -> Result<(), IoError> {
    let mut control = dialer.connect_control().await?;
    let hello = Message::Hello(Hello {
      version: ProtocolVersion::CURRENT,
      token: self.config.token.clone(),
      capabilities: client_capabilities(),
    });
    control.send(&hello).await?;
    let resp = match control.recv().await? {
      Message::HelloResponse(r) => r,
      _ => {
        return Err(IoError::Protocol(IntraxError::InvalidData(
          "expected HelloResponse".into(),
        )));
      }
    };
    let session_id = resp.session_id;
    if let Some(e) = resp.error {
      return Err(IoError::Protocol(IntraxError::InvalidData(format!(
        "handshake rejected: code={} msg={}",
        e.code, e.message
      ))));
    }
    tracing::info!("session established");
    if let Some(s) = &self.state {
      s.clear_tunnels();
      s.set_connection(ConnectionState::Connected {
        session_id,
        since: now_unix(),
      });
    }

    let mut specs: HashMap<TunnelKey, TunnelSpec> = HashMap::new();
    for spec in &self.config.tunnels {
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

    loop {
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
        incoming = control.recv() => {
          let msg = match incoming { Ok(m) => m, Err(_) => return Err(IoError::Closed) };
          last_seen = tokio::time::Instant::now();
          match msg {
            Message::OpenFlow(OpenFlow { stream_id, tunnel_key }) => {
              if let Some(spec) = specs.get(&tunnel_key) {
                let counters = self
                  .state
                  .as_ref()
                  .and_then(|s| s.metrics().tunnel(&metrics_id(&tunnel_key)));
                match control
                  .open_data(stream_id, &tunnel_key, spec.tunnel_type)
                  .await
                {
                  Ok(stream) => {
                    let host = spec.local_host.clone();
                    let port = spec.local_port;
                    let (dr, dw) = stream.split();
                    let (dr, dw) = match &counters {
                      Some(c) => (
                        Box::new(CountingRead::new(dr, vec![c.bytes_ingress.clone()]))
                          as Box<dyn DataRead>,
                        Box::new(CountingWrite::new(dw, vec![c.bytes_egress.clone()]))
                          as Box<dyn DataWrite>,
                      ),
                      None => (dr, dw),
                    };
                    if spec.tunnel_type == TunnelType::Udp {
                      tokio::spawn(async move {
                        let _ = udp_client_bridge(dr, dw, (host.as_str(), port)).await;
                      });
                    } else {
                      tokio::spawn(async move {
                        match TcpStream::connect((host.as_str(), port)).await {
                          Ok(socket) => {
                            let _ = relay_halves(dr, dw, socket, Vec::new()).await;
                          }
                          Err(e) => tracing::warn!("connect local {host}:{port} failed: {e}"),
                        }
                      });
                    }
                  }
                  Err(e) => tracing::warn!("open data stream failed: {e}"),
                }
              } else {
                tracing::warn!("OpenFlow for unknown tunnel: {tunnel_key:?}");
              }
            }
            Message::Pong(_) => {
              if let Some(t) = ping_at.take()
                && let Some(s) = &self.state
              {
                s.set_heartbeat_rtt(t.elapsed().as_millis() as u64);
              }
            }
            Message::Ping(ping) => {
              control.send(&Message::Pong(Pong { seq: ping.seq })).await?;
            }
            _ => {}
          }
        }
      }
    }
  }
}
