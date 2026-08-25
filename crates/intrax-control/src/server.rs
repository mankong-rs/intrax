use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use intrax_core::msg::{
  FlowClosed, HelloResponse, OpError, OpenFlow, OpenTunnel, Ping, Pong, TunnelClosed, TunnelOpened,
};
use intrax_core::{IntraxError, Message, ProtocolVersion, ServerConfig, TunnelKey, TunnelSelector};
use intrax_io::error::IoError;
use intrax_io::forward::relay;
use intrax_io::transport::{ControlAcceptor, ControlChannel, DataAcceptor, DataStream};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

use crate::handshake::negotiate_hello;
use crate::registry::TunnelRegistry;

type PendingFlows = Arc<Mutex<HashMap<u32, oneshot::Sender<Box<dyn DataStream>>>>>;

#[derive(Clone)]
pub struct ServerCore {
  token: String,
  registry: Arc<RwLock<TunnelRegistry>>,
  pending: PendingFlows,
  stream_id: Arc<AtomicU64>,
  session_id: Arc<AtomicU64>,
}

impl ServerCore {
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
    control
      .send(&Message::HelloResponse(HelloResponse {
        negotiated_version: version,
        session_id,
        error: None,
      }))
      .await?;

    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel();

    loop {
      tokio::select! {
        incoming = control.recv() => {
          let msg = match incoming { Ok(m) => m, Err(_) => break };
          match msg {
            Message::OpenTunnel(OpenTunnel { spec }) => {
              let owner = format!("session-{session_id}");
              match self.registry.write().await.register(&spec, &owner) {
                Ok(key) => {
                  if let TunnelSelector::Port(port) = &key.selector {
                    self.spawn_tcp_listener(key.clone(), *port, outbound_tx.clone());
                  }
                  control.send(&Message::TunnelOpened(TunnelOpened { tunnel_key: Some(key), error: None })).await?;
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
              self.registry.write().await.unregister(&tunnel_key);
            }
            Message::Ping(Ping { seq }) => {
              control.send(&Message::Pong(Pong { seq })).await?;
            }
            _ => {}
          }
        }
        outbound = outbound_rx.recv() => {
          if let Some(msg) = outbound {
            control.send(&msg).await?;
          }
        }
      }
    }
    Ok(())
  }

  fn spawn_tcp_listener(
    &self,
    key: TunnelKey,
    port: u16,
    outbound: mpsc::UnboundedSender<Message>,
  ) {
    let pending = self.pending.clone();
    let stream_id = self.stream_id.clone();
    tokio::spawn(async move {
      let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => {
          tracing::warn!("bind tunnel port {port} failed: {e}");
          return;
        }
      };
      loop {
        let (socket, _) = match listener.accept().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        let sid = stream_id.fetch_add(1, Ordering::Relaxed) as u32;
        let (tx, rx) = oneshot::channel();
        pending.lock().await.insert(sid, tx);
        let _ = outbound.send(Message::OpenFlow(OpenFlow {
          stream_id: sid,
          tunnel_key: key.clone(),
        }));
        let stream = match rx.await {
          Ok(s) => s,
          Err(_) => continue,
        };
        let outbound = outbound.clone();
        tokio::spawn(async move {
          let _ = relay(stream, socket).await;
          let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
        });
      }
    });
  }
}

pub struct Server {
  core: ServerCore,
}

impl Server {
  pub fn new(config: ServerConfig) -> Self {
    Self {
      core: ServerCore {
        token: config.token,
        registry: Arc::new(RwLock::new(TunnelRegistry::new())),
        pending: Arc::new(Mutex::new(HashMap::new())),
        stream_id: Arc::new(AtomicU64::new(1)),
        session_id: Arc::new(AtomicU64::new(1)),
      },
    }
  }

  pub async fn run(
    self,
    mut control_accept: Box<dyn ControlAcceptor>,
    mut data_accept: Box<dyn DataAcceptor>,
  ) -> Result<(), IoError> {
    let pending = self.core.pending.clone();
    tokio::spawn(async move {
      loop {
        let (sid, _key, stream) = match data_accept.accept_data().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        if let Some(tx) = pending.lock().await.remove(&sid) {
          let _ = tx.send(stream);
        }
      }
    });

    loop {
      let control = match control_accept.accept_control().await {
        Ok(c) => c,
        Err(_) => continue,
      };
      let core = self.core.clone();
      tokio::spawn(core.handle_control(control));
    }
  }
}
