use std::collections::HashMap;

use intrax_core::msg::{Hello, OpenFlow, OpenTunnel, Ping, Pong};
use intrax_core::{
  ClientConfig, IntraxError, Message, ProtocolVersion, TunnelKey, TunnelSpec, TunnelType,
};
use intrax_io::error::IoError;
use intrax_io::forward::relay;
use intrax_io::transport::Dialer;
use tokio::net::TcpStream;

use crate::handshake::client_capabilities;
use crate::udp::udp_client_bridge;

pub struct Client {
  config: ClientConfig,
}

impl Client {
  pub fn new(config: ClientConfig) -> Self {
    Self { config }
  }

  pub async fn run(self, dialer: Box<dyn Dialer>) -> Result<(), IoError> {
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
    if let Some(e) = resp.error {
      return Err(IoError::Protocol(IntraxError::InvalidData(format!(
        "handshake rejected: code={} msg={}",
        e.code, e.message
      ))));
    }

    let mut specs: HashMap<TunnelKey, TunnelSpec> = HashMap::new();
    for spec in &self.config.tunnels {
      control
        .send(&Message::OpenTunnel(OpenTunnel { spec: spec.clone() }))
        .await?;
      if let Message::TunnelOpened(t) = control.recv().await? {
        match (t.tunnel_key, t.error) {
          (Some(key), None) => {
            specs.insert(key.clone(), spec.clone());
            tracing::info!("tunnel registered: {key:?}");
          }
          (None, Some(e)) => tracing::warn!("tunnel rejected: code={} msg={}", e.code, e.message),
          _ => {}
        }
      }
    }

    loop {
      match control.recv().await? {
        Message::OpenFlow(OpenFlow {
          stream_id,
          tunnel_key,
        }) => {
          if let Some(spec) = specs.get(&tunnel_key) {
            match control.open_data(stream_id, &tunnel_key).await {
              Ok(stream) => {
                let host = spec.local_host.clone();
                let port = spec.local_port;
                if spec.tunnel_type == TunnelType::Udp {
                  tokio::spawn(async move {
                    let (dr, dw) = stream.split();
                    let _ = udp_client_bridge(dr, dw, (host.as_str(), port)).await;
                  });
                } else {
                  tokio::spawn(async move {
                    match TcpStream::connect((host.as_str(), port)).await {
                      Ok(socket) => {
                        let _ = relay(stream, socket).await;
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
        Message::Ping(Ping { seq }) => {
          control.send(&Message::Pong(Pong { seq })).await?;
        }
        _ => {}
      }
    }
  }
}
