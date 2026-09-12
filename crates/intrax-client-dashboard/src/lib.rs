//! 客户端面板：/api/v1/meta|status|tunnels|logs 与 /ws（含隧道增删改/重连）。

mod manager;
pub use manager::ClientManager;

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use intrax_control::state::{ClientState, ClientStatus, LogEntry, TunnelStatus};
use intrax_dashboard_web::{with_assets, with_auth};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
struct AppState {
  client: Arc<ClientState>,
  manager: Option<Arc<ClientManager>>,
}

#[derive(Serialize)]
struct Meta {
  role: &'static str,
  version: &'static str,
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
    Ok(intrax_core::TunnelSpec {
      tunnel_type: ty,
      local_host: self.local_host.clone(),
      local_port: self.local_port,
      public_port: self.public_port,
      domain: self.domain.clone(),
      tls_terminate: self.tls_terminate,
      extra: vec![],
    })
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

async fn meta_handler() -> Json<Meta> {
  Json(Meta {
    role: "client",
    version: env!("CARGO_PKG_VERSION"),
  })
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
    Some(m) => m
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
          active_flows: met.map(|x| x.active_flows).unwrap_or(0),
          total_flows: met.map(|x| x.total_flows).unwrap_or(0),
          bytes_egress: met.map(|x| x.bytes_egress).unwrap_or(0),
          bytes_ingress: met.map(|x| x.bytes_ingress).unwrap_or(0),
          errors: met.map(|x| x.errors).unwrap_or(0),
        }
      })
      .collect(),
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
  token: Option<String>,
  manager: Option<Arc<ClientManager>>,
  mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
  let app_state = AppState {
    client: state,
    manager,
  };
  let app = with_auth(
    with_assets(
      Router::new()
        .route("/api/v1/meta", get(meta_handler))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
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
        .route("/ws", get(ws_handler)),
    ),
    token,
  )
  .with_state(app_state);

  let addr = format!("{bind}:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  tracing::info!("intrax-client dashboard listening on http://{addr}");
  axum::serve(listener, app)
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
    let m = Meta {
      role: "client",
      version: env!("CARGO_PKG_VERSION"),
    };
    assert_eq!(m.role, "client");
  }
}
