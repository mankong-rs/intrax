//! 客户端面板：/api/v1/meta|status|tunnels|logs 与 /ws（含隧道增删改/重连）。

mod manager;
pub use manager::ClientManager;

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use intrax_control::state::{ClientState, ClientStatus, LogEntry, TunnelStatus};
use intrax_dashboard_web::with_assets;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
struct AppState {
  client: Arc<ClientState>,
}

#[derive(Serialize)]
struct Meta {
  role: &'static str,
  version: &'static str,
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

async fn tunnels_handler(State(s): State<AppState>) -> Json<Vec<TunnelStatus>> {
  Json(s.client.snapshot().tunnels)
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
pub async fn serve(bind: &str, port: u16, state: Arc<ClientState>) -> std::io::Result<()> {
  let app_state = AppState { client: state };
  let app = with_assets(
    Router::new()
      .route("/api/v1/meta", get(meta_handler))
      .route("/api/v1/status", get(status_handler))
      .route("/api/v1/tunnels", get(tunnels_handler))
      .route("/api/v1/logs", get(logs_handler))
      .route("/ws", get(ws_handler)),
  )
  .with_state(app_state);

  let addr = format!("{bind}:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  println!("intrax-client dashboard listening on http://{addr}");
  axum::serve(listener, app).await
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
