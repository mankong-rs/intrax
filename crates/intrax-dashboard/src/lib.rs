//! intrax-dashboard：axum 服务——/metrics、/api/v1/*、/ws 实时推送、内嵌页面。

mod page;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::Message;
use axum::extract::{State, WebSocketUpgrade};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use intrax_metrics::{MetricsRegistry, Snapshot};
use serde::Serialize;
use tokio::sync::Mutex;

/// 历史采样点。
#[derive(Serialize, Clone)]
pub struct HistoryPoint {
  pub ts: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub active_flows: u64,
}

const HISTORY_MAX: usize = 720; // 5s × 720 = 1h
const HISTORY_INTERVAL: Duration = Duration::from_secs(5);
const WS_PUSH_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct AppState {
  registry: Arc<MetricsRegistry>,
  history: Arc<Mutex<VecDeque<HistoryPoint>>>,
}

fn now_ts() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// 启动仪表盘 HTTP 服务（阻塞至进程退出）。
pub async fn serve(port: u16, registry: Arc<MetricsRegistry>) -> std::io::Result<()> {
  let state = AppState {
    registry,
    history: Arc::new(Mutex::new(VecDeque::new())),
  };

  let hs = state.clone();
  tokio::spawn(async move {
    let mut tick = tokio::time::interval(HISTORY_INTERVAL);
    loop {
      tick.tick().await;
      let snap = hs.registry.snapshot();
      let mut h = hs.history.lock().await;
      h.push_back(HistoryPoint {
        ts: now_ts(),
        bytes_egress: snap.total_bytes_egress,
        bytes_ingress: snap.total_bytes_ingress,
        active_flows: snap.total_active_flows,
      });
      while h.len() > HISTORY_MAX {
        h.pop_front();
      }
    }
  });

  let app = Router::new()
    .route("/", get(|| async { Html(page::PAGE) }))
    .route("/metrics", get(metrics_handler))
    .route("/api/v1/snapshot", get(snapshot_handler))
    .route("/api/v1/history", get(history_handler))
    .route("/ws", get(ws_handler))
    .with_state(state);

  let addr = format!("0.0.0.0:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  println!("intrax-dashboard listening on http://{addr}");
  axum::serve(listener, app).await
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
  let text = intrax_metrics::prometheus::render(&state.registry);
  ([("content-type", "text/plain; version=0.0.4")], text)
}

async fn snapshot_handler(State(state): State<AppState>) -> Json<Snapshot> {
  Json(state.registry.snapshot())
}

async fn history_handler(State(state): State<AppState>) -> Json<Vec<HistoryPoint>> {
  Json(state.history.lock().await.iter().cloned().collect())
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
  ws.on_upgrade(move |socket| async move {
    let mut socket = socket;
    loop {
      let snap = state.registry.snapshot();
      let Ok(text) = serde_json::to_string(&snap) else {
        break;
      };
      if socket.send(Message::Text(text.into())).await.is_err() {
        break;
      }
      tokio::time::sleep(WS_PUSH_INTERVAL).await;
    }
  })
}
