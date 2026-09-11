//! intrax-dashboard：axum 服务——/metrics、/api/v1/*、/ws 实时推送、内嵌 SPA。

mod assets;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use assets::Assets;
use axum::body::Body;
use axum::extract::ws::Message;
use axum::extract::{Path as AxumPath, Query, State, WebSocketUpgrade};
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use intrax_io::limiter::{Limiter, now_unix};
use intrax_metrics::ledger::Ledger;
use intrax_metrics::{MetricsRegistry, Snapshot};
use serde::{Deserialize, Serialize};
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
  ledger: Option<Arc<Ledger>>,
  limiter: Option<Arc<Limiter>>,
}

fn now_ts() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// 启动仪表盘 HTTP 服务（阻塞至进程退出）。
pub async fn serve(
  port: u16,
  registry: Arc<MetricsRegistry>,
  ledger: Option<Arc<Ledger>>,
  limiter: Option<Arc<Limiter>>,
) -> std::io::Result<()> {
  let state = AppState {
    registry,
    history: Arc::new(Mutex::new(VecDeque::new())),
    ledger,
    limiter,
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
    .route("/", get(index_handler))
    .route("/assets/{*path}", get(asset_handler))
    .route("/metrics", get(metrics_handler))
    .route("/api/v1/snapshot", get(snapshot_handler))
    .route("/api/v1/history", get(history_handler))
    .route("/api/v1/ledger/report", get(report_handler))
    .route("/api/v1/limits", get(limits_handler))
    .route("/ws", get(ws_handler))
    .fallback(spa_fallback)
    .with_state(state);

  let addr = format!("0.0.0.0:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  println!("intrax-dashboard listening on http://{addr}");
  axum::serve(listener, app).await
}

fn serve_asset(path: &str) -> Option<Response> {
  let file = Assets::get(path)?;
  let mime = mime_guess::from_path(path).first_or_octet_stream();
  let cache = if path == "index.html" {
    "no-cache"
  } else {
    "public, max-age=31536000, immutable"
  };
  Response::builder()
    .header(header::CONTENT_TYPE, mime.as_ref())
    .header(header::CACHE_CONTROL, cache)
    .body(Body::from(file.data.into_owned()))
    .ok()
}

async fn index_handler() -> Response {
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn asset_handler(AxumPath(path): AxumPath<String>) -> Response {
  serve_asset(&format!("assets/{path}")).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn spa_fallback(uri: Uri) -> Response {
  let p = uri.path();
  if p.starts_with("/api") || p.starts_with("/ws") || p.starts_with("/metrics") {
    return StatusCode::NOT_FOUND.into_response();
  }
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
  let mut text = intrax_metrics::prometheus::render(&state.registry);
  if let Some(l) = &state.limiter {
    text.push_str(&l.render_prometheus(now_unix()));
  }
  ([("content-type", "text/plain; version=0.0.4")], text)
}

async fn snapshot_handler(State(state): State<AppState>) -> Json<Snapshot> {
  Json(state.registry.snapshot())
}

async fn history_handler(State(state): State<AppState>) -> Json<Vec<HistoryPoint>> {
  Json(state.history.lock().await.iter().cloned().collect())
}

#[derive(Serialize)]
struct TunnelView {
  id: String,
  active_flows: u64,
  total_flows: u64,
  bytes_egress: u64,
  bytes_ingress: u64,
  errors: u64,
  egress_bps: u64,
  ingress_bps: u64,
  daily_quota: u64,
  used_today: u64,
  remaining: u64,
  limited: bool,
}

#[derive(Serialize)]
struct ClientView {
  id: String,
  active_flows: u64,
  total_flows: u64,
  bytes_egress: u64,
  bytes_ingress: u64,
  errors: u64,
  egress_bps: u64,
  ingress_bps: u64,
}

#[derive(Serialize)]
struct LiveView {
  total_active_flows: u64,
  total_bytes_egress: u64,
  total_bytes_ingress: u64,
  tunnels: Vec<TunnelView>,
  clients: Vec<ClientView>,
}

fn bps(cur: u64, prev: u64, dt: f64) -> u64 {
  (cur.saturating_sub(prev) as f64 / dt) as u64
}

fn live_view(
  cur: &Snapshot,
  prev: &Snapshot,
  dt: f64,
  limiter: Option<&Limiter>,
  now: u64,
) -> LiveView {
  use std::collections::HashMap;
  let prev_t: HashMap<&str, (u64, u64)> = prev
    .tunnels
    .iter()
    .map(|t| (t.id.as_str(), (t.bytes_egress, t.bytes_ingress)))
    .collect();
  let tunnels = cur
    .tunnels
    .iter()
    .map(|t| {
      let (pe, pi) = prev_t
        .get(t.id.as_str())
        .copied()
        .unwrap_or((t.bytes_egress, t.bytes_ingress));
      let ls = limiter.map(|l| l.status_for(&t.id, now));
      TunnelView {
        id: t.id.clone(),
        active_flows: t.active_flows,
        total_flows: t.total_flows,
        bytes_egress: t.bytes_egress,
        bytes_ingress: t.bytes_ingress,
        errors: t.errors,
        egress_bps: bps(t.bytes_egress, pe, dt),
        ingress_bps: bps(t.bytes_ingress, pi, dt),
        daily_quota: ls.map(|s| s.daily_quota).unwrap_or(0),
        used_today: ls.map(|s| s.used_today).unwrap_or(0),
        remaining: ls.map(|s| s.remaining).unwrap_or(0),
        limited: ls.map(|s| s.limited).unwrap_or(false),
      }
    })
    .collect();
  let prev_c: HashMap<&str, (u64, u64)> = prev
    .clients
    .iter()
    .map(|c| (c.id.as_str(), (c.bytes_egress, c.bytes_ingress)))
    .collect();
  let clients = cur
    .clients
    .iter()
    .map(|c| {
      let (pe, pi) = prev_c
        .get(c.id.as_str())
        .copied()
        .unwrap_or((c.bytes_egress, c.bytes_ingress));
      ClientView {
        id: c.id.clone(),
        active_flows: c.active_flows,
        total_flows: c.total_flows,
        bytes_egress: c.bytes_egress,
        bytes_ingress: c.bytes_ingress,
        errors: c.errors,
        egress_bps: bps(c.bytes_egress, pe, dt),
        ingress_bps: bps(c.bytes_ingress, pi, dt),
      }
    })
    .collect();
  LiveView {
    total_active_flows: cur.total_active_flows,
    total_bytes_egress: cur.total_bytes_egress,
    total_bytes_ingress: cur.total_bytes_ingress,
    tunnels,
    clients,
  }
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
  ws.on_upgrade(move |mut socket| async move {
    let mut last = state.registry.snapshot();
    let mut last_at = std::time::Instant::now();
    loop {
      tokio::time::sleep(WS_PUSH_INTERVAL).await;
      let cur = state.registry.snapshot();
      let now = std::time::Instant::now();
      let dt = now.duration_since(last_at).as_secs_f64().max(0.001);
      let view = live_view(&cur, &last, dt, state.limiter.as_deref(), now_unix());
      last = cur;
      last_at = now;
      let Ok(text) = serde_json::to_string(&view) else {
        break;
      };
      if socket.send(Message::Text(text.into())).await.is_err() {
        break;
      }
    }
  })
}

#[derive(Deserialize)]
struct ReportQuery {
  from: Option<u64>,
  to: Option<u64>,
}

async fn report_handler(State(state): State<AppState>, Query(q): Query<ReportQuery>) -> Response {
  let Some(ledger) = state.ledger.clone() else {
    return (StatusCode::NOT_IMPLEMENTED, "ledger not enabled").into_response();
  };
  let now = now_ts();
  let from = q.from.unwrap_or_else(|| now - now % 86_400);
  let to = q.to.unwrap_or(now);
  match ledger.aggregate(from, to) {
    Ok(report) => Json(report).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")).into_response(),
  }
}

async fn limits_handler(State(state): State<AppState>) -> Response {
  match &state.limiter {
    Some(l) => Json(l.all_status(now_unix())).into_response(),
    None => (StatusCode::NOT_IMPLEMENTED, "limits not enabled").into_response(),
  }
}
