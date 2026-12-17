//! intrax-dashboard：axum 服务——/metrics、/api/v1/*、/ws 实时推送、内嵌 SPA。

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::Message;
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use intrax_dashboard_web::{with_assets, with_auth};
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
  config_path: Option<std::path::PathBuf>,
  config_write: Arc<Mutex<()>>,
  core: Option<intrax_control::server::ServerCore>,
}

fn now_ts() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// 面板依赖上下文。
pub struct DashboardCtx {
  pub registry: Arc<MetricsRegistry>,
  pub ledger: Option<Arc<Ledger>>,
  pub limiter: Option<Arc<Limiter>>,
  pub config_path: Option<std::path::PathBuf>,
  pub core: Option<intrax_control::server::ServerCore>,
}

/// 启动仪表盘 HTTP 服务（阻塞至进程退出）。
pub async fn serve(
  bind: &str,
  port: u16,
  ctx: DashboardCtx,
  token: Option<String>,
  mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
  let state = AppState {
    registry: ctx.registry,
    history: Arc::new(Mutex::new(VecDeque::new())),
    ledger: ctx.ledger,
    limiter: ctx.limiter,
    config_path: ctx.config_path,
    config_write: Arc::new(Mutex::new(())),
    core: ctx.core,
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

  let app = with_assets(
    Router::new()
      .route("/metrics", get(metrics_handler))
      .route("/api/v1/snapshot", get(snapshot_handler))
      .route("/api/v1/history", get(history_handler))
      .route("/api/v1/ledger/report", get(report_handler))
      .route("/api/v1/limits", get(limits_handler))
      .route(
        "/api/v1/limits/config",
        get(get_limits_config).put(put_limits_config),
      )
      .route("/api/v1/meta", get(meta_handler))
      .route("/healthz", get(|| async { StatusCode::OK }))
      .route("/readyz", get(|| async { StatusCode::OK }))
      .route("/api/v1/sessions", get(sessions_handler))
      .route(
        "/api/v1/sessions/{owner}/disconnect",
        axum::routing::post(disconnect_handler),
      )
      .route("/ws", get(ws_handler)),
  );
  let app = with_auth(app, token).with_state(state);

  let addr = format!("{bind}:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  tracing::info!("intrax-dashboard listening on http://{addr}");
  axum::serve(listener, app)
    .with_graceful_shutdown(async move {
      let _ = shutdown_rx.changed().await;
    })
    .await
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
  match tokio::task::spawn_blocking(move || ledger.aggregate(from, to)).await {
    Ok(Ok(report)) => Json(report).into_response(),
    Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

async fn limits_handler(State(state): State<AppState>) -> Response {
  match &state.limiter {
    Some(l) => Json(l.all_status(now_unix())).into_response(),
    None => (StatusCode::NOT_IMPLEMENTED, "limits not enabled").into_response(),
  }
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct LimitDto {
  #[serde(default)]
  daily_egress_bytes: u64,
  #[serde(default)]
  egress_bps: u64,
  #[serde(default)]
  burst_bytes: u64,
}

impl From<intrax_core::config::LimitSpec> for LimitDto {
  fn from(s: intrax_core::config::LimitSpec) -> Self {
    Self {
      daily_egress_bytes: s.daily_egress_bytes,
      egress_bps: s.egress_bps,
      burst_bytes: s.burst_bytes,
    }
  }
}

impl From<LimitDto> for intrax_core::config::LimitSpec {
  fn from(d: LimitDto) -> Self {
    Self {
      daily_egress_bytes: d.daily_egress_bytes,
      egress_bps: d.egress_bps,
      burst_bytes: d.burst_bytes,
    }
  }
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct LimitsDto {
  #[serde(default)]
  default: LimitDto,
  #[serde(default)]
  tunnels: std::collections::BTreeMap<String, LimitDto>,
}

async fn get_limits_config(State(state): State<AppState>) -> Response {
  match &state.limiter {
    Some(l) => {
      let cfg = l.limits_config();
      let dto = LimitsDto {
        default: cfg.default.into(),
        tunnels: cfg
          .tunnels
          .into_iter()
          .map(|(k, v)| (k, v.into()))
          .collect(),
      };
      Json(dto).into_response()
    }
    None => (StatusCode::NOT_IMPLEMENTED, "limits not enabled").into_response(),
  }
}

async fn put_limits_config(State(state): State<AppState>, Json(body): Json<LimitsDto>) -> Response {
  let (Some(l), Some(path)) = (&state.limiter, &state.config_path) else {
    return (StatusCode::NOT_IMPLEMENTED, "limits not enabled").into_response();
  };
  let cfg = intrax_core::config::LimitsConfig {
    default: body.default.into(),
    tunnels: body
      .tunnels
      .into_iter()
      .map(|(k, v)| (k, v.into()))
      .collect(),
  };
  if let Err(e) = cfg.validate() {
    return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
  }
  let write = state.config_write.clone().lock_owned().await;
  let path = path.clone();
  let next = cfg.clone();
  // Keep file persistence and runtime application in the same serialized task.
  // Once scheduled, a disconnected HTTP caller cannot leave only the file updated.
  let limiter = l.clone();
  match tokio::task::spawn_blocking(move || {
    let _write = write;
    intrax_control::config_file::write_server_limits(&path, &next)?;
    limiter.apply_limits(next);
    Ok::<_, String>(())
  })
  .await
  {
    Ok(Ok(())) => {}
    Ok(Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
  Json(LimitsDto {
    default: cfg.default.into(),
    tunnels: cfg
      .tunnels
      .into_iter()
      .map(|(k, v)| (k, v.into()))
      .collect(),
  })
  .into_response()
}

#[derive(serde::Serialize)]
pub struct Meta {
  pub role: &'static str,
  pub version: &'static str,
}

pub fn meta_json() -> Meta {
  Meta {
    role: "server",
    version: env!("CARGO_PKG_VERSION"),
  }
}

async fn sessions_handler(State(state): State<AppState>) -> Response {
  match &state.core {
    Some(core) => Json(core.sessions().await).into_response(),
    None => (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response(),
  }
}

async fn disconnect_handler(
  State(state): State<AppState>,
  axum::extract::Path(owner): axum::extract::Path<String>,
) -> Response {
  match &state.core {
    Some(core) => {
      core.disconnect_session(&owner).await;
      StatusCode::NO_CONTENT.into_response()
    }
    None => (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response(),
  }
}

async fn meta_handler() -> Json<Meta> {
  Json(meta_json())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn meta_declares_server_role() {
    let v = meta_json();
    assert_eq!(v.role, "server");
  }

  #[tokio::test]
  async fn oversized_limits_return_bad_request_without_changing_runtime() {
    let limiter = Arc::new(Limiter::new(Default::default(), Default::default()));
    let state = AppState {
      registry: Arc::new(MetricsRegistry::new()),
      history: Arc::new(Mutex::new(VecDeque::new())),
      ledger: None,
      limiter: Some(limiter.clone()),
      config_path: Some(std::path::PathBuf::from("not-used.toml")),
      config_write: Arc::new(Mutex::new(())),
      core: None,
    };
    let body = LimitsDto {
      default: LimitDto {
        daily_egress_bytes: u64::MAX,
        ..Default::default()
      },
      ..Default::default()
    };
    let response = put_limits_config(State(state), Json(body)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(limiter.limits_config().default.daily_egress_bytes, 0);
  }
}
