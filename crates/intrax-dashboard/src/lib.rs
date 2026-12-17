//! intrax-dashboard：axum 服务——/metrics、/api/v1/*、/ws 实时推送、内嵌 SPA。

pub mod runtime;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::Message;
use axum::extract::{Extension, Query, State, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use intrax_control::audit::{AuditEvent, AuditLog};
use intrax_dashboard_web::{with_assets, with_auth};
use intrax_io::limiter::{Limiter, now_unix};
use intrax_metrics::ledger::Ledger;
use intrax_metrics::{MetricsRegistry, RuntimeMetrics, Snapshot};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

pub use intrax_dashboard_web::AuthState;
pub use runtime::{ReloadReport, RuntimeConfig};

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
  audit: Option<AuditLog>,
  runtime: Option<Arc<RuntimeConfig>>,
  runtime_metrics: Arc<RuntimeMetrics>,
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
  pub audit: Option<AuditLog>,
  pub runtime: Option<Arc<RuntimeConfig>>,
  pub runtime_metrics: Arc<RuntimeMetrics>,
}

/// 启动仪表盘 HTTP 服务（阻塞至进程退出）。
pub async fn serve(
  bind: &str,
  port: u16,
  ctx: DashboardCtx,
  auth: AuthState,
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
    audit: ctx.audit,
    runtime: ctx.runtime,
    runtime_metrics: ctx.runtime_metrics,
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
      .route("/api/v1/audit", get(audit_handler))
      .route("/api/v1/config/reload", axum::routing::post(reload_handler))
      .route("/api/v1/sessions", get(sessions_handler))
      .route(
        "/api/v1/sessions/{owner}/disconnect",
        axum::routing::post(disconnect_handler),
      )
      .route("/ws", get(ws_handler)),
  );
  let app = with_auth(app, auth).with_state(state);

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
  text.push_str(&state.runtime_metrics.render_prometheus());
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

async fn ws_handler(
  ws: WebSocketUpgrade,
  Extension(auth): Extension<AuthState>,
  State(state): State<AppState>,
) -> Response {
  ws.on_upgrade(move |mut socket| async move {
    let mut epoch_rx = auth.subscribe_epoch();
    let mut last = state.registry.snapshot();
    let mut last_at = std::time::Instant::now();
    loop {
      tokio::select! {
        _ = tokio::time::sleep(WS_PUSH_INTERVAL) => {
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
        _ = epoch_rx.changed() => {
          let _ = socket.send(Message::Close(None)).await;
          break;
        }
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
  #[serde(default)]
  client_default: LimitDto,
  #[serde(default)]
  clients: std::collections::BTreeMap<String, LimitDto>,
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
        client_default: cfg.client_default.into(),
        clients: cfg
          .clients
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
    client_default: body.client_default.into(),
    clients: body
      .clients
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
  if let Some(runtime) = &state.runtime {
    runtime.note_limits_applied(&cfg);
  }
  if let Some(audit) = &state.audit {
    let event =
      AuditEvent::new("limits.update", "admin", "limits", "ok").with_detail(serde_json::json!({
        "tunnels": cfg.tunnels.len(),
        "clients": cfg.clients.len(),
      }));
    let _ = audit.record(event);
  }
  Json(LimitsDto {
    default: cfg.default.into(),
    tunnels: cfg
      .tunnels
      .into_iter()
      .map(|(k, v)| (k, v.into()))
      .collect(),
    client_default: cfg.client_default.into(),
    clients: cfg
      .clients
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

#[derive(Deserialize)]
struct AuditQuery {
  limit: Option<usize>,
  action: Option<String>,
  before_ts: Option<u64>,
}

async fn audit_handler(State(state): State<AppState>, Query(q): Query<AuditQuery>) -> Response {
  let Some(audit) = &state.audit else {
    return (StatusCode::NOT_IMPLEMENTED, "audit not enabled").into_response();
  };
  let limit = q.limit.unwrap_or(100);
  if limit == 0 || limit > 500 {
    return (StatusCode::BAD_REQUEST, "limit must be 1..=500").into_response();
  }
  Json(audit.query(q.action.as_deref(), q.before_ts, limit)).into_response()
}

async fn reload_handler(State(state): State<AppState>) -> Response {
  let Some(runtime) = state.runtime.clone() else {
    return (StatusCode::NOT_IMPLEMENTED, "config reload not enabled").into_response();
  };
  match tokio::task::spawn_blocking(move || runtime.reload("admin")).await {
    Ok(Ok(report)) => Json(report).into_response(),
    Ok(Err(e)) => (StatusCode::BAD_REQUEST, e).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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
      if let Some(audit) = &state.audit {
        let _ = audit.record(AuditEvent::new(
          "session.kick",
          "admin",
          format!("session:{owner}"),
          "ok",
        ));
      }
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
      audit: None,
      runtime: None,
      runtime_metrics: Arc::new(RuntimeMetrics::new()),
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

  struct TempDir(std::path::PathBuf);
  impl TempDir {
    fn new(tag: &str) -> Self {
      static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
      let dir = std::env::temp_dir().join(format!(
        "intrax-dash-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
      ));
      let _ = std::fs::remove_dir_all(&dir);
      std::fs::create_dir_all(&dir).unwrap();
      Self(dir)
    }
  }
  impl Drop for TempDir {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  fn state(limiter: Option<Arc<Limiter>>, config_path: Option<std::path::PathBuf>) -> AppState {
    AppState {
      registry: Arc::new(MetricsRegistry::new()),
      history: Arc::new(Mutex::new(VecDeque::new())),
      ledger: None,
      limiter,
      config_path,
      config_write: Arc::new(Mutex::new(())),
      core: None,
      audit: None,
      runtime: None,
      runtime_metrics: Arc::new(RuntimeMetrics::new()),
    }
  }

  #[tokio::test]
  async fn audit_handler_filters_limits_and_handles_disabled() {
    let tmp = TempDir::new("audit");
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let mut e1 = AuditEvent::new("tunnel.open", "client:a", "tunnel:tcp:1", "ok");
    e1.ts = 10;
    audit.record(e1).unwrap();
    let mut e2 = AuditEvent::new("tunnel.close", "client:a", "tunnel:tcp:1", "ok");
    e2.ts = 20;
    audit.record(e2).unwrap();

    let mut s = state(None, None);
    s.audit = Some(audit);
    let resp = audit_handler(
      State(s.clone()),
      Query(AuditQuery {
        limit: Some(1),
        action: None,
        before_ts: Some(20),
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let events: Vec<AuditEvent> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].ts, 10);

    let filtered = audit_handler(
      State(s.clone()),
      Query(AuditQuery {
        limit: None,
        action: Some("tunnel.close".into()),
        before_ts: None,
      }),
    )
    .await;
    let bytes = axum::body::to_bytes(filtered.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let events: Vec<AuditEvent> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "tunnel.close");

    for bad in [0usize, 501] {
      let resp = audit_handler(
        State(s.clone()),
        Query(AuditQuery {
          limit: Some(bad),
          action: None,
          before_ts: None,
        }),
      )
      .await;
      assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    let disabled = audit_handler(
      State(state(None, None)),
      Query(AuditQuery {
        limit: None,
        action: None,
        before_ts: None,
      }),
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::NOT_IMPLEMENTED);
  }

  #[tokio::test]
  async fn put_limits_config_audits_update_and_applies_client_scopes() {
    let tmp = TempDir::new("limits");
    let path = tmp.0.join("server.toml");
    std::fs::write(
      &path,
      "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"x\"\n",
    )
    .unwrap();
    let limiter = Arc::new(Limiter::new(Default::default(), Default::default()));
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let mut s = state(Some(limiter.clone()), Some(path.clone()));
    s.audit = Some(audit.clone());
    let body = LimitsDto {
      client_default: LimitDto {
        daily_egress_bytes: 100,
        ..Default::default()
      },
      clients: [(
        "office-nas".to_string(),
        LimitDto {
          daily_egress_bytes: 50,
          ..Default::default()
        },
      )]
      .into_iter()
      .collect(),
      ..Default::default()
    };
    let resp = put_limits_config(State(s), Json(body)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cfg = limiter.limits_config();
    assert_eq!(cfg.client_default.daily_egress_bytes, 100);
    assert_eq!(cfg.clients["office-nas"].daily_egress_bytes, 50);
    let events = audit.query(Some("limits.update"), None, 10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail.as_ref().unwrap()["clients"], 1);
  }

  #[tokio::test]
  async fn reload_handler_reloads_runtime_config() {
    let tmp = TempDir::new("reload");
    let path = tmp.0.join("server.toml");
    let text = "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"x\"\ndashboard_token = \"t1\"\n[limits.default]\ndaily_egress_bytes = 1\n";
    std::fs::write(&path, text).unwrap();
    let (initial, _) = intrax_control::config_file::parse_server_toml(text).unwrap();
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = AuthState::new(initial.dashboard_token.clone());
    let metrics = Arc::new(RuntimeMetrics::new());
    let runtime = Arc::new(RuntimeConfig::new(
      &path,
      initial,
      limiter.clone(),
      auth.clone(),
      None,
      metrics,
    ));
    let mut s = state(Some(limiter.clone()), Some(path.clone()));
    s.runtime = Some(runtime);
    std::fs::write(
      &path,
      text.replace("daily_egress_bytes = 1", "daily_egress_bytes = 9"),
    )
    .unwrap();
    let resp = reload_handler(State(s)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let report: ReloadReport = serde_json::from_slice(&bytes).unwrap();
    assert!(report.changed.contains(&"limits".to_string()));
    assert_eq!(limiter.limits_config().default.daily_egress_bytes, 9);

    let disabled = reload_handler(State(state(None, None))).await;
    assert_eq!(disabled.status(), StatusCode::NOT_IMPLEMENTED);
  }
}
