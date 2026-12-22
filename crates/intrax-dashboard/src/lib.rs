//! intrax-dashboard：axum 服务——/metrics、/api/v1/*、/ws 实时推送、内嵌 SPA。

mod management_auth;
pub mod runtime;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::ws::Message;
use axum::extract::{Extension, Path as AxumPath, Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use intrax_control::acme::{AcmeStatus, AcmeStatusSnapshot};
use intrax_control::alerts::AlertDispatcher;
use intrax_control::audit::{AuditEvent, AuditLog, RING_MAX};
use intrax_control::enrollment::{
  EnrollmentService, EnrollmentSummary, EnrollmentTokenView, NewEnrollmentToken,
};
use intrax_control::inspector::{
  Inspector, InspectorEventsView, InspectorQuery, InspectorStatusSnapshot, RequestEvent,
  event_matches_query,
};
use intrax_control::oidc::{OidcService, OidcStatusSnapshot};
use intrax_control::services::{
  ManagedService, RemoteConfigResultInfo, ServiceCatalog, ServiceFile,
};
use intrax_control::share::{CreateShareInput, ShareService};
use intrax_control::state::LinuxProbeDetail;
use intrax_control::telemetry::{TelemetryHandle, TelemetryStatusSnapshot};
use intrax_core::ServerConfig;
use intrax_dashboard_web::{with_assets, with_auth};
use intrax_io::cert::CertificateInfo;
use intrax_io::limiter::{Limiter, now_unix};
use intrax_metrics::ledger::Ledger;
use intrax_metrics::{
  HostSnapshot, MetricsRegistry, RuntimeMetrics, RuntimeSnapshot, Snapshot, StorageSnapshot,
  SystemSampler, storage_snapshot,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

pub use intrax_dashboard_web::{AuthRole, AuthState, Principal, TokenSpec};
pub use runtime::{ReloadReport, RuntimeConfig, TlsReload, auth_state_from_config};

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

#[derive(Default)]
struct TrafficTrackerState {
  at: Option<Instant>,
  total_egress: u64,
  total_ingress: u64,
  tunnel_egress: std::collections::HashMap<String, u64>,
  tunnel_ingress: std::collections::HashMap<String, u64>,
  cached: TrafficRates,
}

#[derive(Clone, Default)]
struct TrafficRates {
  egress_bps: u64,
  ingress_bps: u64,
  tunnel_egress_bps: std::collections::HashMap<String, u64>,
  tunnel_ingress_bps: std::collections::HashMap<String, u64>,
}

/// v0.19：用相邻快照差分得到当前吞吐，不改动数据转发热路径。
#[derive(Clone, Default)]
struct TrafficTracker {
  inner: Arc<std::sync::Mutex<TrafficTrackerState>>,
}

impl TrafficTracker {
  fn sample(&self, snapshot: &Snapshot) -> TrafficRates {
    let now = Instant::now();
    let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let current_egress: std::collections::HashMap<String, u64> = snapshot
      .tunnels
      .iter()
      .map(|t| (t.id.clone(), t.bytes_egress))
      .collect();
    let current_ingress: std::collections::HashMap<String, u64> = snapshot
      .tunnels
      .iter()
      .map(|t| (t.id.clone(), t.bytes_ingress))
      .collect();
    if let Some(at) = state.at {
      let elapsed = now.saturating_duration_since(at);
      // 多个页面并发轮询同一个 tracker 时复用短时间内的结果，避免极小时间窗造成尖峰。
      if elapsed < Duration::from_millis(500) {
        return state.cached.clone();
      }
      let secs = elapsed.as_secs_f64().max(0.001);
      let mut rates = TrafficRates {
        egress_bps: ((snapshot
          .total_bytes_egress
          .saturating_sub(state.total_egress)) as f64
          / secs) as u64,
        ingress_bps: ((snapshot
          .total_bytes_ingress
          .saturating_sub(state.total_ingress)) as f64
          / secs) as u64,
        tunnel_egress_bps: std::collections::HashMap::new(),
        tunnel_ingress_bps: std::collections::HashMap::new(),
      };
      for (id, cur) in &current_egress {
        let prev = state.tunnel_egress.get(id).copied().unwrap_or(*cur);
        let bps = ((cur.saturating_sub(prev)) as f64 / secs) as u64;
        if bps > 0 {
          rates.tunnel_egress_bps.insert(id.clone(), bps);
        }
      }
      for (id, cur) in &current_ingress {
        let prev = state.tunnel_ingress.get(id).copied().unwrap_or(*cur);
        let bps = ((cur.saturating_sub(prev)) as f64 / secs) as u64;
        if bps > 0 {
          rates.tunnel_ingress_bps.insert(id.clone(), bps);
        }
      }
      state.cached = rates.clone();
      state.at = Some(now);
      state.total_egress = snapshot.total_bytes_egress;
      state.total_ingress = snapshot.total_bytes_ingress;
      state.tunnel_egress = current_egress;
      state.tunnel_ingress = current_ingress;
      rates
    } else {
      state.at = Some(now);
      state.total_egress = snapshot.total_bytes_egress;
      state.total_ingress = snapshot.total_bytes_ingress;
      state.tunnel_egress = current_egress;
      state.tunnel_ingress = current_ingress;
      TrafficRates::default()
    }
  }
}

#[derive(Clone)]
struct AppState {
  management: Arc<management_auth::ManagementAuth>,
  registry: Arc<MetricsRegistry>,
  history: Arc<Mutex<VecDeque<HistoryPoint>>>,
  traffic: TrafficTracker,
  ledger: Option<Arc<Ledger>>,
  limiter: Option<Arc<Limiter>>,
  config_path: Option<std::path::PathBuf>,
  config_write: Arc<Mutex<()>>,
  core: Option<intrax_control::server::ServerCore>,
  audit: Option<AuditLog>,
  runtime: Option<Arc<RuntimeConfig>>,
  runtime_metrics: Arc<RuntimeMetrics>,
  started_at: u64,
  linux_probe: LinuxProbeDetail,
  config: ServerConfig,
  transport: String,
  sampler: SystemSampler,
  certificates: Arc<std::sync::RwLock<Vec<CertificateInfo>>>,
  alerts: Option<AlertDispatcher>,
  acme: Option<Arc<AcmeStatus>>,
  telemetry: Option<TelemetryHandle>,
  shares: Option<Arc<ShareService>>,
  inspector: Option<Arc<Inspector>>,
  oidc: Option<OidcService>,
  enrollment: Option<Arc<EnrollmentService>>,
  services: Option<Arc<ServiceCatalog>>,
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
  pub started_at: u64,
  pub linux_probe: LinuxProbeDetail,
  pub config: ServerConfig,
  pub transport: String,
  pub certificates: Arc<std::sync::RwLock<Vec<CertificateInfo>>>,
  pub alerts: Option<AlertDispatcher>,
  pub acme: Option<Arc<AcmeStatus>>,
  pub telemetry: Option<TelemetryHandle>,
  pub shares: Option<Arc<ShareService>>,
  pub inspector: Option<Arc<Inspector>>,
  pub oidc: Option<OidcService>,
  pub enrollment: Option<Arc<EnrollmentService>>,
  pub services: Option<Arc<ServiceCatalog>>,
}

/// 启动仪表盘 HTTP 服务（阻塞至进程退出）。
pub async fn serve(
  bind: &str,
  port: u16,
  ctx: DashboardCtx,
  auth: AuthState,
  mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
  let sampler: SystemSampler = tokio::task::spawn_blocking(SystemSampler::new)
    .await
    .unwrap_or_default();
  let management = management_auth::ManagementAuth::new(ctx.config.dashboard.clone());
  if let Some(path) = &ctx.config_path {
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let tokens =
      intrax_control::dashboard_tokens::DashboardTokens::open(parent.join("dashboard-tokens.json"))
        .map_err(std::io::Error::other)?;
    if !tokens.list().is_empty()
      && !auth
        .principal_list()
        .iter()
        .any(|p| p.role == AuthRole::Admin && p.scope.is_none() && p.expires_at.is_none())
    {
      return Err(std::io::Error::other(
        "dashboard token registry requires a recovery admin token",
      ));
    }
    management.set_tokens(Arc::new(tokens));
  }
  management.install(&auth);
  if let Some(runtime) = &ctx.runtime {
    runtime.set_management_auth(management.clone());
  }
  let state = AppState {
    management,
    registry: ctx.registry,
    history: Arc::new(Mutex::new(VecDeque::new())),
    traffic: TrafficTracker::default(),
    ledger: ctx.ledger,
    limiter: ctx.limiter,
    config_path: ctx.config_path,
    config_write: Arc::new(Mutex::new(())),
    core: ctx.core,
    audit: ctx.audit,
    runtime: ctx.runtime,
    runtime_metrics: ctx.runtime_metrics,
    started_at: ctx.started_at,
    linux_probe: ctx.linux_probe,
    config: ctx.config,
    transport: ctx.transport,
    sampler,
    certificates: ctx.certificates,
    alerts: ctx.alerts,
    acme: ctx.acme,
    telemetry: ctx.telemetry,
    shares: ctx.shares,
    inspector: ctx.inspector,
    oidc: ctx.oidc,
    enrollment: ctx.enrollment,
    services: ctx.services,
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

  let sampler_bg = state.sampler.clone();
  tokio::spawn(async move {
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.tick().await;
    loop {
      tick.tick().await;
      let s = sampler_bg.clone();
      let _ = tokio::task::spawn_blocking(move || s.refresh()).await;
    }
  });

  let app = dashboard_router(state, auth);

  let addr = format!("{bind}:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  tracing::info!("intrax-dashboard listening on http://{addr}");
  axum::serve(
    listener,
    app.into_make_service_with_connect_info::<SocketAddr>(),
  )
  .with_graceful_shutdown(async move {
    let _ = shutdown_rx.changed().await;
  })
  .await
}

#[cfg(test)]
#[path = "../../intrax-control/tests/support/mock_idp.rs"]
mod mock_idp;

fn dashboard_router(state: AppState, auth: AuthState) -> Router {
  let app = with_assets(
    Router::new()
      .route("/auth/oidc/info", get(management_info))
      .route("/auth/oidc/login", get(management_login))
      .route("/auth/oidc/callback", get(management_callback))
      .route("/auth/oidc/logout", axum::routing::post(management_logout))
      .route("/metrics", get(metrics_handler))
      .route("/api/v1/snapshot", get(snapshot_handler))
      .route("/api/v1/system", get(system_handler))
      .route("/api/v1/tunnels", get(tunnels_handler))
      .route("/api/v1/history", get(history_handler))
      .route("/api/v1/ledger/report", get(report_handler))
      .route(
        "/api/v1/services",
        get(services_list_handler).post(create_service_handler),
      )
      .route(
        "/api/v1/services/{id}/check",
        axum::routing::post(service_check_handler),
      )
      .route(
        "/api/v1/services/publication-options",
        get(publication_options_handler),
      )
      .route(
        "/api/v1/services/dns-cleanup",
        get(dns_cleanup_list_handler).post(dns_cleanup_confirm_handler),
      )
      .route(
        "/api/v1/services/{id}/publish",
        axum::routing::post(publication_retry_handler),
      )
      .route(
        "/api/v1/services/{id}/publish/adopt/preview",
        axum::routing::post(dns_adoption_preview_handler),
      )
      .route(
        "/api/v1/services/{id}/publish/adopt",
        axum::routing::post(dns_adoption_confirm_handler),
      )
      .route(
        "/api/v1/services/{id}/publish/preprovision",
        axum::routing::post(dns_preprovision_handler),
      )
      .route("/api/v1/services/export", get(services_export_handler))
      .route(
        "/api/v1/services/import",
        axum::routing::post(services_import_handler),
      )
      .route(
        "/api/v1/services/{id}",
        axum::routing::put(update_service_handler).delete(delete_service_handler),
      )
      .route("/api/v1/limits", get(limits_handler))
      .route("/api/v1/lb/events", get(lb_events_handler))
      .route(
        "/api/v1/limits/config",
        get(get_limits_config).put(put_limits_config),
      )
      .route(
        "/api/v1/runtime-features",
        get(get_runtime_features).put(put_runtime_features),
      )
      .route("/api/v1/meta", get(meta_handler))
      .route("/api/v1/auth", get(auth_handler))
      .route("/api/v1/auth/me", get(auth_handler))
      .route(
        "/api/v1/auth/bindings",
        get(binding_list).put(binding_update),
      )
      .route(
        "/api/v1/auth/tokens",
        get(management_tokens_list).post(management_tokens_create),
      )
      .route(
        "/api/v1/auth/tokens/{id}/revoke",
        axum::routing::post(management_tokens_revoke),
      )
      .route("/healthz", get(|| async { StatusCode::OK }))
      .route("/readyz", get(readyz_handler))
      .route("/api/v1/audit", get(audit_handler))
      .route("/api/v1/audit/export", get(audit_export_handler))
      .route("/api/v1/config/reload", axum::routing::post(reload_handler))
      .route(
        "/api/v1/acme/renew",
        axum::routing::post(acme_renew_handler),
      )
      .route(
        "/api/v1/shares",
        get(shares_list_handler).post(create_share_handler),
      )
      .route(
        "/api/v1/shares/{id}/revoke",
        axum::routing::post(revoke_share_handler),
      )
      .route(
        "/api/v1/inspector/events",
        get(inspector_events_handler).delete(clear_inspector_handler),
      )
      .route("/api/v1/inspector/stream", get(inspector_stream_handler))
      .route("/api/v1/inspector/export", get(inspector_export_handler))
      .route("/api/v1/sessions", get(sessions_handler))
      .route(
        "/api/v1/sessions/{owner}/disconnect",
        axum::routing::post(disconnect_handler),
      )
      .route(
        "/api/v1/clients",
        get(registry_clients_handler).post(create_client_handler),
      )
      .route(
        "/api/v1/clients/{id}/revoke",
        axum::routing::post(revoke_client_handler),
      )
      .route(
        "/api/v1/clients/{id}/rotate-token",
        axum::routing::post(rotate_client_token_handler),
      )
      .route(
        "/api/v1/clients/{id}/bind-cert",
        axum::routing::post(bind_client_cert_handler),
      )
      .route(
        "/api/v1/enrollment/tokens",
        get(enrollment_tokens_list_handler).post(create_enrollment_token_handler),
      )
      .route(
        "/api/v1/enrollment/tokens/{id}/revoke",
        axum::routing::post(revoke_enrollment_token_handler),
      )
      .route("/ws", get(ws_handler)),
  );
  with_auth(app, auth).with_state(state)
}

use intrax_core::governance::{DashboardBinding, DashboardConfig};

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BindingView {
  issuer: String,
  client_id: String,
  bindings: Vec<DashboardBinding>,
}

impl BindingView {
  fn from_config(cfg: &DashboardConfig) -> Self {
    Self {
      issuer: cfg.oidc.issuer_url.clone(),
      client_id: cfg.oidc.client_id.clone(),
      bindings: cfg.bindings.clone(),
    }
  }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingUpdate {
  expected: BindingView,
  bindings: Vec<DashboardBinding>,
}

async fn binding_list(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  if principal.role != AuthRole::Admin || principal.scope.is_some() {
    return StatusCode::FORBIDDEN.into_response();
  }
  let cfg = state.management.snapshot().0;
  if !cfg.oidc.enabled || state.runtime.is_none() {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  }
  Json(BindingView::from_config(&cfg)).into_response()
}

async fn binding_update(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(body): Json<BindingUpdate>,
) -> Response {
  if principal.role != AuthRole::Admin || principal.scope.is_some() {
    return StatusCode::FORBIDDEN.into_response();
  }
  let Some(runtime) = state.runtime.clone() else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  let write = state.config_write.clone().lock_owned().await;
  match tokio::task::spawn_blocking(move || {
    let _write = write;
    let count = body.bindings.len();
    let result = runtime.replace_bindings(&state.management, &body.expected, body.bindings);
    if let Some(audit) = &state.audit {
      let event = AuditEvent::new(
        "dashboard.bindings.update",
        &principal.name,
        "dashboard.bindings",
        if result.is_ok() { "ok" } else { "error" },
      )
      .with_detail(serde_json::json!({"count":count}));
      let _ = audit.record(event);
    }
    result
  })
  .await
  {
    Ok(Ok(view)) => Json(view).into_response(),
    Ok(Err(status)) => status.into_response(),
    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
  }
}

async fn management_tokens_list(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  if principal.role != AuthRole::Admin || principal.scope.is_some() {
    return StatusCode::FORBIDDEN.into_response();
  }
  match state.management.tokens() {
    Some(tokens) => Json(tokens.list()).into_response(),
    None => StatusCode::NOT_IMPLEMENTED.into_response(),
  }
}

async fn management_tokens_create(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Extension(auth): Extension<AuthState>,
  Json(input): Json<intrax_control::dashboard_tokens::NewDashboardToken>,
) -> Response {
  if principal.role != AuthRole::Admin || principal.scope.is_some() {
    return StatusCode::FORBIDDEN.into_response();
  }
  if !auth
    .principal_list()
    .iter()
    .any(|p| p.role == AuthRole::Admin && p.scope.is_none() && p.expires_at.is_none())
  {
    return (
      StatusCode::CONFLICT,
      "configure a recovery admin token first",
    )
      .into_response();
  }
  let Some(tokens) = state.management.tokens() else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  match tokens.create(input, now_ts()) {
    Ok((view, token)) => {
      if !auth.has_external() {
        state.management.install(&auth);
      }
      service_audit(
        &state,
        &principal,
        "dashboard.token.create",
        format!("dashboard-token:{}", view.id),
        serde_json::json!({"role": view.role, "expires_at": view.expires_at}),
      );
      (
        StatusCode::CREATED,
        Json(serde_json::json!({"record": view, "token": token})),
      )
        .into_response()
    }
    Err(_) => (
      StatusCode::BAD_REQUEST,
      "token creation failed; check name, role, scope, expiry and storage",
    )
      .into_response(),
  }
}

async fn management_tokens_revoke(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Extension(auth): Extension<AuthState>,
  AxumPath(id): AxumPath<String>,
) -> Response {
  if principal.role != AuthRole::Admin || principal.scope.is_some() {
    return StatusCode::FORBIDDEN.into_response();
  }
  let Some(tokens) = state.management.tokens() else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  match tokens.revoke(&id) {
    Ok(()) => {
      auth.invalidate_connections();
      service_audit(
        &state,
        &principal,
        "dashboard.token.revoke",
        format!("dashboard-token:{id}"),
        serde_json::json!({}),
      );
      StatusCode::NO_CONTENT.into_response()
    }
    Err(_) => StatusCode::BAD_REQUEST.into_response(),
  }
}

async fn management_info(State(state): State<AppState>) -> Response {
  Json(serde_json::json!({"enabled": state.management.snapshot().0.oidc.enabled})).into_response()
}

async fn management_login(State(state): State<AppState>) -> Response {
  let (cfg, oidc) = state.management.snapshot();
  if !cfg.oidc.enabled {
    return StatusCode::NOT_FOUND.into_response();
  }
  let (scheme, host) = cfg.public_url.split_once("://").unwrap_or(("", ""));
  match oidc
    .begin_login_with_callback(
      "management",
      (scheme, host, management_auth::CALLBACK),
      Some("/"),
      now_ts(),
    )
    .await
  {
    Ok(url) => {
      let query = url.split_once('?').map(|(_, q)| q);
      let values = intrax_control::oidc::parse_query_map(query);
      let Some(state_token) = values.get("state") else {
        return StatusCode::BAD_GATEWAY.into_response();
      };
      (
        StatusCode::SEE_OTHER,
        [
          (header::LOCATION, url.clone()),
          (
            header::SET_COOKIE,
            state
              .management
              .cookie_header(management_auth::STATE_COOKIE, state_token, 300),
          ),
          (header::CACHE_CONTROL, "no-store".into()),
        ],
      )
        .into_response()
    }
    Err(e) => (
      StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::BAD_GATEWAY),
      e.reason_label(),
    )
      .into_response(),
  }
}

async fn management_callback(
  State(state): State<AppState>,
  Extension(auth): Extension<AuthState>,
  axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
  headers: HeaderMap,
  peer: Option<Extension<axum::extract::ConnectInfo<SocketAddr>>>,
) -> Response {
  let values = intrax_control::oidc::parse_query_map(uri.query());
  let valid = management_auth::cookie(&headers, management_auth::STATE_COOKIE)
    .zip(values.get("state"))
    .is_some_and(|(cookie, state)| {
      intrax_core::constant_time_eq(cookie.as_bytes(), state.as_bytes())
    });
  if !valid {
    return StatusCode::BAD_REQUEST.into_response();
  }
  let (_, oidc) = state.management.snapshot();
  let expected_epoch = auth.epoch();
  let ip = peer
    .map(|p| p.0.0.ip())
    .unwrap_or(std::net::Ipv4Addr::LOCALHOST.into());
  let result = oidc
    .complete_callback("management", uri.query(), ip, now_ts())
    .await;
  let mut response = match result {
    Ok(outcome) => {
      let authorized = oidc
        .session_identity(&outcome.session_id, now_ts())
        .and_then(|id| {
          management_auth::ManagementAuth::principal(&state.management.snapshot().0, &id)
        })
        .is_some();
      if expected_epoch != auth.epoch()
        || !authorized
        || state
          .management
          .create_session(&outcome.session_id, now_ts(), auth.epoch())
          .is_err()
      {
        if let Some(audit) = &state.audit {
          let _ = audit.record(AuditEvent::new(
            "dashboard.oidc.login",
            "anonymous",
            "dashboard",
            "denied",
          ));
        }
        state.management.logout(&outcome.session_id);
        StatusCode::FORBIDDEN.into_response()
      } else {
        if let Some(audit) = &state.audit {
          let _ = audit.record(AuditEvent::new(
            "dashboard.oidc.login",
            &outcome.subject,
            "dashboard",
            "ok",
          ));
        }
        (
          StatusCode::SEE_OTHER,
          [
            (header::LOCATION, "/".to_owned()),
            (
              header::SET_COOKIE,
              state.management.cookie_header(
                management_auth::SESSION_COOKIE,
                &outcome.session_id,
                outcome.max_age_secs,
              ),
            ),
          ],
        )
          .into_response()
      }
    }
    Err(e) => (
      StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::BAD_GATEWAY),
      e.reason_label(),
    )
      .into_response(),
  };
  response.headers_mut().append(
    header::SET_COOKIE,
    state
      .management
      .cookie_header(management_auth::STATE_COOKIE, "", 0)
      .parse()
      .unwrap(),
  );
  response
    .headers_mut()
    .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
  response
}

async fn management_logout(
  State(state): State<AppState>,
  Extension(auth): Extension<AuthState>,
  headers: HeaderMap,
) -> Response {
  if state
    .management
    .authenticate(&headers, &axum::http::Method::POST, auth.epoch())
    .is_none()
  {
    return StatusCode::FORBIDDEN.into_response();
  }
  if let Some(id) = management_auth::cookie(&headers, management_auth::SESSION_COOKIE) {
    state.management.logout(&id);
  }
  auth.invalidate_connections();
  (
    StatusCode::NO_CONTENT,
    [(
      header::SET_COOKIE,
      state
        .management
        .cookie_header(management_auth::SESSION_COOKIE, "", 0),
    )],
  )
    .into_response()
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
  let mut text = intrax_metrics::prometheus::render(&state.registry);
  if let Some(l) = &state.limiter {
    text.push_str(&l.render_prometheus(now_unix()));
  }
  text.push_str(&state.runtime_metrics.render_prometheus());
  text.push_str(&intrax_metrics::prometheus::render_build_info());
  {
    let certs = state.certificates.read().unwrap_or_else(|e| e.into_inner());
    text.push_str(&intrax_metrics::prometheus::render_certificate_metrics(
      &certs,
      now_ts() as i64,
    ));
  }
  let storage = storage_snapshot(
    state.config.ledger_dir.as_deref(),
    state.config.audit_log.as_deref(),
  );
  text.push_str(&intrax_metrics::prometheus::render_storage_metrics(
    &storage,
  ));
  if let Some(alerts) = &state.alerts {
    text.push_str(&alerts.render_prometheus());
  }
  if let Some(acme) = &state.acme {
    text.push_str(&acme.render_prometheus());
  }
  if let Some(telemetry) = &state.telemetry {
    text.push_str(&telemetry.render_prometheus());
  }
  if let Some(shares) = &state.shares {
    text.push_str(&shares.render_prometheus());
  }
  if let Some(inspector) = &state.inspector {
    text.push_str(&inspector.render_prometheus());
  }
  if let Some(oidc) = &state.oidc {
    text.push_str(&oidc.metrics_prometheus());
  }
  if let Some(enrollment) = &state.enrollment {
    text.push_str(&enrollment.render_prometheus(now_ts()));
  }
  if let Some(core) = &state.core {
    text.push_str(&core.service_health_prometheus().await);
    text.push_str(&core.service_publication_prometheus().await);
    text.push_str(&core.lb_prometheus());
    text.push_str(&core.http_upstream_prometheus());
  }
  ([("content-type", "text/plain; version=0.0.4")], text)
}

#[derive(Serialize)]
struct ReadyChecks {
  config: bool,
  ledger: bool,
  audit: bool,
  certificates: bool,
}

#[derive(Serialize)]
struct ReadyResponse {
  ready: bool,
  checks: ReadyChecks,
  errors: Vec<String>,
}

fn dir_ready(path: &std::path::Path) -> bool {
  let Ok(meta) = std::fs::metadata(path) else {
    return false;
  };
  meta.is_dir() && !meta.permissions().readonly()
}

async fn readyz_handler(State(state): State<AppState>) -> Response {
  let mut errors = Vec::new();
  let config_ok = match &state.config_path {
    None => true,
    Some(path) => match std::fs::File::open(path) {
      Ok(_) => true,
      Err(e) => {
        errors.push(format!("config {}: {e}", path.display()));
        false
      }
    },
  };
  let ledger_ok = match &state.config.ledger_dir {
    None => true,
    Some(dir) => {
      let ok = dir_ready(std::path::Path::new(dir));
      if !ok {
        errors.push(format!("ledger_dir not ready: {dir}"));
      }
      ok
    }
  };
  let audit_ok = match &state.config.audit_log {
    None => true,
    Some(file) => {
      let path = std::path::Path::new(file);
      let parent_ok = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => dir_ready(parent),
        _ => true,
      };
      let file_ok = if path.exists() {
        std::fs::OpenOptions::new().append(true).open(path).is_ok()
      } else {
        parent_ok
      };
      let ok = parent_ok && file_ok;
      if !ok {
        errors.push(format!("audit_log not ready: {file}"));
      }
      ok
    }
  };
  let certs = state.certificates.read().unwrap_or_else(|e| e.into_inner());
  let certificates_ok = certs.iter().all(|c| c.is_healthy());
  if !certificates_ok {
    for c in certs.iter() {
      if let Some(err) = &c.error {
        errors.push(format!("certificate {}: {err}", c.kind));
      } else if c.expired {
        errors.push(format!("certificate {} expired", c.kind));
      }
    }
  }
  drop(certs);
  let ready = config_ok && ledger_ok && audit_ok && certificates_ok;
  let status = if ready {
    StatusCode::OK
  } else {
    StatusCode::SERVICE_UNAVAILABLE
  };
  (
    status,
    Json(ReadyResponse {
      ready,
      checks: ReadyChecks {
        config: config_ok,
        ledger: ledger_ok,
        audit: audit_ok,
        certificates: certificates_ok,
      },
      errors,
    }),
  )
    .into_response()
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

#[derive(Serialize, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastpathFlows {
  pub splice: u64,
  pub ktls_copy: u64,
  pub userspace: u64,
}

#[derive(Serialize, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastpathFallbacks {
  pub rate_limited: u64,
  pub zero_copy_off: u64,
  pub splice_unsupported: u64,
}

#[derive(Serialize, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastpathLive {
  pub flows: FastpathFlows,
  pub fallbacks: FastpathFallbacks,
}

#[derive(Serialize)]
struct LiveView {
  total_active_flows: u64,
  total_bytes_egress: u64,
  total_bytes_ingress: u64,
  total_errors: u64,
  sessions_online: i64,
  uptime_secs: u64,
  fastpath: FastpathLive,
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
  started_at: u64,
  runtime_metrics: &RuntimeMetrics,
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
  let fp = runtime_metrics.fastpath_snapshot();
  let rt = runtime_metrics.snapshot();
  let total_errors = cur.tunnels.iter().map(|t| t.errors).sum();
  LiveView {
    total_active_flows: cur.total_active_flows,
    total_bytes_egress: cur.total_bytes_egress,
    total_bytes_ingress: cur.total_bytes_ingress,
    total_errors,
    sessions_online: rt.sessions_online,
    uptime_secs: now.saturating_sub(started_at),
    fastpath: FastpathLive {
      flows: FastpathFlows {
        splice: fp.splice_flows,
        ktls_copy: fp.ktls_copy_flows,
        userspace: fp.userspace_flows,
      },
      fallbacks: FastpathFallbacks {
        rate_limited: fp.fallback_rate_limited,
        zero_copy_off: fp.fallback_zero_copy_off,
        splice_unsupported: fp.fallback_splice_unsupported,
      },
    },
    tunnels,
    clients,
  }
}

async fn ws_handler(
  ws: WebSocketUpgrade,
  Extension(auth): Extension<AuthState>,
  Extension(principal): Extension<Principal>,
  State(state): State<AppState>,
) -> Response {
  ws.on_upgrade(move |mut socket| async move {
    let mut epoch_rx = auth.subscribe_epoch();
    let mut last = state.registry.snapshot();
    let mut last_at = std::time::Instant::now();
    loop {
      tokio::select! {
        _ = tokio::time::sleep(WS_PUSH_INTERVAL) => {
          if principal.expires_at.is_some_and(|at| at <= now_ts()) { let _ = socket.send(Message::Close(None)).await; break; }
          let cur = state.registry.snapshot();
          let now = std::time::Instant::now();
          let dt = now.duration_since(last_at).as_secs_f64().max(0.001);
          let view = live_view(
            &cur,
            &last,
            dt,
            state.limiter.as_deref(),
            now_unix(),
            state.started_at,
            &state.runtime_metrics,
          );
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

#[derive(Serialize)]
struct ServiceView {
  #[serde(flatten)]
  service: ManagedService,
  key: String,
  client_online: bool,
  status: String,
  reject_reason: Option<String>,
  last_result: Option<RemoteConfigResultInfo>,
  health_status: intrax_control::service_health::ServiceHealthView,
  publication_status: intrax_control::service_publication::PublicationView,
  egress_bps: u64,
  ingress_bps: u64,
  egress_limit_bps: u64,
  active_flows: u64,
  requests_total: u64,
  response_bytes_total: u64,
  ttfb_p50_ms: f64,
  ttfb_p95_ms: f64,
}

#[derive(Serialize)]
struct ServicesListView {
  revision: u64,
  services: Vec<ServiceView>,
}

fn static_tunnel_keys(state: &AppState) -> std::collections::BTreeSet<String> {
  state
    .core
    .as_ref()
    .map(|c| c.access_config().tunnels.keys().cloned().collect())
    .unwrap_or_default()
}

fn service_target_allowed(principal: &Principal, service: &ManagedService) -> bool {
  principal.can_write_service(&service.id)
    && principal.scope.as_ref().is_none_or(|scope| {
      scope.permits_target(
        &service.client_id,
        service.domain.as_deref().filter(|s| !s.is_empty()),
        service.public_port,
      )
    })
}

fn service_audit(
  state: &AppState,
  principal: &Principal,
  action: &str,
  target: String,
  detail: serde_json::Value,
) {
  if let Some(audit) = &state.audit {
    let _ =
      audit.record(AuditEvent::new(action, &principal.name, target, "ok").with_detail(detail));
  }
}

async fn service_views(state: &AppState) -> Option<ServicesListView> {
  let catalog = state.services.as_ref()?;
  let (revision, entries) = catalog.snapshot();
  let registry_snapshot = state.registry.snapshot();
  let traffic = state.traffic.sample(&registry_snapshot);
  let http_metrics: std::collections::BTreeMap<String, _> = state
    .core
    .as_ref()
    .map(|core| {
      core
        .http_tunnel_metrics()
        .into_iter()
        .map(|m| (m.tunnel.clone(), m))
        .collect()
    })
    .unwrap_or_default();
  let now = now_unix();
  let online: std::collections::BTreeMap<String, String> = match &state.core {
    Some(core) => core
      .sessions()
      .await
      .into_iter()
      .filter_map(|s| s.client_id.map(|id| (id, s.owner)))
      .collect(),
    None => Default::default(),
  };
  let mut services = Vec::new();
  for service in entries {
    let owner = online.get(&service.client_id);
    let client_online = owner.is_some();
    let last_result = catalog
      .last_result(&service.client_id)
      .filter(|r| r.revision == revision && r.owner.as_ref() == owner && owner.is_some());
    let reject_reason = last_result.as_ref().and_then(|r| {
      r.rejected
        .iter()
        .find(|x| x.service_id == service.id)
        .map(|x| x.reason.clone())
    });
    let status = if !client_online {
      "offline"
    } else if reject_reason.is_some() {
      "rejected"
    } else if last_result
      .as_ref()
      .is_some_and(|r| r.applied.contains(&service.id))
    {
      "applied"
    } else {
      "pending"
    };
    let health_status = match &state.core {
      Some(core) => core.service_health_view(&service.id).await,
      None => {
        intrax_control::service_health::ServiceHealthView::empty(if service.health.is_some() {
          "blocked"
        } else {
          "disabled"
        })
      }
    };
    let publication_status = match &state.core {
      Some(core) => core.service_publication_view(&service.id).await,
      None => intrax_control::service_publication::PublicationView::empty("disabled"),
    };
    let key = service.key_id().unwrap_or_default();
    let egress_bps = traffic.tunnel_egress_bps.get(&key).copied().unwrap_or(0);
    let ingress_bps = traffic.tunnel_ingress_bps.get(&key).copied().unwrap_or(0);
    let egress_limit_bps = state
      .limiter
      .as_ref()
      .map(|limiter| limiter.status_for(&key, now).egress_bps)
      .unwrap_or(0);
    let active_flows = registry_snapshot
      .tunnels
      .iter()
      .find(|t| t.id == key)
      .map(|t| t.active_flows)
      .unwrap_or(0);
    let http = http_metrics.get(&key);
    services.push(ServiceView {
      key,
      service,
      client_online,
      status: status.into(),
      reject_reason,
      last_result,
      health_status,
      publication_status,
      egress_bps,
      ingress_bps,
      egress_limit_bps,
      active_flows,
      requests_total: http.map(|m| m.requests_total).unwrap_or(0),
      response_bytes_total: http.map(|m| m.response_bytes_total).unwrap_or(0),
      ttfb_p50_ms: http.map(|m| m.ttfb_p50_ms).unwrap_or(0.0),
      ttfb_p95_ms: http.map(|m| m.ttfb_p95_ms).unwrap_or(0.0),
    });
  }
  Some(ServicesListView { revision, services })
}

async fn services_list_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  match service_views(&state).await {
    Some(mut view) => {
      view
        .services
        .retain(|s| principal.can_read_service(&s.service.id));
      if principal.scope.is_some() {
        for s in &mut view.services {
          s.last_result = None;
        }
      }
      Json(view).into_response()
    }
    None => Json(ServicesListView {
      revision: 0,
      services: Vec::new(),
    })
    .into_response(),
  }
}

fn validate_publication(state: &AppState, service: &ManagedService) -> Result<(), String> {
  if service.publication.is_none() {
    return Ok(());
  }
  state
    .core
    .as_ref()
    .ok_or("publication runtime unavailable")?
    .validate_service_publication(service)
}

async fn publication_options_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  let config = state
    .core
    .as_ref()
    .map(|core| core.publication_config())
    .unwrap_or_default();
  let zones: Vec<_> = config
    .external_zones
    .iter()
    .filter(|zone| {
      principal.scope.as_ref().is_none_or(|scope| {
        scope.domains.iter().any(|domain| {
          zone.domain == *domain
            || zone.domain.ends_with(&format!(".{domain}"))
            || zone.covers(domain)
        })
      })
    })
    .map(|zone| {
      serde_json::json!({
        "domain":zone.domain,"include_apex":zone.include_apex,"https_port":zone.https_port
      })
    })
    .collect();
  let records: Vec<_> = config
    .managed_records
    .iter()
    .filter(|r| {
      config.enabled
        && principal.can_publish_service(&r.service_id)
        && principal
          .scope
          .as_ref()
          .is_none_or(|scope| scope.permits_target(&r.client_id, Some(&r.host), None))
    })
    .map(|r| {
      serde_json::json!({
        "service_id":r.service_id, "client_id":r.client_id, "host":r.host,
        "zone":r.ingress_zone, "apply":r.apply, "certificate":r.certificate,
        "preprovision":r.preprovision
      })
    })
    .collect();
  Json(
    serde_json::json!({"enabled":config.enabled,"external_zones":zones,"managed_records":records}),
  )
  .into_response()
}

async fn publication_retry_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  AxumPath(id): AxumPath<String>,
) -> Response {
  if !principal.can_publish_service(&id)
    || state
      .services
      .as_ref()
      .and_then(|catalog| catalog.get(&id))
      .is_none()
  {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(core) = &state.core else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  match core.retry_service_publication(&id).await {
    Ok(view) => {
      service_audit(
        &state,
        &principal,
        "service.publication.check",
        format!("service:{id}"),
        serde_json::json!({"state":view.state,"reason":view.reason,"http_status":view.http_status}),
      );
      Json(view).into_response()
    }
    Err(reason) => {
      if let Some(audit) = &state.audit {
        let _ = audit.record(
          AuditEvent::new(
            "service.publication.check",
            &principal.name,
            format!("service:{id}"),
            "error",
          )
          .with_detail(serde_json::json!({"reason":reason})),
        );
      }
      (
        match reason {
          "not_found" => StatusCode::NOT_FOUND,
          "capacity" | "rate_limited" => StatusCode::TOO_MANY_REQUESTS,
          "storage" => StatusCode::SERVICE_UNAVAILABLE,
          _ => StatusCode::CONFLICT,
        },
        reason,
      )
        .into_response()
    }
  }
}

fn can_cleanup_managed_dns(principal: &Principal) -> bool {
  principal.role == AuthRole::Admin && principal.scope.is_none()
}

async fn dns_cleanup_list_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  if !can_cleanup_managed_dns(&principal) {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(core) = &state.core else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  match core.dns_cleanup_list().await {
    Ok(list) => Json(list).into_response(),
    Err("disabled") => StatusCode::NOT_IMPLEMENTED.into_response(),
    Err("storage") => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    Err(reason) => (StatusCode::CONFLICT, reason).into_response(),
  }
}

async fn dns_cleanup_confirm_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(request): Json<intrax_control::server::DnsCleanupRequest>,
) -> Response {
  if !can_cleanup_managed_dns(&principal) {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(core) = &state.core else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  let target = format!("service:{}", request.service_id);
  let detail = serde_json::json!({
    "host": request.host,
    "record_id": request.record_id,
    "catalog_revision": request.catalog_revision,
  });
  match core.confirm_dns_cleanup(request).await {
    Ok(result) => {
      service_audit(
        &state,
        &principal,
        "service.publication.cleanup",
        target,
        serde_json::json!({
          "host": detail["host"],
          "record_id": detail["record_id"],
          "catalog_revision": detail["catalog_revision"],
          "state": result.state,
          "reason": result.reason,
        }),
      );
      Json(result).into_response()
    }
    Err(reason) => {
      if let Some(audit) = &state.audit {
        let _ = audit.record(
          AuditEvent::new(
            "service.publication.cleanup",
            &principal.name,
            target,
            "error",
          )
          .with_detail(serde_json::json!({
            "host": detail["host"],
            "record_id": detail["record_id"],
            "reason": reason,
          })),
        );
      }
      (
        match reason {
          "capacity" => StatusCode::TOO_MANY_REQUESTS,
          "storage" | "provider_credentials" => StatusCode::SERVICE_UNAVAILABLE,
          "disabled" => StatusCode::NOT_IMPLEMENTED,
          _ => StatusCode::CONFLICT,
        },
        reason,
      )
        .into_response()
    }
  }
}

fn adoption_error_status(reason: &str) -> StatusCode {
  match reason {
    "not_found" => StatusCode::NOT_FOUND,
    "capacity" | "rate_limited" => StatusCode::TOO_MANY_REQUESTS,
    "storage" | "provider_credentials" => StatusCode::SERVICE_UNAVAILABLE,
    "disabled" => StatusCode::NOT_IMPLEMENTED,
    _ => StatusCode::CONFLICT,
  }
}

async fn dns_preprovision_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  AxumPath(id): AxumPath<String>,
  Json(request): Json<intrax_control::server::DnsPreprovisionRequest>,
) -> Response {
  if !can_cleanup_managed_dns(&principal) {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(core) = &state.core else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  let host = request.host.clone();
  let revision = request.catalog_revision;
  match core.preprovision_dns(&id, request).await {
    Ok(view) => {
      service_audit(
        &state,
        &principal,
        "service.publication.preprovision",
        format!("service:{id}"),
        serde_json::json!({
          "host": host,
          "catalog_revision": revision,
          "state": view.state,
          "reason": view.reason,
        }),
      );
      Json(view).into_response()
    }
    Err(reason) => {
      if let Some(audit) = &state.audit {
        let _ = audit.record(
          AuditEvent::new(
            "service.publication.preprovision",
            &principal.name,
            format!("service:{id}"),
            "error",
          )
          .with_detail(serde_json::json!({"host":host,"reason":reason})),
        );
      }
      (adoption_error_status(reason), reason).into_response()
    }
  }
}

async fn dns_adoption_preview_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  AxumPath(id): AxumPath<String>,
) -> Response {
  if !can_cleanup_managed_dns(&principal) {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(core) = &state.core else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  match core.dns_adoption_preview(&id).await {
    Ok(preview) => Json(preview).into_response(),
    Err(reason) => (adoption_error_status(reason), reason).into_response(),
  }
}

async fn dns_adoption_confirm_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  AxumPath(id): AxumPath<String>,
  Json(request): Json<intrax_control::server::DnsAdoptionRequest>,
) -> Response {
  if !can_cleanup_managed_dns(&principal) {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(core) = &state.core else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  match core.confirm_dns_adoption(&id, request).await {
    Ok(result) => {
      service_audit(
        &state,
        &principal,
        "service.publication.adopt",
        format!("service:{id}"),
        serde_json::json!({"record_id":result.record_id,"state":result.state}),
      );
      Json(result).into_response()
    }
    Err(reason) => {
      if let Some(audit) = &state.audit {
        let _ = audit.record(
          AuditEvent::new(
            "service.publication.adopt",
            &principal.name,
            format!("service:{id}"),
            "error",
          )
          .with_detail(serde_json::json!({"reason":reason})),
        );
      }
      (adoption_error_status(reason), reason).into_response()
    }
  }
}

async fn service_check_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  AxumPath(id): AxumPath<String>,
) -> Response {
  if !principal.can_write_service(&id) || state.services.as_ref().and_then(|s| s.get(&id)).is_none()
  {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(core) = &state.core else {
    return StatusCode::NOT_IMPLEMENTED.into_response();
  };
  match core.check_service_health(&id).await {
    Ok(view) => {
      service_audit(
        &state,
        &principal,
        "service.check",
        format!("service:{id}"),
        serde_json::json!({"state": view.state, "reason": view.reason, "latency_ms": view.latency_ms}),
      );
      Json(view).into_response()
    }
    Err(reason) => (
      match reason {
        "not_found" => StatusCode::NOT_FOUND,
        "capacity" | "rate_limited" => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::CONFLICT,
      },
      reason,
    )
      .into_response(),
  }
}

async fn create_service_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(service): Json<ManagedService>,
) -> Response {
  let Some(catalog) = &state.services else {
    return (StatusCode::NOT_IMPLEMENTED, "service catalog not enabled").into_response();
  };
  if !service_target_allowed(&principal, &service) {
    return StatusCode::FORBIDDEN.into_response();
  }
  if let Err(error) = validate_publication(&state, &service) {
    return (StatusCode::BAD_REQUEST, error).into_response();
  }
  let keys = static_tunnel_keys(&state);
  match catalog.create(service, &keys) {
    Ok((svc, revision)) => {
      service_audit(
        &state,
        &principal,
        "service.create",
        format!("service:{}", svc.id),
        serde_json::json!({
          "client_id": svc.client_id,
          "key": svc.key_id().unwrap_or_default(),
          "tunnel_type": svc.tunnel_type,
          "revision": revision,
        }),
      );
      if let Some(core) = &state.core {
        core.push_all_service_configs().await;
      }
      (
        StatusCode::CREATED,
        Json(serde_json::json!({"revision": revision, "service": svc})),
      )
        .into_response()
    }
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

async fn update_service_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  AxumPath(id): AxumPath<String>,
  Json(input): Json<serde_json::Value>,
) -> Response {
  let Some(catalog) = &state.services else {
    return (StatusCode::NOT_IMPLEMENTED, "service catalog not enabled").into_response();
  };
  if !principal.can_write_service(&id) {
    return StatusCode::NOT_FOUND.into_response();
  }
  let Some(old) = catalog.get(&id) else {
    return (StatusCode::NOT_FOUND, format!("service {id} not found")).into_response();
  };
  let mut service: ManagedService = match serde_json::from_value(input.clone()) {
    Ok(service) => service,
    Err(_) => return (StatusCode::BAD_REQUEST, "invalid service").into_response(),
  };
  if input.get("publication").is_none() {
    service.publication = old.publication.clone();
  }
  if input.get("health").is_none() {
    service.health = old.health.clone();
  }
  if !service_target_allowed(&principal, &service) {
    return StatusCode::FORBIDDEN.into_response();
  }
  if let Err(error) = validate_publication(&state, &service) {
    return (StatusCode::BAD_REQUEST, error).into_response();
  }
  let keys = static_tunnel_keys(&state);
  match catalog.update(&id, service, &keys) {
    Ok((svc, revision)) => {
      service_audit(
        &state,
        &principal,
        "service.update",
        format!("service:{}", svc.id),
        serde_json::json!({
          "client_id": svc.client_id,
          "key": svc.key_id().unwrap_or_default(),
          "tunnel_type": svc.tunnel_type,
          "revision": revision,
        }),
      );
      if let Some(core) = &state.core {
        core.push_all_service_configs().await;
      }
      Json(serde_json::json!({"revision": revision, "service": svc})).into_response()
    }
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

async fn delete_service_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  AxumPath(id): AxumPath<String>,
) -> Response {
  let Some(catalog) = &state.services else {
    return (StatusCode::NOT_IMPLEMENTED, "service catalog not enabled").into_response();
  };
  if !principal.can_write_service(&id) {
    return StatusCode::NOT_FOUND.into_response();
  }
  match catalog.delete(&id) {
    Ok((old, revision)) => {
      service_audit(
        &state,
        &principal,
        "service.delete",
        format!("service:{id}"),
        serde_json::json!({
          "client_id": old.client_id,
          "key": old.key_id().unwrap_or_default(),
          "revision": revision,
        }),
      );
      if let Some(core) = &state.core {
        core.push_all_service_configs().await;
      }
      Json(serde_json::json!({"revision": revision, "deleted": id})).into_response()
    }
    Err(e) if e.contains("not found") => (StatusCode::NOT_FOUND, e).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
  }
}

async fn services_export_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  let Some(catalog) = &state.services else {
    return (StatusCode::NOT_IMPLEMENTED, "service catalog not enabled").into_response();
  };
  let exported = catalog.export_json().and_then(|text| {
    if principal.scope.is_none() {
      return Ok(text);
    }
    let mut file: ServiceFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    file.services.retain(|s| principal.can_read_service(&s.id));
    serde_json::to_string_pretty(&file).map_err(|e| e.to_string())
  });
  match exported {
    Ok(json) => Response::builder()
      .status(StatusCode::OK)
      .header(header::CONTENT_TYPE, "application/json")
      .header(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"services.json\"",
      )
      .body(Body::from(json))
      .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
  }
}

async fn services_import_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(file): Json<ServiceFile>,
) -> Response {
  let Some(catalog) = &state.services else {
    return (StatusCode::NOT_IMPLEMENTED, "service catalog not enabled").into_response();
  };
  if principal.scope.is_some() || principal.role != AuthRole::Admin {
    return StatusCode::FORBIDDEN.into_response();
  }
  for service in &file.services {
    if let Err(error) = validate_publication(&state, service) {
      return (StatusCode::BAD_REQUEST, error).into_response();
    }
  }
  let Ok(text) = serde_json::to_string(&file) else {
    return (StatusCode::BAD_REQUEST, "invalid service file").into_response();
  };
  let keys = static_tunnel_keys(&state);
  match catalog.import_json(&text, &keys) {
    Ok(revision) => {
      service_audit(
        &state,
        &principal,
        "service.import",
        "services".to_string(),
        serde_json::json!({"revision": revision, "services": file.services.len()}),
      );
      if let Some(core) = &state.core {
        core.push_all_service_configs().await;
      }
      Json(serde_json::json!({"revision": revision})).into_response()
    }
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

#[derive(Deserialize)]
struct LbEventsQuery {
  limit: Option<usize>,
}

/// v0.12：最近 LB 成员健康转换事件（有界环形缓冲，最新在末尾）。
async fn lb_events_handler(
  State(state): State<AppState>,
  Query(q): Query<LbEventsQuery>,
) -> Response {
  let Some(core) = &state.core else {
    return (StatusCode::NOT_IMPLEMENTED, "lb events not available").into_response();
  };
  let limit = q.limit.unwrap_or(50).clamp(1, 200);
  Json(core.lb_events(limit)).into_response()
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

async fn put_limits_config(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(body): Json<LimitsDto>,
) -> Response {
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
    let event = AuditEvent::new("limits.update", &principal.name, "limits", "ok").with_detail(
      serde_json::json!({
        "tunnels": cfg.tunnels.len(),
        "clients": cfg.clients.len(),
      }),
    );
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ShareFeatureDto {
  enabled: bool,
  max_ttl_secs: u64,
  session_ttl_secs: u64,
  max_sessions: usize,
}

impl ShareFeatureDto {
  fn from_config(cfg: &intrax_core::config::ShareConfig) -> Self {
    Self {
      enabled: cfg.enabled,
      max_ttl_secs: cfg.max_ttl_secs,
      session_ttl_secs: cfg.session_ttl_secs,
      max_sessions: cfg.max_sessions,
    }
  }

  fn apply_to(&self, base: &intrax_core::config::ShareConfig) -> intrax_core::config::ShareConfig {
    intrax_core::config::ShareConfig {
      enabled: self.enabled,
      max_ttl_secs: self.max_ttl_secs,
      session_ttl_secs: self.session_ttl_secs,
      max_sessions: self.max_sessions,
      ..base.clone()
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct InspectorFeatureDto {
  enabled: bool,
  max_events: usize,
  capture_headers: bool,
  strip_query: bool,
}

impl InspectorFeatureDto {
  fn from_config(cfg: &intrax_core::config::InspectorConfig) -> Self {
    Self {
      enabled: cfg.enabled,
      max_events: cfg.max_events,
      capture_headers: cfg.capture_headers,
      strip_query: cfg.strip_query,
    }
  }

  fn to_config(&self) -> intrax_core::config::InspectorConfig {
    intrax_core::config::InspectorConfig {
      enabled: self.enabled,
      max_events: self.max_events,
      capture_headers: self.capture_headers,
      strip_query: self.strip_query,
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RuntimeFeaturesDto {
  share: ShareFeatureDto,
  inspector: InspectorFeatureDto,
}

#[derive(Debug, Serialize)]
struct RuntimeFeaturesUpdateResponse {
  share: ShareFeatureDto,
  inspector: InspectorFeatureDto,
  changed: Vec<String>,
  warnings: Vec<String>,
}

fn runtime_features_from_state(state: &AppState) -> RuntimeFeaturesDto {
  let share = state
    .shares
    .as_ref()
    .map(|s| s.config())
    .unwrap_or_else(|| state.config.share.clone());
  let inspector = state
    .inspector
    .as_ref()
    .map(|i| i.config())
    .unwrap_or_else(|| state.config.inspector.clone());
  RuntimeFeaturesDto {
    share: ShareFeatureDto::from_config(&share),
    inspector: InspectorFeatureDto::from_config(&inspector),
  }
}

async fn get_runtime_features(State(state): State<AppState>) -> Response {
  Json(runtime_features_from_state(&state)).into_response()
}

async fn put_runtime_features(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(body): Json<RuntimeFeaturesDto>,
) -> Response {
  let Some(runtime) = state.runtime.clone() else {
    return (StatusCode::NOT_IMPLEMENTED, "runtime config not enabled").into_response();
  };
  if state.config_path.is_none() || state.shares.is_none() || state.inspector.is_none() {
    return (
      StatusCode::NOT_IMPLEMENTED,
      "runtime services not available",
    )
      .into_response();
  }
  let current_share = state
    .shares
    .as_ref()
    .map(|s| s.config())
    .unwrap_or_else(|| state.config.share.clone());
  let next_share = body.share.apply_to(&current_share);
  let next_inspector = body.inspector.to_config();
  if let Err(e) = next_share.validate() {
    return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
  }
  if let Err(e) = next_inspector.validate() {
    return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
  }
  let write = state.config_write.clone().lock_owned().await;
  let runtime_for_write = runtime.clone();
  let next_share_for_write = next_share.clone();
  let next_inspector_for_write = next_inspector.clone();
  let result = tokio::task::spawn_blocking(move || {
    let _write = write;
    runtime_for_write.update_runtime_features(next_share_for_write, next_inspector_for_write)
  })
  .await;
  match result {
    Ok(Ok(report)) => {
      if let Some(audit) = &state.audit {
        let _ = audit.record(
          AuditEvent::new(
            "config.runtime_features_update",
            &principal.name,
            "config",
            "ok",
          )
          .with_detail(serde_json::json!({
            "changed": report.changed,
            "share_enabled": next_share.enabled,
            "inspector_enabled": next_inspector.enabled,
          })),
        );
      }
      Json(RuntimeFeaturesUpdateResponse {
        share: ShareFeatureDto::from_config(&next_share),
        inspector: InspectorFeatureDto::from_config(&next_inspector),
        changed: report.changed,
        warnings: report.warnings,
      })
      .into_response()
    }
    Ok(Err(e)) => {
      let status = if e.contains("changed on disk") {
        StatusCode::CONFLICT
      } else if e.contains("unavailable") {
        StatusCode::NOT_IMPLEMENTED
      } else {
        StatusCode::BAD_REQUEST
      };
      (status, e).into_response()
    }
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BuildDto {
  pub version: String,
  pub protocol_version: String,
  pub git_sha: Option<String>,
  pub target: String,
  pub os: String,
  pub arch: String,
  pub profile: String,
  pub features: Vec<String>,
}

impl BuildDto {
  pub fn current() -> Self {
    let mut info = intrax_core::build_info::build_info();
    if intrax_io::IO_URING_COMPILED {
      info.push_feature("io-uring");
    }
    Self {
      version: info.version.to_string(),
      protocol_version: info.protocol_text(),
      git_sha: info.git_sha.map(str::to_string),
      target: info.target.to_string(),
      os: info.os.to_string(),
      arch: info.arch.to_string(),
      profile: info.profile.to_string(),
      features: info.features.into_iter().map(str::to_string).collect(),
    }
  }
}

#[derive(serde::Serialize)]
pub struct Meta {
  pub role: &'static str,
  pub version: &'static str,
  pub protocol_version: String,
  pub build: BuildDto,
  pub started_at: u64,
  pub uptime_secs: u64,
}

fn meta_payload(started_at: u64) -> Meta {
  let build = BuildDto::current();
  Meta {
    role: "server",
    version: env!("CARGO_PKG_VERSION"),
    protocol_version: build.protocol_version.clone(),
    build,
    started_at,
    uptime_secs: now_ts().saturating_sub(started_at),
  }
}

pub fn meta_json() -> Meta {
  meta_payload(now_ts())
}

#[derive(Serialize)]
struct LinuxConfigView {
  ktls: String,
  zero_copy: String,
}

#[derive(Serialize)]
struct ServerConfigView {
  config_path: Option<String>,
  transport: String,
  bind: String,
  control_port: u16,
  http_port: Option<u16>,
  https_port: Option<u16>,
  dashboard_bind: String,
  dashboard_port: Option<u16>,
  ledger_enabled: bool,
  audit_enabled: bool,
  audit_max_bytes: u64,
  audit_max_files: u32,
  limits_enabled: bool,
  max_clients: usize,
  max_connections_per_client: usize,
  data_mux: String,
  data_mux_connections: u32,
  data_mux_streams: u32,
  public_egress_bps: u64,
  linux: LinuxConfigView,
}

#[derive(Serialize)]
struct ProcessView {
  pid: u32,
  started_at: u64,
  uptime_secs: u64,
  rss_bytes: Option<u64>,
  cpu_percent: Option<f32>,
  open_fds: Option<u32>,
}

#[derive(Serialize)]
struct FastpathView {
  probe: LinuxProbeDetail,
  flows: FastpathFlows,
  fallbacks: FastpathFallbacks,
}

#[derive(Serialize)]
struct PeerGroupView {
  version: String,
  platform: String,
  protocol: String,
  count: u64,
}

#[derive(Serialize, Default)]
struct PeersView {
  total: u64,
  by_version: Vec<PeerGroupView>,
  unknown: u64,
}

#[derive(Serialize)]
struct SystemView {
  build: BuildDto,
  host: HostSnapshot,
  process: ProcessView,
  config: ServerConfigView,
  fastpath: FastpathView,
  runtime: RuntimeSnapshot,
  observed_egress_bps: u64,
  observed_ingress_bps: u64,
  public_egress_bps: u64,
  egress_utilization_percent: f64,
  mux_queue_frames: u64,
  mux_queue_bytes: u64,
  mux_control_frames_total: u64,
  mux_flow_control_stalls_total: u64,
  mux_ping_timeout_total: u64,
  mux_connections_evicted_total: u64,
  peers: PeersView,
  certificates: Vec<CertificateInfo>,
  storage: StorageSnapshot,
  acme: Option<AcmeStatusSnapshot>,
  telemetry: Option<TelemetryStatusSnapshot>,
  inspector: Option<InspectorStatusSnapshot>,
  oidc: Option<OidcStatusSnapshot>,
  http3: Option<intrax_control::http3::Http3Status>,
  enrollment: EnrollmentSummary,
}

async fn system_handler(State(state): State<AppState>) -> Json<SystemView> {
  let sample = state.sampler.snapshot();
  let now = now_ts();
  let runtime = state.runtime_metrics.snapshot();
  let fp = state.runtime_metrics.fastpath_snapshot();
  let cfg = &state.config;
  let traffic = state.traffic.sample(&state.registry.snapshot());
  let mux_runtime = state
    .core
    .as_ref()
    .map(|core| core.mux_runtime_snapshot())
    .unwrap_or_default();
  let public_egress_bps = cfg.capacity.public_egress_bps;
  let egress_utilization_percent = if public_egress_bps == 0 {
    0.0
  } else {
    traffic.egress_bps as f64 * 100.0 / public_egress_bps as f64
  };
  let config = ServerConfigView {
    config_path: state.config_path.as_ref().map(|p| p.display().to_string()),
    transport: state.transport.clone(),
    bind: cfg.bind.clone(),
    control_port: cfg.control_port,
    http_port: cfg.http_port,
    https_port: cfg.https_port,
    dashboard_bind: cfg
      .dashboard_bind
      .clone()
      .unwrap_or_else(|| "127.0.0.1".to_string()),
    dashboard_port: cfg.dashboard_port,
    ledger_enabled: cfg.ledger_dir.is_some(),
    audit_enabled: cfg.audit_log.is_some(),
    audit_max_bytes: cfg.audit_max_bytes,
    audit_max_files: cfg.audit_max_files,
    limits_enabled: true,
    max_clients: cfg.max_clients,
    max_connections_per_client: cfg.max_connections_per_client,
    data_mux: cfg.data_mux.as_str().to_string(),
    data_mux_connections: cfg.data_mux_connections,
    data_mux_streams: cfg.data_mux_streams,
    public_egress_bps: cfg.capacity.public_egress_bps,
    linux: LinuxConfigView {
      ktls: cfg.linux.ktls.as_str().to_string(),
      zero_copy: cfg.linux.zero_copy.as_str().to_string(),
    },
  };
  let mut peers = PeersView::default();
  if let Some(core) = &state.core {
    let sessions = core.sessions().await;
    peers.total = sessions.len() as u64;
    let mut groups: std::collections::BTreeMap<(String, String, String), u64> =
      std::collections::BTreeMap::new();
    for s in sessions {
      match s.client_version {
        Some(version) => {
          let key = (
            version,
            s.client_platform.unwrap_or_else(|| "unknown".into()),
            s.protocol_version,
          );
          *groups.entry(key).or_default() += 1;
        }
        None => peers.unknown += 1,
      }
    }
    let mut by_version: Vec<PeerGroupView> = groups
      .into_iter()
      .map(|((version, platform, protocol), count)| PeerGroupView {
        version,
        platform,
        protocol,
        count,
      })
      .collect();
    by_version.sort_by(|a, b| {
      b.count
        .cmp(&a.count)
        .then_with(|| a.version.cmp(&b.version))
        .then_with(|| a.platform.cmp(&b.platform))
    });
    peers.by_version = by_version;
  }
  Json(SystemView {
    build: BuildDto::current(),
    host: sample.host,
    process: ProcessView {
      pid: sample.process.pid,
      started_at: state.started_at,
      uptime_secs: now.saturating_sub(state.started_at),
      rss_bytes: sample.process.rss_bytes,
      cpu_percent: sample.process.cpu_percent,
      open_fds: sample.process.open_fds,
    },
    config,
    fastpath: FastpathView {
      probe: state.linux_probe.clone(),
      flows: FastpathFlows {
        splice: fp.splice_flows,
        ktls_copy: fp.ktls_copy_flows,
        userspace: fp.userspace_flows,
      },
      fallbacks: FastpathFallbacks {
        rate_limited: fp.fallback_rate_limited,
        zero_copy_off: fp.fallback_zero_copy_off,
        splice_unsupported: fp.fallback_splice_unsupported,
      },
    },
    runtime,
    observed_egress_bps: traffic.egress_bps,
    observed_ingress_bps: traffic.ingress_bps,
    public_egress_bps,
    egress_utilization_percent,
    mux_queue_frames: mux_runtime.queued_frames,
    mux_queue_bytes: mux_runtime.queued_bytes,
    mux_control_frames_total: mux_runtime.control_frames_total,
    mux_flow_control_stalls_total: mux_runtime.flow_control_stalls_total,
    mux_ping_timeout_total: mux_runtime.ping_timeouts_total,
    mux_connections_evicted_total: mux_runtime.connections_evicted_total,
    peers,
    certificates: state
      .certificates
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone(),
    storage: storage_snapshot(cfg.ledger_dir.as_deref(), cfg.audit_log.as_deref()),
    acme: state.acme.as_ref().map(|a| a.snapshot()),
    telemetry: state.telemetry.as_ref().map(|t| t.snapshot()),
    inspector: state.inspector.as_ref().map(|i| i.status_snapshot()),
    oidc: state.oidc.as_ref().map(|o| o.status_snapshot()),
    http3: state.core.as_ref().map(|c| c.http3_status()),
    enrollment: state
      .enrollment
      .as_ref()
      .map(|e| e.summary(now))
      .unwrap_or(EnrollmentSummary {
        enabled: false,
        port: None,
        active_tokens: 0,
        total_tokens: 0,
        clients_with_cert: 0,
        clients_expiring_soon: 0,
        cert_validity_days: 0,
        token_default_ttl_secs: 0,
        max_tokens: 0,
        max_connections: 0,
      }),
  })
}

#[derive(Serialize)]
struct ServerMemberView {
  owner: String,
  client_id: Option<String>,
  active_flows: u64,
  health: intrax_control::lb::MemberHealthView,
}

#[derive(Serialize)]
struct ServerTunnelView {
  id: String,
  tunnel_type: String,
  public_port: Option<u16>,
  domain: Option<String>,
  group: Option<String>,
  member_count: usize,
  healthy_members: usize,
  members: Vec<ServerMemberView>,
  local_host: String,
  local_port: u16,
  tls_terminate: bool,
  owner: String,
  client_id: Option<String>,
  client_version: Option<String>,
  client_platform: Option<String>,
  protocol_version: Option<String>,
  client_transport: Option<String>,
  active_flows: u64,
  total_flows: u64,
  bytes_egress: u64,
  bytes_ingress: u64,
  errors: u64,
  daily_quota: u64,
  used_today: u64,
  reserved: u64,
  remaining: u64,
  limited: bool,
}

fn tunnel_type_str(t: intrax_core::TunnelType) -> &'static str {
  match t {
    intrax_core::TunnelType::Tcp => "tcp",
    intrax_core::TunnelType::Udp => "udp",
    intrax_core::TunnelType::Http => "http",
    intrax_core::TunnelType::Https => "https",
    intrax_core::TunnelType::Ext(_) => "ext",
  }
}

async fn tunnels_handler(State(state): State<AppState>) -> Json<Vec<ServerTunnelView>> {
  let Some(core) = &state.core else {
    return Json(Vec::new());
  };
  let sessions = core.sessions().await;
  let session_map: std::collections::HashMap<_, _> =
    sessions.into_iter().map(|s| (s.owner.clone(), s)).collect();
  let tunnels = core.tunnels().await;
  let snap = state.registry.snapshot();
  let now = now_unix();
  let mut out = Vec::with_capacity(tunnels.len());
  for t in tunnels {
    let id = intrax_control::server::metrics_id(&t.key);
    let m = snap.tunnels.iter().find(|x| x.id == id);
    let ls = state.limiter.as_ref().map(|l| l.status_for(&id, now));
    let session = session_map.get(&t.owner);
    let (public_port, domain) = match &t.key.selector {
      intrax_core::TunnelSelector::Port(p) => (Some(*p), None),
      intrax_core::TunnelSelector::Domain(d) => (None, Some(d.clone())),
    };
    let members = core.tunnel_members(&t.key).await;
    let health_map: std::collections::HashMap<String, intrax_control::lb::MemberHealthView> =
      core.lb_health_views(&t.key).into_iter().collect();
    let member_views: Vec<ServerMemberView> = members
      .iter()
      .map(|m| ServerMemberView {
        owner: m.owner.clone(),
        client_id: m.client_id.clone(),
        active_flows: core.member_active_flows(&m.owner),
        health: health_map
          .get(&m.owner)
          .cloned()
          .unwrap_or_else(intrax_control::lb::MemberHealthView::healthy),
      })
      .collect();
    let healthy_members = member_views
      .iter()
      .filter(|m| m.health.status == "healthy")
      .count();
    let member_count = member_views.len();
    out.push(ServerTunnelView {
      id,
      tunnel_type: tunnel_type_str(t.spec.tunnel_type).to_string(),
      public_port,
      domain,
      group: t.spec.group.clone(),
      member_count,
      healthy_members,
      members: member_views,
      local_host: t.spec.local_host.clone(),
      local_port: t.spec.local_port,
      tls_terminate: t.spec.tls_terminate,
      owner: t.owner.clone(),
      client_id: t.client_id.clone(),
      client_version: session.and_then(|s| s.client_version.clone()),
      client_platform: session.and_then(|s| s.client_platform.clone()),
      protocol_version: session.map(|s| s.protocol_version.clone()),
      client_transport: session.and_then(|s| s.client_transport.clone()),
      active_flows: m.map(|x| x.active_flows).unwrap_or(0),
      total_flows: m.map(|x| x.total_flows).unwrap_or(0),
      bytes_egress: m.map(|x| x.bytes_egress).unwrap_or(0),
      bytes_ingress: m.map(|x| x.bytes_ingress).unwrap_or(0),
      errors: m.map(|x| x.errors).unwrap_or(0),
      daily_quota: ls.as_ref().map(|s| s.daily_quota).unwrap_or(0),
      used_today: ls.as_ref().map(|s| s.used_today).unwrap_or(0),
      reserved: ls.as_ref().map(|s| s.reserved).unwrap_or(0),
      remaining: ls.map(|s| s.remaining).unwrap_or(0),
      limited: ls.map(|s| s.limited).unwrap_or(false),
    });
  }
  Json(out)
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

#[derive(Deserialize)]
struct AuditExportQuery {
  format: Option<String>,
  action: Option<String>,
  outcome: Option<String>,
  before_ts: Option<u64>,
  limit: Option<usize>,
}

fn csv_escape(field: &str) -> String {
  if field.contains([',', '"', '\n', '\r']) {
    format!("\"{}\"", field.replace('"', "\"\""))
  } else {
    field.to_string()
  }
}

async fn audit_export_handler(
  State(state): State<AppState>,
  Query(q): Query<AuditExportQuery>,
) -> Response {
  let Some(audit) = &state.audit else {
    return (StatusCode::NOT_IMPLEMENTED, "audit not enabled").into_response();
  };
  let format = q.format.as_deref().unwrap_or("csv");
  if !matches!(format, "csv" | "jsonl") {
    return (StatusCode::BAD_REQUEST, "format must be csv or jsonl").into_response();
  }
  let limit = q.limit.unwrap_or(RING_MAX);
  if limit == 0 || limit > RING_MAX {
    return (
      StatusCode::BAD_REQUEST,
      format!("limit must be 1..={RING_MAX}"),
    )
      .into_response();
  }
  let events = audit.export(
    q.action.as_deref(),
    q.outcome.as_deref(),
    q.before_ts,
    limit,
  );
  if format == "jsonl" {
    let mut body = String::new();
    for e in &events {
      if let Ok(line) = serde_json::to_string(e) {
        body.push_str(&line);
        body.push('\n');
      }
    }
    return Response::builder()
      .status(StatusCode::OK)
      .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
      .header(
        header::CONTENT_DISPOSITION,
        "attachment; filename=\"intrax-audit.jsonl\"",
      )
      .body(Body::from(body))
      .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
  }
  let mut body = String::from("ts,action,actor,target,outcome,detail\n");
  for e in &events {
    let detail = e
      .detail
      .as_ref()
      .map(serde_json::Value::to_string)
      .unwrap_or_default();
    body.push_str(&format!(
      "{},{},{},{},{},{}\n",
      e.ts,
      csv_escape(&e.action),
      csv_escape(&e.actor),
      csv_escape(&e.target),
      csv_escape(&e.outcome),
      csv_escape(&detail)
    ));
  }
  Response::builder()
    .status(StatusCode::OK)
    .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
    .header(
      header::CONTENT_DISPOSITION,
      "attachment; filename=\"intrax-audit.csv\"",
    )
    .body(Body::from(body))
    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn reload_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  let Some(runtime) = state.runtime.clone() else {
    return (StatusCode::NOT_IMPLEMENTED, "config reload not enabled").into_response();
  };
  let actor = principal.name;
  let telemetry = state.telemetry.clone();
  let started = std::time::Instant::now();
  let result = tokio::task::spawn_blocking(move || runtime.reload(&actor)).await;
  if let Some(telemetry) = telemetry {
    let outcome = match &result {
      Ok(Ok(_)) => "ok",
      _ => "error",
    };
    telemetry.record_span(
      "config.reload",
      started.elapsed(),
      vec![
        ("actor".into(), "dashboard".into()),
        ("outcome".into(), outcome.into()),
      ],
    );
  }
  match result {
    Ok(Ok(report)) => Json(report).into_response(),
    Ok(Err(e)) => (StatusCode::BAD_REQUEST, e).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

#[derive(Serialize)]
struct SharesResponse {
  enabled: bool,
  shares: Vec<intrax_control::share::ShareView>,
}

async fn shares_list_handler(State(state): State<AppState>) -> Response {
  let Some(shares) = &state.shares else {
    return Json(SharesResponse {
      enabled: false,
      shares: Vec::new(),
    })
    .into_response();
  };
  if !shares.enabled() {
    return Json(SharesResponse {
      enabled: false,
      shares: Vec::new(),
    })
    .into_response();
  }
  match shares.list(now_ts()) {
    Ok(list) => Json(SharesResponse {
      enabled: true,
      shares: list,
    })
    .into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
  }
}

#[derive(Deserialize)]
struct CreateShareBody {
  tunnel: String,
  #[serde(default)]
  label: Option<String>,
  #[serde(default)]
  path_prefix: Option<String>,
  ttl_secs: u64,
  #[serde(default)]
  max_uses: Option<u32>,
}

async fn create_share_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(body): Json<CreateShareBody>,
) -> Response {
  let Some(shares) = &state.shares else {
    return (StatusCode::NOT_IMPLEMENTED, "share not enabled").into_response();
  };
  if !shares.enabled() {
    return (StatusCode::NOT_IMPLEMENTED, "share not enabled").into_response();
  }
  let access = state
    .core
    .as_ref()
    .map(|core| core.access_config())
    .unwrap_or_else(|| state.config.access.clone());
  let Some(rule) = access.tunnels.get(&body.tunnel) else {
    return (
      StatusCode::BAD_REQUEST,
      format!(
        "tunnel {} has no [access.tunnels] rule with require_share=true",
        body.tunnel
      ),
    )
      .into_response();
  };
  if !rule.require_share {
    return (
      StatusCode::BAD_REQUEST,
      format!(
        "tunnel {} must configure require_share=true in [access.tunnels]",
        body.tunnel
      ),
    )
      .into_response();
  }
  let input = CreateShareInput {
    tunnel: body.tunnel,
    label: body.label,
    path_prefix: body.path_prefix,
    ttl_secs: body.ttl_secs,
    max_uses: body.max_uses,
    created_by: principal.name,
  };
  match shares.create(input, now_ts()) {
    Ok(created) => (
      StatusCode::CREATED,
      Json(serde_json::json!({"share": created.share, "url": created.url})),
    )
      .into_response(),
    Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
  }
}

async fn revoke_share_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
  let Some(shares) = &state.shares else {
    return (StatusCode::NOT_IMPLEMENTED, "share not enabled").into_response();
  };
  if !shares.enabled() {
    return (StatusCode::NOT_IMPLEMENTED, "share not enabled").into_response();
  }
  match shares.revoke(&id, &principal.name, now_ts()) {
    Ok(view) => Json(view).into_response(),
    Err(e) if e.contains("not found") => (StatusCode::NOT_FOUND, e).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
  }
}

#[derive(Deserialize, Default)]
struct InspectorQueryParams {
  limit: Option<usize>,
  before_id: Option<u64>,
  tunnel: Option<String>,
  method: Option<String>,
  status: Option<u16>,
  status_class: Option<String>,
  decision: Option<String>,
  search: Option<String>,
  trace_id: Option<String>,
  #[serde(default)]
  format: Option<String>,
  #[serde(default)]
  last_event_id: Option<u64>,
}

fn inspector_query_from_params(
  params: &InspectorQueryParams,
  default_limit: usize,
) -> InspectorQuery {
  InspectorQuery {
    limit: params.limit.unwrap_or(default_limit),
    before_id: params.before_id,
    tunnel: params.tunnel.clone(),
    method: params.method.clone(),
    status: params.status,
    status_class: params.status_class.clone(),
    decision: params.decision.clone(),
    search: params.search.clone(),
    trace_id: params.trace_id.clone(),
  }
}

async fn inspector_events_handler(
  State(state): State<AppState>,
  Query(params): Query<InspectorQueryParams>,
) -> Response {
  let Some(inspector) = &state.inspector else {
    return Json(InspectorEventsView {
      enabled: false,
      max_events: 0,
      stored_events: 0,
      evicted_total: 0,
      events: Vec::new(),
    })
    .into_response();
  };
  if let Some(limit) = params.limit
    && (limit == 0 || limit > 500)
  {
    return (StatusCode::BAD_REQUEST, "limit must be 1..=500").into_response();
  }
  let query = inspector_query_from_params(&params, 100);
  Json(inspector.query(&query)).into_response()
}

fn sse_request_frame(ev: &RequestEvent) -> String {
  let data = serde_json::to_string(ev).unwrap_or_else(|_| "{}".into());
  format!("id: {}\nevent: request\ndata: {data}\n\n", ev.id)
}

struct SseStreamState {
  rx: tokio::sync::broadcast::Receiver<RequestEvent>,
  query: InspectorQuery,
  replay: std::collections::VecDeque<String>,
  heartbeat: tokio::time::Interval,
  last_sent_id: u64,
  _permit: intrax_control::inspector::SsePermit,
}

async fn inspector_stream_handler(
  State(state): State<AppState>,
  Query(params): Query<InspectorQueryParams>,
  headers: HeaderMap,
) -> Response {
  let Some(inspector) = &state.inspector else {
    return (StatusCode::NOT_IMPLEMENTED, "inspector not enabled").into_response();
  };
  if !inspector.enabled() {
    return (StatusCode::NOT_IMPLEMENTED, "inspector not enabled").into_response();
  }
  let query = inspector_query_from_params(&params, 500);
  let last_event_id = params.last_event_id.or_else(|| {
    headers
      .get("last-event-id")
      .and_then(|v| v.to_str().ok())
      .and_then(|v| v.trim().parse::<u64>().ok())
  });
  let Some((rx, permit)) = inspector.subscribe_sse() else {
    return (
      StatusCode::SERVICE_UNAVAILABLE,
      "too many inspector SSE sessions",
    )
      .into_response();
  };
  let mut replay = std::collections::VecDeque::new();
  let mut last_sent_id = 0u64;
  if let Some(last_id) = last_event_id {
    let (events, resync) = inspector.replay_after(last_id);
    if resync {
      replay.push_back("event: resync\ndata: {}\n\n".to_string());
    } else {
      for ev in events {
        last_sent_id = last_sent_id.max(ev.id);
        if event_matches_query(&query, &ev) {
          replay.push_back(sse_request_frame(&ev));
        }
      }
    }
  }
  let heartbeat = tokio::time::interval_at(
    tokio::time::Instant::now() + Duration::from_secs(15),
    Duration::from_secs(15),
  );
  let stream_state = SseStreamState {
    rx,
    query,
    replay,
    heartbeat,
    last_sent_id,
    _permit: permit,
  };
  let stream = futures_util::stream::unfold(stream_state, |mut st| async move {
    loop {
      if let Some(frame) = st.replay.pop_front() {
        return Some((
          Ok::<Bytes, std::convert::Infallible>(Bytes::from(frame)),
          st,
        ));
      }
      tokio::select! {
        _ = st.heartbeat.tick() => {
          return Some((
            Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b": keepalive\n\n")),
            st,
          ));
        }
        msg = st.rx.recv() => {
          match msg {
            Ok(ev) => {
              if ev.id <= st.last_sent_id {
                continue;
              }
              st.last_sent_id = ev.id;
              if event_matches_query(&st.query, &ev) {
                let frame = sse_request_frame(&ev);
                return Some((
                  Ok::<Bytes, std::convert::Infallible>(Bytes::from(frame)),
                  st,
                ));
              }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
              st.last_sent_id = 0;
              return Some((
                Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(
                  b"event: resync\ndata: {}\n\n",
                )),
                st,
              ));
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
          }
        }
      }
    }
  });
  let mut resp = Response::new(Body::from_stream(stream));
  *resp.status_mut() = StatusCode::OK;
  let h = resp.headers_mut();
  h.insert(
    header::CONTENT_TYPE,
    header::HeaderValue::from_static("text/event-stream"),
  );
  h.insert(
    header::CACHE_CONTROL,
    header::HeaderValue::from_static("no-cache"),
  );
  h.insert("x-accel-buffering", header::HeaderValue::from_static("no"));
  resp
}

async fn inspector_export_handler(
  State(state): State<AppState>,
  Query(params): Query<InspectorQueryParams>,
) -> Response {
  let Some(inspector) = &state.inspector else {
    return (StatusCode::NOT_IMPLEMENTED, "inspector not enabled").into_response();
  };
  if !inspector.enabled() {
    return (StatusCode::NOT_IMPLEMENTED, "inspector not enabled").into_response();
  }
  let format = match params.format.as_deref() {
    Some("csv") => "csv",
    Some("jsonl") => "jsonl",
    _ => {
      return (StatusCode::BAD_REQUEST, "format must be csv or jsonl").into_response();
    }
  };
  let limit = params.limit.unwrap_or(1000);
  if limit == 0 || limit > 5000 {
    return (StatusCode::BAD_REQUEST, "limit must be 1..=5000").into_response();
  }
  let query = InspectorQuery {
    limit,
    before_id: params.before_id,
    tunnel: params.tunnel.clone(),
    method: params.method.clone(),
    status: params.status,
    status_class: params.status_class.clone(),
    decision: params.decision.clone(),
    search: params.search.clone(),
    trace_id: params.trace_id.clone(),
  };
  let view = inspector.query_limited(&query, 5000);
  let mut events = view.events;
  events.sort_by_key(|e| e.id);
  let ts = now_ts();
  if format == "csv" {
    let columns = [
      "id",
      "ts",
      "request_id",
      "tunnel",
      "scheme",
      "method",
      "host",
      "path",
      "status",
      "status_class",
      "decision",
      "client_ip",
      "latency_ms",
      "request_bytes",
      "response_bytes",
      "user_agent",
      "protocol",
      "trace_id",
      "error",
    ];
    let mut body = String::new();
    body.push_str(&columns.join(","));
    body.push('\n');
    for ev in &events {
      let mut cells = Vec::with_capacity(columns.len());
      for col in columns {
        let v = match col {
          "id" => ev.id.to_string(),
          "ts" => ev.ts.to_string(),
          "request_id" => ev.request_id.clone(),
          "tunnel" => ev.tunnel.clone(),
          "scheme" => ev.scheme.clone(),
          "method" => ev.method.clone(),
          "host" => ev.host.clone(),
          "path" => ev.path.clone(),
          "status" => ev.status.map(|s| s.to_string()).unwrap_or_default(),
          "status_class" => ev.status_class.clone().unwrap_or_default(),
          "decision" => ev.decision.clone(),
          "client_ip" => ev.client_ip.clone(),
          "latency_ms" => ev.latency_ms.map(|v| v.to_string()).unwrap_or_default(),
          "request_bytes" => ev.request_bytes.to_string(),
          "response_bytes" => ev.response_bytes.to_string(),
          "user_agent" => ev.user_agent.clone().unwrap_or_default(),
          "protocol" => ev.protocol.clone().unwrap_or_default(),
          "trace_id" => ev.trace_id.clone().unwrap_or_default(),
          "error" => ev.error.clone().unwrap_or_default(),
          _ => String::new(),
        };
        cells.push(csv_escape(&v));
      }
      body.push_str(&cells.join(","));
      body.push('\n');
    }
    let mut resp = Response::new(Body::from(body));
    let h = resp.headers_mut();
    h.insert(
      header::CONTENT_TYPE,
      header::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(
      header::CONTENT_DISPOSITION,
      header::HeaderValue::from_str(&format!(
        "attachment; filename=\"intrax-inspector-{ts}.csv\""
      ))
      .unwrap_or_else(|_| header::HeaderValue::from_static("attachment")),
    );
    resp
  } else {
    let mut body = String::new();
    for ev in &events {
      if let Ok(line) = serde_json::to_string(ev) {
        body.push_str(&line);
        body.push('\n');
      }
    }
    let mut resp = Response::new(Body::from(body));
    let h = resp.headers_mut();
    h.insert(
      header::CONTENT_TYPE,
      header::HeaderValue::from_static("application/x-ndjson"),
    );
    h.insert(
      header::CONTENT_DISPOSITION,
      header::HeaderValue::from_str(&format!(
        "attachment; filename=\"intrax-inspector-{ts}.jsonl\""
      ))
      .unwrap_or_else(|_| header::HeaderValue::from_static("attachment")),
    );
    resp
  }
}

async fn clear_inspector_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  let Some(inspector) = &state.inspector else {
    return (StatusCode::NOT_IMPLEMENTED, "inspector not enabled").into_response();
  };
  if !inspector.enabled() {
    return (StatusCode::NOT_IMPLEMENTED, "inspector not enabled").into_response();
  }
  let removed = inspector.clear();
  if let Some(audit) = &state.audit {
    let _ = audit.record(
      AuditEvent::new("inspector.clear", &principal.name, "inspector", "ok")
        .with_detail(serde_json::json!({"removed": removed})),
    );
  }
  Json(serde_json::json!({"cleared": removed})).into_response()
}

async fn acme_renew_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
) -> Response {
  let Some(acme) = &state.acme else {
    return (StatusCode::NOT_IMPLEMENTED, "acme not enabled").into_response();
  };
  if !acme.request_renewal() {
    return (StatusCode::NOT_IMPLEMENTED, "acme not enabled").into_response();
  }
  if let Some(audit) = &state.audit {
    let _ = audit.record(AuditEvent::new(
      "acme.renew_requested",
      &principal.name,
      "acme",
      "ok",
    ));
  }
  (
    StatusCode::ACCEPTED,
    Json(serde_json::json!({"requested": true})),
  )
    .into_response()
}

async fn sessions_handler(State(state): State<AppState>) -> Response {
  match &state.core {
    Some(core) => Json(core.sessions().await).into_response(),
    None => (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response(),
  }
}

async fn disconnect_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  axum::extract::Path(owner): axum::extract::Path<String>,
) -> Response {
  match &state.core {
    Some(core) => {
      core.disconnect_session(&owner).await;
      if let Some(audit) = &state.audit {
        let _ = audit.record(AuditEvent::new(
          "session.kick",
          &principal.name,
          format!("session:{owner}"),
          "ok",
        ));
      }
      StatusCode::NO_CONTENT.into_response()
    }
    None => (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response(),
  }
}

#[derive(Debug, Clone, Serialize)]
struct RegistryClientView {
  client_id: String,
  fingerprint_sha256: Option<String>,
  enabled: bool,
  created_at: u64,
  expires_at: Option<u64>,
  revoked_at: Option<u64>,
  allow_tunnels: Vec<intrax_control::client_auth::TunnelAclRule>,
  cert_not_after: Option<u64>,
  online: bool,
}

fn registry_client_view(
  rec: intrax_control::client_auth::ClientRecord,
  online: &std::collections::BTreeSet<String>,
) -> RegistryClientView {
  let online_flag = online.contains(&rec.client_id);
  RegistryClientView {
    client_id: rec.client_id,
    fingerprint_sha256: rec.fingerprint_sha256,
    enabled: rec.enabled,
    created_at: rec.created_at,
    expires_at: rec.expires_at,
    revoked_at: rec.revoked_at,
    allow_tunnels: rec.allow_tunnels,
    cert_not_after: rec.cert_not_after,
    online: online_flag,
  }
}

#[derive(Deserialize)]
struct CreateClientBody {
  client_id: String,
  #[serde(default)]
  fingerprint: Option<String>,
  #[serde(default)]
  expires_at: Option<u64>,
  #[serde(default)]
  allow_tunnels: Vec<intrax_control::client_auth::TunnelAclRule>,
}

#[derive(Deserialize)]
struct BindCertBody {
  fingerprint: String,
}

async fn online_client_ids(state: &AppState) -> std::collections::BTreeSet<String> {
  let mut out = std::collections::BTreeSet::new();
  if let Some(core) = &state.core {
    for s in core.sessions().await {
      if let Some(cid) = s.client_id {
        out.insert(cid);
      }
    }
  }
  out
}

async fn registry_clients_handler(State(state): State<AppState>) -> Response {
  let Some(core) = &state.core else {
    return (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response();
  };
  let Some(clients) = core.registry_clients() else {
    return (StatusCode::NOT_IMPLEMENTED, "registry auth not enabled").into_response();
  };
  let online = online_client_ids(&state).await;
  let list: Vec<RegistryClientView> = clients
    .into_iter()
    .map(|c| registry_client_view(c, &online))
    .collect();
  Json(list).into_response()
}

async fn create_client_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(body): Json<CreateClientBody>,
) -> Response {
  let Some(core) = &state.core else {
    return (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response();
  };
  let Some(path) = core.registry_path() else {
    return (StatusCode::NOT_IMPLEMENTED, "registry auth not enabled").into_response();
  };
  let now = now_unix();
  let id = body.client_id.clone();
  let write = state.config_write.clone().lock_owned().await;
  let fp = body.fingerprint.clone();
  let allow = body.allow_tunnels.clone();
  let result = tokio::task::spawn_blocking(move || {
    let _write = write;
    intrax_control::client_auth::add_client(&path, &id, fp.as_deref(), body.expires_at, allow, now)
  })
  .await;
  match result {
    Ok(Ok((record, token))) => {
      if let Err(e) = core.reload_auth_registry().await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
      }
      if let Some(audit) = &state.audit {
        let _ = audit.record(
          AuditEvent::new(
            "client.add",
            &principal.name,
            format!("client:{}", record.client_id),
            "ok",
          )
          .with_detail(serde_json::json!({"expires_at": record.expires_at})),
        );
      }
      let online = online_client_ids(&state).await;
      Json(serde_json::json!({
        "client": registry_client_view(record, &online),
        "token": token,
      }))
      .into_response()
    }
    Ok(Err(e)) => {
      let status = if e.contains("already exists") {
        StatusCode::CONFLICT
      } else {
        StatusCode::BAD_REQUEST
      };
      (status, e).into_response()
    }
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

async fn revoke_client_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
  let Some(core) = &state.core else {
    return (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response();
  };
  let Some(path) = core.registry_path() else {
    return (StatusCode::NOT_IMPLEMENTED, "registry auth not enabled").into_response();
  };
  let now = now_unix();
  let id2 = id.clone();
  let write = state.config_write.clone().lock_owned().await;
  let result = tokio::task::spawn_blocking(move || {
    let _write = write;
    intrax_control::client_auth::revoke_client(&path, &id2, now)
  })
  .await;
  match result {
    Ok(Ok(_)) => {
      if let Err(e) = core.reload_auth_registry().await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
      }
      if let Some(audit) = &state.audit {
        let _ = audit.record(AuditEvent::new(
          "client.revoke",
          &principal.name,
          format!("client:{id}"),
          "ok",
        ));
      }
      StatusCode::NO_CONTENT.into_response()
    }
    Ok(Err(e)) => {
      let status = if e.contains("not found") {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::BAD_REQUEST
      };
      (status, e).into_response()
    }
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

async fn rotate_client_token_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
  let Some(core) = &state.core else {
    return (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response();
  };
  let Some(path) = core.registry_path() else {
    return (StatusCode::NOT_IMPLEMENTED, "registry auth not enabled").into_response();
  };
  let id2 = id.clone();
  let write = state.config_write.clone().lock_owned().await;
  let result = tokio::task::spawn_blocking(move || {
    let _write = write;
    intrax_control::client_auth::rotate_client_token(&path, &id2)
  })
  .await;
  match result {
    Ok(Ok((_, token))) => {
      if let Err(e) = core.reload_auth_registry().await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
      }
      if let Some(audit) = &state.audit {
        let _ = audit.record(AuditEvent::new(
          "client.rotate_token",
          &principal.name,
          format!("client:{id}"),
          "ok",
        ));
      }
      Json(serde_json::json!({"client_id": id, "token": token})).into_response()
    }
    Ok(Err(e)) => {
      let status = if e.contains("not found") {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::BAD_REQUEST
      };
      (status, e).into_response()
    }
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

async fn bind_client_cert_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  axum::extract::Path(id): axum::extract::Path<String>,
  Json(body): Json<BindCertBody>,
) -> Response {
  let Some(core) = &state.core else {
    return (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response();
  };
  let Some(path) = core.registry_path() else {
    return (StatusCode::NOT_IMPLEMENTED, "registry auth not enabled").into_response();
  };
  let id2 = id.clone();
  let fp = body.fingerprint;
  let write = state.config_write.clone().lock_owned().await;
  let result = tokio::task::spawn_blocking(move || {
    let _write = write;
    intrax_control::client_auth::bind_client_cert(&path, &id2, &fp)
  })
  .await;
  match result {
    Ok(Ok(record)) => {
      if let Err(e) = core.reload_auth_registry().await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
      }
      if let Some(audit) = &state.audit {
        let _ = audit.record(AuditEvent::new(
          "client.bind_cert",
          &principal.name,
          format!("client:{id}"),
          "ok",
        ));
      }
      let online = online_client_ids(&state).await;
      Json(registry_client_view(record, &online)).into_response()
    }
    Ok(Err(e)) => {
      let status = if e.contains("not found") {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::BAD_REQUEST
      };
      (status, e).into_response()
    }
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

#[derive(Deserialize)]
struct CreateEnrollmentTokenBody {
  client_id: String,
  #[serde(default)]
  ttl_secs: Option<u64>,
  #[serde(default)]
  max_uses: Option<u32>,
  #[serde(default)]
  allow_tunnels: Option<Vec<intrax_control::client_auth::TunnelAclRule>>,
  #[serde(default)]
  replace_existing: bool,
  #[serde(default)]
  client_expires_at: Option<u64>,
}

async fn enrollment_tokens_list_handler(State(state): State<AppState>) -> Response {
  let Some(svc) = &state.enrollment else {
    return (StatusCode::NOT_IMPLEMENTED, "enrollment not enabled").into_response();
  };
  let svc = svc.clone();
  let now = now_ts();
  let result = tokio::task::spawn_blocking(move || svc.list_tokens(now)).await;
  match result {
    Ok(Ok(list)) => Json::<Vec<EnrollmentTokenView>>(list).into_response(),
    Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

async fn create_enrollment_token_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  Json(body): Json<CreateEnrollmentTokenBody>,
) -> Response {
  let Some(svc) = &state.enrollment else {
    return (StatusCode::NOT_IMPLEMENTED, "enrollment not enabled").into_response();
  };
  let svc = svc.clone();
  let now = now_ts();
  let actor = principal.name.clone();
  let input = NewEnrollmentToken {
    client_id: body.client_id,
    ttl_secs: body.ttl_secs,
    max_uses: body.max_uses,
    allow_tunnels: body.allow_tunnels,
    replace_existing: body.replace_existing,
    client_expires_at: body.client_expires_at,
  };
  let result = tokio::task::spawn_blocking(move || svc.create_token(&input, &actor, now)).await;
  match result {
    Ok(Ok((token, record))) => (
      StatusCode::CREATED,
      Json(serde_json::json!({"token": token, "record": record})),
    )
      .into_response(),
    Ok(Err(e)) => {
      let status = if e.contains("already exists") || e.contains("capacity reached") {
        StatusCode::CONFLICT
      } else {
        StatusCode::BAD_REQUEST
      };
      (status, e).into_response()
    }
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

async fn revoke_enrollment_token_handler(
  State(state): State<AppState>,
  Extension(principal): Extension<Principal>,
  axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
  let Some(svc) = &state.enrollment else {
    return (StatusCode::NOT_IMPLEMENTED, "enrollment not enabled").into_response();
  };
  let svc = svc.clone();
  let actor = principal.name.clone();
  let now = now_ts();
  let result = tokio::task::spawn_blocking(move || svc.revoke_token(&id, &actor, now)).await;
  match result {
    Ok(Ok(view)) => Json(view).into_response(),
    Ok(Err(e)) => {
      let status = if e.contains("not found") {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::BAD_REQUEST
      };
      (status, e).into_response()
    }
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
  }
}

async fn meta_handler(State(state): State<AppState>) -> Json<Meta> {
  Json(meta_payload(state.started_at))
}

async fn auth_handler(Extension(principal): Extension<Principal>) -> Json<Principal> {
  Json(principal)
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
  async fn readyz_reports_dependency_state() {
    let s = state(None, None);
    let resp = readyz_handler(State(s)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["ready"], true);

    let mut bad = state(
      None,
      Some(std::path::PathBuf::from("/nonexistent/server.toml")),
    );
    bad.config.ledger_dir = Some("/nonexistent/ledger".into());
    bad.config.audit_log = Some("/nonexistent/audit/audit.jsonl".into());
    *bad.certificates.write().unwrap() = vec![CertificateInfo {
      kind: "tls".into(),
      expired: true,
      ..Default::default()
    }];
    let resp = readyz_handler(State(bad)).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["ready"], false);
    assert_eq!(v["checks"]["config"], false);
    assert_eq!(v["checks"]["ledger"], false);
    assert_eq!(v["checks"]["audit"], false);
    assert_eq!(v["checks"]["certificates"], false);
  }

  #[tokio::test]
  async fn meta_and_system_include_build_info_without_leaking_secrets() {
    let mut s = state(None, Some(std::path::PathBuf::from("/tmp/server.toml")));
    s.started_at = now_ts();
    s.config = ServerConfig {
      token: "super-secret-token".into(),
      tls_key_path: "/secret/server.key".into(),
      ..ServerConfig::default()
    };
    *s.certificates.write().unwrap() = vec![CertificateInfo {
      kind: "tls".into(),
      subject: Some("CN=server".into()),
      days_remaining: Some(90),
      ..Default::default()
    }];
    s.oidc = Some(OidcService::new(intrax_core::config::OidcConfig {
      enabled: true,
      issuer_url: "https://idp.example.com".into(),
      client_id: "intrax-client".into(),
      ..Default::default()
    }));
    let meta = meta_payload(s.started_at);
    assert_eq!(meta.role, "server");
    assert_eq!(meta.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(meta.protocol_version, "1.4");
    assert!(!meta.build.target.is_empty());
    assert!(meta.build.features.contains(&"quic".to_string()));

    let resp = system_handler(State(s)).await.into_response();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("\"build\""));
    assert!(text.contains("\"protocol_version\":\"1.4\""));
    assert!(text.contains("\"probe\""));
    assert!(text.contains("\"config_path\":\"/tmp/server.toml\""));
    assert!(text.contains("\"certificates\""));
    assert!(text.contains("\"storage\""));
    assert!(text.contains("\"oidc\""));
    assert!(text.contains("https://idp.example.com"));
    assert!(text.contains("intrax-client"));
    assert!(!text.contains("super-secret-token"));
    assert!(!text.contains("/secret/server.key"));
  }

  #[tokio::test]
  async fn system_includes_http3_status_enabled_and_disabled() {
    let mut s = state(None, None);
    let server = intrax_control::server::Server::new(ServerConfig {
      token: "t".into(),
      tls_cert_path: "c.pem".into(),
      tls_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      ..ServerConfig::default()
    });
    s.core = Some(server.core_handle());
    let resp = system_handler(State(s.clone())).await.into_response();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["http3"]["enabled"], false);
    assert_eq!(v["http3"]["listening"], false);
    assert_eq!(v["http3"]["port"], 443);
    assert_eq!(v["http3"]["max_concurrent_streams"], 128);
    assert_eq!(v["http3"]["max_connections"], 1024);
    assert_eq!(v["http3"]["idle_timeout_secs"], 30);

    let enabled = intrax_control::server::Server::new(ServerConfig {
      token: "t".into(),
      tls_cert_path: "c.pem".into(),
      tls_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      https_port: Some(8443),
      http3: intrax_core::config::Http3Config {
        enabled: true,
        port: 8443,
        advertise_alt_svc: false,
        ..Default::default()
      },
      ..ServerConfig::default()
    });
    s.core = Some(enabled.core_handle());
    let resp = system_handler(State(s)).await.into_response();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["http3"]["enabled"], true);
    assert_eq!(v["http3"]["listening"], false);
    assert_eq!(v["http3"]["port"], 8443);
    assert_eq!(v["http3"]["advertise_alt_svc"], false);
  }

  #[tokio::test]
  async fn audit_export_csv_jsonl_filters_and_rejects_bad_format() {
    let tmp = TempDir::new("audit-export");
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let mut e1 = AuditEvent::new("tunnel.open", "admin, \"root\"", "tunnel:tcp:1", "ok")
      .with_detail(serde_json::json!({"note": "a,b", "n": 1}));
    e1.ts = 10;
    let mut e2 = AuditEvent::new("session.kick", "admin", "session:1", "denied");
    e2.ts = 20;
    audit.record(e1).unwrap();
    audit.record(e2).unwrap();
    let mut s = state(None, None);
    s.audit = Some(audit);

    let resp = audit_export_handler(
      State(s.clone()),
      Query(AuditExportQuery {
        format: None,
        action: None,
        outcome: None,
        before_ts: None,
        limit: None,
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.headers().get(header::CONTENT_TYPE).unwrap(),
      "text/csv; charset=utf-8"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("ts,action,actor,target,outcome,detail"));
    assert!(lines[1].starts_with("10,tunnel.open,\"admin, \"\"root\"\"\",tunnel:tcp:1,ok,"));

    let resp = audit_export_handler(
      State(s.clone()),
      Query(AuditExportQuery {
        format: Some("jsonl".into()),
        action: None,
        outcome: Some("denied".into()),
        before_ts: None,
        limit: Some(10),
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.headers().get(header::CONTENT_TYPE).unwrap(),
      "application/x-ndjson; charset=utf-8"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let events: Vec<AuditEvent> = String::from_utf8(bytes.to_vec())
      .unwrap()
      .lines()
      .map(|l| serde_json::from_str(l).unwrap())
      .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "session.kick");

    let bad = audit_export_handler(
      State(s),
      Query(AuditExportQuery {
        format: Some("xml".into()),
        action: None,
        outcome: None,
        before_ts: None,
        limit: None,
      }),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
  }

  #[tokio::test]
  async fn oversized_limits_return_bad_request_without_changing_runtime() {
    let limiter = Arc::new(Limiter::new(Default::default(), Default::default()));
    let state = AppState {
      management: management_auth::ManagementAuth::new(Default::default()),
      registry: Arc::new(MetricsRegistry::new()),
      history: Arc::new(Mutex::new(VecDeque::new())),
      traffic: TrafficTracker::default(),
      ledger: None,
      limiter: Some(limiter.clone()),
      config_path: Some(std::path::PathBuf::from("not-used.toml")),
      config_write: Arc::new(Mutex::new(())),
      core: None,
      audit: None,
      runtime: None,
      runtime_metrics: Arc::new(RuntimeMetrics::new()),
      started_at: now_ts(),
      linux_probe: LinuxProbeDetail::default(),
      config: ServerConfig::default(),
      transport: "tcp".into(),
      sampler: SystemSampler::default(),
      certificates: Arc::new(std::sync::RwLock::new(Vec::new())),
      alerts: None,
      acme: None,
      telemetry: None,
      shares: None,
      inspector: None,
      oidc: None,
      enrollment: None,
      services: None,
    };
    let body = LimitsDto {
      default: LimitDto {
        daily_egress_bytes: u64::MAX,
        ..Default::default()
      },
      ..Default::default()
    };
    let response = put_limits_config(
      State(state),
      Extension(Principal::anonymous_admin()),
      Json(body),
    )
    .await;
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

  mod management_e2e;

  fn state(limiter: Option<Arc<Limiter>>, config_path: Option<std::path::PathBuf>) -> AppState {
    AppState {
      management: management_auth::ManagementAuth::new(Default::default()),
      registry: Arc::new(MetricsRegistry::new()),
      history: Arc::new(Mutex::new(VecDeque::new())),
      traffic: TrafficTracker::default(),
      ledger: None,
      limiter,
      config_path,
      config_write: Arc::new(Mutex::new(())),
      core: None,
      audit: None,
      runtime: None,
      runtime_metrics: Arc::new(RuntimeMetrics::new()),
      started_at: now_ts(),
      linux_probe: LinuxProbeDetail::default(),
      config: ServerConfig::default(),
      transport: "tcp".into(),
      sampler: SystemSampler::default(),
      certificates: Arc::new(std::sync::RwLock::new(Vec::new())),
      alerts: None,
      acme: None,
      telemetry: None,
      shares: None,
      inspector: None,
      oidc: None,
      enrollment: None,
      services: None,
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
    let resp = put_limits_config(
      State(s),
      Extension(Principal::anonymous_admin()),
      Json(body),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cfg = limiter.limits_config();
    assert_eq!(cfg.client_default.daily_egress_bytes, 100);
    assert_eq!(cfg.clients["office-nas"].daily_egress_bytes, 50);
    let events = audit.query(Some("limits.update"), None, 10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail.as_ref().unwrap()["clients"], 1);
  }

  #[tokio::test]
  async fn binding_changes_are_scoped_atomic_and_invalidate_sessions() {
    let tmp = TempDir::new("bindings");
    let path = tmp.0.join("server.toml");
    let text = r#"# preserve this
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "c"
tls_key_path = "k"
ca_cert_path = "ca"
token = "secret"
dashboard_token = "recovery"
[dashboard]
public_url = "https://console.example.com"
[dashboard.oidc]
enabled = true
issuer_url = "https://idp.example.com"
client_id = "console"
[[dashboard.bindings]]
name = "alice"
subject = "sub-1"
role = "admin"
[limits.default]
daily_egress_bytes = 1
"#;
    std::fs::write(&path, text).unwrap();
    let (initial, _) = intrax_control::config_file::parse_server_toml(text).unwrap();
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = AuthState::new(initial.dashboard_token.clone());
    let mut s = state(Some(limiter.clone()), Some(path.clone()));
    s.management = management_auth::ManagementAuth::new(initial.dashboard.clone());
    let runtime = Arc::new(RuntimeConfig::new(
      &path,
      initial,
      limiter,
      auth.clone(),
      None,
      Arc::new(RuntimeMetrics::new()),
    ));
    runtime.set_management_auth(s.management.clone());
    s.runtime = Some(runtime);
    let admin = Principal::anonymous_admin();
    let mut viewer = admin.clone();
    viewer.role = AuthRole::Viewer;
    assert_eq!(
      binding_list(State(s.clone()), Extension(viewer.clone()))
        .await
        .status(),
      StatusCode::FORBIDDEN
    );
    let resp = binding_list(State(s.clone()), Extension(admin.clone())).await;
    let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    assert!(!std::str::from_utf8(&bytes).unwrap().contains("recovery"));
    let original = || serde_json::from_slice::<BindingView>(&bytes).unwrap();
    let mut group = original().bindings[0].clone();
    group.role = intrax_core::config::DashboardRole::Operator;
    group.subject = None;
    group.group = Some("team \"A\"".into());
    group.scope = Some(intrax_core::governance::ServiceScope {
      services: vec!["web".into()],
      ..Default::default()
    });
    let update = |p, bindings| {
      binding_update(
        State(s.clone()),
        Extension(p),
        Json(BindingUpdate {
          expected: original(),
          bindings,
        }),
      )
    };
    let epoch = auth.epoch();
    assert_eq!(
      update(viewer, vec![group.clone()]).await.status(),
      StatusCode::FORBIDDEN
    );
    assert_eq!(
      update(admin.clone(), vec![]).await.status(),
      StatusCode::BAD_REQUEST
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    let edited = text.replace("recovery", "rotated");
    std::fs::write(&path, &edited).unwrap();
    assert_eq!(
      update(admin.clone(), vec![group.clone()]).await.status(),
      StatusCode::CONFLICT
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    assert_eq!(auth.epoch(), epoch);
    std::fs::write(&path, text).unwrap();
    assert_eq!(
      update(admin.clone(), vec![group.clone()]).await.status(),
      StatusCode::OK
    );
    assert_ne!(auth.epoch(), epoch);
    assert_eq!(
      update(admin, original().bindings).await.status(),
      StatusCode::CONFLICT
    );
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("# preserve this") && saved.contains("daily_egress_bytes = 1"));
    let cfg = intrax_control::config_file::parse_server_toml(&saved)
      .unwrap()
      .0;
    assert_eq!(cfg.dashboard, s.management.snapshot().0);
    assert_eq!(cfg.dashboard.bindings, [group]);
    assert_eq!(cfg.dashboard_token.as_deref(), Some("recovery"));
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
    let resp = reload_handler(State(s), Extension(Principal::anonymous_admin())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let report: ReloadReport = serde_json::from_slice(&bytes).unwrap();
    assert!(report.changed.contains(&"limits".to_string()));
    assert_eq!(limiter.limits_config().default.daily_egress_bytes, 9);

    let disabled = reload_handler(
      State(state(None, None)),
      Extension(Principal::anonymous_admin()),
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::NOT_IMPLEMENTED);
  }

  #[tokio::test]
  async fn runtime_features_get_put_hot_reloads_audits_and_detects_conflict() {
    let tmp = TempDir::new("runtime-features");
    let path = tmp.0.join("server.toml");
    let shares_path = tmp.0.join("shares.json");
    let shares_value = intrax_control::config_file::toml_path_value(&shares_path);
    let text = format!(
      "bind = \"127.0.0.1\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"secret\"\ndashboard_token = \"tok\"\n[share]\nenabled = false\nregistry_file = \"{shares_value}\"\nmax_ttl_secs = 3600\nsession_ttl_secs = 300\nmax_sessions = 100\n[inspector]\nenabled = false\nmax_events = 500\ncapture_headers = false\nstrip_query = true\n"
    );
    std::fs::write(&path, &text).unwrap();
    let (initial, _) = intrax_control::config_file::parse_server_toml(&text).unwrap();
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = AuthState::new(initial.dashboard_token.clone());
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let shares = Arc::new(ShareService::open(initial.share.clone()).unwrap());
    let inspector = Arc::new(Inspector::new(initial.inspector.clone()));
    let runtime = Arc::new(
      RuntimeConfig::new(
        &path,
        initial.clone(),
        limiter.clone(),
        auth,
        Some(audit.clone()),
        Arc::new(RuntimeMetrics::new()),
      )
      .with_share_service(shares.clone())
      .with_inspector(inspector.clone()),
    );
    let mut s = state(Some(limiter), Some(path.clone()));
    s.config = initial;
    s.runtime = Some(runtime);
    s.shares = Some(shares.clone());
    s.inspector = Some(inspector.clone());
    s.audit = Some(audit.clone());

    let resp = get_runtime_features(State(s.clone())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let current: RuntimeFeaturesDto = serde_json::from_slice(&bytes).unwrap();
    assert!(!current.share.enabled);
    assert!(!current.inspector.enabled);

    let body = RuntimeFeaturesDto {
      share: ShareFeatureDto {
        enabled: true,
        max_ttl_secs: 7200,
        session_ttl_secs: 600,
        max_sessions: 200,
      },
      inspector: InspectorFeatureDto {
        enabled: true,
        max_events: 120,
        capture_headers: true,
        strip_query: false,
      },
    };
    let resp = put_runtime_features(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(body),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let updated: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(updated["share"]["enabled"], true);
    assert_eq!(updated["share"]["max_sessions"], 200);
    assert_eq!(updated["inspector"]["enabled"], true);
    assert_eq!(updated["inspector"]["max_events"], 120);
    assert_eq!(updated["changed"].as_array().unwrap().len(), 2);
    assert!(shares.enabled());
    assert!(inspector.enabled());
    let (disk, _) =
      intrax_control::config_file::parse_server_toml(&std::fs::read_to_string(&path).unwrap())
        .unwrap();
    assert_eq!(disk.share.max_ttl_secs, 7200);
    assert_eq!(disk.inspector.max_events, 120);
    assert!(
      !audit
        .query(Some("config.runtime_features_update"), None, 10)
        .is_empty()
    );

    inspector
      .record_completed(
        intrax_control::inspector::RequestMeta {
          tunnel: "https:app.example.com".into(),
          scheme: "https".into(),
          method: "GET".into(),
          host: "app.example.com".into(),
          path: "/".into(),
          query_stripped: true,
          client_ip: "203.0.113.7".into(),
          protocol: None,
          trace_id: None,
          upgrade: None,
        },
        "rid".into(),
        "allow",
        Some(200),
        None,
        None,
        Some(1),
        1,
        1,
        None,
      )
      .unwrap();
    assert_eq!(inspector.status_snapshot().stored_events, 1);
    let disable_inspector = RuntimeFeaturesDto {
      share: ShareFeatureDto {
        enabled: true,
        max_ttl_secs: 7200,
        session_ttl_secs: 600,
        max_sessions: 200,
      },
      inspector: InspectorFeatureDto {
        enabled: false,
        max_events: 50,
        capture_headers: false,
        strip_query: true,
      },
    };
    let resp = put_runtime_features(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(disable_inspector),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!inspector.enabled());
    assert_eq!(inspector.status_snapshot().stored_events, 0);

    let invalid = RuntimeFeaturesDto {
      share: ShareFeatureDto {
        enabled: true,
        max_ttl_secs: 7200,
        session_ttl_secs: 600,
        max_sessions: 200,
      },
      inspector: InspectorFeatureDto {
        enabled: true,
        max_events: 9,
        capture_headers: false,
        strip_query: true,
      },
    };
    let resp = put_runtime_features(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(invalid),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 模拟外部修改磁盘上的 share 段；之后的 PUT 必须返回冲突且不改变运行态。
    std::fs::write(&path, &text).unwrap();
    let conflict = RuntimeFeaturesDto {
      share: ShareFeatureDto {
        enabled: true,
        max_ttl_secs: 3600,
        session_ttl_secs: 300,
        max_sessions: 100,
      },
      inspector: InspectorFeatureDto {
        enabled: false,
        max_events: 50,
        capture_headers: false,
        strip_query: true,
      },
    };
    let resp = put_runtime_features(
      State(s),
      Extension(Principal::anonymous_admin()),
      Json(conflict),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert!(shares.enabled());

    let unavailable = put_runtime_features(
      State(state(None, None)),
      Extension(Principal::anonymous_admin()),
      Json(RuntimeFeaturesDto {
        share: ShareFeatureDto {
          enabled: false,
          max_ttl_secs: 3600,
          session_ttl_secs: 300,
          max_sessions: 100,
        },
        inspector: InspectorFeatureDto {
          enabled: false,
          max_events: 500,
          capture_headers: false,
          strip_query: true,
        },
      }),
    )
    .await;
    assert_eq!(unavailable.status(), StatusCode::NOT_IMPLEMENTED);
  }

  #[tokio::test]
  async fn runtime_features_route_rejects_viewer_writes() {
    use tower::ServiceExt;

    let auth = AuthState::with_tokens(vec![
      TokenSpec {
        scope: None,
        expires_at: None,
        name: "admin".into(),
        role: AuthRole::Admin,
        token: "admin".into(),
      },
      TokenSpec {
        scope: None,
        expires_at: None,
        name: "viewer".into(),
        role: AuthRole::Viewer,
        token: "viewer".into(),
      },
    ]);
    let app = dashboard_router(state(None, None), auth);
    let body = serde_json::to_vec(&RuntimeFeaturesDto {
      share: ShareFeatureDto {
        enabled: false,
        max_ttl_secs: 3600,
        session_ttl_secs: 300,
        max_sessions: 100,
      },
      inspector: InspectorFeatureDto {
        enabled: false,
        max_events: 500,
        capture_headers: false,
        strip_query: true,
      },
    })
    .unwrap();
    let request = |token: &str| {
      axum::http::Request::builder()
        .method("PUT")
        .uri("/api/v1/runtime-features")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.clone()))
        .unwrap()
    };
    assert_eq!(
      app
        .clone()
        .oneshot(request("viewer"))
        .await
        .unwrap()
        .status(),
      StatusCode::FORBIDDEN
    );
    assert_eq!(
      app.oneshot(request("admin")).await.unwrap().status(),
      StatusCode::NOT_IMPLEMENTED
    );
  }

  #[tokio::test]
  async fn acme_renew_handler_accepts_enabled_and_rejects_disabled() {
    let tmp = TempDir::new("acme-renew");
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let cfg = intrax_core::config::AcmeConfig {
      enabled: true,
      domains: vec!["app.example.com".into()],
      ..Default::default()
    };
    let status = Arc::new(AcmeStatus::new(&cfg));
    let mut s = state(None, None);
    s.acme = Some(status);
    s.audit = Some(audit.clone());
    let resp = acme_renew_handler(State(s), Extension(Principal::anonymous_admin())).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let events = audit.query(Some("acme.renew_requested"), None, 10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, "anonymous");

    let disabled = acme_renew_handler(
      State(state(None, None)),
      Extension(Principal::anonymous_admin()),
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::NOT_IMPLEMENTED);
  }

  #[tokio::test]
  async fn registry_admin_handlers_add_list_rotate_bind_revoke() {
    let tmp = TempDir::new("registry-admin");
    let registry = tmp.0.join("clients.json");
    let cfg = ServerConfig {
      auth: intrax_core::config::AuthConfig {
        mode: intrax_core::config::AuthMode::Registry,
        registry_file: Some(registry.to_string_lossy().into_owned()),
      },
      ..ServerConfig::default()
    };
    let core = intrax_control::server::Server::try_new(cfg)
      .unwrap()
      .core_handle();
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let mut s = state(None, None);
    s.core = Some(core);
    s.audit = Some(audit.clone());

    let resp = create_client_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(CreateClientBody {
        client_id: "office-nas".into(),
        fingerprint: None,
        expires_at: Some(now_ts() + 3600),
        allow_tunnels: vec![intrax_control::client_auth::TunnelAclRule::parse("tcp:2222").unwrap()],
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let token = body["token"].as_str().unwrap().to_string();
    assert!(!token.is_empty());
    assert_eq!(body["client"]["client_id"], "office-nas");

    let resp = registry_clients_handler(State(s.clone())).await;
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let list: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert!(list[0].get("token_hash").is_none());
    assert!(list[0].get("token_salt").is_none());

    let resp = rotate_client_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path("office-nas".into()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let rotated: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_ne!(rotated["token"].as_str().unwrap(), token);

    let resp = bind_client_cert_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path("office-nas".into()),
      Json(BindCertBody {
        fingerprint: "e".repeat(64),
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let bound: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bound["fingerprint_sha256"], "e".repeat(64));

    let resp = revoke_client_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path("office-nas".into()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let resp = registry_clients_handler(State(s.clone())).await;
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let list: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(list[0]["revoked_at"].is_number());
    for action in [
      "client.add",
      "client.rotate_token",
      "client.bind_cert",
      "client.revoke",
    ] {
      assert!(
        !audit.query(Some(action), None, 10).is_empty(),
        "missing audit {action}"
      );
    }
  }

  #[tokio::test]
  async fn share_admin_handlers_create_list_revoke_and_audit() {
    let tmp = TempDir::new("shares");
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let share_cfg = intrax_core::config::ShareConfig {
      enabled: true,
      registry_file: tmp.0.join("shares.json").to_string_lossy().into_owned(),
      ..Default::default()
    };
    let shares = Arc::new(
      ShareService::open(share_cfg.clone())
        .unwrap()
        .with_observability(Some(audit.clone()), None),
    );
    let mut s = state(None, None);
    s.audit = Some(audit.clone());
    s.config.share = share_cfg;
    s.config.access.tunnels.insert(
      "http:app.example.com".into(),
      intrax_core::config::TunnelAccessRule {
        require_share: true,
        ..Default::default()
      },
    );
    s.shares = Some(shares);
    let resp = create_share_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(CreateShareBody {
        tunnel: "http:app.example.com".into(),
        label: Some("demo".into()),
        path_prefix: Some("/docs".into()),
        ttl_secs: 600,
        max_uses: Some(2),
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let id = body["share"]["id"].as_str().unwrap().to_string();
    let url = body["url"].as_str().unwrap().to_string();
    assert!(url.starts_with("http://app.example.com/.well-known/intrax/share/"));
    assert!(body["share"].get("token_sha256").is_none());
    assert_eq!(body["share"]["status"], "active");
    assert_eq!(body["share"]["path_prefix"], "/docs");

    let resp = shares_list_handler(State(s.clone())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let list: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(list["enabled"], true);
    assert_eq!(list["shares"].as_array().unwrap().len(), 1);

    let resp = revoke_share_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path(id),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = revoke_share_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path("sh_missing".into()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(!audit.query(Some("share.create"), None, 10).is_empty());
    assert!(!audit.query(Some("share.revoke"), None, 10).is_empty());

    let mut disabled = state(None, None);
    disabled.config.share.enabled = false;
    let resp = shares_list_handler(State(disabled)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let list: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(list["enabled"], false);
  }

  #[tokio::test]
  async fn inspector_handlers_query_clear_and_audit() {
    let tmp = TempDir::new("inspector");
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let inspector = Arc::new(Inspector::new(intrax_core::config::InspectorConfig {
      enabled: true,
      max_events: 10,
      capture_headers: false,
      strip_query: true,
    }));
    inspector.record_completed(
      intrax_control::inspector::RequestMeta {
        tunnel: "http:a".into(),
        scheme: "http".into(),
        method: "GET".into(),
        host: "a".into(),
        path: "/x".into(),
        query_stripped: true,
        client_ip: "203.0.113.1".into(),
        protocol: None,
        trace_id: None,
        upgrade: None,
      },
      "rid123".into(),
      "allow",
      Some(200),
      None,
      None,
      Some(3),
      10,
      20,
      None,
    );
    let mut s = state(None, None);
    s.audit = Some(audit.clone());
    s.inspector = Some(inspector.clone());
    let resp = inspector_events_handler(
      State(s.clone()),
      Query(InspectorQueryParams {
        limit: Some(10),
        tunnel: Some("http:a".into()),
        ..Default::default()
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["enabled"], true);
    assert_eq!(body["events"].as_array().unwrap().len(), 1);
    assert_eq!(body["events"][0]["path"], "/x");
    let resp = inspector_events_handler(
      State(s.clone()),
      Query(InspectorQueryParams {
        limit: Some(0),
        ..Default::default()
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp =
      clear_inspector_handler(State(s.clone()), Extension(Principal::anonymous_admin())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!audit.query(Some("inspector.clear"), None, 10).is_empty());
    assert_eq!(inspector.status_snapshot().stored_events, 0);

    let mut disabled = state(None, None);
    disabled.inspector = Some(Arc::new(Inspector::new(
      intrax_core::config::InspectorConfig::default(),
    )));
    let resp = clear_inspector_handler(
      State(disabled.clone()),
      Extension(Principal::anonymous_admin()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let resp =
      inspector_events_handler(State(disabled), Query(InspectorQueryParams::default())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["enabled"], false);
  }

  fn inspector_test_meta(
    tunnel: &str,
    protocol: Option<&str>,
    trace_id: Option<&str>,
  ) -> intrax_control::inspector::RequestMeta {
    intrax_control::inspector::RequestMeta {
      tunnel: tunnel.into(),
      scheme: "https".into(),
      method: "GET".into(),
      host: "app.example.com".into(),
      path: "/x,test".into(),
      query_stripped: true,
      client_ip: "127.0.0.1".into(),
      protocol: protocol.map(str::to_string),
      trace_id: trace_id.map(str::to_string),
      upgrade: None,
    }
  }

  #[tokio::test]
  async fn inspector_export_handlers_csv_jsonl_and_validation() {
    let inspector = Arc::new(Inspector::new(intrax_core::config::InspectorConfig {
      enabled: true,
      max_events: 10,
      capture_headers: false,
      strip_query: true,
    }));
    let id1 = inspector
      .record_completed(
        inspector_test_meta("https:app.example.com", Some("h2"), Some("trace-a")),
        "req-1".into(),
        "allow",
        Some(200),
        None,
        None,
        Some(5),
        10,
        20,
        None,
      )
      .unwrap();
    let id2 = inspector
      .record_completed(
        inspector_test_meta("https:b.example.com", Some("http/1.1"), Some("trace-b")),
        "req-2".into(),
        "deny_method",
        Some(405),
        None,
        None,
        Some(0),
        5,
        0,
        Some("method denied".into()),
      )
      .unwrap();
    assert_eq!((id1, id2), (1, 2));
    let mut s = state(None, None);
    s.inspector = Some(inspector.clone());

    let resp = inspector_export_handler(
      State(s.clone()),
      Query(InspectorQueryParams {
        format: Some("csv".into()),
        trace_id: Some("trace-a".into()),
        ..Default::default()
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.headers().get(header::CONTENT_TYPE).unwrap(),
      "text/csv; charset=utf-8"
    );
    let disposition = resp
      .headers()
      .get(header::CONTENT_DISPOSITION)
      .unwrap()
      .to_str()
      .unwrap();
    assert!(disposition.contains("intrax-inspector-"));
    assert!(disposition.ends_with(".csv\""));
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("protocol"));
    assert!(lines[0].contains("trace_id"));
    assert!(lines[1].contains("trace-a"));
    assert!(lines[1].contains("\"/x,test\""));
    assert!(!text.contains("trace-b"));

    let resp = inspector_export_handler(
      State(s.clone()),
      Query(InspectorQueryParams {
        format: Some("jsonl".into()),
        ..Default::default()
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.headers().get(header::CONTENT_TYPE).unwrap(),
      "application/x-ndjson"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["id"], 1);
    assert_eq!(first["protocol"], "h2");
    assert_eq!(first["trace_id"], "trace-a");
    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(second["id"], 2);

    for bad in [
      InspectorQueryParams {
        format: None,
        ..Default::default()
      },
      InspectorQueryParams {
        format: Some("xml".into()),
        ..Default::default()
      },
      InspectorQueryParams {
        format: Some("csv".into()),
        limit: Some(0),
        ..Default::default()
      },
      InspectorQueryParams {
        format: Some("csv".into()),
        limit: Some(5001),
        ..Default::default()
      },
    ] {
      let resp = inspector_export_handler(State(s.clone()), Query(bad)).await;
      assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    let mut disabled = state(None, None);
    disabled.inspector = Some(Arc::new(Inspector::new(
      intrax_core::config::InspectorConfig::default(),
    )));
    let resp = inspector_export_handler(
      State(disabled),
      Query(InspectorQueryParams {
        format: Some("csv".into()),
        ..Default::default()
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
  }

  #[tokio::test]
  async fn inspector_stream_replays_after_last_event_id_and_releases_permit() {
    use futures_util::StreamExt as _;
    let inspector = Arc::new(Inspector::new(intrax_core::config::InspectorConfig {
      enabled: true,
      max_events: 10,
      capture_headers: false,
      strip_query: true,
    }));
    let id1 = inspector
      .record_completed(
        inspector_test_meta("https:app.example.com", Some("h2"), None),
        "r1".into(),
        "allow",
        Some(200),
        None,
        None,
        Some(1),
        1,
        1,
        None,
      )
      .unwrap();
    let id2 = inspector
      .record_completed(
        inspector_test_meta("https:app.example.com", Some("h2"), None),
        "r2".into(),
        "allow",
        Some(201),
        None,
        None,
        Some(2),
        2,
        2,
        None,
      )
      .unwrap();
    let mut s = state(None, None);
    s.inspector = Some(inspector.clone());
    let resp = inspector_stream_handler(
      State(s.clone()),
      Query(InspectorQueryParams {
        last_event_id: Some(id1),
        ..Default::default()
      }),
      HeaderMap::new(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.headers().get(header::CONTENT_TYPE).unwrap(),
      "text/event-stream"
    );
    assert_eq!(resp.headers().get("x-accel-buffering").unwrap(), "no");
    assert_eq!(inspector.sse_subscribers(), 1);
    let mut stream = resp.into_body().into_data_stream();
    let chunk = tokio::time::timeout(Duration::from_secs(2), stream.next())
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("event: request"), "chunk={text}");
    assert!(text.contains(&format!("id: {id2}")), "chunk={text}");
    assert!(text.contains("\"id\":2"), "chunk={text}");

    // 未知 Last-Event-ID -> resync
    let resp = inspector_stream_handler(
      State(s.clone()),
      Query(InspectorQueryParams {
        last_event_id: Some(999),
        ..Default::default()
      }),
      HeaderMap::new(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.into_body().into_data_stream();
    let chunk = tokio::time::timeout(Duration::from_secs(2), stream.next())
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    assert!(String::from_utf8_lossy(&chunk).contains("event: resync"));
    drop(stream);

    let mut disabled = state(None, None);
    disabled.inspector = Some(Arc::new(Inspector::new(
      intrax_core::config::InspectorConfig::default(),
    )));
    let resp = inspector_stream_handler(
      State(disabled),
      Query(InspectorQueryParams::default()),
      HeaderMap::new(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
  }

  #[tokio::test]
  async fn enrollment_api_handlers_and_system_summary() {
    let tmp = TempDir::new("enroll-api");
    let certs = tmp.0.join("certs");
    intrax_io::cert::gencert_files(&certs).unwrap();
    let registry_path = tmp.0.join("clients.json");
    let token_file = tmp.0.join("enrollment.json");
    let cfg = intrax_core::config::EnrollmentConfig {
      enabled: true,
      bind: Some("127.0.0.1".into()),
      port: Some(7443),
      token_file: Some(token_file.to_string_lossy().into_owned()),
      ca_key_path: Some(certs.join("ca.key").to_string_lossy().into_owned()),
      cert_validity_days: 30,
      token_default_ttl_secs: 900,
      max_tokens: 10,
      max_connections: 4,
      handshake_timeout_secs: 5,
    };
    let svc = Arc::new(
      EnrollmentService::new(
        &cfg,
        "127.0.0.1",
        &certs.join("ca.crt").to_string_lossy(),
        &certs.join("server.crt").to_string_lossy(),
        &certs.join("server.key").to_string_lossy(),
        intrax_control::client_auth::AuthRegistry::open(&registry_path).unwrap(),
        None,
      )
      .unwrap(),
    );
    let mut s = state(None, None);
    s.enrollment = Some(svc);

    let resp = enrollment_tokens_list_handler(State(s.clone())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let list: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
    assert!(list.is_empty());

    let resp = create_enrollment_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(CreateEnrollmentTokenBody {
        client_id: "edge-api".into(),
        ttl_secs: Some(600),
        max_uses: Some(2),
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: Some(now_ts() + 86_400),
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let created: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let token = created["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("enr_"));
    let id = created["record"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["record"]["client_id"], "edge-api");
    assert_eq!(created["record"]["status"], "active");
    assert_eq!(created["record"]["max_uses"], 2);

    // 列表不返回明文 token
    let resp = enrollment_tokens_list_handler(State(s.clone())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let list_text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(list_text.contains(&id));
    assert!(!list_text.contains(&token));

    // 无效 client_id -> 400；已存在客户端不带 replace -> 409
    let bad = create_enrollment_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(CreateEnrollmentTokenBody {
        client_id: "bad id".into(),
        ttl_secs: None,
        max_uses: None,
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      }),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    intrax_control::client_auth::add_client(
      &registry_path,
      "edge-api",
      None,
      None,
      vec![],
      now_ts(),
    )
    .unwrap();
    let conflict = create_enrollment_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(CreateEnrollmentTokenBody {
        client_id: "edge-api".into(),
        ttl_secs: None,
        max_uses: None,
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      }),
    )
    .await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    let revoked = revoke_enrollment_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path(id.clone()),
    )
    .await;
    assert_eq!(revoked.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(revoked.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "revoked");

    let missing = revoke_enrollment_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path("ffffffffffff".into()),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // /api/v1/system 附带 enrollment 摘要；/metrics 输出 enrollment 指标
    let resp = system_handler(State(s.clone())).await.into_response();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let sys: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(sys["enrollment"]["enabled"], true);
    assert_eq!(sys["enrollment"]["port"], 7443);
    assert_eq!(sys["enrollment"]["total_tokens"], 1);
    assert_eq!(sys["enrollment"]["active_tokens"], 0);
    assert_eq!(sys["enrollment"]["cert_validity_days"], 30);
    assert_eq!(sys["enrollment"]["token_default_ttl_secs"], 900);
    assert_eq!(sys["enrollment"]["max_tokens"], 10);
    assert_eq!(sys["enrollment"]["max_connections"], 4);
    assert!(!sys.to_string().contains(&token));

    let resp = metrics_handler(State(s)).await.into_response();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
      .await
      .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("intrax_enrollment_enabled 1"));
    assert!(text.contains("intrax_enroll_total{result=\"ok\"} 0"));
    assert!(text.contains("intrax_enrollment_clients_with_cert 0"));
    assert!(text.contains("intrax_enrollment_clients_expiring_soon 0"));
    assert!(!text.contains(&token));
  }

  #[tokio::test]
  async fn enrollment_api_disabled_returns_501_and_system_disabled_summary() {
    let s = state(None, None);
    let resp = enrollment_tokens_list_handler(State(s.clone())).await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let resp = create_enrollment_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(CreateEnrollmentTokenBody {
        client_id: "edge".into(),
        ttl_secs: None,
        max_uses: None,
        allow_tunnels: None,
        replace_existing: false,
        client_expires_at: None,
      }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let resp = revoke_enrollment_token_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      axum::extract::Path("a1b2c3d4e5f6".into()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let resp = system_handler(State(s)).await.into_response();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let sys: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(sys["enrollment"]["enabled"], false);
    assert_eq!(sys["enrollment"]["port"], serde_json::Value::Null);
    assert_eq!(sys["enrollment"]["active_tokens"], 0);
  }

  fn dashboard_service(id: &str, client_id: &str) -> ManagedService {
    ManagedService {
      publication: None,
      health: None,
      id: id.into(),
      name: id.into(),
      client_id: client_id.into(),
      tunnel_type: "http".into(),
      local_host: "127.0.0.1".into(),
      local_port: 8080,
      public_port: None,
      domain: Some(format!("{id}.apps.example.com")),
      tls_terminate: false,
      group: None,
      allow_cidrs: Vec::new(),
      deny_cidrs: Vec::new(),
      upstream_scheme: "http".into(),
      upstream_sni: None,
      upstream_ca_cert_path: None,
      proxy_protocol: None,
      data_transport: "auto".into(),
      traffic_class: "standard".into(),
      upstream_pool: "off".into(),
    }
  }

  async fn response_json(resp: Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
      .await
      .unwrap();
    serde_json::from_slice(&bytes).unwrap()
  }

  #[tokio::test]
  async fn services_api_crud_export_import_and_audit() {
    let tmp = TempDir::new("services");
    let catalog =
      Arc::new(ServiceCatalog::open(tmp.0.join("services.json"), tmp.0.join("certs")).unwrap());
    let mut s = state(None, None);
    s.services = Some(catalog.clone());
    s.audit = Some(AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap());
    let server = intrax_control::server::Server::new(ServerConfig {
      token: "t".into(),
      tls_cert_path: "c.pem".into(),
      tls_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      ..ServerConfig::default()
    })
    .with_services(catalog.clone());
    s.core = Some(server.core_handle());

    let created = create_service_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(dashboard_service("pve", "gw")),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let v = response_json(created).await;
    assert_eq!(v["revision"], 1);
    assert_eq!(v["service"]["id"], "pve");

    let duplicate = create_service_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(dashboard_service("pve", "gw")),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);

    let list =
      services_list_handler(State(s.clone()), Extension(Principal::anonymous_admin())).await;
    assert_eq!(list.status(), StatusCode::OK);
    let v = response_json(list).await;
    assert_eq!(v["revision"], 1);
    assert_eq!(v["services"][0]["id"], "pve");
    assert_eq!(v["services"][0]["status"], "offline");
    assert_eq!(v["services"][0]["client_online"], false);
    assert_eq!(v["services"][0]["key"], "http:pve.apps.example.com");

    let mut updated = dashboard_service("pve", "gw");
    updated.local_port = 8443;
    updated.allow_cidrs = vec!["127.0.0.1/32".into()];
    let resp = update_service_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      AxumPath("pve".into()),
      Json(serde_json::to_value(updated.clone()).unwrap()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["revision"], 2);
    assert_eq!(catalog.get("pve").unwrap().local_port, 8443);

    let missing = update_service_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      AxumPath("missing".into()),
      Json(serde_json::to_value(updated).unwrap()),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let exported =
      services_export_handler(State(s.clone()), Extension(Principal::anonymous_admin())).await;
    assert_eq!(exported.status(), StatusCode::OK);
    assert!(
      exported
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("services.json"))
    );
    let bytes = axum::body::to_bytes(exported.into_body(), 1024 * 1024)
      .await
      .unwrap();
    let file: ServiceFile = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(file.version, 1);
    assert_eq!(file.services.len(), 1);

    let imported = services_import_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(ServiceFile {
        version: 1,
        revision: 9,
        services: vec![dashboard_service("docs", "gw")],
      }),
    )
    .await;
    assert_eq!(imported.status(), StatusCode::OK);
    let v = response_json(imported).await;
    assert_eq!(v["revision"], 10);
    assert!(catalog.get("pve").is_none());
    assert!(catalog.get("docs").is_some());

    let deleted = delete_service_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      AxumPath("docs".into()),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::OK);
    assert_eq!(response_json(deleted).await["revision"], 11);
    let missing = delete_service_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      AxumPath("docs".into()),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let audit = std::fs::read_to_string(tmp.0.join("audit.jsonl")).unwrap();
    assert!(audit.contains("service.create"));
    assert!(audit.contains("service.update"));
    assert!(audit.contains("service.import"));
    assert!(audit.contains("service.delete"));

    let v =
      response_json(services_list_handler(State(s), Extension(Principal::anonymous_admin())).await)
        .await;
    assert_eq!(v["revision"], 11);
    assert_eq!(v["services"].as_array().unwrap().len(), 0);
  }

  #[tokio::test]
  async fn services_api_disabled_returns_501() {
    let s = state(None, None);
    let resp =
      services_list_handler(State(s.clone()), Extension(Principal::anonymous_admin())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(response_json(resp).await["revision"], 0);
    let resp = create_service_handler(
      State(s.clone()),
      Extension(Principal::anonymous_admin()),
      Json(dashboard_service("pve", "gw")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let resp =
      services_export_handler(State(s.clone()), Extension(Principal::anonymous_admin())).await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let resp = delete_service_handler(
      State(s),
      Extension(Principal::anonymous_admin()),
      AxumPath("pve".into()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
  }
  #[tokio::test]
  async fn scoped_services_filter_exports_and_reject_target_escalation() {
    use intrax_core::governance::ServiceScope;
    let tmp = TempDir::new("scoped-services");
    let mut s = state(None, None);
    let catalog =
      Arc::new(ServiceCatalog::open(tmp.0.join("services.json"), tmp.0.join("certs")).unwrap());
    for id in ["web", "private"] {
      catalog
        .create(dashboard_service(id, "connector"), &Default::default())
        .unwrap();
    }
    s.services = Some(catalog.clone());
    let principal = Principal {
      name: "operator".into(),
      role: AuthRole::Operator,
      scope: Some(ServiceScope {
        services: vec!["web".into()],
        clients: vec!["connector".into()],
        domains: vec!["apps.example.com".into()],
        ports: vec![],
      }),
      expires_at: None,
      csrf_token: None,
    };
    let list =
      response_json(services_list_handler(State(s.clone()), Extension(principal.clone())).await)
        .await;
    assert_eq!(list["services"].as_array().unwrap().len(), 1);
    assert_eq!(list["services"][0]["id"], "web");
    let exported =
      response_json(services_export_handler(State(s.clone()), Extension(principal.clone())).await)
        .await;
    assert_eq!(exported["services"].as_array().unwrap().len(), 1);
    let mut changed = dashboard_service("web", "other-client");
    let response = update_service_handler(
      State(s.clone()),
      Extension(principal.clone()),
      AxumPath("web".into()),
      Json(serde_json::to_value(&changed).unwrap()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    changed.client_id = "connector".into();
    changed.domain = Some("evil.example.net".into());
    let response = update_service_handler(
      State(s.clone()),
      Extension(principal.clone()),
      AxumPath("web".into()),
      Json(serde_json::to_value(&changed).unwrap()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = delete_service_handler(
      State(s.clone()),
      Extension(principal.clone()),
      AxumPath("private".into()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = services_import_handler(
      State(s.clone()),
      Extension(principal.clone()),
      Json(ServiceFile::default()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(catalog.list().len(), 2);
  }
  #[tokio::test]
  async fn publication_options_filter_scope_and_updates_preserve_explicit_policy() {
    use intrax_control::service_publication::ServicePublication;
    use intrax_core::publication::{ExternalPublicationZone, ServicePublicationConfig};
    let tmp = TempDir::new("publication-api");
    let catalog =
      Arc::new(ServiceCatalog::open(tmp.0.join("services.json"), tmp.0.join("certs")).unwrap());
    let config = ServicePublicationConfig {
      enabled: true,
      managed_records: ["web", "hidden"]
        .into_iter()
        .map(|id| intrax_core::publication::ManagedRecord {
          service_id: id.into(),
          client_id: "connector".into(),
          host: format!("{id}.apps.example.com"),
          ingress_zone: "apps.example.com".into(),
          apply: true,
          certificate: Default::default(),
          allow_cleanup: false,
          preprovision: false,
          policy: intrax_core::publication::Policy {
            provider: intrax_core::publication::Provider::Cloudflare {
              zone_id: "private-zone-id".into(),
            },
            zone: "example.com".into(),
            target: intrax_core::publication::Target::A("192.0.2.10".parse().unwrap()),
            ttl: 600,
          },
        })
        .collect(),
      external_zones: vec![
        ExternalPublicationZone {
          domain: "apps.example.com".into(),
          addresses: vec!["192.0.2.10".parse().unwrap()],
          include_apex: false,
          https_port: 443,
          ca_cert_path: None,
        },
        ExternalPublicationZone {
          domain: "private.example.net".into(),
          addresses: vec!["198.51.100.10".parse().unwrap()],
          include_apex: false,
          https_port: 443,
          ca_cert_path: None,
        },
      ],
      ..Default::default()
    };
    let core = intrax_control::server::Server::new(ServerConfig {
      token: "test".into(),
      service_publication: config,
      ..Default::default()
    })
    .with_services(catalog.clone())
    .core_handle();
    let mut s = state(None, None);
    s.services = Some(catalog.clone());
    s.core = Some(core);
    let principal = Principal {
      name: "operator".into(),
      role: AuthRole::Operator,
      scope: Some(intrax_core::governance::ServiceScope {
        services: vec!["web".into()],
        clients: vec!["connector".into()],
        domains: vec!["apps.example.com".into()],
        ports: vec![],
      }),
      expires_at: None,
      csrf_token: None,
    };
    let options = response_json(
      publication_options_handler(State(s.clone()), Extension(principal.clone())).await,
    )
    .await;
    assert_eq!(options["external_zones"].as_array().unwrap().len(), 1);
    assert!(!options.to_string().contains("192.0.2.10"));
    assert!(!options.to_string().contains("ca_cert_path"));
    assert_eq!(options["managed_records"].as_array().unwrap().len(), 1);
    assert_eq!(options["managed_records"][0]["apply"], true);
    assert_eq!(options["managed_records"][0]["certificate"], "existing");
    assert_eq!(options["managed_records"][0]["preprovision"], false);
    assert!(!options.to_string().contains("private-zone-id"));
    assert!(!options.to_string().contains("hidden"));
    let mut candidate = dashboard_service("web", "connector");
    candidate.publication = Some(ServicePublication::Managed {
      zone: "apps.example.com".into(),
    });
    assert!(validate_publication(&s, &candidate).is_ok());
    candidate.domain = Some("hidden.apps.example.com".into());
    assert!(validate_publication(&s, &candidate).is_err());
    let mut service = dashboard_service("web", "connector");
    service.publication = Some(ServicePublication::External {
      zone: "apps.example.com".into(),
    });
    let result = create_service_handler(
      State(s.clone()),
      Extension(principal.clone()),
      Json(service),
    )
    .await;
    assert_eq!(result.status(), StatusCode::CREATED);
    let mut input = serde_json::to_value(catalog.get("web").unwrap()).unwrap();
    input.as_object_mut().unwrap().remove("publication");
    let result = update_service_handler(
      State(s.clone()),
      Extension(principal.clone()),
      AxumPath("web".into()),
      Json(input.clone()),
    )
    .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert!(catalog.get("web").unwrap().publication.is_some());
    input["publication"] = serde_json::Value::Null;
    let result = update_service_handler(
      State(s.clone()),
      Extension(principal.clone()),
      AxumPath("web".into()),
      Json(input),
    )
    .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert!(catalog.get("web").unwrap().publication.is_none());
    let viewer = Principal {
      role: AuthRole::Viewer,
      ..principal.clone()
    };
    let options =
      response_json(publication_options_handler(State(s.clone()), Extension(viewer.clone())).await)
        .await;
    assert!(options["managed_records"].as_array().unwrap().is_empty());
    let result =
      publication_retry_handler(State(s.clone()), Extension(viewer), AxumPath("web".into())).await;
    assert_eq!(result.status(), StatusCode::NOT_FOUND);
    let result =
      publication_retry_handler(State(s), Extension(principal), AxumPath("other".into())).await;
    assert_eq!(result.status(), StatusCode::NOT_FOUND);
  }

  #[tokio::test]
  async fn dns_cleanup_api_requires_global_admin() {
    let s = state(None, None);
    let request = || intrax_control::server::DnsCleanupRequest {
      host: "web.apps.example.com".into(),
      service_id: "web".into(),
      client_id: "connector".into(),
      record_id: "123".into(),
      entry_generation: 1,
      catalog_revision: 2,
    };
    let scope = intrax_core::governance::ServiceScope {
      services: vec!["web".into()],
      clients: vec!["connector".into()],
      domains: vec!["apps.example.com".into()],
      ports: vec![],
    };
    for principal in [
      Principal {
        name: "viewer".into(),
        role: AuthRole::Viewer,
        scope: None,
        expires_at: None,
        csrf_token: None,
      },
      Principal {
        name: "operator".into(),
        role: AuthRole::Operator,
        scope: None,
        expires_at: None,
        csrf_token: None,
      },
      Principal {
        name: "scoped-admin".into(),
        role: AuthRole::Admin,
        scope: Some(scope),
        expires_at: None,
        csrf_token: None,
      },
    ] {
      let list = dns_cleanup_list_handler(State(s.clone()), Extension(principal.clone())).await;
      assert_eq!(list.status(), StatusCode::NOT_FOUND);
      let confirm = dns_cleanup_confirm_handler(
        State(s.clone()),
        Extension(principal.clone()),
        Json(request()),
      )
      .await;
      assert_eq!(confirm.status(), StatusCode::NOT_FOUND);
      let preview = dns_adoption_preview_handler(
        State(s.clone()),
        Extension(principal.clone()),
        AxumPath("web".into()),
      )
      .await;
      assert_eq!(preview.status(), StatusCode::NOT_FOUND);
      let adopt = dns_adoption_confirm_handler(
        State(s.clone()),
        Extension(principal.clone()),
        AxumPath("web".into()),
        Json(intrax_control::server::DnsAdoptionRequest {
          record_id: "123".into(),
          catalog_revision: 1,
        }),
      )
      .await;
      assert_eq!(adopt.status(), StatusCode::NOT_FOUND);
      let preseed = dns_preprovision_handler(
        State(s.clone()),
        Extension(principal),
        AxumPath("web".into()),
        Json(intrax_control::server::DnsPreprovisionRequest {
          host: "new.apps.example.com".into(),
          catalog_revision: 1,
        }),
      )
      .await;
      assert_eq!(preseed.status(), StatusCode::NOT_FOUND);
    }
    let admin = Principal::anonymous_admin();
    let list = dns_cleanup_list_handler(State(s.clone()), Extension(admin.clone())).await;
    assert_eq!(list.status(), StatusCode::NOT_IMPLEMENTED);
    let confirm =
      dns_cleanup_confirm_handler(State(s.clone()), Extension(admin.clone()), Json(request()))
        .await;
    assert_eq!(confirm.status(), StatusCode::NOT_IMPLEMENTED);
    let preview = dns_adoption_preview_handler(
      State(s.clone()),
      Extension(admin.clone()),
      AxumPath("web".into()),
    )
    .await;
    assert_eq!(preview.status(), StatusCode::NOT_IMPLEMENTED);
    let adopt = dns_adoption_confirm_handler(
      State(s.clone()),
      Extension(admin.clone()),
      AxumPath("web".into()),
      Json(intrax_control::server::DnsAdoptionRequest {
        record_id: "123".into(),
        catalog_revision: 1,
      }),
    )
    .await;
    assert_eq!(adopt.status(), StatusCode::NOT_IMPLEMENTED);
    let preseed = dns_preprovision_handler(
      State(s),
      Extension(admin),
      AxumPath("web".into()),
      Json(intrax_control::server::DnsPreprovisionRequest {
        host: "new.apps.example.com".into(),
        catalog_revision: 1,
      }),
    )
    .await;
    assert_eq!(preseed.status(), StatusCode::NOT_IMPLEMENTED);
  }
}
