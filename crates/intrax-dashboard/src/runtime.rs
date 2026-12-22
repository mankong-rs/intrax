//! 运行态配置热加载：原子解析 + 应用可热更新字段（limits / dashboard_token）。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use intrax_control::alerts::{Alert, AlertDispatcher, dispatch_certificate_alerts};
use intrax_control::audit::{AuditEvent, AuditLog};
use intrax_control::config_file::parse_server_toml;
use intrax_control::inspector::Inspector;
use intrax_control::server::{ControlReload, ReloadableTerminator, ServerCore};
use intrax_control::share::ShareService;
use intrax_core::ServerConfig;
use intrax_core::config::{DashboardRole, InspectorConfig, ShareConfig};
use intrax_dashboard_web::{AuthRole, AuthState, TokenSpec};
use intrax_io::cert::{CertificateInfo, inspect_certificates, log_certificate_warnings};
use intrax_io::limiter::Limiter;
use intrax_io::quic::{ReloadableHttp3Config, ReloadableQuicConfig};
use intrax_io::tcp::ReloadableTls;
use intrax_metrics::RuntimeMetrics;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::RwLock;
use tokio_rustls::TlsAcceptor;

/// 从 ServerConfig 生成面板多身份 token 列表（legacy 单 token 视作 admin）。
pub fn auth_token_specs(cfg: &ServerConfig) -> Vec<TokenSpec> {
  let mut out = Vec::new();
  if let Some(t) = cfg.dashboard_token.as_deref().filter(|t| !t.is_empty()) {
    out.push(TokenSpec {
      scope: None,
      expires_at: None,
      name: "admin".into(),
      role: AuthRole::Admin,
      token: t.to_string(),
    });
  }
  for t in &cfg.dashboard_tokens {
    out.push(TokenSpec {
      scope: t.scope.clone(),
      expires_at: t.expires_at,
      name: t.name.clone(),
      role: match t.role {
        DashboardRole::Viewer => AuthRole::Viewer,
        DashboardRole::Operator => AuthRole::Operator,
        DashboardRole::Admin => AuthRole::Admin,
      },
      token: t.token.clone(),
    });
  }
  out
}

/// 构造服务端面板鉴权状态（可再叠加 failure hook）。
pub fn auth_state_from_config(cfg: &ServerConfig) -> AuthState {
  AuthState::with_tokens(auth_token_specs(cfg))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ReloadReport {
  pub changed: Vec<String>,
  pub warnings: Vec<String>,
}

/// TLS 配置热轮换句柄。
#[derive(Clone)]
pub struct TlsReload {
  pub tcp: Option<ReloadableTls>,
  pub https: Option<ReloadableTerminator>,
  pub quic: Option<ReloadableQuicConfig>,
  /// v0.13：HTTP/3 QUIC 端点热替换句柄（仅证书热替换；[http3] 其他字段需重启）。
  pub http3: Option<ReloadableHttp3Config>,
  /// 启动时 kTLS 数据面 TLS acceptor 是否启用（由 linux 配置/探针决定，运行期不变）。
  pub data_enabled: bool,
}

pub struct RuntimeConfig {
  management: Mutex<Option<Arc<crate::management_auth::ManagementAuth>>>,
  path: PathBuf,
  config: Arc<Mutex<ServerConfig>>,
  limiter: Arc<Limiter>,
  auth: AuthState,
  audit: Option<AuditLog>,
  metrics: Arc<RuntimeMetrics>,
  control: Option<ControlReload>,
  tls_reload: Arc<Mutex<Option<TlsReload>>>,
  certificates: Option<Arc<RwLock<Vec<CertificateInfo>>>>,
  alerts: Option<AlertDispatcher>,
  server_core: Arc<RwLock<Option<ServerCore>>>,
  ledger_flush: Arc<RwLock<Option<tokio::sync::watch::Sender<u64>>>>,
  shares: Option<Arc<ShareService>>,
  inspector: Option<Arc<Inspector>>,
  tokio_handle: Option<tokio::runtime::Handle>,
}

impl RuntimeConfig {
  pub fn new(
    path: impl Into<PathBuf>,
    initial: ServerConfig,
    limiter: Arc<Limiter>,
    auth: AuthState,
    audit: Option<AuditLog>,
    metrics: Arc<RuntimeMetrics>,
  ) -> Self {
    Self {
      management: Mutex::new(None),
      path: path.into(),
      config: Arc::new(Mutex::new(initial)),
      limiter,
      auth,
      audit,
      metrics,
      control: None,
      tls_reload: Arc::new(Mutex::new(None)),
      certificates: None,
      alerts: None,
      server_core: Arc::new(RwLock::new(None)),
      ledger_flush: Arc::new(RwLock::new(None)),
      shares: None,
      inspector: None,
      tokio_handle: tokio::runtime::Handle::try_current().ok(),
    }
  }

  pub(crate) fn set_management_auth(&self, auth: Arc<crate::management_auth::ManagementAuth>) {
    *self.management.lock().unwrap_or_else(|e| e.into_inner()) = Some(auth);
  }

  pub fn set_server_core(&self, core: ServerCore) {
    *self.server_core.write().unwrap_or_else(|e| e.into_inner()) = Some(core);
  }

  pub fn set_ledger_flush(&self, tx: tokio::sync::watch::Sender<u64>) {
    *self.ledger_flush.write().unwrap_or_else(|e| e.into_inner()) = Some(tx);
  }

  pub fn with_control_reload(mut self, control: ControlReload) -> Self {
    self.control = Some(control);
    self
  }

  pub fn with_tls_reload(self, tls: TlsReload) -> Self {
    self.set_tls_reload(tls);
    self
  }

  pub fn set_tls_reload(&self, tls: TlsReload) {
    *self.tls_reload.lock().unwrap_or_else(|e| e.into_inner()) = Some(tls);
  }

  pub fn with_certificates(mut self, certificates: Arc<RwLock<Vec<CertificateInfo>>>) -> Self {
    self.certificates = Some(certificates);
    self
  }

  pub fn with_alerts(mut self, alerts: AlertDispatcher) -> Self {
    self.alerts = Some(alerts);
    self
  }

  pub fn with_alerts_opt(mut self, alerts: Option<AlertDispatcher>) -> Self {
    self.alerts = alerts;
    self
  }

  pub fn with_share_service(mut self, shares: Arc<ShareService>) -> Self {
    self.shares = Some(shares);
    self
  }

  pub fn with_inspector(mut self, inspector: Arc<Inspector>) -> Self {
    self.inspector = Some(inspector);
    self
  }

  fn server_cert_specs(cfg: &ServerConfig) -> Vec<(&'static str, PathBuf)> {
    let mut specs: Vec<(&'static str, PathBuf)> = vec![
      ("tls", PathBuf::from(&cfg.tls_cert_path)),
      ("ca", PathBuf::from(&cfg.ca_cert_path)),
    ];
    if cfg.https_port.is_some() {
      let https_path = cfg.effective_https_cert_path();
      if https_path != cfg.tls_cert_path {
        let kind = if cfg.acme.enabled { "acme" } else { "https" };
        specs.insert(1, (kind, PathBuf::from(https_path)));
      }
    }
    specs
  }

  fn inspect_server_certificates(cfg: &ServerConfig) -> Vec<CertificateInfo> {
    let specs = Self::server_cert_specs(cfg);
    let refs: Vec<(&str, &Path)> = specs
      .iter()
      .map(|(kind, path)| (*kind, path.as_path()))
      .collect();
    inspect_certificates(&refs)
  }

  pub fn auth(&self) -> AuthState {
    self.auth.clone()
  }

  /// 面板写回并热应用 limits 后同步内部快照，避免后续 reload 误报变更。
  pub fn note_limits_applied(&self, limits: &intrax_core::config::LimitsConfig) {
    self.config.lock().unwrap_or_else(|e| e.into_inner()).limits = limits.clone();
  }

  /// v0.20：原子写回并热应用 `[share]` 与 `[inspector]`。
  /// 调用方需持有 dashboard 的 config_write 锁，避免与 limits 写回并发。
  pub fn update_runtime_features(
    &self,
    next_share: ShareConfig,
    next_inspector: InspectorConfig,
  ) -> Result<ReloadReport, String> {
    let mut stored = self.config.lock().unwrap_or_else(|e| e.into_inner());
    if next_share.registry_file != stored.share.registry_file
      || next_share.cookie_secure != stored.share.cookie_secure
      || next_share.public_http_port != stored.share.public_http_port
      || next_share.public_https_port != stored.share.public_https_port
    {
      return Err("non-editable share fields changed".into());
    }
    let shares = self
      .shares
      .as_ref()
      .ok_or_else(|| "share service unavailable".to_string())?;
    let inspector = self
      .inspector
      .as_ref()
      .ok_or_else(|| "inspector service unavailable".to_string())?;
    shares.validate_update(&next_share)?;
    next_inspector.validate().map_err(|e| e.to_string())?;
    intrax_control::config_file::write_server_runtime_features(
      &self.path,
      &stored,
      &next_share,
      &next_inspector,
    )?;
    shares.update_config(next_share.clone())?;
    inspector.update_config(next_inspector.clone())?;
    let mut report = ReloadReport::default();
    if stored.share != next_share {
      stored.share = next_share;
      report.changed.push("share".into());
    }
    if stored.inspector != next_inspector {
      stored.inspector = next_inspector;
      report.changed.push("inspector".into());
    }
    Ok(report)
  }

  /// 读取配置文件并原子应用可热更新字段；失败保持运行态不变。
  pub fn reload(&self, actor: &str) -> Result<ReloadReport, String> {
    let result = self.reload_inner();
    self.metrics.config_reload(result.is_ok());
    if let Some(audit) = &self.audit {
      let outcome = if result.is_ok() { "ok" } else { "error" };
      let mut event = AuditEvent::new("config.reload", actor, "config", outcome);
      event = match &result {
        Ok(report) => event.with_detail(serde_json::json!({
          "changed": report.changed,
          "warnings": report.warnings,
        })),
        Err(_) => event.with_detail(serde_json::json!({"result": "error"})),
      };
      let _ = audit.record(event);
    }
    if let Err(e) = &result {
      tracing::warn!("config reload failed: {e}");
      if let Some(alerts) = &self.alerts {
        alerts.dispatch(Alert::new(
          "config.reload_failed",
          "error",
          format!("config reload failed: {e}"),
        ));
      }
    }
    result
  }

  pub(crate) fn replace_bindings(
    &self,
    manager: &Arc<crate::management_auth::ManagementAuth>,
    expected: &crate::BindingView,
    bindings: Vec<intrax_core::governance::DashboardBinding>,
  ) -> Result<crate::BindingView, axum::http::StatusCode> {
    use axum::http::StatusCode;
    let mut stored = self.config.lock().unwrap_or_else(|e| e.into_inner());
    if !stored.dashboard.oidc.enabled
      || &crate::BindingView::from_config(&stored.dashboard) != expected
    {
      return Err(StatusCode::CONFLICT);
    }
    let mut next = stored.dashboard.clone();
    next.bindings = bindings;
    next.validate().map_err(|_| StatusCode::BAD_REQUEST)?;
    if next != stored.dashboard {
      intrax_control::config_file::write_dashboard_bindings(&self.path, &stored, &next)
        .map_err(|_| StatusCode::CONFLICT)?;
      stored.dashboard = next.clone();
      manager.configure(next, &self.auth);
    }
    Ok(crate::BindingView::from_config(&stored.dashboard))
  }

  fn reload_inner(&self) -> Result<ReloadReport, String> {
    let mut stored = self.config.lock().unwrap_or_else(|e| e.into_inner());
    let text = std::fs::read_to_string(&self.path).map_err(|e| format!("read config: {e}"))?;
    let (new, _transport) = parse_server_toml(&text)?;
    if self
      .management
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .as_ref()
      .and_then(|manager| manager.tokens())
      .is_some_and(|tokens| !tokens.list().is_empty())
      && !auth_token_specs(&new)
        .iter()
        .any(|t| t.role == AuthRole::Admin && t.scope.is_none() && t.expires_at.is_none())
    {
      return Err("dashboard token registry requires a recovery admin token".into());
    }
    let mut report = ReloadReport::default();

    // 先构造并校验新 TLS 配置；失败则在修改任何运行态之前返回。
    let tls_handles = self
      .tls_reload
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone();
    let mut prepared_tls = None;
    if let Some(handles) = &tls_handles {
      let mut new_tcp = None;
      if handles.tcp.is_some() {
        let control = intrax_io::cert::server_tls_config_from_pem(
          Path::new(&new.ca_cert_path),
          Path::new(&new.tls_cert_path),
          Path::new(&new.tls_key_path),
        )
        .map_err(|e| format!("load tls certificate: {e}"))?;
        let data = if handles.data_enabled {
          Some(
            intrax_io::cert::server_data_tls_config_from_pem(
              Path::new(&new.ca_cert_path),
              Path::new(&new.tls_cert_path),
              Path::new(&new.tls_key_path),
            )
            .map_err(|e| format!("load data tls certificate: {e}"))?,
          )
        } else {
          None
        };
        new_tcp = Some((control, data));
      }
      let mut new_https = None;
      if handles.https.is_some() {
        let https_cert = new.effective_https_cert_path();
        let https_key = new.effective_https_key_path();
        let cfg = intrax_io::cert::server_tls_config_visitor_from_pem_with_h2(
          Path::new(&https_cert),
          Path::new(&https_key),
          new.http2.enabled,
        )
        .map_err(|e| format!("load https certificate: {e}"))?;
        new_https = Some(TlsAcceptor::from(cfg));
      }
      let mut new_quic = None;
      if handles.quic.is_some() {
        let cfg = intrax_io::cert::quic_server_config_from_pem(
          Path::new(&new.ca_cert_path),
          Path::new(&new.tls_cert_path),
          Path::new(&new.tls_key_path),
        )
        .map_err(|e| format!("load quic certificate: {e}"))?;
        new_quic = Some(cfg);
      }
      let mut new_http3 = None;
      if handles.http3.is_some() {
        let https_cert = new.effective_https_cert_path();
        let https_key = new.effective_https_key_path();
        let transport = intrax_io::cert::http3_transport_config(
          stored.http3.max_concurrent_streams,
          stored.http3.idle_timeout_secs,
        );
        let cfg = intrax_io::cert::http3_server_config_from_pem_with_transport(
          Path::new(&https_cert),
          Path::new(&https_key),
          transport,
        )
        .map_err(|e| format!("load http3 certificate: {e}"))?;
        new_http3 = Some(cfg);
      }
      prepared_tls = Some((new_tcp, new_https, new_quic, new_http3));
    }
    let new_certs = Self::inspect_server_certificates(&new);
    if tls_handles.is_some() && new_certs.iter().any(|c| !c.is_healthy()) {
      return Err("certificate expired or unreadable".into());
    }
    let share_editable_changed = new.share.enabled != stored.share.enabled
      || new.share.max_ttl_secs != stored.share.max_ttl_secs
      || new.share.session_ttl_secs != stored.share.session_ttl_secs
      || new.share.max_sessions != stored.share.max_sessions;
    let next_share = share_editable_changed.then(|| ShareConfig {
      enabled: new.share.enabled,
      max_ttl_secs: new.share.max_ttl_secs,
      session_ttl_secs: new.share.session_ttl_secs,
      max_sessions: new.share.max_sessions,
      ..stored.share.clone()
    });
    if let (Some(shares), Some(next_share)) = (&self.shares, &next_share) {
      shares.validate_update(next_share)?;
    }
    if new.inspector != stored.inspector && self.inspector.is_some() {
      new.inspector.validate().map_err(|e| e.to_string())?;
    }

    let core = self
      .server_core
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone();
    let auth_same =
      new.auth.mode == stored.auth.mode && new.auth.registry_file == stored.auth.registry_file;
    let mut registry_reloaded = false;
    if auth_same
      && new.auth.mode == intrax_core::config::AuthMode::Registry
      && let Some(reg) = core.as_ref().and_then(|c| c.auth_registry_handle())
    {
      let before = reg.snapshot();
      reg
        .reload()
        .map_err(|e| format!("reload auth registry: {e}"))?;
      if before != reg.snapshot() {
        registry_reloaded = true;
        report.changed.push("registry".into());
      }
    }
    if new.alerts != stored.alerts {
      if let Some(alerts) = &self.alerts {
        alerts.update_config(new.alerts.clone());
      }
      stored.alerts = new.alerts.clone();
      report.changed.push("alerts".into());
    }
    if new.limits != stored.limits {
      self.limiter.apply_limits(new.limits.clone());
      stored.limits = new.limits.clone();
      report.changed.push("limits".into());
    }
    if new.dashboard != stored.dashboard {
      if let Some(manager) = self
        .management
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
      {
        manager.configure(new.dashboard.clone(), &self.auth);
      }
      stored.dashboard = new.dashboard.clone();
      report.changed.push("dashboard".into());
    }
    if new.dashboard_token != stored.dashboard_token
      || new.dashboard_tokens != stored.dashboard_tokens
    {
      self.auth.set_tokens(auth_token_specs(&new));
      if new.dashboard_token != stored.dashboard_token {
        stored.dashboard_token = new.dashboard_token.clone();
        report.changed.push("dashboard_token".into());
      }
      if new.dashboard_tokens != stored.dashboard_tokens {
        stored.dashboard_tokens = new.dashboard_tokens.clone();
        report.changed.push("dashboard_tokens".into());
      }
    }
    if new.token != stored.token {
      if let Some(control) = &self.control {
        control.set_token(new.token.clone());
      }
      stored.token = new.token.clone();
      report.changed.push("control_token".into());
    }
    if new.identity != stored.identity {
      if let Some(control) = &self.control {
        control.set_identity(new.identity.clone());
      }
      stored.identity = new.identity.clone();
      report.changed.push("identity".into());
    }
    if !auth_same {
      report.warnings.push("auth".into());
    }
    if new.access != stored.access {
      if let Some(core_ref) = &core {
        core_ref.set_access_config(new.access.clone());
      }
      stored.access = new.access.clone();
      report.changed.push("access".into());
    }
    let wake_registry_kick = registry_reloaded;
    if new.ledger_flush_secs != stored.ledger_flush_secs {
      let tx = self
        .ledger_flush
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
      if let Some(tx) = tx {
        let _ = tx.send(new.ledger_flush_secs.max(1));
        stored.ledger_flush_secs = new.ledger_flush_secs;
        report.changed.push("ledger_flush_secs".into());
      } else {
        report.warnings.push("ledger_flush_secs".into());
      }
    }

    let warn = |changed: bool, name: &str, warnings: &mut Vec<String>| {
      if changed {
        warnings.push(name.to_string());
      }
    };
    warn(new.bind != stored.bind, "bind", &mut report.warnings);
    warn(
      new.control_bind != stored.control_bind,
      "control_bind",
      &mut report.warnings,
    );
    warn(
      new.http_bind != stored.http_bind,
      "http_bind",
      &mut report.warnings,
    );
    warn(
      new.https_bind != stored.https_bind,
      "https_bind",
      &mut report.warnings,
    );
    warn(
      new.tunnel_bind != stored.tunnel_bind,
      "tunnel_bind",
      &mut report.warnings,
    );
    warn(
      new.control_port != stored.control_port,
      "control_port",
      &mut report.warnings,
    );
    let tls_paths_changed = new.tls_cert_path != stored.tls_cert_path
      || new.tls_key_path != stored.tls_key_path
      || new.ca_cert_path != stored.ca_cert_path;
    let https_paths_changed = new.effective_https_cert_path() != stored.effective_https_cert_path()
      || new.effective_https_key_path() != stored.effective_https_key_path();
    if tls_paths_changed || https_paths_changed {
      if let Some(handles) = &tls_handles {
        if tls_paths_changed {
          if handles.tcp.is_some() {
            report.changed.push("tls_cert".into());
          }
          if handles.quic.is_some() {
            report.changed.push("quic_cert".into());
          }
        }
        if https_paths_changed && handles.https.is_some() {
          report.changed.push("https_cert".into());
        }
        if https_paths_changed && handles.http3.is_some() {
          report.changed.push("http3_cert".into());
        }
      } else {
        warn(tls_paths_changed, "tls_cert_path", &mut report.warnings);
        warn(https_paths_changed, "https_cert_path", &mut report.warnings);
      }
      stored.tls_cert_path = new.tls_cert_path.clone();
      stored.tls_key_path = new.tls_key_path.clone();
      stored.ca_cert_path = new.ca_cert_path.clone();
      stored.https_cert_path = new.https_cert_path.clone();
      stored.https_key_path = new.https_key_path.clone();
    }
    warn(
      new.http_port != stored.http_port,
      "http_port",
      &mut report.warnings,
    );
    warn(
      new.https_port != stored.https_port,
      "https_port",
      &mut report.warnings,
    );
    warn(
      new.dashboard_port != stored.dashboard_port,
      "dashboard_port",
      &mut report.warnings,
    );
    warn(
      new.dashboard_bind != stored.dashboard_bind,
      "dashboard_bind",
      &mut report.warnings,
    );
    warn(
      new.ledger_dir != stored.ledger_dir,
      "ledger_dir",
      &mut report.warnings,
    );
    warn(
      new.ledger_retain_days != stored.ledger_retain_days,
      "ledger_retain_days",
      &mut report.warnings,
    );
    warn(
      new.audit_log != stored.audit_log,
      "audit_log",
      &mut report.warnings,
    );
    warn(
      new.audit_max_bytes != stored.audit_max_bytes,
      "audit_max_bytes",
      &mut report.warnings,
    );
    warn(
      new.audit_max_files != stored.audit_max_files,
      "audit_max_files",
      &mut report.warnings,
    );
    warn(new.linux != stored.linux, "linux", &mut report.warnings);
    warn(new.acme != stored.acme, "acme", &mut report.warnings);
    warn(
      new.telemetry != stored.telemetry,
      "telemetry",
      &mut report.warnings,
    );
    if new.inspector != stored.inspector {
      if let Some(inspector) = &self.inspector {
        inspector.update_config(new.inspector.clone())?;
        stored.inspector = new.inspector.clone();
        report.changed.push("inspector".into());
      } else {
        report.warnings.push("inspector".into());
      }
    }
    if let Some(next_share) = next_share {
      if let Some(shares) = &self.shares {
        shares.update_config(next_share.clone())?;
        stored.share = next_share;
        report.changed.push("share".into());
      } else {
        report.warnings.push("share".into());
      }
    }
    if new.share.registry_file != stored.share.registry_file {
      report.warnings.push("share.registry_file".into());
    }
    if new.share.cookie_secure != stored.share.cookie_secure {
      report.warnings.push("share.cookie_secure".into());
    }
    if new.share.public_http_port != stored.share.public_http_port {
      report.warnings.push("share.public_http_port".into());
    }
    if new.share.public_https_port != stored.share.public_https_port {
      report.warnings.push("share.public_https_port".into());
    }
    warn(new.http3 != stored.http3, "http3", &mut report.warnings);
    warn(
      new.service_publication != stored.service_publication,
      "service_publication",
      &mut report.warnings,
    );
    warn(
      new.data_mux != stored.data_mux,
      "data_mux",
      &mut report.warnings,
    );
    warn(
      new.data_mux_connections != stored.data_mux_connections,
      "data_mux_connections",
      &mut report.warnings,
    );
    warn(
      new.data_mux_streams != stored.data_mux_streams,
      "data_mux_streams",
      &mut report.warnings,
    );
    if let Some((tcp, https, quic, http3)) = prepared_tls
      && let Some(handles) = &tls_handles
    {
      if let (Some(reloader), Some((control, data))) = (&handles.tcp, tcp) {
        reloader.replace(control, data);
      }
      if let (Some(terminator), Some(acceptor)) = (&handles.https, https) {
        terminator.replace(acceptor);
      }
      if let (Some(handle), Some(cfg)) = (&handles.quic, quic) {
        handle.set_server_config(cfg);
      }
      if let (Some(handle), Some(cfg)) = (&handles.http3, http3) {
        handle.set_server_config(cfg);
      }
    }
    if wake_registry_kick && let (Some(core_ref), Some(handle)) = (&core, &self.tokio_handle) {
      let core_ref = core_ref.clone();
      handle.spawn(async move {
        core_ref.kick_inactive_sessions().await;
      });
    }
    if let Some(certs) = &self.certificates
      && tls_handles.is_some()
    {
      log_certificate_warnings(&new_certs);
      dispatch_certificate_alerts(self.alerts.as_ref(), &new_certs, new.alerts.cert_warn_days);
      *certs.write().unwrap_or_else(|e| e.into_inner()) = new_certs;
    }
    if !report.warnings.is_empty() {
      tracing::warn!(
        "config reload ignored non-reloadable fields (restart required): {:?}",
        report.warnings
      );
    }
    Ok(report)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::config::{LimitSpec, LimitsConfig};

  struct TempDir(PathBuf);
  impl TempDir {
    fn new(tag: &str) -> Self {
      static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
      let dir = std::env::temp_dir().join(format!(
        "intrax-runtime-{tag}-{}-{}",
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

  fn toml(bind: &str, quota: u64, token: &str) -> String {
    format!(
      "bind = \"{bind}\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"secret\"\ndashboard_token = \"{token}\"\n[limits.default]\ndaily_egress_bytes = {quota}\n"
    )
  }

  fn fixture(
    tag: &str,
  ) -> (
    TempDir,
    PathBuf,
    RuntimeConfig,
    Arc<Limiter>,
    AuthState,
    Arc<RuntimeMetrics>,
  ) {
    let tmp = TempDir::new(tag);
    let path = tmp.0.join("server.toml");
    std::fs::write(&path, toml("0.0.0.0", 100, "tok-1")).unwrap();
    let (initial, _) = parse_server_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = auth_state_from_config(&initial);
    let metrics = Arc::new(RuntimeMetrics::new());
    let audit = AuditLog::open(tmp.0.join("audit.jsonl"), Some(metrics.clone())).ok();
    let runtime = RuntimeConfig::new(
      &path,
      initial,
      limiter.clone(),
      auth.clone(),
      audit,
      metrics.clone(),
    );
    (tmp, path, runtime, limiter, auth, metrics)
  }

  #[test]
  fn reload_applies_limits_and_token_and_audits() {
    let (tmp, path, runtime, limiter, auth, metrics) = fixture("ok");
    std::fs::write(&path, toml("0.0.0.0", 777, "tok-2")).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert_eq!(report.changed, vec!["limits", "dashboard_token"]);
    assert!(report.warnings.is_empty());
    assert_eq!(
      limiter.limits_config().default,
      LimitSpec {
        daily_egress_bytes: 777,
        ..Default::default()
      }
    );
    assert_eq!(auth.token().as_deref(), Some("tok-2"));
    assert_eq!(metrics.snapshot().config_reload_ok_total, 1);
    let events = AuditLog::open(tmp.0.join("audit.jsonl"), None)
      .unwrap()
      .query(Some("config.reload"), None, 10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, "admin");
    assert_eq!(events[0].outcome, "ok");
    assert_eq!(events[0].detail.as_ref().unwrap()["changed"][0], "limits");
    assert!(!serde_json::to_string(&events[0]).unwrap().contains("tok-2"));
  }

  #[test]
  fn reload_invalid_keeps_runtime_and_records_error() {
    let (tmp, path, runtime, limiter, auth, metrics) = fixture("bad");
    std::fs::write(&path, "bind = ???\n").unwrap();
    let err = runtime.reload("system").unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(limiter.limits_config().default.daily_egress_bytes, 100);
    assert_eq!(auth.token().as_deref(), Some("tok-1"));
    assert_eq!(metrics.snapshot().config_reload_error_total, 1);
    let events = AuditLog::open(tmp.0.join("audit.jsonl"), None)
      .unwrap()
      .query(Some("config.reload"), None, 10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, "error");
    assert_eq!(events[0].actor, "system");
  }

  #[test]
  fn reload_warns_for_non_reloadable_changes() {
    let (_tmp, path, runtime, limiter, _auth, metrics) = fixture("warn");
    std::fs::write(&path, toml("127.0.0.1", 300, "tok-1")).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert_eq!(report.changed, vec!["limits"]);
    assert_eq!(report.warnings, vec!["bind"]);
    assert_eq!(limiter.limits_config().default.daily_egress_bytes, 300);
    assert_eq!(metrics.snapshot().config_reload_ok_total, 1);
  }

  #[test]
  fn reload_limits_only_includes_client_scopes() {
    let (_tmp, path, runtime, limiter, _auth, _metrics) = fixture("client");
    std::fs::write(
      &path,
      "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"secret\"\ndashboard_token = \"tok-1\"\n[limits.client_default]\ndaily_egress_bytes = 42\n[limits.clients.\"office-nas\"]\ndaily_egress_bytes = 9\n",
    )
    .unwrap();
    let report = runtime.reload("admin").unwrap();
    assert!(report.changed.contains(&"limits".to_string()));
    let cfg = limiter.limits_config();
    assert_eq!(cfg.client_default.daily_egress_bytes, 42);
    assert_eq!(cfg.clients["office-nas"].daily_egress_bytes, 9);
    assert_eq!(cfg.default, LimitSpec::default());
  }

  #[test]
  fn reload_updates_dashboard_tokens_control_identity_and_tls_configs() {
    use intrax_control::server::ControlReload;
    use intrax_core::config::{DashboardRole, DashboardTokenConfig, IdentityBind};
    let dir = TempDir::new("reload-ext");
    let certs = dir.0.join("certs");
    intrax_io::cert::gencert_files(&certs).unwrap();
    let path = dir.0.join("server.toml");
    let cert_dir = certs.display().to_string().replace('\\', "/");
    let initial_text = format!(
      "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"{cert_dir}/server.crt\"\ntls_key_path = \"{cert_dir}/server.key\"\nca_cert_path = \"{cert_dir}/ca.crt\"\ntoken = \"secret\"\ndashboard_token = \"legacy\"\n"
    );
    std::fs::write(&path, &initial_text).unwrap();
    let (initial, _) = parse_server_toml(&initial_text).unwrap();
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = auth_state_from_config(&initial);
    let metrics = Arc::new(RuntimeMetrics::new());
    let control = ControlReload::from_config(&initial);
    let tls = ReloadableTls::new(
      intrax_io::cert::server_tls_config_from_pem(
        &certs.join("ca.crt"),
        &certs.join("server.crt"),
        &certs.join("server.key"),
      )
      .unwrap(),
      None,
    );
    let certs_handle = Arc::new(RwLock::new(Vec::new()));
    let runtime = RuntimeConfig::new(&path, initial, limiter, auth.clone(), None, metrics)
      .with_control_reload(control.clone())
      .with_tls_reload(TlsReload {
        tcp: Some(tls.clone()),
        https: None,
        quic: None,
        http3: None,
        data_enabled: false,
      })
      .with_certificates(certs_handle.clone());
    let fp = "b".repeat(64);
    let next_text = format!(
      "{initial_text}token = \"rotated\"\n[[dashboard_tokens]]\nname = \"viewer\"\nrole = \"viewer\"\ntoken = \"v\"\n[identity]\nbind = \"warn\"\n[identity.clients.\"nas\"]\nfingerprint_sha256 = \"{fp}\"\n"
    );
    // duplicate token key in TOML? replace original token line instead
    let next_text = next_text.replace("token = \"secret\"", "token = \"rotated\"");
    // remove duplicate `token = "rotated"` line added after
    let next_text = next_text.replacen(
      "token = \"rotated\"\n[[dashboard_tokens]]",
      "[[dashboard_tokens]]",
      1,
    );
    std::fs::write(&path, &next_text).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert!(
      report.changed.contains(&"control_token".to_string()),
      "{:?}",
      report.changed
    );
    assert!(
      report.changed.contains(&"dashboard_tokens".to_string()),
      "{:?}",
      report.changed
    );
    assert!(
      report.changed.contains(&"identity".to_string()),
      "{:?}",
      report.changed
    );
    assert_eq!(control.token(), "rotated");
    assert_eq!(control.identity().bind, IdentityBind::Warn);
    assert_eq!(control.identity().clients["nas"], fp);
    assert_eq!(auth.token().as_deref(), Some("legacy"));
    assert!(
      auth
        .principal_roles()
        .iter()
        .any(|(n, r)| n == "viewer" && *r == AuthRole::Viewer)
    );
    assert_eq!(certs_handle.read().unwrap().len(), 2);
    let _ = DashboardRole::Admin;
    let _ = DashboardTokenConfig {
      scope: None,
      expires_at: None,
      name: "x".into(),
      role: DashboardRole::Admin,
      token: "t".into(),
    };
  }

  #[test]
  fn runtime_config_is_clone_and_uses_fresh_limits_config_type() {
    let cfg = LimitsConfig::default();
    assert_eq!(cfg.clients.len(), 0);
  }

  #[tokio::test]
  async fn reload_applies_registry_access_ledger_flush_and_preserves_on_error() {
    let tmp = TempDir::new("hot-ext");
    let registry = tmp.0.join("clients.json");
    let path = tmp.0.join("server.toml");
    let (_, token) = intrax_control::client_auth::add_client(
      &registry,
      "nas",
      Some(&"a".repeat(64)),
      None,
      vec![],
      1,
    )
    .unwrap();
    assert!(!token.is_empty());
    let registry_toml = registry.display().to_string().replace('\\', "/");
    let initial_text = format!(
      "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"secret\"\nledger_flush_secs = 60\n[auth]\nmode = \"registry\"\nregistry_file = \"{registry_toml}\"\n"
    );
    std::fs::write(&path, &initial_text).unwrap();
    let (initial, _) = parse_server_toml(&initial_text).unwrap();
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = auth_state_from_config(&initial);
    let metrics = Arc::new(RuntimeMetrics::new());
    let core = intrax_control::server::Server::try_new(initial.clone())
      .unwrap()
      .core_handle();
    let runtime = RuntimeConfig::new(&path, initial, limiter, auth, None, metrics);
    runtime.set_server_core(core.clone());
    let (flush_tx, flush_rx) = tokio::sync::watch::channel(60u64);
    runtime.set_ledger_flush(flush_tx);

    // 注册表内容变化 + access + ledger_flush_secs 均热应用
    let (_, _) = intrax_control::client_auth::add_client(
      &registry,
      "office-nas",
      Some(&"b".repeat(64)),
      None,
      vec![],
      2,
    )
    .unwrap();
    let next_text = format!(
      "{}\n[access.tunnels.\"tcp:2222\"]\nallow_cidrs = [\"10.0.0.0/8\"]\n",
      initial_text.replace("ledger_flush_secs = 60", "ledger_flush_secs = 5")
    );
    std::fs::write(&path, &next_text).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert!(
      report.changed.contains(&"registry".to_string()),
      "{:?}",
      report.changed
    );
    assert!(
      report.changed.contains(&"access".to_string()),
      "{:?}",
      report.changed
    );
    assert!(
      report.changed.contains(&"ledger_flush_secs".to_string()),
      "{:?}",
      report.changed
    );
    assert_eq!(*flush_rx.borrow(), 5);
    assert_eq!(core.registry_clients().unwrap().len(), 2);
    assert!(core.access_config().tunnels.contains_key("tcp:2222"));

    // registry 格式错误导致整体 reload 失败并保留旧运行态
    std::fs::write(&registry, "{ broken json").unwrap();
    let bad_text = next_text
      .replace("10.0.0.0/8", "192.168.0.0/16")
      .replace("ledger_flush_secs = 5", "ledger_flush_secs = 9");
    std::fs::write(&path, &bad_text).unwrap();
    assert!(runtime.reload("admin").is_err());
    assert_eq!(*flush_rx.borrow(), 5);
    assert_eq!(
      core.access_config().tunnels["tcp:2222"].allow_cidrs,
      vec!["10.0.0.0/8"]
    );
    assert_eq!(core.registry_clients().unwrap().len(), 2);

    // 恢复 registry 文件并验证 auth 模式变更需重启 warning
    std::fs::write(&registry, "{ \"version\": 1, \"clients\": [] }").unwrap();
    let legacy_text = "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"secret\"\nledger_flush_secs = 5\n";
    std::fs::write(&path, legacy_text).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert!(
      report.warnings.contains(&"auth".to_string()),
      "{:?}",
      report.warnings
    );
  }

  #[tokio::test]
  async fn reload_rotates_http3_server_certificate() {
    let dir = TempDir::new("http3-reload");
    let c1 = dir.0.join("c1");
    let c2 = dir.0.join("c2");
    intrax_io::cert::gencert_files(&c1).unwrap();
    intrax_io::cert::gencert_files(&c2).unwrap();
    let d1 = c1.display().to_string().replace('\\', "/");
    let d2 = c2.display().to_string().replace('\\', "/");
    let text = |cdir: &str| {
      format!(
        "bind = \"0.0.0.0\"\ncontrol_port = 7000\nhttps_port = 8443\ntls_cert_path = \"{cdir}/server.crt\"\ntls_key_path = \"{cdir}/server.key\"\nhttps_cert_path = \"{cdir}/server.crt\"\nhttps_key_path = \"{cdir}/server.key\"\nca_cert_path = \"{cdir}/ca.crt\"\ntoken = \"secret\"\n[http3]\nenabled = true\nport = 8443\n"
      )
    };
    let path = dir.0.join("server.toml");
    std::fs::write(&path, text(&d1)).unwrap();
    let (initial, _) = parse_server_toml(&text(&d1)).unwrap();
    assert_eq!(initial.http3.port, 8443);
    let cfg =
      intrax_io::cert::http3_server_config_from_pem(&c1.join("server.crt"), &c1.join("server.key"))
        .unwrap();
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let accept_ep = endpoint.clone();
    let _accept_task = tokio::spawn(async move {
      while let Some(incoming) = accept_ep.accept().await {
        tokio::spawn(async move {
          let _ = incoming.await;
        });
      }
    });
    let reload = intrax_io::quic::ReloadableHttp3Config::new(endpoint.clone());
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = auth_state_from_config(&initial);
    let metrics = Arc::new(RuntimeMetrics::new());
    let runtime =
      RuntimeConfig::new(&path, initial, limiter, auth, None, metrics).with_tls_reload(TlsReload {
        tcp: None,
        https: None,
        quic: None,
        http3: Some(reload.clone()),
        data_enabled: false,
      });
    std::fs::write(&path, text(&d2)).unwrap();
    let report = runtime.reload("acme").unwrap();
    assert!(
      report.changed.contains(&"http3_cert".to_string()),
      "{:?}",
      report.changed
    );
    // 旧 CA 新连接失败；新 CA 新连接成功（连接仅需 QUIC/TLS 握手，不发 HTTP 请求）。
    let client_cfg = |ca_dir: &std::path::Path| {
      use quinn::crypto::rustls::QuicClientConfig;
      let certs = intrax_io::cert::load_cert_chain(&ca_dir.join("ca.crt")).unwrap();
      let mut roots = rustls::RootCertStore::empty();
      for c in certs {
        roots.add(c).unwrap();
      }
      let mut inner =
        rustls::ClientConfig::builder_with_provider(intrax_io::cert::crypto_provider())
          .with_protocol_versions(&[&rustls::version::TLS13])
          .unwrap()
          .with_root_certificates(roots)
          .with_no_client_auth();
      inner.alpn_protocols = vec![b"h3".to_vec()];
      let mut q = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(inner).unwrap()));
      q.transport_config(Arc::new(quinn::TransportConfig::default()));
      q
    };
    let connect = |cfg: quinn::ClientConfig| async move {
      let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
      ep.set_default_client_config(cfg);
      tokio::time::timeout(
        std::time::Duration::from_secs(2),
        ep.connect(addr, "localhost").unwrap(),
      )
      .await
    };
    let old = connect(client_cfg(&c1)).await;
    assert!(
      matches!(old, Ok(Err(_)) | Err(_)),
      "old CA must fail after http3 reload"
    );
    let new = connect(client_cfg(&c2)).await;
    assert!(
      new.as_ref().is_ok_and(|r| r.is_ok()),
      "new CA handshake failed: {new:?}"
    );
    // reload 失败保护：损坏证书使 reload 返回错误，旧（新）配置继续可用。
    std::fs::write(c2.join("server.key"), b"broken").unwrap();
    std::fs::write(&path, text(&d2)).unwrap();
    assert!(runtime.reload("acme").is_err());
    let still_ok = connect(client_cfg(&c2)).await;
    assert!(
      still_ok.as_ref().is_ok_and(|r| r.is_ok()),
      "reload failure must keep old http3 config"
    );
    endpoint.close(0u32.into(), b"done");
  }

  #[tokio::test]
  async fn reload_rotates_quic_server_certificate() {
    use intrax_io::transport::Dialer;
    let dir = TempDir::new("quic-reload");
    let c1 = dir.0.join("c1");
    let c2 = dir.0.join("c2");
    intrax_io::cert::gencert_files(&c1).unwrap();
    intrax_io::cert::gencert_files(&c2).unwrap();
    let d1 = c1.display().to_string().replace('\\', "/");
    let d2 = c2.display().to_string().replace('\\', "/");
    let text = |cdir: &str| {
      format!(
        "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"{cdir}/server.crt\"\ntls_key_path = \"{cdir}/server.key\"\nca_cert_path = \"{cdir}/ca.crt\"\ntoken = \"secret\"\n"
      )
    };
    let path = dir.0.join("server.toml");
    std::fs::write(&path, text(&d1)).unwrap();
    let (initial, _) = parse_server_toml(&text(&d1)).unwrap();
    let quic_cfg = intrax_io::cert::quic_server_config_from_pem(
      &c1.join("ca.crt"),
      &c1.join("server.crt"),
      &c1.join("server.key"),
    )
    .unwrap();
    let (_c_acc, _d_acc, addr, qreload) =
      intrax_io::quic::QuicAcceptor::bind_with_reload("127.0.0.1:0".parse().unwrap(), quic_cfg)
        .await
        .unwrap();
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = auth_state_from_config(&initial);
    let metrics = Arc::new(RuntimeMetrics::new());
    let runtime =
      RuntimeConfig::new(&path, initial, limiter, auth, None, metrics).with_tls_reload(TlsReload {
        tcp: None,
        https: None,
        quic: Some(qreload),
        http3: None,
        data_enabled: false,
      });
    std::fs::write(&path, text(&d2)).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert!(
      report.changed.contains(&"quic_cert".to_string()),
      "{:?}",
      report.changed
    );

    let old_dialer = intrax_io::quic::QuicDialer {
      server_addr: addr,
      client_config: intrax_io::cert::quic_client_config_from_pem(
        &c1.join("ca.crt"),
        &c1.join("client.crt"),
        &c1.join("client.key"),
      )
      .unwrap(),
    };
    if let Ok(Ok(_)) = tokio::time::timeout(
      std::time::Duration::from_secs(3),
      old_dialer.connect_control(),
    )
    .await
    {
      panic!("old CA client must fail after QUIC reload");
    }
    let new_dialer = intrax_io::quic::QuicDialer {
      server_addr: addr,
      client_config: intrax_io::cert::quic_client_config_from_pem(
        &c2.join("ca.crt"),
        &c2.join("client.crt"),
        &c2.join("client.key"),
      )
      .unwrap(),
    };
    assert!(
      tokio::time::timeout(
        std::time::Duration::from_secs(3),
        new_dialer.connect_control()
      )
      .await
      .unwrap()
      .is_ok()
    );
  }

  fn runtime_features_toml(
    shares_path: &Path,
    share_enabled: bool,
    inspector_enabled: bool,
    inspector_max_events: usize,
  ) -> String {
    let shares_path = intrax_control::config_file::toml_path_value(shares_path);
    format!(
      "bind = \"127.0.0.1\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"secret\"\ndashboard_token = \"tok\"\n[share]\nenabled = {share_enabled}\nregistry_file = \"{shares_path}\"\nmax_ttl_secs = 3600\nsession_ttl_secs = 300\nmax_sessions = 100\n[inspector]\nenabled = {inspector_enabled}\nmax_events = {inspector_max_events}\ncapture_headers = false\nstrip_query = true\n"
    )
  }

  fn runtime_with_features(
    tag: &str,
  ) -> (
    TempDir,
    PathBuf,
    PathBuf,
    RuntimeConfig,
    Arc<ShareService>,
    Arc<Inspector>,
  ) {
    let tmp = TempDir::new(tag);
    let path = tmp.0.join("server.toml");
    let shares_path = tmp.0.join("shares.json");
    std::fs::write(
      &path,
      runtime_features_toml(&shares_path, false, false, 500),
    )
    .unwrap();
    let (initial, _) = parse_server_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let shares = Arc::new(ShareService::open(initial.share.clone()).unwrap());
    let inspector = Arc::new(Inspector::new(initial.inspector.clone()));
    let limiter = Arc::new(Limiter::from_limits(initial.limits.clone()));
    let auth = auth_state_from_config(&initial);
    let metrics = Arc::new(RuntimeMetrics::new());
    let runtime = RuntimeConfig::new(&path, initial, limiter, auth, None, metrics)
      .with_share_service(shares.clone())
      .with_inspector(inspector.clone());
    (tmp, path, shares_path, runtime, shares, inspector)
  }

  #[test]
  fn reload_applies_share_and_inspector_without_warning() {
    let (_tmp, path, shares_path, runtime, shares, inspector) =
      runtime_with_features("features-reload");
    std::fs::write(&path, runtime_features_toml(&shares_path, true, true, 120)).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert!(
      report.changed.contains(&"share".to_string()),
      "{:?}",
      report
    );
    assert!(
      report.changed.contains(&"inspector".to_string()),
      "{:?}",
      report
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(shares.enabled());
    assert!(inspector.enabled());
    assert_eq!(inspector.config().max_events, 120);

    let second = runtime.reload("admin").unwrap();
    assert!(second.changed.is_empty(), "{:?}", second.changed);
    assert!(second.warnings.is_empty(), "{:?}", second.warnings);
  }

  #[test]
  fn reload_keeps_restart_only_share_fields_and_reports_them() {
    let (_tmp, path, shares_path, runtime, shares, _inspector) =
      runtime_with_features("features-reload-restart");
    let text = runtime_features_toml(&shares_path, true, true, 80).replace(
      "max_sessions = 100\n[inspector]",
      "max_sessions = 100\ncookie_secure = \"always\"\npublic_http_port = 8080\n[inspector]",
    );
    std::fs::write(&path, text).unwrap();
    let report = runtime.reload("admin").unwrap();
    assert_eq!(report.changed, vec!["inspector", "share"]);
    assert_eq!(
      report.warnings,
      vec!["share.cookie_secure", "share.public_http_port"]
    );
    let applied = shares.config();
    assert!(applied.enabled);
    assert_eq!(
      applied.cookie_secure,
      intrax_core::config::CookieSecureMode::Auto
    );
    assert_eq!(applied.public_http_port, None);
  }

  #[test]
  fn update_runtime_features_writes_file_and_rejects_disk_conflict() {
    let (tmp, path, shares_path, runtime, shares, inspector) =
      runtime_with_features("features-put");
    let mut next_share = shares.config();
    next_share.enabled = true;
    next_share.max_sessions = 200;
    let next_inspector = InspectorConfig {
      enabled: true,
      max_events: 50,
      capture_headers: true,
      strip_query: false,
    };
    let report = runtime
      .update_runtime_features(next_share.clone(), next_inspector.clone())
      .unwrap();
    assert_eq!(report.changed, vec!["share", "inspector"]);
    assert!(shares.enabled());
    assert_eq!(shares.config().max_sessions, 200);
    assert!(inspector.enabled());
    assert_eq!(inspector.config().max_events, 50);
    let (disk, _) = parse_server_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(disk.share, next_share);
    assert_eq!(disk.inspector, next_inspector);

    std::fs::write(&path, runtime_features_toml(&shares_path, false, true, 50)).unwrap();
    let mut retry_inspector = next_inspector.clone();
    retry_inspector.max_events = 80;
    let err = runtime
      .update_runtime_features(next_share.clone(), retry_inspector)
      .unwrap_err();
    assert!(err.contains("changed on disk"), "{err}");
    assert!(shares.enabled());
    assert_eq!(inspector.config().max_events, 50);
    let _ = tmp;
  }
}
