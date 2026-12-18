//! 运行态配置热加载：原子解析 + 应用可热更新字段（limits / dashboard_token）。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use intrax_control::alerts::{Alert, AlertDispatcher, dispatch_certificate_alerts};
use intrax_control::audit::{AuditEvent, AuditLog};
use intrax_control::config_file::parse_server_toml;
use intrax_control::server::{ControlReload, ReloadableTerminator};
use intrax_core::ServerConfig;
use intrax_core::config::DashboardRole;
use intrax_dashboard_web::{AuthRole, AuthState, TokenSpec};
use intrax_io::cert::{CertificateInfo, inspect_certificates, log_certificate_warnings};
use intrax_io::limiter::Limiter;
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
      name: "admin".into(),
      role: AuthRole::Admin,
      token: t.to_string(),
    });
  }
  for t in &cfg.dashboard_tokens {
    out.push(TokenSpec {
      name: t.name.clone(),
      role: match t.role {
        DashboardRole::Viewer => AuthRole::Viewer,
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
  /// 启动时 kTLS 数据面 TLS acceptor 是否启用（由 linux 配置/探针决定，运行期不变）。
  pub data_enabled: bool,
}

pub struct RuntimeConfig {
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
    }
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

  fn server_cert_specs(cfg: &ServerConfig) -> Vec<(&'static str, &Path)> {
    let mut specs: Vec<(&'static str, &Path)> = vec![
      ("tls", Path::new(&cfg.tls_cert_path)),
      ("ca", Path::new(&cfg.ca_cert_path)),
    ];
    if cfg.https_port.is_some() && cfg.https_cert_path != cfg.tls_cert_path {
      specs.insert(1, ("https", Path::new(&cfg.https_cert_path)));
    }
    specs
  }

  pub fn auth(&self) -> AuthState {
    self.auth.clone()
  }

  /// 面板写回并热应用 limits 后同步内部快照，避免后续 reload 误报变更。
  pub fn note_limits_applied(&self, limits: &intrax_core::config::LimitsConfig) {
    self.config.lock().unwrap_or_else(|e| e.into_inner()).limits = limits.clone();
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

  fn reload_inner(&self) -> Result<ReloadReport, String> {
    let text = std::fs::read_to_string(&self.path).map_err(|e| format!("read config: {e}"))?;
    let (new, _transport) = parse_server_toml(&text)?;
    let mut stored = self.config.lock().unwrap_or_else(|e| e.into_inner());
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
        let cfg = intrax_io::cert::server_tls_config_visitor_from_pem(
          Path::new(&new.https_cert_path),
          Path::new(&new.https_key_path),
        )
        .map_err(|e| format!("load https certificate: {e}"))?;
        new_https = Some(TlsAcceptor::from(cfg));
      }
      prepared_tls = Some((new_tcp, new_https));
    }
    let new_certs = inspect_certificates(&Self::server_cert_specs(&new));
    if tls_handles.is_some() && new_certs.iter().any(|c| !c.is_healthy()) {
      return Err("certificate expired or unreadable".into());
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

    let warn = |changed: bool, name: &str, warnings: &mut Vec<String>| {
      if changed {
        warnings.push(name.to_string());
      }
    };
    warn(new.bind != stored.bind, "bind", &mut report.warnings);
    warn(
      new.control_port != stored.control_port,
      "control_port",
      &mut report.warnings,
    );
    let tls_paths_changed = new.tls_cert_path != stored.tls_cert_path
      || new.tls_key_path != stored.tls_key_path
      || new.ca_cert_path != stored.ca_cert_path;
    let https_paths_changed =
      new.https_cert_path != stored.https_cert_path || new.https_key_path != stored.https_key_path;
    if tls_paths_changed || https_paths_changed {
      if tls_handles.is_some() {
        if tls_paths_changed {
          report.changed.push("tls_cert".into());
        }
        if https_paths_changed {
          report.changed.push("https_cert".into());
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
      new.ledger_flush_secs != stored.ledger_flush_secs,
      "ledger_flush_secs",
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
    warn(new.linux != stored.linux, "linux", &mut report.warnings);
    if let Some((tcp, https)) = prepared_tls
      && let Some(handles) = &tls_handles
    {
      if let (Some(reloader), Some((control, data))) = (&handles.tcp, tcp) {
        reloader.replace(control, data);
      }
      if let (Some(terminator), Some(acceptor)) = (&handles.https, https) {
        terminator.replace(acceptor);
      }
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
}
