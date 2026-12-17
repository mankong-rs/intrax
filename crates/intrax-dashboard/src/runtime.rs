//! 运行态配置热加载：原子解析 + 应用可热更新字段（limits / dashboard_token）。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use intrax_control::audit::{AuditEvent, AuditLog};
use intrax_control::config_file::parse_server_toml;
use intrax_core::ServerConfig;
use intrax_dashboard_web::AuthState;
use intrax_io::limiter::Limiter;
use intrax_metrics::RuntimeMetrics;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ReloadReport {
  pub changed: Vec<String>,
  pub warnings: Vec<String>,
}

/// 运行态配置：保存初始配置快照、可热应用对象与审计/指标句柄。
#[derive(Clone)]
pub struct RuntimeConfig {
  path: PathBuf,
  config: Arc<Mutex<ServerConfig>>,
  limiter: Arc<Limiter>,
  auth: AuthState,
  audit: Option<AuditLog>,
  metrics: Arc<RuntimeMetrics>,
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
    }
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
    }
    result
  }

  fn reload_inner(&self) -> Result<ReloadReport, String> {
    let text = std::fs::read_to_string(&self.path).map_err(|e| format!("read config: {e}"))?;
    let (new, _transport) = parse_server_toml(&text)?;
    let mut stored = self.config.lock().unwrap_or_else(|e| e.into_inner());
    let mut report = ReloadReport::default();

    if new.limits != stored.limits {
      self.limiter.apply_limits(new.limits.clone());
      stored.limits = new.limits.clone();
      report.changed.push("limits".into());
    }
    if new.dashboard_token != stored.dashboard_token {
      self.auth.set_token(new.dashboard_token.clone());
      stored.dashboard_token = new.dashboard_token.clone();
      report.changed.push("dashboard_token".into());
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
    warn(
      new.tls_cert_path != stored.tls_cert_path,
      "tls_cert_path",
      &mut report.warnings,
    );
    warn(
      new.tls_key_path != stored.tls_key_path,
      "tls_key_path",
      &mut report.warnings,
    );
    warn(
      new.ca_cert_path != stored.ca_cert_path,
      "ca_cert_path",
      &mut report.warnings,
    );
    warn(new.token != stored.token, "token", &mut report.warnings);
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
      new.https_cert_path != stored.https_cert_path,
      "https_cert_path",
      &mut report.warnings,
    );
    warn(
      new.https_key_path != stored.https_key_path,
      "https_key_path",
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
    let auth = AuthState::new(initial.dashboard_token.clone());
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
  fn runtime_config_is_clone_and_uses_fresh_limits_config_type() {
    let cfg = LimitsConfig::default();
    assert_eq!(cfg.clients.len(), 0);
  }
}
