//! 运行态指标：连接、握手失败、接管、准入拒绝、审计写入、配置重载、面板鉴权失败。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeFailure {
  Auth,
  Version,
  Limit,
  ClientId,
  RateLimit,
  Identity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMismatchReason {
  MissingClientId,
  NotRegistered,
  MissingCert,
  FingerprintMismatch,
}

impl IdentityMismatchReason {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::MissingClientId => "missing_client_id",
      Self::NotRegistered => "not_registered",
      Self::MissingCert => "missing_cert",
      Self::FingerprintMismatch => "fingerprint_mismatch",
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionDenied {
  TunnelQuota,
  ClientQuota,
  FlowCap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxFastpathMode {
  Splice,
  KtlsCopy,
  Userspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxFallbackReason {
  RateLimited,
  ZeroCopyOff,
  SpliceUnsupported,
}

#[derive(Debug, Default)]
struct Inner {
  sessions_online: AtomicI64,
  handshake_auth: AtomicU64,
  handshake_version: AtomicU64,
  handshake_limit: AtomicU64,
  handshake_client_id: AtomicU64,
  handshake_rate_limit: AtomicU64,
  handshake_identity: AtomicU64,
  identity_missing_client_id: AtomicU64,
  identity_not_registered: AtomicU64,
  identity_missing_cert: AtomicU64,
  identity_fingerprint_mismatch: AtomicU64,
  session_takeovers: AtomicU64,
  admission_tunnel_quota: AtomicU64,
  admission_client_quota: AtomicU64,
  admission_flow_cap: AtomicU64,
  audit_write_errors: AtomicU64,
  config_reload_ok: AtomicU64,
  config_reload_error: AtomicU64,
  dashboard_auth_failures: AtomicU64,
  linux_splice_flows: AtomicU64,
  linux_ktls_copy_flows: AtomicU64,
  linux_userspace_flows: AtomicU64,
  linux_fallback_rate_limited: AtomicU64,
  linux_fallback_zero_copy_off: AtomicU64,
  linux_fallback_splice_unsupported: AtomicU64,
  mux_connections_active: AtomicI64,
  mux_connections_total: AtomicU64,
  mux_streams_total: AtomicU64,
  mux_auth_failures: AtomicU64,
  tunnel_rejects_acl: AtomicU64,
  access_denied_counts: Mutex<BTreeMap<(String, String), u64>>,
}

#[derive(Debug, Clone, Copy, Serialize, Default, PartialEq, Eq)]
pub struct LinuxFastpathSnapshot {
  pub splice_flows: u64,
  pub ktls_copy_flows: u64,
  pub userspace_flows: u64,
  pub fallback_rate_limited: u64,
  pub fallback_zero_copy_off: u64,
  pub fallback_splice_unsupported: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct RuntimeSnapshot {
  pub sessions_online: i64,
  pub handshake_failures_total: u64,
  pub identity_mismatches_total: u64,
  pub session_takeovers_total: u64,
  pub admission_denied_total: u64,
  pub audit_write_errors_total: u64,
  pub config_reload_ok_total: u64,
  pub config_reload_error_total: u64,
  pub dashboard_auth_failures_total: u64,
  pub mux_connections_active: i64,
  pub mux_connections_total: u64,
  pub mux_streams_total: u64,
  pub mux_auth_failures_total: u64,
  pub tunnel_rejects_acl_total: u64,
  pub access_denied_total: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeMetrics {
  inner: Arc<Inner>,
}

impl RuntimeMetrics {
  pub fn new() -> Self {
    Self::default()
  }

  /// 在线会话数增减（结果不会低于 0）。
  pub fn session_online(&self, delta: i64) {
    if delta == 0 {
      return;
    }
    let counter = &self.inner.sessions_online;
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
      let next = (cur + delta).max(0);
      match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => break,
        Err(actual) => cur = actual,
      }
    }
  }

  pub fn handshake_failure(&self, reason: HandshakeFailure) {
    let c = match reason {
      HandshakeFailure::Auth => &self.inner.handshake_auth,
      HandshakeFailure::Version => &self.inner.handshake_version,
      HandshakeFailure::Limit => &self.inner.handshake_limit,
      HandshakeFailure::ClientId => &self.inner.handshake_client_id,
      HandshakeFailure::RateLimit => &self.inner.handshake_rate_limit,
      HandshakeFailure::Identity => &self.inner.handshake_identity,
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn identity_mismatch(&self, reason: IdentityMismatchReason) {
    let c = match reason {
      IdentityMismatchReason::MissingClientId => &self.inner.identity_missing_client_id,
      IdentityMismatchReason::NotRegistered => &self.inner.identity_not_registered,
      IdentityMismatchReason::MissingCert => &self.inner.identity_missing_cert,
      IdentityMismatchReason::FingerprintMismatch => &self.inner.identity_fingerprint_mismatch,
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn session_takeover(&self) {
    self.inner.session_takeovers.fetch_add(1, Ordering::Relaxed);
  }

  pub fn admission_denied(&self, reason: AdmissionDenied) {
    let c = match reason {
      AdmissionDenied::TunnelQuota => &self.inner.admission_tunnel_quota,
      AdmissionDenied::ClientQuota => &self.inner.admission_client_quota,
      AdmissionDenied::FlowCap => &self.inner.admission_flow_cap,
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn audit_write_error(&self) {
    self
      .inner
      .audit_write_errors
      .fetch_add(1, Ordering::Relaxed);
  }

  pub fn config_reload(&self, ok: bool) {
    let c = if ok {
      &self.inner.config_reload_ok
    } else {
      &self.inner.config_reload_error
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn dashboard_auth_failure(&self) {
    self
      .inner
      .dashboard_auth_failures
      .fetch_add(1, Ordering::Relaxed);
  }

  pub fn linux_fastpath_flow(&self, mode: LinuxFastpathMode) {
    let c = match mode {
      LinuxFastpathMode::Splice => &self.inner.linux_splice_flows,
      LinuxFastpathMode::KtlsCopy => &self.inner.linux_ktls_copy_flows,
      LinuxFastpathMode::Userspace => &self.inner.linux_userspace_flows,
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn linux_fastpath_fallback(&self, reason: LinuxFallbackReason) {
    let c = match reason {
      LinuxFallbackReason::RateLimited => &self.inner.linux_fallback_rate_limited,
      LinuxFallbackReason::ZeroCopyOff => &self.inner.linux_fallback_zero_copy_off,
      LinuxFallbackReason::SpliceUnsupported => &self.inner.linux_fallback_splice_unsupported,
    };
    c.fetch_add(1, Ordering::Relaxed);
  }

  pub fn fastpath_snapshot(&self) -> LinuxFastpathSnapshot {
    LinuxFastpathSnapshot {
      splice_flows: self.inner.linux_splice_flows.load(Ordering::Relaxed),
      ktls_copy_flows: self.inner.linux_ktls_copy_flows.load(Ordering::Relaxed),
      userspace_flows: self.inner.linux_userspace_flows.load(Ordering::Relaxed),
      fallback_rate_limited: self
        .inner
        .linux_fallback_rate_limited
        .load(Ordering::Relaxed),
      fallback_zero_copy_off: self
        .inner
        .linux_fallback_zero_copy_off
        .load(Ordering::Relaxed),
      fallback_splice_unsupported: self
        .inner
        .linux_fallback_splice_unsupported
        .load(Ordering::Relaxed),
    }
  }

  /// mux 数据连接建立/关闭（active 不低于 0）。
  pub fn mux_connection_opened(&self) {
    self
      .inner
      .mux_connections_total
      .fetch_add(1, Ordering::Relaxed);
    let counter = &self.inner.mux_connections_active;
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
      let next = (cur + 1).max(0);
      match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => break,
        Err(actual) => cur = actual,
      }
    }
  }

  pub fn mux_connection_closed(&self) {
    let counter = &self.inner.mux_connections_active;
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
      let next = (cur - 1).max(0);
      match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => break,
        Err(actual) => cur = actual,
      }
    }
  }

  pub fn mux_stream_opened(&self) {
    self.inner.mux_streams_total.fetch_add(1, Ordering::Relaxed);
  }

  pub fn mux_auth_failure(&self) {
    self.inner.mux_auth_failures.fetch_add(1, Ordering::Relaxed);
  }

  pub fn tunnel_reject_acl(&self) {
    self
      .inner
      .tunnel_rejects_acl
      .fetch_add(1, Ordering::Relaxed);
  }

  pub fn access_denied(&self, tunnel: &str, reason: &str) {
    let mut counts = self
      .inner
      .access_denied_counts
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    *counts
      .entry((tunnel.to_string(), reason.to_string()))
      .or_default() += 1;
  }

  pub fn snapshot(&self) -> RuntimeSnapshot {
    let handshake = [
      &self.inner.handshake_auth,
      &self.inner.handshake_version,
      &self.inner.handshake_limit,
      &self.inner.handshake_client_id,
      &self.inner.handshake_rate_limit,
      &self.inner.handshake_identity,
    ]
    .into_iter()
    .map(|c| c.load(Ordering::Relaxed))
    .sum();
    let identity_mismatches = [
      &self.inner.identity_missing_client_id,
      &self.inner.identity_not_registered,
      &self.inner.identity_missing_cert,
      &self.inner.identity_fingerprint_mismatch,
    ]
    .into_iter()
    .map(|c| c.load(Ordering::Relaxed))
    .sum();
    let admission = [
      &self.inner.admission_tunnel_quota,
      &self.inner.admission_client_quota,
      &self.inner.admission_flow_cap,
    ]
    .into_iter()
    .map(|c| c.load(Ordering::Relaxed))
    .sum();
    RuntimeSnapshot {
      sessions_online: self.inner.sessions_online.load(Ordering::Relaxed),
      handshake_failures_total: handshake,
      identity_mismatches_total: identity_mismatches,
      session_takeovers_total: self.inner.session_takeovers.load(Ordering::Relaxed),
      admission_denied_total: admission,
      audit_write_errors_total: self.inner.audit_write_errors.load(Ordering::Relaxed),
      config_reload_ok_total: self.inner.config_reload_ok.load(Ordering::Relaxed),
      config_reload_error_total: self.inner.config_reload_error.load(Ordering::Relaxed),
      dashboard_auth_failures_total: self.inner.dashboard_auth_failures.load(Ordering::Relaxed),
      mux_connections_active: self.inner.mux_connections_active.load(Ordering::Relaxed),
      mux_connections_total: self.inner.mux_connections_total.load(Ordering::Relaxed),
      mux_streams_total: self.inner.mux_streams_total.load(Ordering::Relaxed),
      mux_auth_failures_total: self.inner.mux_auth_failures.load(Ordering::Relaxed),
      tunnel_rejects_acl_total: self.inner.tunnel_rejects_acl.load(Ordering::Relaxed),
      access_denied_total: self
        .inner
        .access_denied_counts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .sum(),
    }
  }

  pub fn render_prometheus(&self) -> String {
    let mut out = String::new();
    out.push_str("# TYPE intrax_sessions_online gauge\n");
    out.push_str(&format!(
      "intrax_sessions_online {}\n",
      self.inner.sessions_online.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_handshake_failures_total counter\n");
    for (reason, c) in [
      ("auth", &self.inner.handshake_auth),
      ("version", &self.inner.handshake_version),
      ("limit", &self.inner.handshake_limit),
      ("client_id", &self.inner.handshake_client_id),
      ("rate_limit", &self.inner.handshake_rate_limit),
      ("identity", &self.inner.handshake_identity),
    ] {
      out.push_str(&format!(
        "intrax_handshake_failures_total{{reason=\"{reason}\"}} {}\n",
        c.load(Ordering::Relaxed)
      ));
    }
    out.push_str("# TYPE intrax_identity_mismatches_total counter\n");
    for (reason, c) in [
      ("missing_client_id", &self.inner.identity_missing_client_id),
      ("not_registered", &self.inner.identity_not_registered),
      ("missing_cert", &self.inner.identity_missing_cert),
      (
        "fingerprint_mismatch",
        &self.inner.identity_fingerprint_mismatch,
      ),
    ] {
      out.push_str(&format!(
        "intrax_identity_mismatches_total{{reason=\"{reason}\"}} {}\n",
        c.load(Ordering::Relaxed)
      ));
    }
    out.push_str("# TYPE intrax_session_takeovers_total counter\n");
    out.push_str(&format!(
      "intrax_session_takeovers_total {}\n",
      self.inner.session_takeovers.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_admission_denied_total counter\n");
    for (reason, c) in [
      ("tunnel_quota", &self.inner.admission_tunnel_quota),
      ("client_quota", &self.inner.admission_client_quota),
      ("flow_cap", &self.inner.admission_flow_cap),
    ] {
      out.push_str(&format!(
        "intrax_admission_denied_total{{reason=\"{reason}\"}} {}\n",
        c.load(Ordering::Relaxed)
      ));
    }
    out.push_str("# TYPE intrax_audit_write_errors_total counter\n");
    out.push_str(&format!(
      "intrax_audit_write_errors_total {}\n",
      self.inner.audit_write_errors.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_config_reload_total counter\n");
    out.push_str(&format!(
      "intrax_config_reload_total{{result=\"ok\"}} {}\n",
      self.inner.config_reload_ok.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
      "intrax_config_reload_total{{result=\"error\"}} {}\n",
      self.inner.config_reload_error.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_dashboard_auth_failures_total counter\n");
    out.push_str(&format!(
      "intrax_dashboard_auth_failures_total {}\n",
      self.inner.dashboard_auth_failures.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_mux_connections_active gauge\n");
    out.push_str(&format!(
      "intrax_mux_connections_active {}\n",
      self.inner.mux_connections_active.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_mux_connections_total counter\n");
    out.push_str(&format!(
      "intrax_mux_connections_total {}\n",
      self.inner.mux_connections_total.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_mux_streams_total counter\n");
    out.push_str(&format!(
      "intrax_mux_streams_total {}\n",
      self.inner.mux_streams_total.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_mux_auth_failures_total counter\n");
    out.push_str(&format!(
      "intrax_mux_auth_failures_total {}\n",
      self.inner.mux_auth_failures.load(Ordering::Relaxed)
    ));
    out.push_str("# TYPE intrax_tunnel_rejects_total counter\n");
    out.push_str(&format!(
      "intrax_tunnel_rejects_total{{reason=\"acl\"}} {}\n",
      self.inner.tunnel_rejects_acl.load(Ordering::Relaxed)
    ));
    {
      let counts = self
        .inner
        .access_denied_counts
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      if !counts.is_empty() {
        out.push_str("# TYPE intrax_access_denied_total counter\n");
        for ((tunnel, reason), n) in counts.iter() {
          let tunnel = tunnel.replace('\\', "\\\\").replace('"', "\\\"");
          let reason = reason.replace('\\', "\\\\").replace('"', "\\\"");
          out.push_str(&format!(
            "intrax_access_denied_total{{tunnel=\"{tunnel}\",reason=\"{reason}\"}} {n}\n"
          ));
        }
      }
    }
    out.push_str("# TYPE intrax_linux_fastpath_flows_total counter\n");
    for (mode, c) in [
      ("splice", &self.inner.linux_splice_flows),
      ("ktls_copy", &self.inner.linux_ktls_copy_flows),
      ("userspace", &self.inner.linux_userspace_flows),
    ] {
      out.push_str(&format!(
        "intrax_linux_fastpath_flows_total{{mode=\"{mode}\"}} {}\n",
        c.load(Ordering::Relaxed)
      ));
    }
    out.push_str("# TYPE intrax_linux_fastpath_fallbacks_total counter\n");
    for (reason, c) in [
      ("rate_limited", &self.inner.linux_fallback_rate_limited),
      ("zero_copy_off", &self.inner.linux_fallback_zero_copy_off),
      (
        "splice_unsupported",
        &self.inner.linux_fallback_splice_unsupported,
      ),
    ] {
      out.push_str(&format!(
        "intrax_linux_fastpath_fallbacks_total{{reason=\"{reason}\"}} {}\n",
        c.load(Ordering::Relaxed)
      ));
    }
    out
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn counters_and_gauge_are_rendered_with_expected_labels() {
    let m = RuntimeMetrics::new();
    m.session_online(1);
    m.session_online(1);
    m.session_online(-1);
    m.session_online(-1);
    m.session_online(-1); // 不落到负数
    m.session_online(1);
    m.handshake_failure(HandshakeFailure::Auth);
    m.handshake_failure(HandshakeFailure::Version);
    m.handshake_failure(HandshakeFailure::Limit);
    m.handshake_failure(HandshakeFailure::ClientId);
    m.handshake_failure(HandshakeFailure::RateLimit);
    m.handshake_failure(HandshakeFailure::Identity);
    m.identity_mismatch(IdentityMismatchReason::FingerprintMismatch);
    m.session_takeover();
    m.admission_denied(AdmissionDenied::TunnelQuota);
    m.admission_denied(AdmissionDenied::ClientQuota);
    m.admission_denied(AdmissionDenied::FlowCap);
    m.audit_write_error();
    m.config_reload(true);
    m.config_reload(false);
    m.dashboard_auth_failure();
    m.linux_fastpath_flow(LinuxFastpathMode::Splice);
    m.linux_fastpath_flow(LinuxFastpathMode::KtlsCopy);
    m.linux_fastpath_flow(LinuxFastpathMode::Userspace);
    m.linux_fastpath_fallback(LinuxFallbackReason::RateLimited);
    m.linux_fastpath_fallback(LinuxFallbackReason::ZeroCopyOff);
    m.linux_fastpath_fallback(LinuxFallbackReason::SpliceUnsupported);
    m.mux_connection_opened();
    m.mux_connection_opened();
    m.mux_connection_closed();
    m.mux_stream_opened();
    m.mux_auth_failure();
    m.tunnel_reject_acl();
    m.access_denied("tcp:2222", "ip");

    let snap = m.snapshot();
    assert_eq!(snap.sessions_online, 1);
    assert_eq!(snap.handshake_failures_total, 6);
    assert_eq!(snap.identity_mismatches_total, 1);
    assert_eq!(snap.session_takeovers_total, 1);
    assert_eq!(snap.admission_denied_total, 3);
    assert_eq!(snap.audit_write_errors_total, 1);
    assert_eq!(snap.config_reload_ok_total, 1);
    assert_eq!(snap.config_reload_error_total, 1);
    assert_eq!(snap.dashboard_auth_failures_total, 1);
    assert_eq!(snap.mux_connections_active, 1);
    assert_eq!(snap.mux_connections_total, 2);
    assert_eq!(snap.mux_streams_total, 1);
    assert_eq!(snap.mux_auth_failures_total, 1);
    assert_eq!(snap.tunnel_rejects_acl_total, 1);
    assert_eq!(snap.access_denied_total, 1);
    let fast = m.fastpath_snapshot();
    assert_eq!(fast.splice_flows, 1);
    assert_eq!(fast.ktls_copy_flows, 1);
    assert_eq!(fast.userspace_flows, 1);
    assert_eq!(fast.fallback_rate_limited, 1);
    assert_eq!(fast.fallback_zero_copy_off, 1);
    assert_eq!(fast.fallback_splice_unsupported, 1);

    let text = m.render_prometheus();
    for needle in [
      "intrax_sessions_online 1",
      "intrax_handshake_failures_total{reason=\"auth\"} 1",
      "intrax_handshake_failures_total{reason=\"version\"} 1",
      "intrax_handshake_failures_total{reason=\"limit\"} 1",
      "intrax_handshake_failures_total{reason=\"client_id\"} 1",
      "intrax_handshake_failures_total{reason=\"rate_limit\"} 1",
      "intrax_handshake_failures_total{reason=\"identity\"} 1",
      "intrax_identity_mismatches_total{reason=\"fingerprint_mismatch\"} 1",
      "intrax_session_takeovers_total 1",
      "intrax_admission_denied_total{reason=\"tunnel_quota\"} 1",
      "intrax_admission_denied_total{reason=\"client_quota\"} 1",
      "intrax_admission_denied_total{reason=\"flow_cap\"} 1",
      "intrax_audit_write_errors_total 1",
      "intrax_config_reload_total{result=\"ok\"} 1",
      "intrax_config_reload_total{result=\"error\"} 1",
      "intrax_dashboard_auth_failures_total 1",
      "intrax_mux_connections_active 1",
      "intrax_mux_connections_total 2",
      "intrax_mux_streams_total 1",
      "intrax_mux_auth_failures_total 1",
      "intrax_tunnel_rejects_total{reason=\"acl\"} 1",
      "intrax_access_denied_total{tunnel=\"tcp:2222\",reason=\"ip\"} 1",
      "intrax_linux_fastpath_flows_total{mode=\"splice\"} 1",
      "intrax_linux_fastpath_flows_total{mode=\"ktls_copy\"} 1",
      "intrax_linux_fastpath_flows_total{mode=\"userspace\"} 1",
      "intrax_linux_fastpath_fallbacks_total{reason=\"rate_limited\"} 1",
      "intrax_linux_fastpath_fallbacks_total{reason=\"zero_copy_off\"} 1",
      "intrax_linux_fastpath_fallbacks_total{reason=\"splice_unsupported\"} 1",
    ] {
      assert!(text.contains(needle), "missing {needle}\n{text}");
    }
  }
}
