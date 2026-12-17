use crate::registry::MetricsRegistry;

fn esc(s: &str) -> String {
  s.replace('\\', "\\\\")
    .replace('"', "\\\"")
    .replace('\n', "\\n")
}

/// 渲染 Prometheus 文本格式。
pub fn render(registry: &MetricsRegistry) -> String {
  let snap = registry.snapshot();
  let mut out = String::with_capacity(2048);
  out.push_str("# TYPE intrax_uptime_seconds gauge\n");
  out.push_str(&format!("intrax_uptime_seconds {}\n", snap.uptime_secs));
  out.push_str("# TYPE intrax_total_active_flows gauge\n");
  out.push_str(&format!(
    "intrax_total_active_flows {}\n",
    snap.total_active_flows
  ));
  out.push_str("# TYPE intrax_total_bytes counter\n");
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"egress\"}} {}\n",
    snap.total_bytes_egress
  ));
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"ingress\"}} {}\n",
    snap.total_bytes_ingress
  ));
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"in\"}} {}\n",
    snap.total_bytes_egress
  ));
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"out\"}} {}\n",
    snap.total_bytes_ingress
  ));

  out.push_str("# TYPE intrax_tunnel_active_flows gauge\n");
  for t in &snap.tunnels {
    out.push_str(&format!(
      "intrax_tunnel_active_flows{{id=\"{}\"}} {}\n",
      esc(&t.id),
      t.active_flows
    ));
  }
  out.push_str("# TYPE intrax_tunnel_total_flows counter\n");
  for t in &snap.tunnels {
    out.push_str(&format!(
      "intrax_tunnel_total_flows{{id=\"{}\"}} {}\n",
      esc(&t.id),
      t.total_flows
    ));
  }
  out.push_str("# TYPE intrax_tunnel_bytes counter\n");
  for t in &snap.tunnels {
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"egress\"}} {}\n",
      esc(&t.id),
      t.bytes_egress
    ));
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"ingress\"}} {}\n",
      esc(&t.id),
      t.bytes_ingress
    ));
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"in\"}} {}\n",
      esc(&t.id),
      t.bytes_egress
    ));
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"out\"}} {}\n",
      esc(&t.id),
      t.bytes_ingress
    ));
  }
  out.push_str("# TYPE intrax_tunnel_errors counter\n");
  for t in &snap.tunnels {
    out.push_str(&format!(
      "intrax_tunnel_errors{{id=\"{}\"}} {}\n",
      esc(&t.id),
      t.errors
    ));
  }
  out.push_str("# TYPE intrax_client_active_flows gauge\n");
  for c in &snap.clients {
    out.push_str(&format!(
      "intrax_client_active_flows{{id=\"{}\"}} {}\n",
      esc(&c.id),
      c.active_flows
    ));
  }
  out.push_str("# TYPE intrax_client_bytes counter\n");
  for c in &snap.clients {
    out.push_str(&format!(
      "intrax_client_bytes{{id=\"{}\",direction=\"egress\"}} {}\n",
      esc(&c.id),
      c.bytes_egress
    ));
    out.push_str(&format!(
      "intrax_client_bytes{{id=\"{}\",direction=\"ingress\"}} {}\n",
      esc(&c.id),
      c.bytes_ingress
    ));
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::atomic::Ordering;

  #[test]
  fn render_contains_series() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    let c = reg.tunnel("tcp:2222").unwrap();
    c.flow_started();
    c.bytes_egress.fetch_add(10, Ordering::Relaxed);
    reg.register_client("session-1");

    let text = render(&reg);
    assert!(text.contains("intrax_tunnel_active_flows{id=\"tcp:2222\"} 1"));
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"in\"} 10"));
    assert!(text.contains("intrax_total_active_flows 1"));
    assert!(text.contains("intrax_client_active_flows{id=\"session-1\"}"));
  }

  #[test]
  fn escapes_label_values() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:bad\"x");
    let t = reg.tunnel("tcp:bad\"x").unwrap();
    t.bytes_egress.fetch_add(1, Ordering::Relaxed);
    let text = render(&reg);
    assert!(text.contains("id=\"tcp:bad\\\"x\""), "text={text}");
  }

  #[test]
  fn render_has_egress_ingress_and_legacy_alias() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    reg.register_client("session-1");
    let t = reg.tunnel("tcp:2222").unwrap();
    t.bytes_egress.fetch_add(10, Ordering::Relaxed);
    t.bytes_ingress.fetch_add(3, Ordering::Relaxed);
    let c = reg.client("session-1").unwrap();
    c.bytes_egress.fetch_add(7, Ordering::Relaxed);

    let text = render(&reg);
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"egress\"} 10"));
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"ingress\"} 3"));
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"in\"} 10"));
    assert!(text.contains("intrax_client_bytes{id=\"session-1\",direction=\"egress\"} 7"));
  }
}

/// 渲染当前二进制构建信息指标（gauge=1，标签携带版本/协议/平台）。
pub fn render_build_info() -> String {
  let b = intrax_core::build_info::build_info();
  let protocol = b.protocol_text();
  let git_sha = b.git_sha.unwrap_or("unknown");
  format!(
    "# TYPE intrax_build_info gauge\nintrax_build_info{{version=\"{}\",protocol=\"{}\",os=\"{}\",arch=\"{}\",target=\"{}\",git_sha=\"{}\",profile=\"{}\"}} 1\n",
    esc(b.version),
    esc(&protocol),
    esc(b.os),
    esc(b.arch),
    esc(b.target),
    esc(git_sha),
    esc(b.profile),
  )
}

#[cfg(test)]
mod build_info_tests {
  use super::*;

  #[test]
  fn build_info_metric_contains_expected_labels() {
    let text = render_build_info();
    assert!(text.contains("intrax_build_info{"));
    assert!(text.contains(&format!("version=\"{}\"", env!("CARGO_PKG_VERSION"))));
    assert!(text.contains("profile=\""));
    assert!(text.ends_with(" 1\n"));
  }
}

/// 渲染证书有效期/临期/过期指标；解析失败的证书跳过（System API 暴露错误详情）。
pub fn render_certificate_metrics(
  certs: &[intrax_io::cert::CertificateInfo],
  now_secs: i64,
) -> String {
  let items: Vec<_> = certs
    .iter()
    .filter_map(|c| {
      if c.error.is_some() {
        return None;
      }
      let not_after = c.not_after?;
      Some((c.kind.as_str(), not_after, c.expired, c.expiring_soon))
    })
    .collect();
  if items.is_empty() {
    return String::new();
  }
  let mut out = String::new();
  out.push_str("# TYPE intrax_certificate_expiry_seconds gauge\n");
  for (kind, not_after, _, _) in &items {
    out.push_str(&format!(
      "intrax_certificate_expiry_seconds{{kind=\"{}\"}} {}\n",
      esc(kind),
      not_after - now_secs
    ));
  }
  out.push_str("# TYPE intrax_certificate_expired gauge\n");
  for (kind, _, expired, _) in &items {
    out.push_str(&format!(
      "intrax_certificate_expired{{kind=\"{}\"}} {}\n",
      esc(kind),
      u8::from(*expired)
    ));
  }
  out.push_str("# TYPE intrax_certificate_expiring_soon gauge\n");
  for (kind, _, _, soon) in &items {
    out.push_str(&format!(
      "intrax_certificate_expiring_soon{{kind=\"{}\"}} {}\n",
      esc(kind),
      u8::from(*soon)
    ));
  }
  out
}

/// 渲染账本/审计磁盘占用指标。
pub fn render_storage_metrics(storage: &crate::storage::StorageSnapshot) -> String {
  let mut out = String::new();
  if !storage.ledger.enabled && !storage.audit.enabled {
    return out;
  }
  out.push_str("# TYPE intrax_storage_bytes gauge\n");
  for (kind, e) in [("ledger", &storage.ledger), ("audit", &storage.audit)] {
    if e.enabled {
      out.push_str(&format!(
        "intrax_storage_bytes{{kind=\"{kind}\"}} {}\n",
        e.bytes
      ));
    }
  }
  out.push_str("# TYPE intrax_storage_files gauge\n");
  for (kind, e) in [("ledger", &storage.ledger), ("audit", &storage.audit)] {
    if e.enabled {
      out.push_str(&format!(
        "intrax_storage_files{{kind=\"{kind}\"}} {}\n",
        e.files
      ));
    }
  }
  out
}

#[cfg(test)]
mod ops_metric_tests {
  use super::*;

  #[test]
  fn certificate_metrics_render_expiry_flags() {
    let cert = intrax_io::cert::CertificateInfo {
      kind: "tls".into(),
      not_after: Some(1_000_000),
      expired: false,
      expiring_soon: true,
      ..Default::default()
    };
    let text = render_certificate_metrics(&[cert], 500_000);
    assert!(text.contains("intrax_certificate_expiry_seconds{kind=\"tls\"} 500000"));
    assert!(text.contains("intrax_certificate_expired{kind=\"tls\"} 0"));
    assert!(text.contains("intrax_certificate_expiring_soon{kind=\"tls\"} 1"));
    let broken = intrax_io::cert::CertificateInfo {
      kind: "tls".into(),
      error: Some("bad".into()),
      ..Default::default()
    };
    assert!(render_certificate_metrics(&[broken], 0).is_empty());
  }
}
