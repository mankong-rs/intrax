use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use intrax_core::Transport;
use intrax_io::transport::{ControlAcceptor, DataAcceptor};

mod backup;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  tracing_subscriber::fmt()
    .with_env_filter(
      tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
    )
    .init();
  let args: Vec<String> = std::env::args().collect();
  if args.len() >= 2 && args[1] == "gencert" {
    let dir = args.get(2).ok_or("usage: intrax-server gencert <dir>")?;
    let token = intrax_io::cert::gencert_files(Path::new(dir))?;
    println!("certs written to {dir}");
    println!("token: {token}");
    return Ok(());
  }
  if args.len() >= 2 && args[1] == "report" {
    let dir = args
      .get(2)
      .ok_or("usage: intrax-server report <dir> [from] [to]")?;
    let ledger = intrax_metrics::ledger::Ledger::open(dir)?;
    let now = now_unix();
    let from = match args.get(3) {
      Some(s) => parse_ts(s)?,
      None => intrax_metrics::ledger::day_start_utc(now),
    };
    let to = match args.get(4) {
      Some(s) => parse_ts(s)?,
      None => now,
    };
    let report = ledger.aggregate(from, to)?;
    print_report(&report);
    return Ok(());
  }
  if args.len() >= 2 && args[1] == "client" {
    handle_client_cli(&args[2..])?;
    return Ok(());
  }
  if args.len() >= 2 && args[1] == "share" {
    handle_share_cli(&args[2..])?;
    return Ok(());
  }
  if args.len() >= 2 && args[1] == "backup" {
    let cfg_path = args
      .get(2)
      .ok_or("usage: intrax-server backup <server.toml> <out-dir> [--force]")?;
    let out = args
      .get(3)
      .ok_or("usage: intrax-server backup <server.toml> <out-dir> [--force]")?;
    let force = args.iter().any(|a| a == "--force");
    let (cfg, _) =
      intrax_control::config_file::parse_server_toml(&std::fs::read_to_string(cfg_path)?)?;
    backup::backup(&cfg, Path::new(out), force)?;
    println!("backup written to {out}");
    return Ok(());
  }
  if args.len() >= 2 && args[1] == "restore" {
    let bdir = args
      .get(2)
      .ok_or("usage: intrax-server restore <backup-dir> <server.toml> [--force]")?;
    let cfg_path = args
      .get(3)
      .ok_or("usage: intrax-server restore <backup-dir> <server.toml> [--force]")?;
    let force = args.iter().any(|a| a == "--force");
    let (cfg, _) =
      intrax_control::config_file::parse_server_toml(&std::fs::read_to_string(cfg_path)?)?;
    backup::restore(Path::new(bdir), &cfg, force)?;
    println!("restore completed from {bdir}");
    return Ok(());
  }
  let config_path = args.get(1).cloned().unwrap_or_else(|| "server.toml".into());
  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(run(&config_path))
}

fn handle_client_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
  use intrax_control::client_auth;

  let mut config_path = "server.toml".to_string();
  let mut registry_override: Option<String> = None;
  let mut fingerprint: Option<String> = None;
  let mut expires: Option<u64> = None;
  let mut allow_specs: Vec<String> = Vec::new();
  let mut positional: Vec<String> = Vec::new();
  let mut i = 0usize;
  while i < args.len() {
    match args[i].as_str() {
      "--config" => {
        i += 1;
        config_path = args.get(i).ok_or("--config requires a path")?.clone();
      }
      "--registry" => {
        i += 1;
        registry_override = Some(args.get(i).ok_or("--registry requires a path")?.clone());
      }
      "--fingerprint" => {
        i += 1;
        fingerprint = Some(
          args
            .get(i)
            .ok_or("--fingerprint requires a hex value")?
            .clone(),
        );
      }
      "--expires" => {
        i += 1;
        let raw = args.get(i).ok_or("--expires requires a timestamp/date")?;
        expires = Some(parse_ts(raw)?);
      }
      "--allow" => {
        i += 1;
        allow_specs.push(args.get(i).ok_or("--allow requires a rule")?.clone());
      }
      other if other.starts_with("--") => {
        return Err(format!("unknown client option {other}").into());
      }
      other => positional.push(other.to_string()),
    }
    i += 1;
  }

  let cfg = match std::fs::read_to_string(&config_path) {
    Ok(text) => Some(intrax_control::config_file::parse_server_toml(&text)?.0),
    Err(e) if registry_override.is_some() => {
      eprintln!("warning: cannot read {config_path} ({e}); using --registry only");
      None
    }
    Err(e) => return Err(format!("read config {config_path}: {e}").into()),
  };
  let registry_path = match registry_override {
    Some(p) => std::path::PathBuf::from(p),
    None => {
      let file = cfg
        .as_ref()
        .and_then(|c| c.auth.registry_file.clone())
        .ok_or(
          "server.toml [auth] registry_file is not configured (or pass --registry <clients.json>)",
        )?;
      std::path::PathBuf::from(file)
    }
  };
  let now = now_unix();
  let mut audit_action: Option<(&str, String, serde_json::Value)> = None;

  match positional.first().map(String::as_str) {
    Some("list") => {
      let clients = client_auth::list_clients(&registry_path)?;
      if clients.is_empty() {
        println!("no clients registered");
      } else {
        println!(
          "{:<24} {:<8} {:<18} {:<12} {:<10} allow_tunnels",
          "client_id", "enabled", "fingerprint", "expires", "revoked"
        );
        for c in clients {
          let fp = c
            .fingerprint_sha256
            .as_deref()
            .map(|f| format!("{}…", &f[..12.min(f.len())]))
            .unwrap_or_else(|| "-".into());
          let expires = c
            .expires_at
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into());
          let revoked = if c.revoked_at.is_some() { "yes" } else { "no" };
          let allow = if c.allow_tunnels.is_empty() {
            "*".to_string()
          } else {
            c.allow_tunnels
              .iter()
              .map(|r| match r.tunnel_type.as_str() {
                "http" | "https" => {
                  format!(
                    "{}:{}",
                    r.tunnel_type,
                    r.domain_suffix.as_deref().unwrap_or("")
                  )
                }
                _ if r.public_ports.is_empty() => format!("{}:*", r.tunnel_type),
                _ => format!(
                  "{}:{}",
                  r.tunnel_type,
                  r.public_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
                ),
              })
              .collect::<Vec<_>>()
              .join(";")
          };
          println!(
            "{:<24} {:<8} {:<18} {:<12} {:<10} {}",
            c.client_id, c.enabled, fp, expires, revoked, allow
          );
        }
      }
    }
    Some("add") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server client add <id> [options]")?;
      let rules = allow_specs
        .iter()
        .map(|s| client_auth::TunnelAclRule::parse(s))
        .collect::<Result<Vec<_>, _>>()?;
      let (_, token) = client_auth::add_client(
        &registry_path,
        id,
        fingerprint.as_deref(),
        expires,
        rules,
        now,
      )?;
      println!("client {id} created (token shown once):");
      println!("token: {token}");
      audit_action = Some((
        "client.add",
        format!("client:{id}"),
        serde_json::json!({"fingerprint": fingerprint.is_some(), "expires_at": expires}),
      ));
    }
    Some("revoke") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server client revoke <id>")?;
      client_auth::revoke_client(&registry_path, id, now)?;
      println!("client {id} revoked");
      audit_action = Some((
        "client.revoke",
        format!("client:{id}"),
        serde_json::json!({}),
      ));
    }
    Some("rotate-token") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server client rotate-token <id>")?;
      let (_, token) = client_auth::rotate_client_token(&registry_path, id)?;
      println!("client {id} token rotated (new token shown once):");
      println!("token: {token}");
      audit_action = Some((
        "client.rotate_token",
        format!("client:{id}"),
        serde_json::json!({}),
      ));
    }
    Some("bind-cert") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server client bind-cert <id> <fingerprint>")?;
      let fp = positional
        .get(2)
        .ok_or("usage: intrax-server client bind-cert <id> <fingerprint>")?;
      client_auth::bind_client_cert(&registry_path, id, fp)?;
      println!("client {id} certificate fingerprint bound");
      audit_action = Some((
        "client.bind_cert",
        format!("client:{id}"),
        serde_json::json!({}),
      ));
    }
    _ => {
      return Err(
        "usage: intrax-server client [--config server.toml] [--registry clients.json] \
         add <id> [--fingerprint HEX] [--expires TS] [--allow TYPE:VALUE]... | list | \
         revoke <id> | rotate-token <id> | bind-cert <id> <fingerprint>"
          .into(),
      );
    }
  }

  if let Some((action, target, detail)) = audit_action
    && let Some(cfg) = &cfg
    && let Some(path) = &cfg.audit_log
  {
    match intrax_control::audit::AuditLog::open_with_rotation(
      path,
      None,
      cfg.audit_max_bytes,
      cfg.audit_max_files,
    ) {
      Ok(audit) => {
        let _ = audit.record(
          intrax_control::audit::AuditEvent::new(action, "cli", target, "ok").with_detail(detail),
        );
      }
      Err(e) => eprintln!("warning: audit record failed: {e}"),
    }
  }
  Ok(())
}

fn handle_share_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
  use intrax_control::share::{CreateShareInput, ShareService};

  let mut config_path = "server.toml".to_string();
  let mut tunnel: Option<String> = None;
  let mut ttl_secs: Option<u64> = None;
  let mut max_uses: Option<u32> = None;
  let mut label: Option<String> = None;
  let mut path_prefix: Option<String> = None;
  let mut positional: Vec<String> = Vec::new();
  let mut i = 0usize;
  while i < args.len() {
    match args[i].as_str() {
      "--config" => {
        i += 1;
        config_path = args.get(i).ok_or("--config requires a path")?.clone();
      }
      "--tunnel" => {
        i += 1;
        tunnel = Some(args.get(i).ok_or("--tunnel requires a value")?.clone());
      }
      "--ttl" => {
        i += 1;
        let raw = args.get(i).ok_or("--ttl requires seconds")?;
        ttl_secs = Some(
          raw
            .parse()
            .map_err(|_| "--ttl must be a positive integer")?,
        );
      }
      "--max-uses" => {
        i += 1;
        let raw = args.get(i).ok_or("--max-uses requires a value")?;
        max_uses = Some(
          raw
            .parse()
            .map_err(|_| "--max-uses must be a positive integer")?,
        );
      }
      "--label" => {
        i += 1;
        label = Some(args.get(i).ok_or("--label requires a value")?.clone());
      }
      "--path-prefix" => {
        i += 1;
        path_prefix = Some(args.get(i).ok_or("--path-prefix requires a value")?.clone());
      }
      other if other.starts_with("--") => {
        return Err(format!("unknown share option {other}").into());
      }
      other => positional.push(other.to_string()),
    }
    i += 1;
  }

  let text = std::fs::read_to_string(&config_path)?;
  let (cfg, _) = intrax_control::config_file::parse_server_toml(&text)?;
  if !cfg.share.enabled {
    return Err("share is not enabled in config (set [share] enabled=true)".into());
  }
  let audit = match &cfg.audit_log {
    Some(path) => Some(intrax_control::audit::AuditLog::open_with_rotation(
      path,
      None,
      cfg.audit_max_bytes,
      cfg.audit_max_files,
    )?),
    None => None,
  };
  let svc = ShareService::open(cfg.share.clone())?.with_observability(audit, None);
  let now = now_unix();
  match positional.first().map(String::as_str) {
    Some("create") => {
      let tunnel = tunnel.ok_or("usage: intrax-server share create --tunnel http:<domain> --ttl <secs> [--max-uses N] [--label TEXT]")?;
      let ttl_secs = ttl_secs.ok_or("--ttl <secs> is required for share create")?;
      let rule = cfg.access.tunnels.get(&tunnel).ok_or_else(|| {
        format!("tunnel {tunnel} has no [access.tunnels] rule with require_share=true")
      })?;
      if !rule.require_share {
        return Err(
          format!("tunnel {tunnel} must configure require_share=true in [access.tunnels]").into(),
        );
      }
      let created = svc.create(
        CreateShareInput {
          tunnel,
          label,
          path_prefix,
          ttl_secs,
          max_uses,
          created_by: "cli".into(),
        },
        now,
      )?;
      println!("share {} created (link shown once):", created.share.id);
      println!(
        "tunnel={} label={} path_prefix={} expires_at={} max_uses={}",
        created.share.tunnel,
        if created.share.label.is_empty() {
          "-"
        } else {
          &created.share.label
        },
        created.share.path_prefix.as_deref().unwrap_or("/"),
        created.share.expires_at,
        created
          .share
          .max_uses
          .map(|v| v.to_string())
          .unwrap_or_else(|| "unlimited".into())
      );
      println!("url: {}", created.url);
    }
    Some("list") => {
      let shares = svc.list(now)?;
      if shares.is_empty() {
        println!("no shares");
      } else {
        println!(
          "{:<14} {:<28} {:<12} {:<10} {:<14} {:<10} {:<12} label",
          "id", "tunnel", "path", "status", "expires_at", "uses", "created_by"
        );
        for s in shares {
          let uses = match s.max_uses {
            Some(max) => format!("{}/{}", s.used_total, max),
            None => format!("{}", s.used_total),
          };
          println!(
            "{:<14} {:<28} {:<12} {:<10} {:<14} {:<10} {:<12} {}",
            s.id,
            s.tunnel,
            s.path_prefix.as_deref().unwrap_or("/"),
            s.status,
            s.expires_at,
            uses,
            s.created_by,
            if s.label.is_empty() { "-" } else { &s.label }
          );
        }
      }
    }
    Some("revoke") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server share revoke <id>")?;
      let view = svc.revoke(id, "cli", now)?;
      println!("share {id} revoked (tunnel {})", view.tunnel);
    }
    _ => {
      return Err(
        "usage: intrax-server share [--config server.toml] create --tunnel http:<domain> --ttl <secs> [--max-uses N] [--label TEXT] [--path-prefix /docs] | list | revoke <id>"
          .into(),
      );
    }
  }
  Ok(())
}

async fn run(config_path: &str) -> Result<(), Box<dyn std::error::Error>> {
  let input = std::fs::read_to_string(config_path)?;
  #[allow(unused_mut)]
  let (mut config, transport) = intrax_control::config_file::parse_server_toml(&input)?;
  let started_at = now_unix();
  #[cfg(target_os = "linux")]
  let probe_report = intrax_io::linux::probe::probe_report().await;
  #[cfg(not(target_os = "linux"))]
  let probe_report = ();
  let linux_probe = build_linux_probe_detail(probe_report, transport, config.linux);
  let acme_status = if config.acme.enabled {
    Some(Arc::new(intrax_control::acme::AcmeStatus::new(
      &config.acme,
    )))
  } else {
    None
  };
  let acme_config = config.acme.clone();
  let acme_bind = config.bind.clone();
  let acme_http_port = config.http_port;
  let control_reload = intrax_control::server::ControlReload::from_config(&config);
  let metrics = Arc::new(intrax_metrics::MetricsRegistry::new());
  let runtime_metrics = Arc::new(intrax_metrics::RuntimeMetrics::new());
  let audit = match &config.audit_log {
    Some(path) => Some(intrax_control::audit::AuditLog::open_with_rotation(
      path,
      Some(runtime_metrics.clone()),
      config.audit_max_bytes,
      config.audit_max_files,
    )?),
    None => None,
  };
  let dashboard_port = config.dashboard_port;
  let dashboard_bind = config
    .dashboard_bind
    .clone()
    .unwrap_or_else(|| "127.0.0.1".to_string());
  let auth_audit = audit.clone();
  let auth_metrics = runtime_metrics.clone();
  let auth = intrax_dashboard::auth_state_from_config(&config).with_failure_hook(move |path| {
    auth_metrics.dashboard_auth_failure();
    if let Some(audit) = &auth_audit {
      let _ = audit.record(intrax_control::audit::AuditEvent::new(
        "dashboard.auth_failed",
        "system",
        path.to_string(),
        "denied",
      ));
    }
  });

  let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
  tokio::spawn(async move {
    #[cfg(unix)]
    {
      use tokio::signal::unix::{SignalKind, signal};
      let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
      tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
      }
    }
    #[cfg(not(unix))]
    {
      let _ = tokio::signal::ctrl_c().await;
    }
    let _ = shutdown_tx.send(true);
  });

  let (ledger_flush_tx, mut ledger_flush_rx) =
    tokio::sync::watch::channel(config.ledger_flush_secs.max(1));
  let ledger = if let Some(dir) = &config.ledger_dir {
    let ledger = Arc::new(intrax_metrics::ledger::Ledger::open(dir)?);
    ledger.restore_into(&metrics)?;
    if let Some(days) = config.ledger_retain_days {
      let _ = ledger.prune(days, now_unix());
    }
    let l = ledger.clone();
    let m = metrics.clone();
    let mut sr = shutdown_rx.clone();
    tokio::spawn(async move {
      loop {
        let secs = (*ledger_flush_rx.borrow()).max(1);
        tokio::select! {
          _ = tokio::time::sleep(std::time::Duration::from_secs(secs)) => {
            if let Err(e) = l.flush(&m, now_unix()) {
              tracing::error!("ledger flush error: {e}");
            }
          }
          _ = ledger_flush_rx.changed() => {}
          _ = sr.changed() => {
            if *sr.borrow() {
              let _ = l.flush(&m, now_unix());
              break;
            }
          }
        }
      }
    });
    tracing::info!("intrax ledger at {dir}");
    Some(ledger)
  } else {
    None
  };

  let limiter = Arc::new(intrax_io::limiter::Limiter::from_limits(
    config.limits.clone(),
  ));
  if let Some(ledger) = &ledger {
    let now = now_unix();
    if let Ok(rep) = ledger.aggregate(intrax_metrics::ledger::day_start_utc(now), now) {
      for (id, acc) in rep.tunnels {
        limiter.seed_today(intrax_io::limiter::LimitScope::Tunnel, &id, acc.egress, now);
      }
      for (id, acc) in rep.clients {
        limiter.seed_today(intrax_io::limiter::LimitScope::Client, &id, acc.egress, now);
      }
    }
  }

  let alerts = if config.alerts.enabled {
    Some(intrax_control::alerts::AlertDispatcher::new(
      config.alerts.clone(),
    ))
  } else {
    None
  };
  let inspector = Arc::new(intrax_control::inspector::Inspector::new(
    config.inspector.clone(),
  ));
  let share_service = Arc::new({
    let svc = if config.share.enabled {
      intrax_control::share::ShareService::open(config.share.clone()).map_err(|e| {
        Box::<dyn std::error::Error>::from(format!("share registry load failed: {e}"))
      })?
    } else {
      intrax_control::share::ShareService::disabled(config.share.clone())
    };
    svc.with_observability(audit.clone(), alerts.clone())
  });
  let oidc_service = intrax_control::oidc::OidcService::new(config.oidc.clone())
    .with_observability(audit.clone(), alerts.clone());
  let telemetry = {
    let rt_metrics = runtime_metrics.clone();
    let registry = metrics.clone();
    let acme_for_tel = acme_status.clone();
    let inspector_for_tel = inspector.clone();
    let shares_for_tel = share_service.clone();
    let oidc_for_tel = oidc_service.clone();
    let source: intrax_control::telemetry::MetricsSource = Arc::new(move |_sys| {
      let mut out = intrax_control::telemetry::runtime_metrics_points(
        &rt_metrics.snapshot(),
        &rt_metrics.fastpath_snapshot(),
      );
      out.extend(intrax_control::telemetry::registry_metrics(
        &registry.snapshot(),
      ));
      if let Some(acme) = &acme_for_tel {
        out.extend(intrax_control::telemetry::acme_metrics(&acme.snapshot()));
      }
      out.extend(intrax_control::telemetry::inspector_metrics(
        &inspector_for_tel.status_snapshot(),
        &inspector_for_tel.http,
      ));
      out.extend(intrax_control::telemetry::share_metrics(
        &shares_for_tel.status_snapshot(now_unix()),
      ));
      out.extend(intrax_control::telemetry::oidc_metrics(&oidc_for_tel));
      out
    });
    intrax_control::telemetry::spawn_telemetry_exporter(
      config.telemetry.clone(),
      "intrax-server",
      source,
      shutdown_rx.clone(),
    )
    .await
  };
  let acme_obs = intrax_control::acme::AcmeObservability {
    audit: audit.clone(),
    alerts: alerts.clone(),
    telemetry: Some(telemetry.clone()),
  };
  if let Some(status) = &acme_status {
    let store = intrax_control::acme::AcmeChallengeStore::new();
    intrax_control::acme::ensure_startup_certificate(
      &acme_config,
      &acme_bind,
      acme_http_port.expect("validated acme requires http_port"),
      &store,
      status,
      &acme_obs,
    )
    .await
    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
  }
  let https_cert_path = config.effective_https_cert_path();
  let mut cert_specs: Vec<(&str, &Path)> = vec![
    ("tls", Path::new(&config.tls_cert_path)),
    ("ca", Path::new(&config.ca_cert_path)),
  ];
  if config.https_port.is_some() && https_cert_path != config.tls_cert_path {
    let kind = if config.acme.enabled { "acme" } else { "https" };
    cert_specs.insert(1, (kind, Path::new(&https_cert_path)));
  }
  let certificates = Arc::new(std::sync::RwLock::new(
    intrax_io::cert::inspect_certificates(&cert_specs),
  ));
  intrax_io::cert::log_certificate_warnings(
    &certificates.read().unwrap_or_else(|e| e.into_inner()),
  );
  intrax_control::alerts::dispatch_certificate_alerts(
    alerts.as_ref(),
    &certificates.read().unwrap_or_else(|e| e.into_inner()),
    config.alerts.cert_warn_days,
  );
  let runtime = Arc::new(
    intrax_dashboard::RuntimeConfig::new(
      config_path,
      config.clone(),
      limiter.clone(),
      auth.clone(),
      audit.clone(),
      runtime_metrics.clone(),
    )
    .with_control_reload(control_reload.clone())
    .with_certificates(certificates.clone())
    .with_alerts_opt(alerts.clone()),
  );
  if ledger.is_some() {
    runtime.set_ledger_flush(ledger_flush_tx);
  }
  #[cfg(unix)]
  {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hup = signal(SignalKind::hangup())?;
    let rt = runtime.clone();
    let tel = telemetry.clone();
    tokio::spawn(async move {
      while hup.recv().await.is_some() {
        let rt = rt.clone();
        let started = std::time::Instant::now();
        let result = tokio::task::spawn_blocking(move || rt.reload("system")).await;
        let outcome = match &result {
          Ok(Ok(_)) => "ok",
          _ => "error",
        };
        tel.record_span(
          "config.reload",
          started.elapsed(),
          vec![
            ("actor".into(), "system".into()),
            ("outcome".into(), outcome.into()),
          ],
        );
        match result {
          Ok(Ok(report)) => tracing::info!(
            "config reloaded: changed={:?} warnings={:?}",
            report.changed,
            report.warnings
          ),
          Ok(Err(e)) => tracing::warn!("config reload failed: {e}"),
          Err(e) => tracing::error!("config reload task failed: {e}"),
        }
      }
    });
  }

  let mut tcp_tls_reload: Option<intrax_io::tcp::ReloadableTls> = None;
  let mut https_tls_reload: Option<intrax_control::server::ReloadableTerminator> = None;
  let mut quic_tls_reload: Option<intrax_io::quic::ReloadableQuicConfig> = None;
  let mut data_tls_enabled = false;
  let (control_acc, data_acc, addr) = match transport {
    Transport::Tcp => {
      let cfg = intrax_io::cert::server_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.tls_cert_path),
        Path::new(&config.tls_key_path),
      )?;
      #[cfg(target_os = "linux")]
      let data_cfg = if config.linux.ktls == intrax_core::config::LinuxToggle::Auto {
        let probe = probe_report.startup_probe();
        tracing::info!(
          "linux fastpath probe: ktls={} splice={}",
          probe.ktls,
          probe.splice
        );
        if probe.ktls {
          if !probe.splice {
            config.linux.zero_copy = intrax_core::config::LinuxToggle::Off;
          }
          Some(intrax_io::cert::server_data_tls_config_from_pem(
            Path::new(&config.ca_cert_path),
            Path::new(&config.tls_cert_path),
            Path::new(&config.tls_key_path),
          )?)
        } else {
          config.linux.zero_copy = intrax_core::config::LinuxToggle::Off;
          None
        }
      } else {
        None
      };
      #[cfg(not(target_os = "linux"))]
      let data_cfg = None;
      let bind: SocketAddr = format!("{}:{}", config.bind, config.control_port).parse()?;
      data_tls_enabled = data_cfg.is_some();
      let tls_reload = intrax_io::tcp::ReloadableTls::new(cfg, data_cfg);
      tcp_tls_reload = Some(tls_reload.clone());
      let (c, d, a) =
        intrax_io::tcp::TcpAcceptor::bind_with_reloadable_tls(bind, tls_reload, config.linux)
          .await?;
      (
        Box::new(c) as Box<dyn ControlAcceptor>,
        Box::new(d) as Box<dyn DataAcceptor>,
        a,
      )
    }
    Transport::Quic => {
      let cfg = intrax_io::cert::quic_server_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.tls_cert_path),
        Path::new(&config.tls_key_path),
      )?;
      let bind: SocketAddr = format!("{}:{}", config.bind, config.control_port).parse()?;
      let (c, d, a, qreload) = intrax_io::quic::QuicAcceptor::bind_with_reload(bind, cfg).await?;
      quic_tls_reload = Some(qreload);
      (
        Box::new(c) as Box<dyn ControlAcceptor>,
        Box::new(d) as Box<dyn DataAcceptor>,
        a,
      )
    }
  };
  let dashboard_config = config.clone();
  let transport_name = match transport {
    Transport::Tcp => "tcp",
    Transport::Quic => "quic",
  };
  let mut server = intrax_control::server::Server::try_new(config)?
    .with_control_reload(control_reload.clone())
    .with_metrics(metrics.clone())
    .with_limiter(limiter.clone())
    .with_runtime_metrics(runtime_metrics.clone())
    .with_telemetry(telemetry.clone())
    .with_share_service(share_service.clone())
    .with_inspector(inspector.clone())
    .with_oidc_service(oidc_service.clone());
  if let Some(ledger) = &ledger {
    server = server.with_ledger(ledger.clone());
  }
  if let Some(audit) = &audit {
    server = server.with_audit(audit.clone());
  }
  // HTTPS 终结模式：面向公网访客的 TLS 接受器（不要求客户端证书）
  let (https_port, https_cert, https_key) = server.https_termination_params();
  if let Some(port) = https_port {
    let cert = intrax_io::cert::server_tls_config_visitor_from_pem(
      Path::new(&https_cert),
      Path::new(&https_key),
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(cert);
    let reload = intrax_control::server::ReloadableTerminator::new(acceptor);
    https_tls_reload = Some(reload.clone());
    server = server.with_reloadable_terminator(reload);
    tracing::info!("intrax-server https termination listening on :{port}");
  }
  runtime.set_tls_reload(intrax_dashboard::TlsReload {
    tcp: tcp_tls_reload,
    https: https_tls_reload,
    quic: quic_tls_reload,
    data_enabled: data_tls_enabled,
  });
  runtime.set_server_core(server.core_handle());
  let acme_challenges = server.acme_challenges();
  if let Some(status) = acme_status.clone() {
    let rt = runtime.clone();
    let on_renewed: Arc<dyn Fn() -> Result<(), String> + Send + Sync> =
      Arc::new(move || rt.reload("acme").map(|_| ()));
    let _renewer = intrax_control::acme::spawn_renewal_task(
      acme_config.clone(),
      acme_challenges,
      status,
      acme_obs,
      on_renewed,
      shutdown_rx.clone(),
    );
    tracing::info!(
      "ACME certificate manager enabled for domains: {}",
      acme_config.domains.join(", ")
    );
  }

  if let Some(port) = dashboard_port {
    let ctx = intrax_dashboard::DashboardCtx {
      registry: metrics.clone(),
      ledger: ledger.clone(),
      limiter: Some(limiter.clone()),
      config_path: Some(std::path::PathBuf::from(config_path)),
      core: Some(server.core_handle()),
      audit: audit.clone(),
      runtime: Some(runtime.clone()),
      runtime_metrics: runtime_metrics.clone(),
      started_at,
      linux_probe,
      config: dashboard_config,
      transport: transport_name.to_string(),
      certificates,
      alerts: alerts.clone(),
      acme: acme_status.clone(),
      telemetry: Some(telemetry.clone()),
      shares: Some(share_service.clone()),
      inspector: Some(inspector.clone()),
      oidc: Some(oidc_service.clone()),
    };
    let sr = shutdown_rx.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_dashboard::serve(&dashboard_bind, port, ctx, auth, sr).await {
        tracing::error!("dashboard error: {e}");
      }
    });
  }
  if let Some(dispatcher) = alerts.clone() {
    let rt_metrics = runtime_metrics.clone();
    let mut sr = shutdown_rx.clone();
    tokio::spawn(async move {
      let mut seen = rt_metrics.snapshot().audit_write_errors_total;
      let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
      loop {
        tokio::select! {
          _ = tick.tick() => {
            let now = rt_metrics.snapshot().audit_write_errors_total;
            if now > seen {
              dispatcher.dispatch(
                intrax_control::alerts::Alert::new(
                  "audit.write_error",
                  "error",
                  format!("audit write errors increased by {}", now - seen),
                )
                .with_details(serde_json::json!({"total": now, "dedupe": "audit_write_error"})),
              );
              seen = now;
            }
          }
          _ = sr.changed() => {
            if *sr.borrow() { break; }
          }
        }
      }
    });
  }
  tracing::info!("intrax-server control listening on {addr}");
  server
    .run_with_shutdown(control_acc, data_acc, shutdown_rx.clone())
    .await?;
  Ok(())
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// 接受 unix 秒或 `YYYY-MM-DD`（UTC 日界线）。
fn parse_ts(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
  if s.contains('-') {
    let mut it = s.split('-');
    let y: i64 = it.next().ok_or("bad date")?.parse()?;
    let m: u32 = it.next().ok_or("bad date")?.parse()?;
    let d: u32 = it.next().ok_or("bad date")?.parse()?;
    let days = intrax_metrics::ledger::days_from_civil(y, m, d);
    Ok((days.max(0) as u64) * 86_400)
  } else {
    Ok(s.parse()?)
  }
}

fn print_report(r: &intrax_metrics::ledger::Report) {
  println!("range [{}, {})", r.from, r.to);
  println!(
    "{:<24} {:>14} {:>14} {:>10} {:>8}",
    "tunnel", "egress", "ingress", "flows", "errors"
  );
  for (id, a) in &r.tunnels {
    println!(
      "{:<24} {:>14} {:>14} {:>10} {:>8}",
      id, a.egress, a.ingress, a.flows, a.errors
    );
  }
  println!("--- clients ---");
  for (id, a) in &r.clients {
    println!(
      "{:<24} {:>14} {:>14} {:>10} {:>8}",
      id, a.egress, a.ingress, a.flows, a.errors
    );
  }
}

#[cfg(target_os = "linux")]
fn build_linux_probe_detail(
  report: intrax_io::linux::probe::LinuxProbeReport,
  transport: Transport,
  cfg: intrax_core::config::LinuxConfig,
) -> intrax_control::state::LinuxProbeDetail {
  use intrax_core::config::LinuxToggle;
  intrax_control::state::LinuxProbeDetail::from_capabilities(
    report.basic_ktls,
    report.online_rekey,
    report.splice,
    matches!(transport, Transport::Tcp),
    cfg.ktls == LinuxToggle::Auto,
    cfg.zero_copy == LinuxToggle::Auto,
  )
}

#[cfg(not(target_os = "linux"))]
fn build_linux_probe_detail(
  _report: (),
  _transport: Transport,
  _cfg: intrax_core::config::LinuxConfig,
) -> intrax_control::state::LinuxProbeDetail {
  intrax_control::state::LinuxProbeDetail::not_applicable("not linux")
}
