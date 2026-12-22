use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;

use intrax_core::Transport;
use intrax_io::transport::{ControlAcceptor, DataAcceptor};

mod backup;
mod service_state_backup;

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
  if args.len() >= 2 && args[1] == "config" {
    if args.get(2).map(String::as_str) != Some("validate") {
      return Err(
        "usage: intrax-server config validate --config <server.toml> [--check-files]".into(),
      );
    }
    handle_config_validate(&args[3..])?;
    return Ok(());
  }
  if args.len() >= 2 && args[1] == "service" {
    handle_service_cli(&args[2..])?;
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
  if args.len() >= 2 && args[1] == "enroll" {
    handle_enroll_cli(&args[2..])?;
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
  if args.len() >= 2 && args[1] == "state-backup" {
    let cfg_path = args
      .get(2)
      .ok_or("usage: intrax-server state-backup <server.toml> <out-dir> [--force]")?;
    let out = args
      .get(3)
      .ok_or("usage: intrax-server state-backup <server.toml> <out-dir> [--force]")?;
    let force = args.iter().any(|a| a == "--force");
    let (cfg, _) =
      intrax_control::config_file::parse_server_toml(&std::fs::read_to_string(cfg_path)?)?;
    let (services_path, cert_dir) = service_cli_paths(cfg_path, &cfg);
    let config_dir = services_path
      .parent()
      .ok_or("server.toml has no configuration directory")?;
    service_state_backup::backup(&cfg, config_dir, &cert_dir, Path::new(out), force)?;
    println!("service state backup written to {out}");
    return Ok(());
  }
  if args.len() >= 2 && args[1] == "state-restore" {
    let bdir = args
      .get(2)
      .ok_or("usage: intrax-server state-restore <backup-dir> <server.toml> [--force]")?;
    let cfg_path = args
      .get(3)
      .ok_or("usage: intrax-server state-restore <backup-dir> <server.toml> [--force]")?;
    let force = args.iter().any(|a| a == "--force");
    let (cfg, _) =
      intrax_control::config_file::parse_server_toml(&std::fs::read_to_string(cfg_path)?)?;
    let (services_path, cert_dir) = service_cli_paths(cfg_path, &cfg);
    let config_dir = services_path
      .parent()
      .ok_or("server.toml has no configuration directory")?;
    service_state_backup::restore(Path::new(bdir), &cfg, config_dir, &cert_dir, force)?;
    println!("service state restore completed from {bdir}");
    return Ok(());
  }
  let config_path = args.get(1).cloned().unwrap_or_else(|| "server.toml".into());
  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(run(&config_path))
}

fn handle_config_validate(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
  let mut config_path: Option<String> = None;
  let mut check_files = false;
  let mut i = 0usize;
  while i < args.len() {
    match args[i].as_str() {
      "--config" => {
        i += 1;
        config_path = Some(
          args
            .get(i)
            .ok_or("usage: intrax-server config validate --config <server.toml> [--check-files]")?
            .clone(),
        );
      }
      "--check-files" => check_files = true,
      other => return Err(format!("unknown config validate option {other}").into()),
    }
    i += 1;
  }
  let path = config_path
    .ok_or("usage: intrax-server config validate --config <server.toml> [--check-files]")?;
  let text = std::fs::read_to_string(&path).map_err(|e| format!("read config {path}: {e}"))?;
  let (cfg, _transport) = intrax_control::config_file::parse_server_toml(&text)
    .map_err(|e| format!("config invalid: {e}"))?;
  if check_files {
    let warnings = check_server_config_files(&cfg)?;
    for w in warnings {
      eprintln!("warning: {w}");
    }
  }
  println!("ok");
  Ok(())
}

fn check_server_config_files(cfg: &intrax_core::ServerConfig) -> Result<Vec<String>, String> {
  #[cfg(unix)]
  use std::os::unix::fs::PermissionsExt;
  let mut warnings = Vec::new();
  let mut errors: Vec<String> = Vec::new();
  let https_cert = cfg.effective_https_cert_path();
  let https_key = cfg.effective_https_key_path();
  let mut cert_paths: Vec<(&str, String)> = vec![
    ("tls", cfg.tls_cert_path.clone()),
    ("ca", cfg.ca_cert_path.clone()),
  ];
  let acme_managed =
    cfg.acme.enabled && Path::new(&https_cert) == Path::new(&cfg.acme.certificate_path());
  if !acme_managed && (cfg.https_port.is_some() || https_cert != cfg.tls_cert_path) {
    cert_paths.push(("https", https_cert));
  }
  for (kind, p) in cert_paths {
    let info = intrax_io::cert::inspect_certificate(kind, Path::new(&p));
    if let Some(err) = info.error {
      errors.push(format!("{kind} certificate {p}: {err}"));
    } else if info.expired {
      warnings.push(format!(
        "{kind} certificate {p} expired at {}",
        info.not_after.unwrap_or(0)
      ));
    } else if info.expiring_soon {
      warnings.push(format!(
        "{kind} certificate {p} expires in {} days",
        info.days_remaining.unwrap_or(0)
      ));
    }
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(&p)
      && meta.permissions().mode() & 0o004 != 0
    {
      warnings.push(format!("{kind} certificate {p} is world-readable"));
    }
  }
  if cfg.service_publication.enabled {
    for record in &cfg.service_publication.managed_records {
      if intrax_control::dns_provider::records::BusinessDns::from_env(record.policy.clone())
        .is_err()
      {
        errors.push(format!(
          "service_publication missing DNS credentials for {}",
          record.service_id
        ));
      }
    }
    for zone in &cfg.service_publication.external_zones {
      if let Some(path) = &zone.ca_cert_path {
        match intrax_io::cert::load_cert_chain(Path::new(path)) {
          Ok(certs) if !certs.is_empty() => {}
          _ => errors.push(format!(
            "service_publication zone {} has an unreadable or empty CA certificate",
            zone.domain
          )),
        }
      }
    }
  }
  let mut key_paths: Vec<(&str, String)> = vec![("tls", cfg.tls_key_path.clone())];
  if !acme_managed && (cfg.https_port.is_some() || https_key != cfg.tls_key_path) {
    key_paths.push(("https", https_key));
  }
  for (kind, p) in key_paths {
    match intrax_io::cert::load_private_key(Path::new(&p)) {
      Ok(_) => {}
      Err(e) => errors.push(format!("{kind} private key {p}: {e}")),
    }
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(&p) {
      let mode = meta.permissions().mode() & 0o777;
      if mode & 0o077 != 0 {
        warnings.push(format!(
          "{kind} private key {p} permissions are {:o} (recommended 0600)",
          mode
        ));
      }
    }
  }
  if cfg.acme.enabled {
    let dir = Path::new(&cfg.acme.storage_dir);
    if !dir.exists() {
      errors.push(format!("acme.storage_dir {} does not exist", dir.display()));
    } else if !dir.is_dir() {
      errors.push(format!(
        "acme.storage_dir {} is not a directory",
        dir.display()
      ));
    } else if std::fs::read_dir(dir).is_err() {
      errors.push(format!(
        "acme.storage_dir {} is not readable",
        dir.display()
      ));
    }
    if cfg.acme.challenge == intrax_core::config::AcmeChallengeType::Dns01 {
      if cfg.acme.dns_provider == intrax_core::config::DnsProviderKind::Hook {
        let hook = cfg
          .acme
          .dns_hook
          .as_deref()
          .ok_or("acme.dns_hook is required for dns-01")?;
        if let Err(e) = intrax_control::acme::validate_dns_hook_file(hook) {
          errors.push(e);
        }
      } else {
        for var in intrax_control::dns_provider::missing_env_vars(&cfg.acme) {
          warnings.push(format!(
            "acme.dns_provider {}: environment variable {var} is not set",
            cfg.acme.dns_provider.as_str()
          ));
        }
      }
    }
  }
  for (id, rule) in &cfg.access.tunnels {
    if let Some(ca_path) = &rule.upstream_ca_cert_path
      && let Err(e) = intrax_io::cert::load_cert_chain(Path::new(ca_path))
    {
      errors.push(format!("upstream CA {id} {ca_path}: {e}"));
    }
  }
  if let Err(e) = intrax_control::alerts::read_webhook_secret(&cfg.alerts) {
    warnings.push(e);
  }
  if cfg.enrollment.enabled {
    let ca_key = cfg.enrollment.ca_key_path.as_deref().unwrap_or("");
    if ca_key.trim().is_empty() {
      errors.push("enrollment.ca_key_path is required when enrollment.enabled=true".into());
    } else {
      if let Err(e) = intrax_io::cert::check_ca_key_permissions(Path::new(ca_key)) {
        errors.push(format!("enrollment CA key {ca_key}: {e}"));
      }
      if let Err(e) =
        intrax_io::cert::validate_ca_signer_files(Path::new(&cfg.ca_cert_path), Path::new(ca_key))
      {
        errors.push(format!("enrollment CA signer: {e}"));
      }
    }
    if let Some(token_file) = cfg.enrollment.token_file.as_deref() {
      match intrax_control::enrollment::check_enrollment_token_file(Path::new(token_file)) {
        Ok(Some(warning)) => warnings.push(warning),
        Ok(None) => {}
        Err(e) => errors.push(e),
      }
    } else {
      errors.push("enrollment.token_file is required when enrollment.enabled=true".into());
    }
  }
  if !errors.is_empty() {
    return Err(errors.join("; "));
  }
  Ok(warnings)
}

fn handle_enroll_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
  use intrax_control::client_auth::{AuthRegistry, TunnelAclRule};
  use intrax_control::enrollment::{EnrollmentService, NewEnrollmentToken};

  let mut config_path = "server.toml".to_string();
  let mut ttl_secs: Option<u64> = None;
  let mut max_uses: Option<u32> = None;
  let mut allow_tunnels: Option<Vec<TunnelAclRule>> = None;
  let mut replace_existing = false;
  let mut client_expires_at: Option<u64> = None;
  let mut positional: Vec<String> = Vec::new();
  let mut i = 0usize;
  while i < args.len() {
    match args[i].as_str() {
      "--config" => {
        i += 1;
        config_path = args.get(i).ok_or("--config requires a path")?.clone();
      }
      "--ttl-secs" => {
        i += 1;
        let raw = args.get(i).ok_or("--ttl-secs requires seconds")?;
        ttl_secs = Some(
          raw
            .parse()
            .map_err(|_| "--ttl-secs must be a positive integer")?,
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
      "--allow" => {
        i += 1;
        let raw = args.get(i).ok_or("--allow requires type:value")?;
        let rule = TunnelAclRule::parse(raw)?;
        allow_tunnels.get_or_insert_with(Vec::new).push(rule);
      }
      "--replace" => replace_existing = true,
      "--client-expires-at" => {
        i += 1;
        let raw = args
          .get(i)
          .ok_or("--client-expires-at requires unix seconds")?;
        client_expires_at = Some(
          raw
            .parse()
            .map_err(|_| "--client-expires-at must be a Unix timestamp")?,
        );
      }
      other if other.starts_with("--") => {
        return Err(format!("unknown enroll option {other}").into());
      }
      other => positional.push(other.to_string()),
    }
    i += 1;
  }
  let text = std::fs::read_to_string(&config_path)?;
  let (cfg, _) = intrax_control::config_file::parse_server_toml(&text)?;
  if !cfg.enrollment.enabled {
    return Err("enrollment is not enabled in config (set [enrollment] enabled=true)".into());
  }
  let registry_path = cfg
    .auth
    .registry_file
    .as_deref()
    .ok_or("server: auth.registry_file required for enrollment")?;
  let registry = AuthRegistry::open(registry_path)?;
  let audit = match &cfg.audit_log {
    Some(path) => Some(intrax_control::audit::AuditLog::open_with_rotation(
      path,
      None,
      cfg.audit_max_bytes,
      cfg.audit_max_files,
    )?),
    None => None,
  };
  let svc = EnrollmentService::new(
    &cfg.enrollment,
    &cfg.bind,
    &cfg.ca_cert_path,
    &cfg.tls_cert_path,
    &cfg.tls_key_path,
    registry,
    audit,
  )?;
  let now = now_unix();
  match positional.first().map(String::as_str) {
    Some("create") => {
      let client_id = positional
        .get(1)
        .ok_or("usage: intrax-server enroll create <client_id> [--ttl-secs N] [--max-uses N] [--allow type:value ...] [--replace] [--client-expires-at TS]")?
        .clone();
      let input = NewEnrollmentToken {
        client_id,
        ttl_secs,
        max_uses,
        allow_tunnels,
        replace_existing,
        client_expires_at,
      };
      let (token, view) = svc.create_token(&input, "cli", now)?;
      println!(
        "enrollment token {} created for {} (shown once):",
        view.id, view.client_id
      );
      println!("{token}");
      println!(
        "expires_at={} max_uses={} replace_existing={} status={}",
        view.expires_at, view.max_uses, view.replace_existing, view.status
      );
    }
    Some("list") => {
      let tokens = svc.list_tokens(now)?;
      if tokens.is_empty() {
        println!("no enrollment tokens");
      } else {
        println!(
          "{:<12} {:<24} {:<10} {:<12} {:<8} {:<8} replace",
          "id", "client_id", "status", "expires_at", "uses", "max_uses"
        );
        for t in tokens {
          println!(
            "{:<12} {:<24} {:<10} {:<12} {:<8} {:<8} {}",
            t.id, t.client_id, t.status, t.expires_at, t.used_count, t.max_uses, t.replace_existing
          );
        }
      }
    }
    Some("revoke") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server enroll revoke <token_id>")?;
      let view = svc.revoke_token(id, "cli", now)?;
      println!("enrollment token {} revoked", view.id);
    }
    _ => {
      return Err(
        "usage: intrax-server enroll [--config server.toml] create <client_id> [--ttl-secs N] [--max-uses N] [--allow type:value ...] [--replace] [--client-expires-at TS] | list | revoke <token_id>"
          .into(),
      );
    }
  }
  Ok(())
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

fn service_cli_paths(
  config_path: &str,
  cfg: &intrax_core::ServerConfig,
) -> (std::path::PathBuf, std::path::PathBuf) {
  let config_dir = Path::new(config_path)
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .unwrap_or_else(|| Path::new("."))
    .to_path_buf();
  let cert_dir = Path::new(&cfg.tls_cert_path)
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .map(Path::to_path_buf)
    .unwrap_or_else(|| config_dir.clone());
  (config_dir.join("services.json"), cert_dir)
}

fn handle_service_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
  use intrax_control::services::{ManagedService, ServiceCatalog};

  let mut config_path = "server.toml".to_string();
  let mut check_provider = false;
  let mut file: Option<String> = None;
  let mut out: Option<String> = None;
  let mut id_flag: Option<String> = None;
  let mut name_flag: Option<String> = None;
  let mut client_flag: Option<String> = None;
  let mut type_flag: Option<String> = None;
  let mut local_host_flag: Option<String> = None;
  let mut local_port_flag: Option<String> = None;
  let mut domain_flag: Option<String> = None;
  let mut public_port_flag: Option<String> = None;
  let mut tls_terminate_flag: Option<bool> = None;
  let mut group_flag: Option<String> = None;
  let mut allow_flags: Vec<String> = Vec::new();
  let mut deny_flags: Vec<String> = Vec::new();
  let mut upstream_scheme_flag: Option<String> = None;
  let mut upstream_sni_flag: Option<String> = None;
  let mut upstream_ca_flag: Option<String> = None;
  let mut data_transport_flag: Option<String> = None;
  let mut traffic_class_flag: Option<String> = None;
  let mut upstream_pool_flag: Option<String> = None;
  let mut proxy_protocol_flag: Option<String> = None;
  let mut positional: Vec<String> = Vec::new();
  let mut i = 0usize;
  let take_value = |args: &[String], i: &mut usize, flag: &str| -> Result<String, String> {
    *i += 1;
    args
      .get(*i)
      .cloned()
      .ok_or(format!("{flag} requires a value"))
  };
  while i < args.len() {
    match args[i].as_str() {
      "--config" => config_path = take_value(args, &mut i, "--config")?,
      "--check-provider" => check_provider = true,
      "--file" => file = Some(take_value(args, &mut i, "--file")?),
      "--out" => out = Some(take_value(args, &mut i, "--out")?),
      "--id" => id_flag = Some(take_value(args, &mut i, "--id")?),
      "--name" => name_flag = Some(take_value(args, &mut i, "--name")?),
      "--client" | "--client-id" => client_flag = Some(take_value(args, &mut i, "--client")?),
      "--type" => type_flag = Some(take_value(args, &mut i, "--type")?),
      "--local-host" => local_host_flag = Some(take_value(args, &mut i, "--local-host")?),
      "--local-port" => local_port_flag = Some(take_value(args, &mut i, "--local-port")?),
      "--domain" => domain_flag = Some(take_value(args, &mut i, "--domain")?),
      "--public-port" => public_port_flag = Some(take_value(args, &mut i, "--public-port")?),
      "--tls-terminate" => tls_terminate_flag = Some(true),
      "--no-tls-terminate" => tls_terminate_flag = Some(false),
      "--group" => group_flag = Some(take_value(args, &mut i, "--group")?),
      "--allow" => allow_flags.push(take_value(args, &mut i, "--allow")?),
      "--deny" => deny_flags.push(take_value(args, &mut i, "--deny")?),
      "--upstream-scheme" => {
        upstream_scheme_flag = Some(take_value(args, &mut i, "--upstream-scheme")?)
      }
      "--upstream-sni" => upstream_sni_flag = Some(take_value(args, &mut i, "--upstream-sni")?),
      "--upstream-ca" => upstream_ca_flag = Some(take_value(args, &mut i, "--upstream-ca")?),
      "--data-transport" => {
        data_transport_flag = Some(take_value(args, &mut i, "--data-transport")?)
      }
      "--traffic-class" => traffic_class_flag = Some(take_value(args, &mut i, "--traffic-class")?),
      "--upstream-pool" => upstream_pool_flag = Some(take_value(args, &mut i, "--upstream-pool")?),
      "--proxy-protocol" => {
        proxy_protocol_flag = Some(take_value(args, &mut i, "--proxy-protocol")?)
      }
      other if other.starts_with("--") => {
        return Err(format!("unknown service option {other}").into());
      }
      other => positional.push(other.to_string()),
    }
    i += 1;
  }
  if check_provider && positional.first().map(String::as_str) != Some("dns-plan") {
    return Err("--check-provider requires service dns-plan".into());
  }
  let text = std::fs::read_to_string(&config_path)?;
  let (cfg, _) = intrax_control::config_file::parse_server_toml(&text)?;
  let (services_path, cert_dir) = service_cli_paths(&config_path, &cfg);
  let static_keys: std::collections::BTreeSet<String> =
    cfg.access.tunnels.keys().cloned().collect();
  let catalog = ServiceCatalog::open(services_path, cert_dir)?;
  catalog
    .publication
    .configure(cfg.service_publication.clone())?;
  let read_json = |path: Option<String>| -> Result<String, Box<dyn std::error::Error>> {
    let path = path.ok_or("this command requires --file <json>")?;
    Ok(std::fs::read_to_string(path)?)
  };
  let service_from_flags =
    |base: Option<ManagedService>| -> Result<ManagedService, Box<dyn std::error::Error>> {
      let mut svc = base.unwrap_or(ManagedService {
        publication: None,
        health: None,
        id: String::new(),
        name: String::new(),
        client_id: String::new(),
        tunnel_type: "http".into(),
        local_host: "127.0.0.1".into(),
        local_port: 0,
        public_port: None,
        domain: None,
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
      });
      if let Some(v) = &id_flag {
        svc.id = v.trim().to_string();
      }
      if let Some(v) = &name_flag {
        svc.name = v.clone();
      }
      if let Some(v) = &client_flag {
        svc.client_id = v.trim().to_string();
      }
      if let Some(v) = &type_flag {
        svc.tunnel_type = v.trim().to_string();
      }
      if let Some(v) = &local_host_flag {
        svc.local_host = v.trim().to_string();
      }
      if let Some(v) = &local_port_flag {
        svc.local_port = v.parse().map_err(|_| format!("invalid --local-port {v}"))?;
      }
      if let Some(v) = &domain_flag {
        svc.domain = Some(v.trim().to_string()).filter(|s| !s.is_empty());
      }
      if let Some(v) = &public_port_flag {
        svc.public_port = Some(
          v.parse()
            .map_err(|_| format!("invalid --public-port {v}"))?,
        );
      }
      if let Some(v) = tls_terminate_flag {
        svc.tls_terminate = v;
      }
      if let Some(v) = &group_flag {
        svc.group = Some(v.trim().to_string()).filter(|s| !s.is_empty());
      }
      let split_cidrs = |values: &[String]| -> Vec<String> {
        values
          .iter()
          .flat_map(|raw| raw.split([',', ' ']))
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(str::to_string)
          .collect()
      };
      if !allow_flags.is_empty() {
        svc.allow_cidrs = split_cidrs(&allow_flags);
      }
      if !deny_flags.is_empty() {
        svc.deny_cidrs = split_cidrs(&deny_flags);
      }
      if let Some(v) = &upstream_scheme_flag {
        svc.upstream_scheme = v.trim().to_string();
      }
      if let Some(v) = &upstream_sni_flag {
        svc.upstream_sni = Some(v.trim().to_string()).filter(|s| !s.is_empty());
      }
      if let Some(v) = &upstream_ca_flag {
        svc.upstream_ca_cert_path = Some(v.trim().to_string()).filter(|s| !s.is_empty());
      }
      if let Some(v) = &data_transport_flag {
        svc.data_transport = v.trim().to_string();
      }
      if let Some(v) = &traffic_class_flag {
        svc.traffic_class = v.trim().to_string();
      }
      if let Some(v) = &upstream_pool_flag {
        svc.upstream_pool = v.trim().to_string();
      }
      if let Some(v) = &proxy_protocol_flag {
        svc.proxy_protocol = match v.as_str() {
          "inherit" | "" => None,
          "true" => Some(true),
          "false" => Some(false),
          other => {
            return Err(format!("invalid --proxy-protocol {other} (inherit|true|false)").into());
          }
        };
      }
      Ok(svc)
    };
  let audit_service = |action: &str, target: String, detail: serde_json::Value| {
    if let Some(path) = &cfg.audit_log
      && let Ok(audit) = intrax_control::audit::AuditLog::open_with_rotation(
        path,
        None,
        cfg.audit_max_bytes,
        cfg.audit_max_files,
      )
    {
      let _ = audit.record(
        intrax_control::audit::AuditEvent::new(action, "cli", target, "ok").with_detail(detail),
      );
    }
  };
  match positional.first().map(String::as_str) {
    Some("dns-plan") => {
      use intrax_control::dns_provider::records::{BusinessDns, Policy};
      let [_, id] = positional.as_slice() else {
        return Err(
          "usage: intrax-server service dns-plan <id> --file <policy.json> [--check-provider]"
            .into(),
        );
      };
      let service = catalog
        .get(id)
        .ok_or_else(|| format!("service {id} not found"))?;
      let policy: Policy = serde_json::from_str(&read_json(file)?)
        .map_err(|_| "invalid DNS policy JSON (provider, zone, target, ttl)")?;
      let mut plan = intrax_control::dns_provider::records::plan(&policy, &service)
        .map_err(|_| "invalid DNS policy or ineligible HTTP/terminated HTTPS route")?;
      if check_provider {
        let client =
          BusinessDns::from_env(policy).map_err(|e| format!("DNS provider setup failed: {e:?}"))?;
        plan.observation = tokio::runtime::Builder::new_current_thread()
          .enable_all()
          .build()?
          .block_on(client.inspect(&plan.host))
          .map_err(|e| format!("DNS provider lookup failed: {e:?}"))?;
      }
      println!("{}", serde_json::to_string_pretty(&plan)?);
    }
    Some("list") => {
      println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
          "revision": catalog.revision(),
          "services": catalog.list(),
        }))?
      );
    }
    Some("get") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server service get <id>")?;
      let svc = catalog
        .get(id)
        .ok_or_else(|| format!("service {id} not found"))?;
      println!("{}", serde_json::to_string_pretty(&svc)?);
    }
    Some("export") => {
      let json = catalog.export_json()?;
      if let Some(path) = out {
        std::fs::write(&path, &json)?;
        #[cfg(unix)]
        {
          use std::os::unix::fs::PermissionsExt;
          let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        println!("services exported to {path}");
      } else {
        println!("{json}");
      }
    }
    Some("add") => {
      let svc = if let Some(json) = file.as_ref() {
        serde_json::from_str::<ManagedService>(&read_json(Some(json.clone()))?)
          .map_err(|e| format!("parse service JSON: {e}"))?
      } else {
        service_from_flags(None)?
      };
      let (svc, revision) = catalog.create(svc, &static_keys)?;
      audit_service(
        "service.create",
        format!("service:{}", svc.id),
        serde_json::json!({"client_id": svc.client_id, "revision": revision}),
      );
      println!("service {} created (revision {revision})", svc.id);
    }
    Some("update") => {
      let id = positional
        .get(1)
        .cloned()
        .or_else(|| id_flag.clone())
        .ok_or("usage: intrax-server service update <id> --file <json>")?;
      let svc = if let Some(json) = file.as_ref() {
        serde_json::from_str::<ManagedService>(&read_json(Some(json.clone()))?)
          .map_err(|e| format!("parse service JSON: {e}"))?
      } else {
        let base = catalog
          .get(&id)
          .ok_or_else(|| format!("service {id} not found"))?;
        service_from_flags(Some(base))?
      };
      let (svc, revision) = catalog.update(&id, svc, &static_keys)?;
      audit_service(
        "service.update",
        format!("service:{}", svc.id),
        serde_json::json!({"client_id": svc.client_id, "revision": revision}),
      );
      println!("service {} updated (revision {revision})", svc.id);
    }
    Some("remove") | Some("delete") => {
      let id = positional
        .get(1)
        .ok_or("usage: intrax-server service remove <id>")?;
      let (old, revision) = catalog.delete(id)?;
      audit_service(
        "service.delete",
        format!("service:{id}"),
        serde_json::json!({"client_id": old.client_id, "revision": revision}),
      );
      println!("service {id} removed (revision {revision})");
    }
    Some("import") => {
      let path = positional
        .get(1)
        .cloned()
        .or(file)
        .ok_or("usage: intrax-server service import <services.json>")?;
      let json = std::fs::read_to_string(path)?;
      let revision = catalog.import_json(&json, &static_keys)?;
      audit_service(
        "service.import",
        "services".into(),
        serde_json::json!({"revision": revision}),
      );
      println!("services imported (revision {revision})");
    }
    _ => {
      return Err(
        "usage: intrax-server service [--config server.toml] list | get <id> | dns-plan <id> --file <policy.json> [--check-provider] | add --file <json> | update <id> --file <json> | remove <id> | export [--out file] | import <file>"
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
  let config_dir = Path::new(config_path)
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .unwrap_or_else(|| Path::new("."))
    .to_path_buf();
  let cert_dir = Path::new(&config.tls_cert_path)
    .parent()
    .filter(|p| !p.as_os_str().is_empty())
    .map(Path::to_path_buf)
    .unwrap_or_else(|| config_dir.clone());
  let service_catalog = Arc::new(
    intrax_control::services::ServiceCatalog::open(config_dir.join("services.json"), cert_dir)
      .map_err(|e| -> Box<dyn std::error::Error> { format!("service catalog: {e}").into() })?,
  );
  let started_at = now_unix();
  #[cfg(target_os = "linux")]
  let probe_report = intrax_io::linux::probe::probe_report().await;
  #[cfg(not(target_os = "linux"))]
  let probe_report = ();
  let linux_probe = build_linux_probe_detail(probe_report, transport, config.linux);
  let acme_status = if config.acme.enabled {
    Some(Arc::new(
      intrax_control::acme::AcmeStatus::new(&config.acme)
        .with_services(service_catalog.clone(), &config.service_publication),
    ))
  } else {
    None
  };
  let acme_config = config.acme.clone();
  let acme_bind = config.effective_http_bind().to_string();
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

  // v0.13：webhook 签名密钥（若配置 webhook_secret_env，缺失/空值使启动失败，不记录值）。
  if let Err(e) = intrax_control::alerts::read_webhook_secret(&config.alerts) {
    return Err(e.into());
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
  let lb_telemetry_core: Arc<std::sync::OnceLock<intrax_control::server::ServerCore>> =
    Arc::new(std::sync::OnceLock::new());
  let enrollment_telemetry_core: Arc<
    std::sync::OnceLock<Arc<intrax_control::enrollment::EnrollmentService>>,
  > = Arc::new(std::sync::OnceLock::new());
  let telemetry = {
    let rt_metrics = runtime_metrics.clone();
    let registry = metrics.clone();
    let lb_tel_core = lb_telemetry_core.clone();
    let enrollment_tel_core = enrollment_telemetry_core.clone();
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
      if let Some(enrollment) = enrollment_tel_core.get() {
        out.extend(intrax_control::telemetry::enrollment_metrics(
          enrollment,
          now_unix(),
        ));
      }
      if let Some(core) = lb_tel_core.get() {
        out.extend(core.lb_otlp_metrics(now_unix()));
        out.extend(core.http3_otlp_metrics());
      }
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
      acme_http_port.unwrap_or(0),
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
    .with_alerts_opt(alerts.clone())
    .with_share_service(share_service.clone())
    .with_inspector(inspector.clone()),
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
      let bind = resolve_control_bind_addr(config.effective_control_bind(), config.control_port)?;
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
      let bind = resolve_control_bind_addr(config.effective_control_bind(), config.control_port)?;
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
  let http2_enabled = config.http2.enabled;
  let mut server = intrax_control::server::Server::try_new(config)?
    .with_control_reload(control_reload.clone())
    .with_metrics(metrics.clone())
    .with_limiter(limiter.clone())
    .with_runtime_metrics(runtime_metrics.clone())
    .with_telemetry(telemetry.clone())
    .with_share_service(share_service.clone())
    .with_inspector(inspector.clone())
    .with_oidc_service(oidc_service.clone())
    .with_services(service_catalog.clone())
    .with_alerts_opt(alerts.clone());
  let _ = lb_telemetry_core.set(server.core_handle());
  if let Some(ledger) = &ledger {
    server = server.with_ledger(ledger.clone());
  }
  if let Some(audit) = &audit {
    server = server.with_audit(audit.clone());
  }
  // HTTPS 终结模式：面向公网访客的 TLS 接受器（不要求客户端证书）
  let (https_port, https_cert, https_key) = server.https_termination_params();
  if let Some(port) = https_port {
    let cert = intrax_io::cert::server_tls_config_visitor_from_pem_with_h2(
      Path::new(&https_cert),
      Path::new(&https_key),
      http2_enabled,
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(cert);
    let reload = intrax_control::server::ReloadableTerminator::new(acceptor);
    https_tls_reload = Some(reload.clone());
    server = server.with_reloadable_terminator(reload);
    tracing::info!("intrax-server https termination listening on :{port}");
  }
  // v0.13：HTTP/3 UDP 监听（默认关闭；绑定失败使启动失败）
  server.bind_http3().await?;
  let http3_tls_reload = server.http3_reload();
  runtime.set_tls_reload(intrax_dashboard::TlsReload {
    tcp: tcp_tls_reload,
    https: https_tls_reload,
    quic: quic_tls_reload,
    http3: http3_tls_reload,
    data_enabled: data_tls_enabled,
  });
  runtime.set_server_core(server.core_handle());
  let enrollment_service = if dashboard_config.enrollment.enabled {
    let core = server.core_handle();
    let registry = core
      .auth_registry_handle()
      .ok_or("server: auth registry required for enrollment")?;
    let core_for_replace = core.clone();
    let handle = tokio::runtime::Handle::current();
    let svc = intrax_control::enrollment::EnrollmentService::new(
      &dashboard_config.enrollment,
      &dashboard_config.bind,
      &dashboard_config.ca_cert_path,
      &dashboard_config.tls_cert_path,
      &dashboard_config.tls_key_path,
      registry,
      audit.clone(),
    )?
    .with_on_replace(move |client_id| {
      let core = core_for_replace.clone();
      let cid = client_id.to_string();
      handle.spawn(async move {
        core.kick_client_sessions(&cid, "client re-enrolled").await;
      });
    });
    let svc = Arc::new(svc);
    let _task = svc.bind_listener(shutdown_rx.clone()).await?;
    let _ = enrollment_telemetry_core.set(svc.clone());
    Some(svc)
  } else {
    None
  };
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
      enrollment: enrollment_service.clone(),
      services: Some(service_catalog.clone()),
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

fn resolve_control_bind_addr(
  bind: &str,
  port: u16,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
  if let Ok(ip) = bind.parse::<IpAddr>() {
    return Ok(SocketAddr::new(ip, port));
  }
  let mut addrs = (bind, port).to_socket_addrs()?;
  addrs
    .next()
    .ok_or_else(|| format!("resolve control bind {bind}:{port}: no address").into())
}

#[cfg(test)]
mod cli_tests {
  use super::*;

  #[test]
  fn control_bind_resolves_ipv4_and_ipv6_literals() {
    assert_eq!(
      resolve_control_bind_addr("127.0.0.1", 7000).unwrap(),
      "127.0.0.1:7000".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
      resolve_control_bind_addr("::1", 7000).unwrap(),
      "[::1]:7000".parse::<SocketAddr>().unwrap()
    );
  }

  fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("intrax-server-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
  }

  #[test]
  fn service_dns_plan_is_read_only_and_rejects_other_zones() {
    let dir = temp_dir("dns-plan");
    let cfg = dir.join("server.toml");
    std::fs::write(
      &cfg,
      r#"bind = "127.0.0.1"
control_port = 7000
tls_cert_path = "c"
tls_key_path = "k"
ca_cert_path = "ca"
token = "test"
"#,
    )
    .unwrap();
    let run = |args: &[&str]| {
      let mut cmd = vec!["--config".into(), cfg.to_string_lossy().into_owned()];
      cmd.extend(args.iter().map(|s| s.to_string()));
      handle_service_cli(&cmd)
    };
    run(&[
      "add",
      "--id",
      "api",
      "--client",
      "office",
      "--type",
      "http",
      "--domain",
      "api.apps.example.com/v1",
      "--local-port",
      "8080",
    ])
    .unwrap();
    let catalog = dir.join("services.json");
    let original = std::fs::read(&catalog).unwrap();
    let path = dir.join("policy.json");
    let policy = r#"{"provider":"alidns","zone":"example.com","target":{"type":"A","value":"192.0.2.8"},"ttl":600}"#;
    std::fs::write(&path, policy).unwrap();
    let path = path.to_str().unwrap();
    run(&["dns-plan", "api", "--file", path]).unwrap();
    std::fs::write(path, policy.replace("example.com", "other.example")).unwrap();
    assert!(run(&["dns-plan", "api", "--file", path]).is_err());
    assert!(run(&["remove", "api", "--check-provider"]).is_err());
    assert_eq!(original, std::fs::read(catalog).unwrap());
    assert!(!dir.join("service-dns.json").exists());
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn check_files_warns_missing_webhook_secret_env_without_secret_value() {
    let dir = temp_dir("webhook-secret");
    let certs = dir.join("certs");
    intrax_io::cert::gencert_files(&certs).unwrap();
    let var = format!("INTRAX_TEST_ALERT_SECRET_MISSING_{}", std::process::id());
    unsafe {
      std::env::remove_var(&var);
    }
    let text = format!(
      "bind = \"127.0.0.1\"\ncontrol_port = 7000\ntls_cert_path = \"{}\"\ntls_key_path = \"{}\"\nca_cert_path = \"{}\"\ntoken = \"secret\"\n[alerts]\nwebhook_url = \"https://hooks.example.com/x\"\nwebhook_secret_env = \"{var}\"\n",
      intrax_control::config_file::toml_path_value(&certs.join("server.crt")),
      intrax_control::config_file::toml_path_value(&certs.join("server.key")),
      intrax_control::config_file::toml_path_value(&certs.join("ca.crt")),
    );
    let (cfg, _) = intrax_control::config_file::parse_server_toml(&text).unwrap();
    let warnings = check_server_config_files(&cfg).unwrap();
    assert!(
      warnings.iter().any(|w| w.contains(&var)),
      "warnings={warnings:?}"
    );
    assert!(!warnings.iter().any(|w| w.contains("super-secret")));
    unsafe {
      std::env::set_var(&var, "super-secret-value");
    }
    let warnings = check_server_config_files(&cfg).unwrap();
    assert!(
      !warnings.iter().any(|w| w.contains(&var)),
      "warnings={warnings:?}"
    );
    assert!(!warnings.iter().any(|w| w.contains("super-secret-value")));
    unsafe {
      std::env::remove_var(&var);
    }
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn config_validate_cli_ok_invalid_and_check_files() {
    let dir = temp_dir("validate");
    let certs = dir.join("certs");
    intrax_io::cert::gencert_files(&certs).unwrap();
    let cfg_path = dir.join("server.toml");
    let valid = format!(
      "bind = \"127.0.0.1\"\ncontrol_port = 7000\ntls_cert_path = \"{}\"\ntls_key_path = \"{}\"\nca_cert_path = \"{}\"\ntoken = \"secret\"\n",
      intrax_control::config_file::toml_path_value(&certs.join("server.crt")),
      intrax_control::config_file::toml_path_value(&certs.join("server.key")),
      intrax_control::config_file::toml_path_value(&certs.join("ca.crt"))
    );
    std::fs::write(&cfg_path, &valid).unwrap();
    assert!(
      handle_config_validate(&["--config".into(), cfg_path.to_string_lossy().into_owned()]).is_ok()
    );
    assert!(
      handle_config_validate(&[
        "--config".into(),
        cfg_path.to_string_lossy().into_owned(),
        "--check-files".into()
      ])
      .is_ok()
    );

    // 非法配置与未知参数
    let bad_path = dir.join("bad.toml");
    std::fs::write(&bad_path, "bind = \"127.0.0.1\"\nunknown_key = 1\n").unwrap();
    assert!(
      handle_config_validate(&["--config".into(), bad_path.to_string_lossy().into_owned()])
        .is_err()
    );
    assert!(handle_config_validate(&[]).is_err());
    assert!(
      handle_config_validate(&[
        "--config".into(),
        cfg_path.to_string_lossy().into_owned(),
        "--nope".into()
      ])
      .is_err()
    );

    // check-files：缺失证书报错；DNS-01 hook 可执行性校验
    let missing = format!(
      "bind = \"127.0.0.1\"\ncontrol_port = 7000\ntls_cert_path = \"{}\"\ntls_key_path = \"{}\"\nca_cert_path = \"{}\"\ntoken = \"secret\"\n",
      intrax_control::config_file::toml_path_value(&dir.join("missing.crt")),
      intrax_control::config_file::toml_path_value(&certs.join("server.key")),
      intrax_control::config_file::toml_path_value(&certs.join("ca.crt"))
    );
    let missing_path = dir.join("missing.toml");
    std::fs::write(&missing_path, missing).unwrap();
    assert!(
      handle_config_validate(&[
        "--config".into(),
        missing_path.to_string_lossy().into_owned(),
        "--check-files".into()
      ])
      .is_err()
    );

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let hook = dir.join("hook.sh");
      std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
      std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
      // 顶层键必须位于表之前；使用正确 DNS-01 配置验证 hook 存在时通过
      let dns_cfg = format!(
        "bind = \"127.0.0.1\"\ncontrol_port = 7000\nhttp_port = 8080\nhttps_port = 8443\ntls_cert_path = \"{}\"\ntls_key_path = \"{}\"\nca_cert_path = \"{}\"\ntoken = \"secret\"\n[acme]\nenabled = true\ndomains = [\"example.com\", \"*.example.com\"]\nemail = \"ops@example.com\"\nstorage_dir = \"{}\"\nchallenge = \"dns-01\"\ndns_hook = \"{}\"\ndns_propagation_secs = 0\ndns_hook_timeout_secs = 5\n",
        intrax_control::config_file::toml_path_value(&certs.join("server.crt")),
        intrax_control::config_file::toml_path_value(&certs.join("server.key")),
        intrax_control::config_file::toml_path_value(&certs.join("ca.crt")),
        intrax_control::config_file::toml_path_value(&dir.join("acme-storage")),
        intrax_control::config_file::toml_path_value(&hook)
      );
      std::fs::create_dir_all(dir.join("acme-storage")).unwrap();
      let dns_path = dir.join("dns.toml");
      std::fs::write(&dns_path, &dns_cfg).unwrap();
      assert!(
        handle_config_validate(&[
          "--config".into(),
          dns_path.to_string_lossy().into_owned(),
          "--check-files".into()
        ])
        .is_ok()
      );
      let mut unexec = hook.clone();
      unexec.set_extension("noexec");
      std::fs::write(&unexec, "#!/bin/sh\n").unwrap();
      std::fs::set_permissions(&unexec, std::fs::Permissions::from_mode(0o644)).unwrap();
      let bad_hook = dns_cfg.replace(
        &hook.to_string_lossy().to_string(),
        &unexec.to_string_lossy(),
      );
      let bad_hook_path = dir.join("dns-bad-hook.toml");
      std::fs::write(&bad_hook_path, bad_hook).unwrap();
      assert!(
        handle_config_validate(&[
          "--config".into(),
          bad_hook_path.to_string_lossy().into_owned(),
          "--check-files".into()
        ])
        .is_err()
      );
    }
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn config_validate_check_files_upstream_ca_cert() {
    let dir = temp_dir("validate-upstream-ca");
    let certs = dir.join("certs");
    intrax_io::cert::gencert_files(&certs).unwrap();
    let valid_base = format!(
      "bind = \"127.0.0.1\"\ncontrol_port = 7000\ntls_cert_path = \"{}\"\ntls_key_path = \"{}\"\nca_cert_path = \"{}\"\ntoken = \"secret\"\n",
      intrax_control::config_file::toml_path_value(&certs.join("server.crt")),
      intrax_control::config_file::toml_path_value(&certs.join("server.key")),
      intrax_control::config_file::toml_path_value(&certs.join("ca.crt"))
    );
    // 合法 CA（PEM）通过
    let ok_cfg = format!(
      "{valid_base}[access.tunnels.\"http:api.example.com\"]\nupstream_scheme = \"https\"\nupstream_sni = \"api.internal\"\nupstream_ca_cert_path = \"{}\"\n",
      intrax_control::config_file::toml_path_value(&certs.join("ca.crt"))
    );
    let ok_path = dir.join("upstream-ok.toml");
    std::fs::write(&ok_path, ok_cfg).unwrap();
    assert!(
      handle_config_validate(&[
        "--config".into(),
        ok_path.to_string_lossy().into_owned(),
        "--check-files".into()
      ])
      .is_ok()
    );
    // 缺失/不可解析的 upstream_ca_cert_path 报错
    let missing_cfg = format!(
      "{valid_base}[access.tunnels.\"http:api.example.com\"]\nupstream_scheme = \"https\"\nupstream_ca_cert_path = \"{}\"\n",
      intrax_control::config_file::toml_path_value(&dir.join("missing-ca.pem"))
    );
    let missing_path = dir.join("upstream-missing.toml");
    std::fs::write(&missing_path, missing_cfg).unwrap();
    assert!(
      handle_config_validate(&[
        "--config".into(),
        missing_path.to_string_lossy().into_owned(),
        "--check-files".into()
      ])
      .is_err()
    );
    // 非 PEM 内容报错
    let bad_pem = dir.join("bad-ca.pem");
    std::fs::write(&bad_pem, "not a pem").unwrap();
    let bad_cfg = format!(
      "{valid_base}[access.tunnels.\"http:api.example.com\"]\nupstream_scheme = \"https\"\nupstream_ca_cert_path = \"{}\"\n",
      intrax_control::config_file::toml_path_value(&bad_pem)
    );
    let bad_path = dir.join("upstream-bad.toml");
    std::fs::write(&bad_path, bad_cfg).unwrap();
    assert!(
      handle_config_validate(&[
        "--config".into(),
        bad_path.to_string_lossy().into_owned(),
        "--check-files".into()
      ])
      .is_err()
    );
    // 不带 --check-files 时仅校验配置结构（文件存在性不检查）
    assert!(
      handle_config_validate(&[
        "--config".into(),
        missing_path.to_string_lossy().into_owned()
      ])
      .is_ok()
    );
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn enroll_cli_create_list_revoke_and_check_files() {
    let dir = temp_dir("enroll-cli");
    let certs = dir.join("certs");
    intrax_io::cert::gencert_files(&certs).unwrap();
    let registry = dir.join("clients.json");
    let token_file = dir.join("enrollment.json");
    let cfg_path = dir.join("server.toml");
    let valid = format!(
      "bind = \"127.0.0.1\"\ncontrol_port = 7000\ntls_cert_path = \"{}\"\ntls_key_path = \"{}\"\nca_cert_path = \"{}\"\ntoken = \"secret\"\n[auth]\nmode = \"registry\"\nregistry_file = \"{}\"\n[enrollment]\nenabled = true\nbind = \"127.0.0.1\"\nport = 7443\ntoken_file = \"{}\"\nca_key_path = \"{}\"\ncert_validity_days = 30\ntoken_default_ttl_secs = 900\nmax_tokens = 10\nmax_connections = 4\nhandshake_timeout_secs = 5\n",
      intrax_control::config_file::toml_path_value(&certs.join("server.crt")),
      intrax_control::config_file::toml_path_value(&certs.join("server.key")),
      intrax_control::config_file::toml_path_value(&certs.join("ca.crt")),
      intrax_control::config_file::toml_path_value(&registry),
      intrax_control::config_file::toml_path_value(&token_file),
      intrax_control::config_file::toml_path_value(&certs.join("ca.key")),
    );
    std::fs::write(&cfg_path, &valid).unwrap();
    let cfg_s = cfg_path.to_string_lossy().into_owned();
    assert!(
      handle_config_validate(&["--config".into(), cfg_s.clone(), "--check-files".into()]).is_ok()
    );

    handle_enroll_cli(&[
      "--config".into(),
      cfg_s.clone(),
      "create".into(),
      "edge-cli".into(),
      "--ttl-secs".into(),
      "600".into(),
      "--max-uses".into(),
      "2".into(),
      "--allow".into(),
      "tcp:2222".into(),
      "--replace".into(),
    ])
    .unwrap();
    let tokens = intrax_control::enrollment::list_enrollment_tokens(&token_file).unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].client_id, "edge-cli");
    assert_eq!(tokens[0].max_uses, 2);
    assert!(tokens[0].replace_existing);
    assert_eq!(tokens[0].allow_tunnels.as_ref().unwrap().len(), 1);
    let id = tokens[0].id.clone();
    handle_enroll_cli(&["--config".into(), cfg_s.clone(), "list".into()]).unwrap();
    handle_enroll_cli(&[
      "--config".into(),
      cfg_s.clone(),
      "revoke".into(),
      id.clone(),
    ])
    .unwrap();
    let tokens = intrax_control::enrollment::list_enrollment_tokens(&token_file).unwrap();
    assert_eq!(tokens[0].id, id);
    assert_eq!(
      tokens[0].status_at(intrax_control::state::now_unix()),
      "revoked"
    );
    assert!(
      handle_enroll_cli(&[
        "--config".into(),
        cfg_s.clone(),
        "revoke".into(),
        "ffffffffffff".into()
      ])
      .is_err()
    );

    // token_file 父目录不存在：--check-files 必须报错
    let missing = dir.join("missing-dir").join("enrollment.json");
    let bad_cfg = valid.replace(
      &intrax_control::config_file::toml_path_value(&token_file),
      &intrax_control::config_file::toml_path_value(&missing),
    );
    let bad_path = dir.join("bad.toml");
    std::fs::write(&bad_path, bad_cfg).unwrap();
    assert!(
      handle_config_validate(&[
        "--config".into(),
        bad_path.to_string_lossy().into_owned(),
        "--check-files".into()
      ])
      .is_err()
    );

    // 未启用 enrollment 时 CLI 拒绝执行
    let disabled_cfg = valid.replace("enabled = true", "enabled = false");
    let disabled_path = dir.join("disabled.toml");
    std::fs::write(&disabled_path, disabled_cfg).unwrap();
    assert!(
      handle_enroll_cli(&[
        "--config".into(),
        disabled_path.to_string_lossy().into_owned(),
        "list".into()
      ])
      .is_err()
    );

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      // 过宽的 CA key 权限必须使 --check-files 失败
      let ca_key = certs.join("ca.key");
      std::fs::set_permissions(&ca_key, std::fs::Permissions::from_mode(0o644)).unwrap();
      assert!(
        handle_config_validate(&["--config".into(), cfg_s.clone(), "--check-files".into()])
          .is_err()
      );
      std::fs::set_permissions(&ca_key, std::fs::Permissions::from_mode(0o600)).unwrap();
      // token_file 过宽权限产生 warning 但校验通过（输出到 stderr）
      std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o644)).unwrap();
      assert!(
        handle_config_validate(&["--config".into(), cfg_s.clone(), "--check-files".into()]).is_ok()
      );
    }
    let _ = std::fs::remove_dir_all(&dir);
  }
}
