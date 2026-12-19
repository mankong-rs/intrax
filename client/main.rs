use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use intrax_control::state::ClientState;
use intrax_core::config::ServerEndpoint;
use intrax_core::{ClientConfig, Transport};
use intrax_io::transport::Dialer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args: Vec<String> = std::env::args().collect();
  if args.get(1).map(String::as_str) == Some("enroll") {
    handle_enroll_cli(&args[2..])?;
    return Ok(());
  }
  if args.get(1).map(String::as_str) == Some("renew") {
    handle_renew_cli(&args[2..])?;
    return Ok(());
  }
  if args.get(1).map(String::as_str) == Some("config") {
    if args.get(2).map(String::as_str) != Some("validate") {
      return Err(
        "usage: intrax-client config validate --config <client.toml> [--check-files]".into(),
      );
    }
    handle_config_validate(&args[3..])?;
    return Ok(());
  }
  let config_path = args.get(1).cloned().unwrap_or_else(|| "client.toml".into());
  let input = std::fs::read_to_string(&config_path)?;
  let (config, _) = intrax_control::config_file::parse_client_toml(&input)?;

  let state = Arc::new(ClientState::new());
  state.set_client_id(config.client_id.clone());
  if let Some(first) = config.effective_servers().first() {
    let transport = config.transport_for(first);
    state.set_endpoint(&first.addr, first.port, transport_str(&transport));
  }

  use tracing_subscriber::prelude::*;
  let filter = tracing_subscriber::EnvFilter::try_from_default_env()
    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
  tracing_subscriber::registry()
    .with(filter)
    .with(intrax_control::logbuf::EventLogLayer::new(state.clone()))
    .with(tracing_subscriber::fmt::layer())
    .init();

  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(run(config, state, config_path))
}

fn handle_enroll_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
  use intrax_control::enrollment::{
    enroll_client_via_tls, read_client_token_file, write_credential_files,
    write_enrollment_client_config,
  };

  let mut server: Option<String> = None;
  let mut enrollment_port: Option<u16> = None;
  let mut ca_cert: Option<String> = None;
  let mut client_id: Option<String> = None;
  let mut token: Option<String> = None;
  let mut token_file: Option<String> = None;
  let mut out_dir: Option<String> = None;
  let mut server_name: Option<String> = None;
  let mut control_port: u16 = 7000;
  let mut config_out: Option<String> = None;
  let mut force = false;
  let mut i = 0usize;
  while i < args.len() {
    match args[i].as_str() {
      "--server" => {
        i += 1;
        server = Some(args.get(i).ok_or("--server requires host")?.clone());
      }
      "--enrollment-port" => {
        i += 1;
        enrollment_port = Some(
          args
            .get(i)
            .ok_or("--enrollment-port requires a port")?
            .parse()
            .map_err(|_| "--enrollment-port must be 1..=65535")?,
        );
      }
      "--ca-cert" => {
        i += 1;
        ca_cert = Some(args.get(i).ok_or("--ca-cert requires a path")?.clone());
      }
      "--client-id" => {
        i += 1;
        client_id = Some(args.get(i).ok_or("--client-id requires a value")?.clone());
      }
      "--token" => {
        i += 1;
        token = Some(args.get(i).ok_or("--token requires a value")?.clone());
      }
      "--token-file" => {
        i += 1;
        token_file = Some(args.get(i).ok_or("--token-file requires a path")?.clone());
      }
      "--out-dir" => {
        i += 1;
        out_dir = Some(args.get(i).ok_or("--out-dir requires a path")?.clone());
      }
      "--server-name" => {
        i += 1;
        server_name = Some(args.get(i).ok_or("--server-name requires a value")?.clone());
      }
      "--control-port" => {
        i += 1;
        control_port = args
          .get(i)
          .ok_or("--control-port requires a port")?
          .parse()
          .map_err(|_| "--control-port must be 1..=65535")?;
      }
      "--config-out" => {
        i += 1;
        config_out = Some(args.get(i).ok_or("--config-out requires a path")?.clone());
      }
      "--force" => force = true,
      other => return Err(format!("unknown enroll option {other}").into()),
    }
    i += 1;
  }
  let server = server.ok_or("usage: intrax-client enroll --server <host> --enrollment-port <port> --ca-cert <ca.crt> --client-id <id> --token <token>|--token-file <path> --out-dir <dir> [--server-name <name>] [--control-port 7000] [--config-out <client.toml>] [--force]")?;
  let enrollment_port = enrollment_port.ok_or("--enrollment-port is required for enroll")?;
  if enrollment_port == 0 {
    return Err("--enrollment-port must be 1..=65535".into());
  }
  if control_port == 0 {
    return Err("--control-port must be 1..=65535".into());
  }
  let ca_cert = ca_cert.ok_or("--ca-cert is required for enroll")?;
  let client_id = client_id.ok_or("--client-id is required for enroll")?;
  let out_dir = out_dir.ok_or("--out-dir is required for enroll")?;
  let enrollment_token = if let Some(t) = token {
    t.trim().to_string()
  } else if let Some(path) = token_file {
    read_client_token_file(Path::new(&path))?
  } else if let Ok(t) = std::env::var("INTRAX_ENROLL_TOKEN") {
    t.trim().to_string()
  } else {
    return Err(
      "enrollment token required (--token, --token-file, or INTRAX_ENROLL_TOKEN env)".into(),
    );
  };
  if enrollment_token.is_empty() || enrollment_token.chars().any(|c| c.is_whitespace()) {
    return Err("enrollment token must be non-empty without whitespace".into());
  }
  // 预先检查目标文件，避免网络注册成功并消费一次性令牌后才发现无法落盘。
  let out_path = Path::new(&out_dir);
  if out_path.exists() && !out_path.is_dir() {
    return Err(format!("--out-dir {out_dir} exists and is not a directory").into());
  }
  if !force {
    for name in ["client.crt", "client.key", "client.token"] {
      if out_path.join(name).exists() {
        return Err(
          format!("refusing to overwrite existing credential {name} in {out_dir} (use --force)")
            .into(),
        );
      }
    }
    if let Some(path) = &config_out
      && Path::new(path).exists()
    {
      return Err(format!("refusing to overwrite existing config {path} (use --force)").into());
    }
  }

  let rt = tokio::runtime::Runtime::new()?;
  let result = rt.block_on(enroll_client_via_tls(
    &server,
    enrollment_port,
    server_name.as_deref(),
    Path::new(&ca_cert),
    &client_id,
    &enrollment_token,
  ))?;
  let files = write_credential_files(
    Path::new(&out_dir),
    &result.cert_pem,
    &result.key_pem,
    &result.client_token,
    force,
  )?;
  let config_path = if let Some(path) = config_out {
    let p = Path::new(&path);
    write_enrollment_client_config(
      p,
      &client_id,
      &result.client_token,
      &server,
      control_port,
      enrollment_port,
      server_name.as_deref(),
      Path::new(&ca_cert),
      &files.cert_path,
      &files.key_path,
      force,
    )?;
    Some(p.to_path_buf())
  } else {
    None
  };
  println!("enrolled client {}", result.client_id);
  println!("certificate: {}", files.cert_path.display());
  println!("private key: {}", files.key_path.display());
  println!("client token: {}", files.token_path.display());
  if let Some(path) = &config_path {
    println!("config: {}", path.display());
  }
  println!(
    "certificate validity: not_before={} not_after={}",
    result.not_before, result.not_after
  );
  if let Some(path) = &config_path {
    println!(
      "next: review control_port/tunnels in {} and run `intrax-client {}`",
      path.display(),
      path.display()
    );
  } else {
    println!(
      "next: add client_id, token (from {}), ca_cert_path, client_cert_path and client_key_path to client.toml, then run `intrax-client client.toml`",
      files.token_path.display()
    );
  }
  Ok(())
}

fn handle_renew_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
  use intrax_control::enrollment::replace_certificate_files;

  let mut config_path = "client.toml".to_string();
  let mut port_override: Option<u16> = None;
  let mut i = 0usize;
  while i < args.len() {
    match args[i].as_str() {
      "--config" => {
        i += 1;
        config_path = args.get(i).ok_or("--config requires a path")?.clone();
      }
      "--port" => {
        i += 1;
        port_override = Some(
          args
            .get(i)
            .ok_or("--port requires a port")?
            .parse()
            .map_err(|_| "--port must be 1..=65535")?,
        );
      }
      other => return Err(format!("unknown renew option {other}").into()),
    }
    i += 1;
  }
  let text = std::fs::read_to_string(&config_path)?;
  let (cfg, _) = intrax_control::config_file::parse_client_toml(&text)?;
  let port = port_override
    .or(cfg.rotation.port)
    .ok_or("rotation.port required in client.toml or --port")?;
  let client_id = cfg
    .client_id
    .clone()
    .ok_or("client_id required for certificate renewal")?;
  let rt = tokio::runtime::Runtime::new()?;
  let renewal = rt.block_on(renew_certificate_with_servers(&cfg, port, &client_id))?;
  replace_certificate_files(
    Path::new(&cfg.client_cert_path),
    Path::new(&cfg.client_key_path),
    &renewal.cert_pem,
    &renewal.key_pem,
  )?;
  println!("renewed client certificate for {client_id}");
  println!(
    "certificate validity: not_before={} not_after={}",
    renewal.not_before, renewal.not_after
  );
  Ok(())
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
            .ok_or("usage: intrax-client config validate --config <client.toml> [--check-files]")?
            .clone(),
        );
      }
      "--check-files" => check_files = true,
      other => return Err(format!("unknown config validate option {other}").into()),
    }
    i += 1;
  }
  let path = config_path
    .ok_or("usage: intrax-client config validate --config <client.toml> [--check-files]")?;
  let text = std::fs::read_to_string(&path).map_err(|e| format!("read config {path}: {e}"))?;
  let (cfg, _transport) = intrax_control::config_file::parse_client_toml(&text)
    .map_err(|e| format!("config invalid: {e}"))?;
  if check_files {
    let warnings = check_client_config_files(&cfg)?;
    for w in warnings {
      eprintln!("warning: {w}");
    }
  }
  println!("ok");
  Ok(())
}

fn check_client_config_files(cfg: &intrax_core::ClientConfig) -> Result<Vec<String>, String> {
  #[cfg(unix)]
  use std::os::unix::fs::PermissionsExt;
  let mut warnings = Vec::new();
  let mut errors: Vec<String> = Vec::new();
  for (kind, p) in [
    ("client", cfg.client_cert_path.as_str()),
    ("ca", cfg.ca_cert_path.as_str()),
  ] {
    let info = intrax_io::cert::inspect_certificate(kind, Path::new(p));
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
  }
  let key = cfg.client_key_path.as_str();
  if let Err(e) = intrax_io::cert::load_private_key(Path::new(key)) {
    errors.push(format!("client private key {key}: {e}"));
  }
  #[cfg(unix)]
  if let Ok(meta) = std::fs::metadata(key) {
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
      warnings.push(format!(
        "client private key {key} permissions are {:o} (recommended 0600)",
        mode
      ));
    }
  }
  if cfg.rotation.enabled && !cfg.client_cert_path.is_empty() {
    let info = intrax_io::cert::inspect_certificate("client", Path::new(&cfg.client_cert_path));
    if info.error.is_none()
      && !info.expired
      && !info.expiring_soon
      && let Some(not_after) = info.not_after
    {
      let remaining = not_after.saturating_sub(now_unix() as i64);
      let threshold = (cfg.rotation.renew_before_days as i64).saturating_mul(86_400);
      if remaining <= threshold {
        let remaining_days = (remaining.max(0) + 86_399) / 86_400;
        warnings.push(format!(
          "client certificate {} is due for rotation: {} day(s) remaining <= renew_before_days={}",
          cfg.client_cert_path, remaining_days, cfg.rotation.renew_before_days
        ));
      }
    }
  }
  if !errors.is_empty() {
    return Err(errors.join("; "));
  }
  Ok(warnings)
}

fn transport_str(t: &Transport) -> &'static str {
  match t {
    Transport::Tcp => "tcp",
    Transport::Quic => "quic",
  }
}

async fn run(
  config: ClientConfig,
  state: Arc<ClientState>,
  config_path: String,
) -> Result<(), Box<dyn std::error::Error>> {
  #[allow(unused_mut)]
  let mut config = config;
  state.set_config_path(&config_path);
  state.set_dashboard(config.dashboard_bind.as_deref(), config.dashboard_port);
  state.set_linux_config(config.linux);
  state.set_mux_config(
    config.data_mux.as_str(),
    config.data_mux_connections,
    config.data_mux_streams,
  );
  state.set_rotation_config(&config.rotation);
  #[cfg(target_os = "linux")]
  let probe_report = intrax_io::linux::probe::probe_report().await;
  #[cfg(not(target_os = "linux"))]
  let probe_report = ();
  state.set_linux_probe(build_linux_probe_detail(
    probe_report,
    config.transport,
    config.linux,
  ));
  let certificates = intrax_io::cert::inspect_certificates(&[
    ("client", Path::new(&config.client_cert_path)),
    ("ca", Path::new(&config.ca_cert_path)),
  ]);
  intrax_io::cert::log_certificate_warnings(&certificates);
  state.set_certificates(certificates);
  let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
  let handle = intrax_control::client::ClientHandle::new(cmd_tx);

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

  #[cfg(target_os = "linux")]
  let data_ktls_active = {
    let probe = probe_report.startup_probe();
    tracing::info!(
      "linux fastpath probe: ktls={} splice={}",
      probe.ktls,
      probe.splice
    );
    if config.linux.ktls == intrax_core::config::LinuxToggle::Auto && probe.ktls && !probe.splice {
      config.linux.zero_copy = intrax_core::config::LinuxToggle::Off;
    }
    config.linux.ktls == intrax_core::config::LinuxToggle::Auto && probe.ktls
  };
  #[cfg(not(target_os = "linux"))]
  let data_ktls_active = false;
  if !data_ktls_active && config.linux.ktls == intrax_core::config::LinuxToggle::Auto {
    config.linux.zero_copy = intrax_core::config::LinuxToggle::Off;
  }
  state.set_linux_config(config.linux);

  let alerts = if config.alerts.enabled {
    Some(intrax_control::alerts::AlertDispatcher::new(
      config.alerts.clone(),
    ))
  } else {
    None
  };
  intrax_control::alerts::dispatch_certificate_alerts(
    alerts.as_ref(),
    &state.certificates(),
    config.alerts.cert_warn_days,
  );
  let shared_config = Arc::new(std::sync::RwLock::new(config.clone()));
  let token_handle = Arc::new(std::sync::RwLock::new(config.token.clone()));
  let rotation_notify = Arc::new(tokio::sync::Notify::new());
  let client_auth = intrax_client_dashboard::auth_state_from_config(&config);
  let telemetry = {
    let st = state.clone();
    let source: intrax_control::telemetry::MetricsSource = Arc::new(move |_sys| {
      let mut out = intrax_control::telemetry::client_status_metrics(&st.snapshot());
      out.extend(intrax_control::telemetry::client_rotation_metrics(
        &st.rotation_status(),
      ));
      out
    });
    intrax_control::telemetry::spawn_telemetry_exporter(
      config.telemetry.clone(),
      "intrax-client",
      source,
      shutdown_rx.clone(),
    )
    .await
  };
  // 启动时先验证证书/私钥可加载，并校验所有 server 端点配置。
  for server in config.effective_servers() {
    let transport = config.transport_for(&server);
    let _ = build_client_dialer_for(
      &config,
      &server.addr,
      server.port,
      transport,
      data_ktls_active,
    )?;
  }

  if let Some(port) = config.dashboard_port {
    let bind = config
      .dashboard_bind
      .clone()
      .unwrap_or_else(|| "127.0.0.1".to_string());
    let auth = client_auth.clone();
    let st = state.clone();
    let mgr = Arc::new(intrax_client_dashboard::ClientManager::new(
      std::path::PathBuf::from(&config_path),
      config.tunnels.clone(),
      handle.clone(),
    ));
    let sr = shutdown_rx.clone();
    let telemetry_for_dashboard = telemetry.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_client_dashboard::serve(
        &bind,
        port,
        st,
        auth,
        Some(mgr),
        Some(telemetry_for_dashboard),
        sr,
      )
      .await
      {
        tracing::error!("client dashboard error: {e}");
      }
    });
  }

  #[cfg(unix)]
  {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hup = signal(SignalKind::hangup())?;
    let shared = shared_config.clone();
    let token = token_handle.clone();
    let auth = client_auth.clone();
    let st = state.clone();
    let h = handle.clone();
    let path = config_path.clone();
    let alert_d = alerts.clone();
    let rotation_notify_hup = rotation_notify.clone();
    tokio::spawn(async move {
      while hup.recv().await.is_some() {
        let path = path.clone();
        let current = shared.read().unwrap_or_else(|e| e.into_inner()).clone();
        let res = tokio::task::spawn_blocking(move || {
          reload_client_config(&path, &current, data_ktls_active)
        })
        .await;
        match res {
          Ok(Ok(next)) => {
            let certs = intrax_io::cert::inspect_certificates(&[
              ("client", Path::new(&next.client_cert_path)),
              ("ca", Path::new(&next.ca_cert_path)),
            ]);
            intrax_io::cert::log_certificate_warnings(&certs);
            let certs_for_alerts = certs.clone();
            st.set_certificates(certs);
            if let Some(a) = &alert_d {
              a.update_config(next.alerts.clone());
              intrax_control::alerts::dispatch_certificate_alerts(
                Some(a),
                &certs_for_alerts,
                next.alerts.cert_warn_days,
              );
            }
            *token.write().unwrap_or_else(|e| e.into_inner()) = next.token.clone();
            *shared.write().unwrap_or_else(|e| e.into_inner()) = next.clone();
            auth.set_tokens(intrax_client_dashboard::auth_tokens_from_config(&next));
            st.set_mux_config(
              next.data_mux.as_str(),
              next.data_mux_connections,
              next.data_mux_streams,
            );
            st.set_rotation_config(&next.rotation);
            tracing::info!("client credentials reloaded via SIGHUP; reconnecting");
            rotation_notify_hup.notify_waiters();
            h.reconnect();
          }
          Ok(Err(e)) => tracing::warn!("client credential reload failed (keeping old config): {e}"),
          Err(e) => tracing::error!("client reload task failed: {e}"),
        }
      }
    });
  }

  state.set_linux_config(config.linux);
  tracing::info!("intrax-client connecting to {}", config.server_addr);
  spawn_certificate_rotation_task(
    state.clone(),
    shared_config.clone(),
    handle.clone(),
    alerts.clone(),
    rotation_notify.clone(),
    shutdown_rx.clone(),
  );
  let dialer = ReloadableDialer {
    config: shared_config.clone(),
    data_ktls_active,
  };
  state.set_client_id(config.client_id.clone());
  let client = intrax_control::client::Client::new(config)
    .with_config_handle(shared_config.clone())
    .with_token_handle(token_handle)
    .with_state(state)
    .with_telemetry(telemetry)
    .with_commands(cmd_rx);
  let mut sr = shutdown_rx.clone();
  tokio::select! {
    r = client.run(Box::new(dialer)) => { r?; }
    _ = sr.changed() => { tracing::info!("client shutting down"); }
  }
  Ok(())
}

fn build_client_dialer(
  config: &ClientConfig,
  data_ktls_active: bool,
) -> Result<Box<dyn Dialer>, intrax_io::error::IoError> {
  let server = config
    .effective_servers()
    .into_iter()
    .next()
    .ok_or_else(|| intrax_core::IntraxError::InvalidData("client has no server".into()))?;
  let transport = config.transport_for(&server);
  build_client_dialer_for(
    config,
    &server.addr,
    server.port,
    transport,
    data_ktls_active,
  )
}

fn build_client_dialer_for(
  config: &ClientConfig,
  server_addr: &str,
  server_port: u16,
  transport: Transport,
  data_ktls_active: bool,
) -> Result<Box<dyn Dialer>, intrax_io::error::IoError> {
  let dialer: Box<dyn Dialer> = match transport {
    Transport::Tcp => {
      let control_cfg = intrax_io::cert::client_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
        intrax_io::cert::ALPN_CONTROL,
      )?;
      #[cfg(target_os = "linux")]
      let data_cfg = if data_ktls_active {
        intrax_io::cert::client_data_tls_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.client_cert_path),
          Path::new(&config.client_key_path),
        )?
      } else {
        intrax_io::cert::client_tls_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.client_cert_path),
          Path::new(&config.client_key_path),
          intrax_io::cert::ALPN_DATA,
        )?
      };
      #[cfg(not(target_os = "linux"))]
      let data_cfg = {
        let _ = data_ktls_active;
        intrax_io::cert::client_tls_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.client_cert_path),
          Path::new(&config.client_key_path),
          intrax_io::cert::ALPN_DATA,
        )?
      };
      let addr: SocketAddr = format!("{server_addr}:{server_port}")
        .parse()
        .map_err(|e| intrax_core::IntraxError::InvalidData(format!("server endpoint: {e}")))?;
      Box::new(intrax_io::tcp::TcpDialer {
        server_addr: addr,
        control_config: control_cfg,
        data_config: data_cfg,
      })
    }
    Transport::Quic => {
      let client_cfg = intrax_io::cert::quic_client_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
      )?;
      let addr: SocketAddr = format!("{server_addr}:{server_port}")
        .parse()
        .map_err(|e| intrax_core::IntraxError::InvalidData(format!("server endpoint: {e}")))?;
      Box::new(intrax_io::quic::QuicDialer {
        server_addr: addr,
        client_config: client_cfg,
      })
    }
  };
  Ok(dialer)
}

#[cfg(unix)]
fn reload_client_config(
  path: &str,
  current: &ClientConfig,
  data_ktls_active: bool,
) -> Result<ClientConfig, String> {
  let input = std::fs::read_to_string(path).map_err(|e| format!("read config: {e}"))?;
  let (new, _transport) = intrax_control::config_file::parse_client_toml(&input)?;
  if new.transport != current.transport {
    return Err("client transport changes require restart".into());
  }
  if new.linux != current.linux {
    return Err("client [linux] changes require restart".into());
  }
  if new.telemetry != current.telemetry {
    return Err("client [telemetry] changes require restart".into());
  }
  let mut next = current.clone();
  next.server_addr = new.server_addr;
  next.server_port = new.server_port;
  next.token = new.token;
  next.client_cert_path = new.client_cert_path;
  next.client_key_path = new.client_key_path;
  next.ca_cert_path = new.ca_cert_path;
  next.dashboard_token = new.dashboard_token;
  next.dashboard_tokens = new.dashboard_tokens;
  next.alerts = new.alerts;
  next.data_mux = new.data_mux;
  next.data_mux_connections = new.data_mux_connections;
  next.data_mux_streams = new.data_mux_streams;
  next.servers = new.servers;
  next.failover_after_failures = new.failover_after_failures;
  next.failover_backoff_max_secs = new.failover_backoff_max_secs;
  next.failback = new.failback;
  next.rotation = new.rotation;
  let certs = intrax_io::cert::inspect_certificates(&[
    ("client", Path::new(&next.client_cert_path)),
    ("ca", Path::new(&next.ca_cert_path)),
  ]);
  if let Some(c) = certs.iter().find(|c| !c.is_healthy()) {
    return Err(format!(
      "certificate {} not usable: {}",
      c.kind,
      c.error.clone().unwrap_or_else(|| "expired".into())
    ));
  }
  for server in next.effective_servers() {
    let transport = next.transport_for(&server);
    let _ = build_client_dialer_for(
      &next,
      &server.addr,
      server.port,
      transport,
      data_ktls_active,
    )
    .map_err(|e| e.to_string())?;
  }
  Ok(next)
}

struct ReloadableDialer {
  config: Arc<std::sync::RwLock<ClientConfig>>,
  data_ktls_active: bool,
}

#[async_trait::async_trait]
impl Dialer for ReloadableDialer {
  async fn connect_control(
    &self,
  ) -> Result<Box<dyn intrax_io::transport::ControlChannel>, intrax_io::error::IoError> {
    let cfg = self
      .config
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone();
    let inner = build_client_dialer(&cfg, self.data_ktls_active)?;
    inner.connect_control().await
  }

  async fn connect_server(
    &self,
    server: &ServerEndpoint,
  ) -> Result<Box<dyn intrax_io::transport::ControlChannel>, intrax_io::error::IoError> {
    let cfg = self
      .config
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone();
    let transport = cfg.transport_for(server);
    let inner = build_client_dialer_for(
      &cfg,
      &server.addr,
      server.port,
      transport,
      self.data_ktls_active,
    )?;
    inner.connect_control().await
  }
}
fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn token_for_config(cfg: &ClientConfig, server: &ServerEndpoint) -> String {
  server
    .token
    .as_deref()
    .filter(|t| !t.is_empty())
    .unwrap_or(cfg.token.as_str())
    .to_string()
}

fn spawn_certificate_rotation_task(
  state: Arc<ClientState>,
  shared_config: Arc<std::sync::RwLock<ClientConfig>>,
  handle: intrax_control::client::ClientHandle,
  alerts: Option<intrax_control::alerts::AlertDispatcher>,
  notify: Arc<tokio::sync::Notify>,
  mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
  tokio::spawn(async move {
    loop {
      if *shutdown.borrow() {
        break;
      }
      let cfg = shared_config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
      let mut last_attempt_failed = false;
      if cfg.rotation.enabled {
        state.mark_rotation_check(now_unix());
        match maybe_rotate_certificate(&state, &cfg, &handle, alerts.as_ref()).await {
          Ok(Some(not_after)) => state.mark_rotation_success(now_unix(), not_after),
          Ok(None) => {}
          Err(e) => {
            last_attempt_failed = true;
            state.mark_rotation_error(now_unix(), &sanitize_rotation_error(&e, &cfg));
            tracing::warn!("client certificate auto-renewal failed: {e}");
          }
        }
      }
      let interval = std::time::Duration::from_secs(rotation_next_delay(
        cfg.rotation.check_interval_secs,
        last_attempt_failed,
      ));
      tokio::select! {
        _ = tokio::time::sleep(interval) => {}
        _ = notify.notified() => {}
        _ = shutdown.changed() => {
          if *shutdown.borrow() { break; }
        }
      }
    }
  });
}

fn server_label(server: &ServerEndpoint) -> &str {
  if server.name.is_empty() {
    &server.addr
  } else {
    &server.name
  }
}

async fn renew_certificate_with_servers(
  cfg: &ClientConfig,
  port: u16,
  client_id: &str,
) -> Result<intrax_control::enrollment::ClientRenewal, String> {
  use intrax_control::enrollment::renew_client_via_tls;
  let servers = cfg.effective_servers();
  if servers.is_empty() {
    return Err("no server configured for certificate renewal".into());
  }
  let mut failures = Vec::new();
  for server in servers {
    let token = token_for_config(cfg, &server);
    if token.is_empty() {
      failures.push(format!("{}: client token missing", server_label(&server)));
      continue;
    }
    match renew_client_via_tls(
      &server.addr,
      port,
      cfg.rotation.server_name.as_deref(),
      Path::new(&cfg.ca_cert_path),
      Path::new(&cfg.client_cert_path),
      Path::new(&cfg.client_key_path),
      client_id,
      &token,
    )
    .await
    {
      Ok(renewal) => return Ok(renewal),
      Err(e) => failures.push(format!("{}: {e}", server_label(&server))),
    }
  }
  Err(format!(
    "certificate renewal failed on all {} server(s): {}",
    failures.len(),
    failures.join("; ")
  ))
}

fn rotation_next_delay(check_interval_secs: u64, last_attempt_failed: bool) -> u64 {
  let base = check_interval_secs.max(1);
  if last_attempt_failed {
    base.min(60)
  } else {
    base
  }
}

fn sanitize_rotation_error(err: &str, cfg: &ClientConfig) -> String {
  let mut out = err.to_string();
  for p in [
    cfg.client_cert_path.as_str(),
    cfg.client_key_path.as_str(),
    cfg.ca_cert_path.as_str(),
  ] {
    if !p.is_empty() {
      out = out.replace(p, "<redacted-path>");
    }
  }
  let mut tokens: Vec<&str> = cfg
    .servers
    .iter()
    .filter_map(|s| s.token.as_deref())
    .collect();
  if !cfg.token.is_empty() {
    tokens.push(cfg.token.as_str());
  }
  for token in tokens {
    if !token.is_empty() {
      out = out.replace(token, "<redacted-token>");
    }
  }
  out
}

async fn maybe_rotate_certificate(
  state: &Arc<ClientState>,
  cfg: &ClientConfig,
  handle: &intrax_control::client::ClientHandle,
  alerts: Option<&intrax_control::alerts::AlertDispatcher>,
) -> Result<Option<i64>, String> {
  use intrax_control::enrollment::{certificate_needs_renewal, replace_certificate_files};
  let port = cfg.rotation.port.ok_or("rotation.port is not configured")?;
  let client_id = cfg
    .client_id
    .as_deref()
    .ok_or("client_id required for certificate rotation")?;
  let info = intrax_io::cert::inspect_certificate("client", Path::new(&cfg.client_cert_path));
  let Some(not_after) = info.not_after else {
    return Err(
      info
        .error
        .unwrap_or_else(|| "client certificate validity unavailable".into()),
    );
  };
  if !certificate_needs_renewal(not_after, now_unix(), cfg.rotation.renew_before_days) {
    return Ok(None);
  }
  tracing::info!(
    "client certificate expires soon (not_after={not_after}); renewing via configured server(s) port {port}"
  );
  let renewal = renew_certificate_with_servers(cfg, port, client_id).await?;
  replace_certificate_files(
    Path::new(&cfg.client_cert_path),
    Path::new(&cfg.client_key_path),
    &renewal.cert_pem,
    &renewal.key_pem,
  )?;
  let certs = intrax_io::cert::inspect_certificates(&[
    ("client", Path::new(&cfg.client_cert_path)),
    ("ca", Path::new(&cfg.ca_cert_path)),
  ]);
  intrax_io::cert::log_certificate_warnings(&certs);
  state.set_certificates(certs.clone());
  if let Some(a) = alerts {
    intrax_control::alerts::dispatch_certificate_alerts(Some(a), &certs, cfg.alerts.cert_warn_days);
  }
  tracing::info!(
    "client certificate renewed (not_after={}); reconnecting",
    renewal.not_after
  );
  handle.reconnect();
  Ok(Some(renewal.not_after.min(i64::MAX as u64) as i64))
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

#[cfg(test)]
mod cli_tests {
  use super::*;

  #[test]
  fn config_validate_cli_ok_invalid_and_check_files() {
    let dir = std::env::temp_dir().join(format!("intrax-client-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let certs = dir.join("certs");
    intrax_io::cert::gencert_files(&certs).unwrap();
    let cfg_path = dir.join("client.toml");
    let valid = format!(
      "server_addr = \"127.0.0.1\"\nserver_port = 7000\ntoken = \"secret\"\nclient_cert_path = \"{}\"\nclient_key_path = \"{}\"\nca_cert_path = \"{}\"\n[[tunnels]]\ntype = \"tcp\"\nlocal_host = \"127.0.0.1\"\nlocal_port = 8080\npublic_port = 18080\ngroup = \"web\"\n",
      intrax_control::config_file::toml_path_value(&certs.join("client.crt")),
      intrax_control::config_file::toml_path_value(&certs.join("client.key")),
      intrax_control::config_file::toml_path_value(&certs.join("ca.crt"))
    );
    std::fs::write(&cfg_path, valid).unwrap();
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
    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "server_addr = \"127.0.0.1\"\nunknown = true\n").unwrap();
    assert!(
      handle_config_validate(&["--config".into(), bad.to_string_lossy().into_owned()]).is_err()
    );
    assert!(handle_config_validate(&[]).is_err());
    let missing = dir.join("missing.toml");
    std::fs::write(
      &missing,
      format!(
        "server_addr = \"127.0.0.1\"\nserver_port = 7000\ntoken = \"secret\"\nclient_cert_path = \"{}\"\nclient_key_path = \"{}\"\nca_cert_path = \"{}\"\n",
        intrax_control::config_file::toml_path_value(&dir.join("nope.crt")),
        intrax_control::config_file::toml_path_value(&certs.join("client.key")),
        intrax_control::config_file::toml_path_value(&certs.join("ca.crt"))
      ),
    )
    .unwrap();
    assert!(
      handle_config_validate(&[
        "--config".into(),
        missing.to_string_lossy().into_owned(),
        "--check-files".into()
      ])
      .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
  }
  #[test]
  fn sanitize_rotation_error_redacts_paths_and_tokens() {
    let cfg = ClientConfig {
      client_id: Some("edge-a".into()),
      token: "top-secret-token".into(),
      client_cert_path: "/secret/certs/client.crt".into(),
      client_key_path: "/secret/certs/client.key".into(),
      ca_cert_path: "/secret/certs/ca.crt".into(),
      ..Default::default()
    };
    let err = sanitize_rotation_error(
      "write /secret/certs/client.crt failed for top-secret-token",
      &cfg,
    );
    assert!(!err.contains("/secret/certs/client.crt"));
    assert!(!err.contains("top-secret-token"));
    assert!(err.contains("<redacted-path>"));
    assert!(err.contains("<redacted-token>"));
  }
  #[test]
  fn rotation_next_delay_retries_sooner_after_failure() {
    assert_eq!(rotation_next_delay(3600, false), 3600);
    assert_eq!(rotation_next_delay(3600, true), 60);
    assert_eq!(rotation_next_delay(60, true), 60);
    assert_eq!(rotation_next_delay(600, false), 600);
    assert_eq!(rotation_next_delay(0, false), 1);
  }
}
