use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use intrax_control::state::ClientState;
use intrax_core::config::ServerEndpoint;
use intrax_core::{ClientConfig, Transport};
use intrax_io::transport::Dialer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args: Vec<String> = std::env::args().collect();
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
  let client_auth = intrax_client_dashboard::auth_state_from_config(&config);
  let telemetry = {
    let st = state.clone();
    let source: intrax_control::telemetry::MetricsSource =
      Arc::new(move |_sys| intrax_control::telemetry::client_status_metrics(&st.snapshot()));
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
            tracing::info!("client credentials reloaded via SIGHUP; reconnecting");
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
}
