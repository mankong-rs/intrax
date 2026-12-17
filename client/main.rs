use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use intrax_control::state::ClientState;
use intrax_core::{ClientConfig, Transport};
use intrax_io::transport::Dialer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args: Vec<String> = std::env::args().collect();
  let config_path = args.get(1).cloned().unwrap_or_else(|| "client.toml".into());
  let input = std::fs::read_to_string(&config_path)?;
  let (config, _) = intrax_control::config_file::parse_client_toml(&input)?;

  let state = Arc::new(ClientState::new());
  state.set_client_id(config.client_id.clone());
  state.set_endpoint(
    &config.server_addr,
    config.server_port,
    transport_str(&config.transport),
  );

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

  if let Some(port) = config.dashboard_port {
    let bind = config
      .dashboard_bind
      .clone()
      .unwrap_or_else(|| "127.0.0.1".to_string());
    let token = config.dashboard_token.clone();
    let st = state.clone();
    let mgr = Arc::new(intrax_client_dashboard::ClientManager::new(
      std::path::PathBuf::from(&config_path),
      config.tunnels.clone(),
      handle.clone(),
    ));
    let sr = shutdown_rx.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_client_dashboard::serve(&bind, port, st, token, Some(mgr), sr).await {
        tracing::error!("client dashboard error: {e}");
      }
    });
  }

  let dialer: Box<dyn Dialer> = match config.transport {
    Transport::Tcp => {
      let control_cfg = intrax_io::cert::client_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
        intrax_io::cert::ALPN_CONTROL,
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
          intrax_io::cert::client_data_tls_config_from_pem(
            Path::new(&config.ca_cert_path),
            Path::new(&config.client_cert_path),
            Path::new(&config.client_key_path),
          )?
        } else {
          config.linux.zero_copy = intrax_core::config::LinuxToggle::Off;
          intrax_io::cert::client_tls_config_from_pem(
            Path::new(&config.ca_cert_path),
            Path::new(&config.client_cert_path),
            Path::new(&config.client_key_path),
            intrax_io::cert::ALPN_DATA,
          )?
        }
      } else {
        intrax_io::cert::client_tls_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.client_cert_path),
          Path::new(&config.client_key_path),
          intrax_io::cert::ALPN_DATA,
        )?
      };
      #[cfg(not(target_os = "linux"))]
      let data_cfg = intrax_io::cert::client_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
        intrax_io::cert::ALPN_DATA,
      )?;
      let addr: SocketAddr = format!("{}:{}", config.server_addr, config.server_port).parse()?;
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
      let addr: SocketAddr = format!("{}:{}", config.server_addr, config.server_port).parse()?;
      Box::new(intrax_io::quic::QuicDialer {
        server_addr: addr,
        client_config: client_cfg,
      })
    }
  };
  state.set_linux_config(config.linux);
  tracing::info!("intrax-client connecting to {}", config.server_addr);
  let client = intrax_control::client::Client::new(config)
    .with_state(state)
    .with_commands(cmd_rx);
  let mut sr = shutdown_rx.clone();
  tokio::select! {
    r = client.run(dialer) => { r?; }
    _ = sr.changed() => { tracing::info!("client shutting down"); }
  }
  Ok(())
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
