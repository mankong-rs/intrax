use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use intrax_core::Transport;
use intrax_io::transport::{ControlAcceptor, DataAcceptor};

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
  let config_path = args.get(1).cloned().unwrap_or_else(|| "server.toml".into());
  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(run(&config_path))
}

async fn run(config_path: &str) -> Result<(), Box<dyn std::error::Error>> {
  let input = std::fs::read_to_string(config_path)?;
  let (config, transport) = intrax_control::config_file::parse_server_toml(&input)?;
  let metrics = Arc::new(intrax_metrics::MetricsRegistry::new());
  let dashboard_port = config.dashboard_port;

  let (control_acc, data_acc, addr) = match transport {
    Transport::Tcp => {
      let cfg = intrax_io::cert::server_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.tls_cert_path),
        Path::new(&config.tls_key_path),
      )?;
      let bind: SocketAddr = format!("{}:{}", config.bind, config.control_port).parse()?;
      let (c, d, a) = intrax_io::tcp::TcpAcceptor::bind(bind, cfg).await?;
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
      let (c, d, a) = intrax_io::quic::QuicAcceptor::bind(bind, cfg).await?;
      (
        Box::new(c) as Box<dyn ControlAcceptor>,
        Box::new(d) as Box<dyn DataAcceptor>,
        a,
      )
    }
  };
  if let Some(port) = dashboard_port {
    let m = metrics.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_dashboard::serve(port, m).await {
        eprintln!("dashboard error: {e}");
      }
    });
  }
  println!("intrax-server control listening on {addr}");
  let mut server = intrax_control::server::Server::new(config).with_metrics(metrics);
  // HTTPS 终结模式：面向公网访客的 TLS 接受器（不要求客户端证书）
  let (https_port, https_cert, https_key) = server.https_termination_params();
  if let Some(port) = https_port {
    let cert = intrax_io::cert::server_tls_config_visitor_from_pem(
      Path::new(&https_cert),
      Path::new(&https_key),
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(cert);
    server = server.with_tls_terminator(acceptor);
    println!("intrax-server https termination listening on :{port}");
  }
  server.run(control_acc, data_acc).await?;
  Ok(())
}
