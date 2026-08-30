use std::net::SocketAddr;
use std::path::Path;

use intrax_core::Transport;
use intrax_io::transport::Dialer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  tracing_subscriber::fmt()
    .with_env_filter(
      tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
    )
    .init();
  let args: Vec<String> = std::env::args().collect();
  let config_path = args.get(1).cloned().unwrap_or_else(|| "client.toml".into());
  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(run(&config_path))
}

async fn run(config_path: &str) -> Result<(), Box<dyn std::error::Error>> {
  let input = std::fs::read_to_string(config_path)?;
  let (config, transport) = intrax_control::config_file::parse_client_toml(&input)?;

  let dialer: Box<dyn Dialer> = match transport {
    Transport::Tcp => {
      let control_cfg = intrax_io::cert::client_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
        intrax_io::cert::ALPN_CONTROL,
      )?;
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
  println!("intrax-client connecting to {}", config.server_addr);
  let client = intrax_control::client::Client::new(config);
  client.run(dialer).await?;
  Ok(())
}
