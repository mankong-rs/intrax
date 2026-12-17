#![cfg(target_os = "linux")]

use intrax_core::TunnelType;
use intrax_core::config::{LinuxConfig, LinuxToggle};
use intrax_core::tunnel::{TunnelKey, TunnelSelector};
use intrax_io::cert::{
  ALPN_CONTROL, client_data_tls_config, client_tls_config, generate_test_certs,
  server_data_tls_config, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::ControlAcceptor;
use intrax_io::transport::DataAcceptor;
use intrax_io::transport::Dialer;
use tokio::net::TcpListener;

#[allow(dead_code)]
async fn require_ktls() -> bool {
  let probe = intrax_io::linux::probe::probe_basic().await;
  if !probe.ktls {
    eprintln!("skipping: kernel kTLS unavailable");
  }
  probe.ktls
}

#[allow(dead_code)]
async fn require_ktls_splice() -> bool {
  let probe = intrax_io::linux::probe::probe_basic().await;
  if !probe.ktls || !probe.splice {
    eprintln!("skipping: kernel kTLS/splice unavailable ({probe:?})");
  }
  probe.ktls && probe.splice
}

#[tokio::test]
async fn ktls_transport_control_and_data_flow() {
  if !require_ktls().await {
    return;
  }
  let certs = generate_test_certs();
  let client_control = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let client_data = client_data_tls_config(&certs).unwrap();
  let server_control = server_tls_config(&certs).unwrap();
  let server_data = server_data_tls_config(&certs).unwrap();

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  drop(listener);

  let linux_cfg = LinuxConfig {
    ktls: LinuxToggle::Auto,
    zero_copy: LinuxToggle::Off,
  };
  let (mut control_acc, mut data_acc, bound) = TcpAcceptor::bind_with_linux(
    "127.0.0.1:0".parse().unwrap(),
    server_control,
    Some(server_data),
    linux_cfg,
  )
  .await
  .unwrap();
  assert_ne!(bound.port(), 0);
  let _ = addr;

  let key = TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(12222),
  };
  let key_server = key.clone();

  let server_fut = async {
    let _control = control_acc.accept_control().await.unwrap();
    let (stream_id, tunnel_key, mut ds) = data_acc.accept_data().await.unwrap();
    assert_eq!(stream_id, 7);
    assert_eq!(tunnel_key, key_server);
    assert!(
      ds.ktls_stream().is_some(),
      "expected kTLS-backed data stream"
    );
    let mut buf = [0u8; 5];
    let mut read = 0;
    while read < buf.len() {
      let n = ds.read(&mut buf[read..]).await.unwrap();
      assert!(n > 0);
      read += n;
    }
    assert_eq!(&buf, b"hello");
    ds.write(b"world").await.unwrap();
    ds.shutdown().await.unwrap();
  };

  let client_fut = async {
    let dialer = TcpDialer {
      server_addr: bound,
      control_config: client_control,
      data_config: client_data,
    };
    let mut control = dialer.connect_control().await.unwrap();
    let mut stream = control.open_data(7, &key, TunnelType::Tcp).await.unwrap();
    stream.write(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    let mut read = 0;
    while read < buf.len() {
      let n = stream.read(&mut buf[read..]).await.unwrap();
      assert!(n > 0);
      read += n;
    }
    assert_eq!(&buf, b"world");
    stream.shutdown().await.unwrap();
    control
  };

  let (_server, _client) = tokio::join!(server_fut, client_fut);
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn userspace_fallback_transport_control_and_data_flow() {
  let certs = generate_test_certs();
  let client_control = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let client_data = client_data_tls_config(&certs).unwrap();
  let server_control = server_tls_config(&certs).unwrap();
  let server_data = server_data_tls_config(&certs).unwrap();

  let linux_cfg = LinuxConfig {
    ktls: LinuxToggle::Auto,
    zero_copy: LinuxToggle::Off,
  };
  let (mut control_acc, mut data_acc, bound) = TcpAcceptor::bind_with_linux(
    "127.0.0.1:0".parse().unwrap(),
    server_control,
    Some(server_data),
    linux_cfg,
  )
  .await
  .unwrap();

  let key = TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(12223),
  };
  let key_server = key.clone();

  intrax_io::linux::handshake::testing_force_userspace_fallbacks(2);
  let server_fut = async {
    let _control = control_acc.accept_control().await.unwrap();
    let (stream_id, tunnel_key, mut ds) = data_acc.accept_data().await.unwrap();
    assert_eq!(stream_id, 8);
    assert_eq!(tunnel_key, key_server);
    assert!(
      ds.ktls_stream().is_none(),
      "forced fallback must not expose a kTLS stream"
    );
    let mut buf = [0u8; 5];
    let mut read = 0;
    while read < buf.len() {
      let n = ds.read(&mut buf[read..]).await.unwrap();
      assert!(n > 0);
      read += n;
    }
    assert_eq!(&buf, b"hello");
    ds.write(b"world").await.unwrap();
    ds.shutdown().await.unwrap();
  };

  let client_fut = async {
    let dialer = TcpDialer {
      server_addr: bound,
      control_config: client_control,
      data_config: client_data,
    };
    let mut control = dialer.connect_control().await.unwrap();
    let mut stream = control.open_data(8, &key, TunnelType::Tcp).await.unwrap();
    stream.write(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    let mut read = 0;
    while read < buf.len() {
      let n = stream.read(&mut buf[read..]).await.unwrap();
      assert!(n > 0);
      read += n;
    }
    assert_eq!(&buf, b"world");
    stream.shutdown().await.unwrap();
    control
  };

  let (_server, _client) = tokio::join!(server_fut, client_fut);
}
