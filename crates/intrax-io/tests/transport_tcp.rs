use intrax_core::msg::{Hello, Pong};
use intrax_core::{Capabilities, Message, ProtocolVersion, TunnelKey, TunnelSelector, TunnelType};

use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, DataAcceptor, Dialer};

fn hello() -> Message {
  Message::Hello(Hello {
    version: ProtocolVersion::CURRENT,
    token: "test-token".into(),
    capabilities: Capabilities::default(),
    client_id: None,
    client_version: None,
    client_platform: None,
    client_transport: None,
  })
}

fn tcp_key() -> TunnelKey {
  TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(2222),
  }
}

#[tokio::test]
async fn tcp_control_hello_round_trip() {
  let certs = generate_test_certs();
  let server_cfg = server_tls_config(&certs).unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();

  let (mut control_acc, _data_acc, addr) =
    TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
      .await
      .unwrap();

  let server_task = tokio::spawn(async move {
    let mut control = control_acc.accept_control().await.unwrap();
    let msg = control.recv().await.unwrap();
    assert_eq!(msg, hello());
    control.send(&Message::Pong(Pong { seq: 1 })).await.unwrap();
  });

  let dialer = TcpDialer {
    server_addr: addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };
  let mut control = dialer.connect_control().await.unwrap();
  control.send(&hello()).await.unwrap();
  let msg = control.recv().await.unwrap();
  assert_eq!(msg, Message::Pong(Pong { seq: 1 }));

  server_task.await.unwrap();
}

#[tokio::test]
async fn tcp_data_echo() {
  let certs = generate_test_certs();
  let server_cfg = server_tls_config(&certs).unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();

  let (mut control_acc, mut data_acc, addr) =
    TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
      .await
      .unwrap();

  let server_task = tokio::spawn(async move {
    let mut control = control_acc.accept_control().await.unwrap();
    let _ = control.recv().await; // Hello
    let (sid, key, mut stream) = data_acc.accept_data().await.unwrap();
    assert_eq!(sid, 1);
    assert_eq!(key, tcp_key());
    let mut buf = [0u8; 1024];
    loop {
      let n = stream.read(&mut buf).await.unwrap();
      if n == 0 {
        break;
      }
      stream.write(&buf[..n]).await.unwrap();
    }
    stream.shutdown().await.unwrap();
  });

  let dialer = TcpDialer {
    server_addr: addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };
  let mut control = dialer.connect_control().await.unwrap();
  control.send(&hello()).await.unwrap();
  let mut stream = control
    .open_data(1, &tcp_key(), TunnelType::Tcp)
    .await
    .unwrap();

  let payload = b"hello intrax";
  stream.write(payload).await.unwrap();
  let mut buf = [0u8; 64];
  let mut got = Vec::new();
  while got.len() < payload.len() {
    let n = stream.read(&mut buf).await.unwrap();
    if n == 0 {
      break;
    }
    got.extend_from_slice(&buf[..n]);
  }
  assert_eq!(&got[..], payload);
  stream.shutdown().await.unwrap();

  server_task.await.unwrap();
}
