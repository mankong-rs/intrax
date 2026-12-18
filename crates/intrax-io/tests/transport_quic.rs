use intrax_core::msg::{Hello, Pong};
use intrax_core::{Capabilities, Message, ProtocolVersion, TunnelKey, TunnelSelector, TunnelType};

use intrax_io::cert::{generate_test_certs, quic_client_config, quic_server_config};
use intrax_io::quic::{QuicAcceptor, QuicDialer};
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

fn udp_key() -> TunnelKey {
  TunnelKey {
    tunnel_type: TunnelType::Udp,
    selector: TunnelSelector::Port(2222),
  }
}

#[tokio::test]
async fn quic_udp_datagram_echo() {
  let certs = generate_test_certs();
  let server_cfg = quic_server_config(&certs).unwrap();
  let client_cfg = quic_client_config(&certs).unwrap();

  let (mut control_acc, mut data_acc, addr) =
    QuicAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
      .await
      .unwrap();

  // 服务端：UDP 隧道走 QUIC 原生 datagram，按数据报边界回显。
  let server_task = tokio::spawn(async move {
    let mut control = control_acc.accept_control().await.unwrap();
    let _ = control.recv().await; // Hello
    let (sid, key, mut stream) = data_acc.accept_data().await.unwrap();
    assert_eq!(sid, 1);
    assert_eq!(key, udp_key());
    let mut buf = [0u8; 1024];
    // datagram 无 EOF，回显单个数据报后结束
    let n = stream.read(&mut buf).await.unwrap();
    stream.write(&buf[..n]).await.unwrap();
  });

  let dialer = QuicDialer {
    server_addr: addr,
    client_config: client_cfg,
  };
  let mut control = dialer.connect_control().await.unwrap();
  control.send(&hello()).await.unwrap();
  // 客户端以 UDP 类型打开数据通道 → 得到 datagram 承载的 DataStream
  let mut stream = control
    .open_data(1, &udp_key(), TunnelType::Udp)
    .await
    .unwrap();

  let payload = b"hello over quic datagram";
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

  server_task.await.unwrap();
}

#[tokio::test]
async fn quic_control_hello_round_trip() {
  let certs = generate_test_certs();
  let server_cfg = quic_server_config(&certs).unwrap();
  let client_cfg = quic_client_config(&certs).unwrap();

  let (mut control_acc, _data_acc, addr) =
    QuicAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
      .await
      .unwrap();

  let server_task = tokio::spawn(async move {
    let mut control = control_acc.accept_control().await.unwrap();
    let msg = control.recv().await.unwrap();
    assert_eq!(msg, hello());
    control.send(&Message::Pong(Pong { seq: 1 })).await.unwrap();
  });

  let dialer = QuicDialer {
    server_addr: addr,
    client_config: client_cfg,
  };
  let mut control = dialer.connect_control().await.unwrap();
  control.send(&hello()).await.unwrap();
  let msg = control.recv().await.unwrap();
  assert_eq!(msg, Message::Pong(Pong { seq: 1 }));

  server_task.await.unwrap();
}

#[tokio::test]
async fn quic_data_echo() {
  let certs = generate_test_certs();
  let server_cfg = quic_server_config(&certs).unwrap();
  let client_cfg = quic_client_config(&certs).unwrap();

  let (mut control_acc, mut data_acc, addr) =
    QuicAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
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

  let dialer = QuicDialer {
    server_addr: addr,
    client_config: client_cfg,
  };
  let mut control = dialer.connect_control().await.unwrap();
  control.send(&hello()).await.unwrap();
  let mut stream = control
    .open_data(1, &tcp_key(), TunnelType::Tcp)
    .await
    .unwrap();

  let payload = b"hello over quic";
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

#[tokio::test]
async fn quic_reload_rotates_server_cert_and_keeps_old_connection() {
  use intrax_core::msg::Pong;
  use intrax_io::cert::quic_client_config;
  use tokio::sync::oneshot;
  use tokio::time::Duration;

  let certs1 = generate_test_certs();
  let certs2 = generate_test_certs();
  let server_cfg = quic_server_config(&certs1).unwrap();
  let (mut control_acc, _data_acc, addr, reload) =
    QuicAcceptor::bind_with_reload("127.0.0.1:0".parse().unwrap(), server_cfg)
      .await
      .unwrap();

  let (ready_tx, ready_rx) = oneshot::channel::<()>();
  let server_task = tokio::spawn(async move {
    let mut c1 = control_acc.accept_control().await.unwrap();
    assert!(matches!(c1.recv().await.unwrap(), Message::Hello(_)));
    ready_rx.await.unwrap();
    c1.send(&Message::Pong(Pong { seq: 42 })).await.unwrap();
    let mut c2 = loop {
      match control_acc.accept_control().await {
        Ok(c) => break c,
        Err(_) => continue,
      }
    };
    assert!(matches!(c2.recv().await.unwrap(), Message::Hello(_)));
  });

  let old_dialer = QuicDialer {
    server_addr: addr,
    client_config: quic_client_config(&certs1).unwrap(),
  };
  let mut old_conn = old_dialer.connect_control().await.unwrap();
  old_conn.send(&hello()).await.unwrap();

  // 旋转 QUIC 服务端证书：新配置生效，旧连接保持，旧证书客户端的新连接失败
  reload.set_server_config(quic_server_config(&certs2).unwrap());
  let new_old_client = QuicDialer {
    server_addr: addr,
    client_config: quic_client_config(&certs1).unwrap(),
  };
  if let Ok(Ok(_)) =
    tokio::time::timeout(Duration::from_secs(3), new_old_client.connect_control()).await
  {
    panic!("old-CA client must not connect after QUIC cert rotation");
  }
  ready_tx.send(()).unwrap();
  let pong = tokio::time::timeout(Duration::from_secs(3), old_conn.recv())
    .await
    .unwrap()
    .unwrap();
  assert_eq!(pong, Message::Pong(Pong { seq: 42 }));

  let new_dialer = QuicDialer {
    server_addr: addr,
    client_config: quic_client_config(&certs2).unwrap(),
  };
  let mut new_conn = new_dialer.connect_control().await.unwrap();
  new_conn.send(&hello()).await.unwrap();
  server_task.await.unwrap();
}
