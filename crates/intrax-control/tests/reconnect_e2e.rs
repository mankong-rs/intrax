use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use std::time::Duration;

use async_trait::async_trait;
use intrax_core::{ClientConfig, Transport};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::error::IoError;
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, ControlChannel, Dialer};

use intrax_control::client::Client;

/// 包装 Dialer，统计 connect_control 调用次数。
struct CountingDialer {
  inner: TcpDialer,
  count: Arc<AtomicUsize>,
}

#[async_trait]
impl Dialer for CountingDialer {
  async fn connect_control(&self) -> Result<Box<dyn ControlChannel>, IoError> {
    self.count.fetch_add(1, Ordering::SeqCst);
    self.inner.connect_control().await
  }
}

#[tokio::test]
async fn client_reconnects_after_server_drop() {
  let certs = generate_test_certs();
  let server_cfg = server_tls_config(&certs).unwrap();
  let (mut control_acc, _data_acc, addr) =
    TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
      .await
      .unwrap();

  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let count = Arc::new(AtomicUsize::new(0));

  let dialer = CountingDialer {
    inner: TcpDialer {
      server_addr: addr,
      control_config: control_cfg,
      data_config: data_cfg,
    },
    count: count.clone(),
  };

  let client_cfg = ClientConfig {
    server_addr: addr.ip().to_string(),
    server_port: addr.port(),
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![],
    ..Default::default()
  };
  tokio::spawn(async move {
    Client::new(client_cfg)
      .with_heartbeat(Duration::from_millis(50), Duration::from_millis(500))
      .run(Box::new(dialer))
      .await
  });

  // 服务端循环：接受 → 读 Hello → 回 HelloResponse → 立即粗暴断开
  // 客户端应在会话失败后自动重连（拨号次数持续增长）
  for round in 1..=3u32 {
    let mut control = control_acc.accept_control().await.unwrap();
    let _ = control.recv().await.unwrap(); // Hello
    // 不回包、直接丢弃连接 —— 模拟服务端崩溃/网络中断
    drop(control);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while count.load(Ordering::SeqCst) < (round + 1) as usize {
      assert!(
        tokio::time::Instant::now() < deadline,
        "no reconnect observed after round {round}"
      );
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
  }
  assert!(count.load(Ordering::SeqCst) >= 4);
}

#[tokio::test]
async fn edited_startup_tunnels_stay_edited_after_reconnect() {
  use intrax_control::client::{ClientCommand, ClientHandle, spec_id};
  use intrax_core::msg::{HelloResponse, TunnelOpened};
  use intrax_core::{Message, ProtocolVersion, TunnelSpec, TunnelType};

  fn tcp(port: u16) -> TunnelSpec {
    TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: port,
      public_port: Some(port),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }
  }
  async fn next(control: &mut dyn ControlChannel) -> Message {
    loop {
      let message = control.recv().await.unwrap();
      if let Message::Ping(ping) = message {
        control
          .send(&Message::Pong(intrax_core::msg::Pong { seq: ping.seq }))
          .await
          .unwrap();
      } else {
        return message;
      }
    }
  }
  async fn hello(control: &mut dyn ControlChannel) {
    assert!(matches!(next(control).await, Message::Hello(_)));
    control
      .send(&Message::HelloResponse(HelloResponse {
        negotiated_version: ProtocolVersion::CURRENT,
        session_id: 1,
        error: None,
        server_version: None,
        server_platform: None,
        mux_token: None,
      }))
      .await
      .unwrap();
  }
  async fn acknowledge(control: &mut dyn ControlChannel, spec: &TunnelSpec) {
    control
      .send(&Message::TunnelOpened(TunnelOpened {
        tunnel_key: spec_id(spec),
        error: None,
      }))
      .await
      .unwrap();
  }

  let certs = generate_test_certs();
  let (mut acceptor, _data, addr) = TcpAcceptor::bind(
    "127.0.0.1:0".parse().unwrap(),
    server_tls_config(&certs).unwrap(),
  )
  .await
  .unwrap();
  let dialer = TcpDialer {
    server_addr: addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
  let handle = ClientHandle::new(tx);
  let client = Client::new(ClientConfig {
    token: "t".into(),
    tunnels: vec![tcp(2222), tcp(3333)],
    ..ClientConfig::default()
  })
  .with_commands(rx);
  let task = tokio::spawn(async move { client.run(Box::new(dialer)).await });
  let result = tokio::time::timeout(Duration::from_secs(8), async {
    let mut control = acceptor.accept_control().await.unwrap();
    hello(control.as_mut()).await;
    for _ in 0..2 {
      let Message::OpenTunnel(open) = next(control.as_mut()).await else {
        panic!("expected registration")
      };
      acknowledge(control.as_mut(), &open.spec).await;
    }
    handle
      .send(ClientCommand::UpdateTunnel(
        spec_id(&tcp(2222)).unwrap(),
        tcp(4444),
      ))
      .unwrap();
    handle.remove_tunnel(spec_id(&tcp(3333)).unwrap()).unwrap();
    assert!(matches!(
      next(control.as_mut()).await,
      Message::TunnelClosed(_)
    ));
    let Message::OpenTunnel(open) = next(control.as_mut()).await else {
      panic!("expected updated tunnel")
    };
    assert_eq!(open.spec.public_port, Some(4444));
    acknowledge(control.as_mut(), &open.spec).await;
    assert!(matches!(
      next(control.as_mut()).await,
      Message::TunnelClosed(_)
    ));
    handle.reconnect();
    drop(control);
    let mut control = acceptor.accept_control().await.unwrap();
    hello(control.as_mut()).await;
    let Message::OpenTunnel(open) = next(control.as_mut()).await else {
      panic!("expected registration after reconnect")
    };
    assert_eq!(open.spec.public_port, Some(4444));
    acknowledge(control.as_mut(), &open.spec).await;
    assert!(
      tokio::time::timeout(Duration::from_millis(200), next(control.as_mut()))
        .await
        .is_err(),
      "old startup tunnels were registered again"
    );
  })
  .await;
  task.abort();
  let _ = task.await;
  result.unwrap();
}
