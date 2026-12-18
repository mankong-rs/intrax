use std::net::SocketAddr;
use std::sync::Arc;

use intrax_control::state::ClientState;
use intrax_core::capability::{Capabilities, EXT_DATA_MUX};
use intrax_core::config::DataMuxMode;
use intrax_core::msg::{Hello, Message};
use intrax_core::mux::{
  MUX_ERR_AUTH, MUX_ERR_UNKNOWN_STREAM, MUX_INITIAL_CONNECTION_WINDOW, MuxBind, MuxFrame,
  MuxFrameType, MuxStreamDecoder, decode_u32, encode_open_payload,
};
use intrax_core::version::ProtocolVersion;
use intrax_core::{
  ClientConfig, ServerConfig, Transport, TunnelKey, TunnelSelector, TunnelSpec, TunnelType,
};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, ALPN_MUX, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::Dialer;
use intrax_metrics::RuntimeMetrics;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use intrax_control::client::Client;
use intrax_control::server::Server;

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

async fn echo_service(addr: SocketAddr) {
  let listener = TcpListener::bind(addr).await.unwrap();
  loop {
    let (mut s, _) = listener.accept().await.unwrap();
    tokio::spawn(async move {
      let mut buf = [0u8; 8192];
      loop {
        let n = match s.read(&mut buf).await {
          Ok(0) | Err(_) => break,
          Ok(n) => n,
        };
        if s.write_all(&buf[..n]).await.is_err() {
          break;
        }
      }
    });
  }
}

async fn wait_echo(port: u16, payload: Vec<u8>) {
  let expected = payload.clone();
  for _ in 0..300 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await {
      let write_payload = payload.clone();
      let write_task = tokio::spawn(async move {
        s.write_all(&write_payload).await.unwrap();
        s.shutdown().await.unwrap();
        s
      });
      let mut s = write_task.await.unwrap();
      let mut got = vec![0u8; expected.len()];
      if s.read_exact(&mut got).await.is_ok() && got == expected {
        return;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("mux tunnel echo failed for {} bytes", expected.len());
}

struct E2eHandles {
  runtime: Arc<RuntimeMetrics>,
  state: Arc<ClientState>,
  client_task: JoinHandle<Result<(), intrax_io::error::IoError>>,
}

async fn setup_and_echo(
  server_mux: DataMuxMode,
  client_mux: DataMuxMode,
  concurrent: usize,
) -> E2eHandles {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  tokio::spawn(echo_service(local_addr));
  let public_port = free_port().await;

  let server_cfg = ServerConfig {
    token: "mux-test".into(),
    data_mux: server_mux,
    data_mux_connections: 4,
    data_mux_streams: 64,
    ..ServerConfig::default()
  };
  let runtime = Arc::new(RuntimeMetrics::new());
  tokio::spawn(
    Server::new(server_cfg)
      .with_runtime_metrics(runtime.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "mux-test".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    data_mux: client_mux,
    data_mux_connections: 4,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: Some(public_port),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let state = Arc::new(ClientState::new());
  let client_task = tokio::spawn(
    Client::new(client_cfg)
      .with_state(state.clone())
      .run(Box::new(dialer)),
  );

  // 等待公网端口打开
  let mut ready = false;
  for _ in 0..300 {
    if TcpStream::connect(("127.0.0.1", public_port)).await.is_ok() {
      ready = true;
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(ready, "public port did not open");

  let mut tasks = Vec::new();
  for i in 0..concurrent {
    let payload: Vec<u8> = (0..(96 * 1024 + i * 1000))
      .map(|j| ((j * 31 + i * 17) % 251) as u8)
      .collect();
    tasks.push(tokio::spawn(async move {
      wait_echo(public_port, payload).await;
    }));
  }
  for t in tasks {
    t.await.unwrap();
  }
  let mut flows_ok = false;
  for _ in 0..200 {
    let cstatus = state.snapshot();
    if cstatus
      .tunnels
      .iter()
      .any(|t| t.total_flows >= concurrent as u64 && t.active_flows == 0)
    {
      flows_ok = true;
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  }
  assert!(
    flows_ok,
    "client tunnel flow counters did not converge: {:?}",
    state.snapshot().tunnels
  );
  E2eHandles {
    runtime,
    state,
    client_task,
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_mux_e2e_echo_multiple_streams() {
  let handles = setup_and_echo(DataMuxMode::Auto, DataMuxMode::Auto, 3).await;
  let snap = handles.runtime.snapshot();
  assert!(
    snap.mux_connections_total >= 1,
    "expected mux data connection, snapshot={snap:?}"
  );
  assert!(
    snap.mux_streams_total >= 3,
    "expected mux logical streams, snapshot={snap:?}"
  );
  assert_eq!(snap.mux_auth_failures_total, 0);

  let cstatus = handles.state.snapshot();
  assert!(cstatus.mux.enabled, "client mux should be enabled");
  assert!(
    cstatus.mux.connections >= 1,
    "client mux connections={}",
    cstatus.mux.connections
  );
  assert!(
    cstatus.mux.streams_opened >= 3,
    "client mux streams={}",
    cstatus.mux.streams_opened
  );
  assert_eq!(cstatus.mux.fallback_total, 0);

  // 断开控制会话后，服务端应关闭该会话全部 mux 连接并释放计数
  handles.client_task.abort();
  let mut closed = false;
  for _ in 0..100 {
    let snap = handles.runtime.snapshot();
    if snap.mux_connections_active == 0 && snap.sessions_online == 0 {
      closed = true;
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(
    closed,
    "mux connection was not released on session disconnect"
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_client_falls_back_when_server_mux_off() {
  let handles = setup_and_echo(DataMuxMode::Off, DataMuxMode::Auto, 2).await;
  let snap = handles.runtime.snapshot();
  assert_eq!(snap.mux_connections_total, 0);
  assert_eq!(snap.mux_streams_total, 0);
  let cstatus = handles.state.snapshot();
  assert!(!cstatus.mux.enabled);
  assert_eq!(cstatus.mux.streams_opened, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_mux_rejects_invalid_bind_token() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let runtime = Arc::new(RuntimeMetrics::new());
  let server_cfg = ServerConfig {
    token: "mux-auth".into(),
    data_mux: DataMuxMode::Auto,
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_runtime_metrics(runtime.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let mux_client_cfg = client_tls_config(&certs, ALPN_MUX).unwrap();
  let tcp = TcpStream::connect(ctrl_addr).await.unwrap();
  let connector = TlsConnector::from(mux_client_cfg);
  let name = ServerName::try_from("localhost").unwrap();
  let mut tls = connector.connect(name, tcp).await.unwrap();
  let bind = MuxBind {
    session_id: 999,
    token: [0u8; 16],
    max_streams: 512,
    initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
  };
  let frame = MuxFrame::new(0, MuxFrameType::Bind, 0, bind.encode());
  tls.write_all(&frame.encode().unwrap()).await.unwrap();
  tls.flush().await.unwrap();
  let mut dec = MuxStreamDecoder::new();
  let mut buf = [0u8; 256];
  let response = loop {
    if let Some(f) = dec.try_next().unwrap() {
      break f;
    }
    let n = tls.read(&mut buf).await.unwrap();
    assert!(n > 0, "server closed without Goaway");
    dec.push(&buf[..n]);
  };
  assert_eq!(response.kind, MuxFrameType::Goaway);
  assert_eq!(
    intrax_core::mux::decode_u32(&response.payload).unwrap(),
    MUX_ERR_AUTH
  );
  let snap = runtime.snapshot();
  assert_eq!(snap.mux_auth_failures_total, 1);
  assert_eq!(snap.mux_connections_total, 0);
  assert_eq!(snap.mux_connections_active, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_mux_rejects_unknown_pending_stream_before_open_ack() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let runtime = Arc::new(RuntimeMetrics::new());
  let server_cfg = ServerConfig {
    token: "mux-pending".into(),
    data_mux: DataMuxMode::Auto,
    data_mux_connections: 4,
    data_mux_streams: 64,
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_runtime_metrics(runtime.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let mut control = dialer.connect_control().await.unwrap();
  let mut caps = Capabilities::default();
  caps.transports.insert(Transport::Tcp);
  caps.tunnel_types.insert(TunnelType::Tcp);
  caps.extensions.insert(EXT_DATA_MUX);
  control
    .send(&Message::Hello(Hello {
      version: ProtocolVersion::CURRENT,
      token: "mux-pending".into(),
      capabilities: caps,
      client_id: None,
      client_version: None,
      client_platform: None,
      client_transport: Some("tcp".into()),
    }))
    .await
    .unwrap();
  let resp = match control.recv().await.unwrap() {
    Message::HelloResponse(r) => r,
    other => panic!("expected HelloResponse, got {other:?}"),
  };
  assert!(resp.error.is_none());
  let mux_token = resp.mux_token.expect("server should advertise mux token");
  let session_id = resp.session_id;

  let mux_tls = client_tls_config(&certs, ALPN_MUX).unwrap();
  let connector = TlsConnector::from(mux_tls);
  let name = ServerName::try_from("localhost").unwrap();
  let mut tls = connector
    .connect(name, TcpStream::connect(ctrl_addr).await.unwrap())
    .await
    .unwrap();
  let bind = MuxBind {
    session_id,
    token: mux_token,
    max_streams: 64,
    initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
  };
  let bind_frame = MuxFrame::new(0, MuxFrameType::Bind, 0, bind.encode());
  tls.write_all(&bind_frame.encode().unwrap()).await.unwrap();
  let forged_stream_id = 4242u32;
  let forged_key = TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(65000),
  };
  let open = MuxFrame::new(
    forged_stream_id,
    MuxFrameType::Open,
    0,
    encode_open_payload(&forged_key),
  );
  tls.write_all(&open.encode().unwrap()).await.unwrap();
  tls.flush().await.unwrap();

  let mut dec = MuxStreamDecoder::new();
  let mut buf = [0u8; 512];
  let mut saw_bind_ack = false;
  let reset_code = tokio::time::timeout(std::time::Duration::from_secs(5), async {
    'frames: loop {
      // 一次 read 可能同时收到 BindAck 与 Reset，必须先排空解码缓冲再等待下一次读取。
      while let Some(frame) = dec.try_next().unwrap() {
        match frame.kind {
          MuxFrameType::BindAck => saw_bind_ack = true,
          MuxFrameType::OpenAck => panic!("server must not OpenAck unknown pending stream"),
          MuxFrameType::Reset => {
            assert_eq!(frame.stream_id, forged_stream_id);
            break 'frames Some(decode_u32(&frame.payload).unwrap());
          }
          MuxFrameType::Goaway => panic!("unexpected Goaway during test"),
          _ => {}
        }
      }
      let n = tls.read(&mut buf).await.unwrap();
      assert!(n > 0, "server closed without Reset");
      dec.push(&buf[..n]);
    }
  })
  .await
  .expect("waiting for Reset timed out");
  assert!(saw_bind_ack, "server should BindAck valid session/token");
  assert_eq!(reset_code, Some(MUX_ERR_UNKNOWN_STREAM));
  let snap = runtime.snapshot();
  assert_eq!(snap.mux_auth_failures_total, 0);
  assert_eq!(snap.mux_streams_total, 0);
  assert_eq!(snap.mux_connections_active, 1);
}
