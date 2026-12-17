#![cfg(target_os = "linux")]

use std::io;
use std::io::Read as _;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use tokio_rustls::{TlsAcceptor, TlsConnector};

use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, TestCerts, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::linux::handshake::{client_handshake, server_handshake, server_handshake_prefixed};
use intrax_io::linux::ktls::{get_rec_seq, install_ktls, install_rx, install_tx};
use intrax_io::linux::record::{
  RECORD_TYPE_HANDSHAKE, ReceivedRecord, key_update_message, parse_key_update, recv_record,
  send_control_record,
};
use intrax_io::linux::split::{PrefixedStream, peek_client_hello};
use rustls::client::{ClientConfig, ClientConnectionData};
use rustls::kernel::KernelConnection;
use rustls::server::{ServerConfig, ServerConnectionData};
use rustls::{CipherSuite, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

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

#[allow(dead_code)]
async fn require_ktls_rekey() -> bool {
  let probe = intrax_io::linux::probe::probe().await;
  if !probe.ktls {
    eprintln!("skipping: kernel kTLS key-update support unavailable");
  }
  probe.ktls
}

fn build_configs(certs: &TestCerts, suite: CipherSuite) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
  #[allow(deprecated)]
  let mut provider = rustls::crypto::ring::default_provider();
  provider.cipher_suites.retain(|s| s.suite() == suite);
  let provider = Arc::new(provider);

  let mut roots = RootCertStore::empty();
  roots.add(certs.ca_der.clone()).unwrap();

  let mut server = ServerConfig::builder_with_provider(provider.clone())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_client_cert_verifier(
      rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        provider.clone(),
      )
      .build()
      .unwrap(),
    )
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )
    .unwrap();
  server.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec()];
  server.enable_secret_extraction = true;
  // 首版范围：不发票据，验证基本移交路径。
  server.send_tls13_tickets = 0;

  let mut client = ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(
      vec![certs.client_cert.clone()],
      certs.client_key.clone_key(),
    )
    .unwrap();
  client.alpn_protocols = vec![ALPN_DATA.to_vec()];
  client.enable_secret_extraction = true;
  client.enable_early_data = false;
  client.resumption = rustls::client::Resumption::disabled();

  (Arc::new(server), Arc::new(client))
}

async fn run_ktls_handoff_roundtrip(suite: CipherSuite) {
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs, suite);

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let (ready_tx, ready_rx) = oneshot::channel::<()>();

  let server_task = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    let handoff = tokio::time::timeout(Duration::from_secs(5), server_handshake(tcp, server_cfg))
      .await
      .expect("server handshake timeout")
      .expect("server handshake failed");
    let _kernel = handoff.kernel;
    let mut stream = handoff.stream;
    install_ktls(std::os::fd::AsRawFd::as_raw_fd(&stream), &handoff.secrets)
      .expect("server install ktls");
    let _ = ready_tx.send(());

    let expected_len = 200 * 1024usize;
    let mut got = vec![0u8; expected_len];
    stream.read_exact(&mut got).await.expect("server read");
    for (i, b) in got.iter().enumerate() {
      assert_eq!(*b, (i % 251) as u8, "server payload mismatch at {i}");
    }
    let reply: Vec<u8> = (0..64 * 1024).map(|i| (i % 239) as u8).collect();
    stream.write_all(&reply).await.expect("server write");
    stream.flush().await.expect("server flush");
  });

  let tcp = TcpStream::connect(addr).await.unwrap();
  let handoff = tokio::time::timeout(Duration::from_secs(5), client_handshake(tcp, client_cfg))
    .await
    .expect("client handshake timeout")
    .expect("client handshake failed");
  let _kernel = handoff.kernel;
  let mut stream = handoff.stream;
  install_ktls(std::os::fd::AsRawFd::as_raw_fd(&stream), &handoff.secrets)
    .expect("client install ktls");
  ready_rx.await.unwrap();

  let payload: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
  stream.write_all(&payload).await.expect("client write");
  stream.flush().await.expect("client flush");
  let mut reply = vec![0u8; 64 * 1024];
  stream.read_exact(&mut reply).await.expect("client read");
  for (i, b) in reply.iter().enumerate() {
    assert_eq!(*b, (i % 239) as u8, "client reply mismatch at {i}");
  }

  server_task.await.expect("server task panicked");
}

#[tokio::test]
async fn ktls_handoff_loopback_aes128_gcm() {
  if !require_ktls().await {
    return;
  }
  run_ktls_handoff_roundtrip(CipherSuite::TLS13_AES_128_GCM_SHA256).await;
}

#[tokio::test]
async fn ktls_handoff_loopback_aes256_gcm() {
  if !require_ktls().await {
    return;
  }
  run_ktls_handoff_roundtrip(CipherSuite::TLS13_AES_256_GCM_SHA384).await;
}

async fn ktls_pair(
  suite: CipherSuite,
) -> (
  TcpStream,
  KernelConnection<ServerConnectionData>,
  TcpStream,
  KernelConnection<ClientConnectionData>,
) {
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs, suite);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let handoff = server_handshake(tcp, server_cfg).await.unwrap();
    let kernel = handoff.kernel;
    let stream = handoff.stream;
    install_ktls(stream.as_raw_fd(), &handoff.secrets).unwrap();
    (stream, kernel)
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let handoff = client_handshake(tcp, client_cfg).await.unwrap();
    let kernel = handoff.kernel;
    let stream = handoff.stream;
    install_ktls(stream.as_raw_fd(), &handoff.secrets).unwrap();
    (stream, kernel)
  };

  let ((server_stream, server_kernel), (client_stream, client_kernel)) =
    tokio::join!(server_fut, client_fut);
  (server_stream, server_kernel, client_stream, client_kernel)
}

fn make_pipe() -> (OwnedFd, OwnedFd) {
  let mut fds = [0 as RawFd; 2];
  let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
  assert_eq!(rc, 0, "pipe2 failed: {}", io::Error::last_os_error());
  // SAFETY: pipe2 成功返回两个新 fd。
  unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn wait_fd(fd: RawFd, events: i16) {
  let mut pfd = libc::pollfd {
    fd,
    events,
    revents: 0,
  };
  loop {
    let rc = unsafe { libc::poll(&mut pfd, 1, 5_000) };
    if rc < 0 {
      let e = io::Error::last_os_error();
      if e.kind() == io::ErrorKind::Interrupted {
        continue;
      }
      panic!("poll failed: {e}");
    }
    assert!(rc > 0, "poll timed out on fd {fd}");
    assert!(
      pfd.revents & libc::POLLERR == 0 && pfd.revents & libc::POLLNVAL == 0,
      "poll error revents={:#x} on fd {fd}",
      pfd.revents
    );
    return;
  }
}

fn splice_once(src: RawFd, dst: RawFd, len: usize) -> usize {
  let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
  loop {
    let rc = unsafe {
      libc::splice(
        src,
        std::ptr::null_mut(),
        dst,
        std::ptr::null_mut(),
        len,
        flags,
      )
    };
    if rc < 0 {
      let e = io::Error::last_os_error();
      if e.kind() == io::ErrorKind::WouldBlock {
        return 0;
      }
      if e.kind() == io::ErrorKind::Interrupted {
        continue;
      }
      panic!("splice failed: {e}");
    }
    return rc as usize;
  }
}

fn splice_exact(src: RawFd, dst: RawFd, len: usize) {
  const CHUNK: usize = 32 * 1024;
  let (pr, pw) = make_pipe();
  let mut remaining = len;
  while remaining > 0 {
    let chunk = remaining.min(CHUNK);
    let mut have = 0usize;
    while have < chunk {
      let n = splice_once(src, pw.as_raw_fd(), chunk - have);
      if n == 0 {
        wait_fd(src, libc::POLLIN);
        continue;
      }
      have += n;
    }
    let mut left = have;
    while left > 0 {
      let n = splice_once(pr.as_raw_fd(), dst, left);
      if n == 0 {
        wait_fd(dst, libc::POLLOUT);
        continue;
      }
      left -= n;
    }
    remaining -= chunk;
  }
}

#[tokio::test]
async fn ktls_splice_bidirectional_aes128_gcm() {
  if !require_ktls().await {
    return;
  }
  let (server_stream, _server_kernel, client_stream, _client_kernel) =
    ktls_pair(CipherSuite::TLS13_AES_128_GCM_SHA256).await;

  let payload: Arc<Vec<u8>> = Arc::new((0..300 * 1024).map(|i| (i % 251) as u8).collect());
  let reply: Arc<Vec<u8>> = Arc::new((0..200 * 1024).map(|i| (i % 239) as u8).collect());

  // 模拟服务端外部访客 socket 对，与 kTLS 数据连接一样都是普通 TCP 明文 fd。
  let ext_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let ext_addr = ext_listener.local_addr().unwrap();
  let ext_peer_task = tokio::spawn({
    let payload = payload.clone();
    let reply = reply.clone();
    async move {
      let stream = TcpStream::connect(ext_addr).await.unwrap();
      let (mut r, mut w) = tokio::io::split(stream);
      let expected_payload = payload;
      let expected_reply = reply;
      let write_task = async move {
        w.write_all(&expected_payload).await.unwrap();
        w.flush().await.unwrap();
      };
      let read_task = async move {
        let mut got = vec![0u8; expected_reply.len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got.as_slice(), expected_reply.as_slice());
      };
      tokio::join!(write_task, read_task);
    }
  });

  let (ext_local, _) = ext_listener.accept().await.unwrap();
  let (local_kernel_fd, remote_kernel_fd) = (server_stream.as_raw_fd(), client_stream.as_raw_fd());

  let peer_task = tokio::spawn({
    let payload = payload.clone();
    let reply = reply.clone();
    async move {
      let (mut r, mut w) = tokio::io::split(client_stream);
      let read_task = async move {
        let mut got = vec![0u8; payload.len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got.as_slice(), payload.as_slice());
      };
      let write_task = async move {
        w.write_all(&reply).await.unwrap();
        w.flush().await.unwrap();
      };
      tokio::join!(read_task, write_task);
    }
  });

  let ext_fd = ext_local.as_raw_fd();
  let payload_len = payload.len();
  let reply_len = reply.len();
  let forward =
    tokio::task::spawn_blocking(move || splice_exact(ext_fd, local_kernel_fd, payload_len));
  let backward =
    tokio::task::spawn_blocking(move || splice_exact(local_kernel_fd, ext_fd, reply_len));

  forward.await.expect("forward splice task panicked");
  backward.await.expect("backward splice task panicked");
  ext_peer_task.await.unwrap();
  peer_task.await.unwrap();
  drop(ext_local);
  drop(server_stream);
  let _ = remote_kernel_fd;
}

#[tokio::test]
async fn ktls_key_update_and_control_record() {
  if !require_ktls_rekey().await {
    return;
  }
  let (mut server_stream, mut server_kernel, mut client_stream, mut client_kernel) =
    ktls_pair(CipherSuite::TLS13_AES_128_GCM_SHA256).await;
  let server_fd = server_stream.as_raw_fd();
  let client_fd = client_stream.as_raw_fd();

  let server_task = tokio::spawn(async move {
    let msg = key_update_message(false);
    send_control_record(server_fd, RECORD_TYPE_HANDSHAKE, &msg).unwrap();
    let (new_seq, new_secret) = server_kernel.update_tx_secret().unwrap();
    install_tx(server_fd, &new_secret, new_seq).unwrap();
    server_stream.write_all(b"after-key-update").await.unwrap();
    server_stream.flush().await.unwrap();
  });

  let received = tokio::task::spawn_blocking(move || {
    let mut buf = vec![0u8; 4096];
    recv_record(client_fd, &mut buf).unwrap()
  })
  .await
  .unwrap();
  let ReceivedRecord::Control {
    record_type,
    payload,
  } = received
  else {
    panic!("expected handshake control record, got {received:?}");
  };
  assert_eq!(record_type, RECORD_TYPE_HANDSHAKE);
  assert_eq!(
    parse_key_update(&payload),
    Some(false),
    "payload={payload:?}"
  );

  let (new_seq, new_secret) = client_kernel.update_rx_secret().unwrap();
  install_rx(client_fd, &new_secret, new_seq).unwrap();
  let mut got = [0u8; 16];
  client_stream.read_exact(&mut got).await.unwrap();
  assert_eq!(&got, b"after-key-update");
  server_task.await.unwrap();
}

#[tokio::test]
async fn ktls_key_update_requested_triggers_peer_response() {
  if !require_ktls_rekey().await {
    return;
  }
  let (mut server_stream, mut server_kernel, mut client_stream, mut client_kernel) =
    ktls_pair(CipherSuite::TLS13_AES_128_GCM_SHA256).await;
  let server_fd = server_stream.as_raw_fd();
  let client_fd = client_stream.as_raw_fd();

  let server_fut = async {
    send_control_record(server_fd, RECORD_TYPE_HANDSHAKE, &key_update_message(true)).unwrap();
    let (new_seq, new_secret) = server_kernel.update_tx_secret().unwrap();
    install_tx(server_fd, &new_secret, new_seq).unwrap();
    server_stream.write_all(b"srv1").await.unwrap();
    server_stream.flush().await.unwrap();

    let received = tokio::task::spawn_blocking(move || {
      let mut buf = vec![0u8; 4096];
      recv_record(server_fd, &mut buf).unwrap()
    })
    .await
    .unwrap();
    let ReceivedRecord::Control {
      record_type,
      payload,
    } = received
    else {
      panic!("expected client KeyUpdate, got {received:?}");
    };
    assert_eq!(record_type, RECORD_TYPE_HANDSHAKE);
    assert_eq!(parse_key_update(&payload), Some(false));
    let (new_seq, new_secret) = server_kernel.update_rx_secret().unwrap();
    install_rx(server_fd, &new_secret, new_seq).unwrap();

    let mut got = [0u8; 4];
    server_stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"cli1");
  };

  let client_fut = async {
    let received = tokio::task::spawn_blocking(move || {
      let mut buf = vec![0u8; 4096];
      recv_record(client_fd, &mut buf).unwrap()
    })
    .await
    .unwrap();
    let ReceivedRecord::Control {
      record_type,
      payload,
    } = received
    else {
      panic!("expected server KeyUpdate, got {received:?}");
    };
    assert_eq!(record_type, RECORD_TYPE_HANDSHAKE);
    assert_eq!(parse_key_update(&payload), Some(true));
    let (new_seq, new_secret) = client_kernel.update_rx_secret().unwrap();
    install_rx(client_fd, &new_secret, new_seq).unwrap();

    let mut got = [0u8; 4];
    client_stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"srv1");

    // request_update=true：发送下一条应用数据前先回应 KeyUpdate 并切换 TX 密钥。
    send_control_record(client_fd, RECORD_TYPE_HANDSHAKE, &key_update_message(false)).unwrap();
    let (new_seq, new_secret) = client_kernel.update_tx_secret().unwrap();
    install_tx(client_fd, &new_secret, new_seq).unwrap();
    client_stream.write_all(b"cli1").await.unwrap();
    client_stream.flush().await.unwrap();
  };

  tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn ktls_client_handles_legacy_peer_tickets_and_app_data() {
  if !require_ktls().await {
    return;
  }
  let certs = generate_test_certs();
  let server_cfg = server_tls_config(&certs).unwrap();
  let (_server_cfg_from_builder, client_cfg) =
    build_configs(&certs, CipherSuite::TLS13_AES_128_GCM_SHA256);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut tls = TlsAcceptor::from(server_cfg).accept(tcp).await.unwrap();
    tls.write_all(b"legacy-hello").await.unwrap();
    tls.flush().await.unwrap();
    let mut buf = [0u8; 5];
    tls.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"reply");
  };

  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let handoff = client_handshake(tcp, client_cfg).await.unwrap();
    let _kernel = handoff.kernel;
    let mut stream = handoff.stream;
    let fd = stream.as_raw_fd();
    install_ktls(fd, &handoff.secrets).unwrap();

    let (app, controls) = tokio::task::spawn_blocking(move || {
      let mut app = Vec::new();
      let mut controls = 0usize;
      while app.len() < b"legacy-hello".len() {
        let mut buf = vec![0u8; 4096];
        match recv_record(fd, &mut buf).unwrap() {
          ReceivedRecord::Control { record_type, .. } => {
            assert_eq!(record_type, RECORD_TYPE_HANDSHAKE);
            controls += 1;
          }
          ReceivedRecord::Application(payload) => app.extend_from_slice(&payload),
        }
      }
      (app, controls)
    })
    .await
    .unwrap();
    assert_eq!(app.as_slice(), b"legacy-hello");
    assert!(
      controls >= 1,
      "expected legacy NewSessionTicket control records"
    );

    stream.write_all(b"reply").await.unwrap();
    stream.flush().await.unwrap();
  };

  tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn ktls_rec_seq_exposes_record_budget_counter() {
  if !require_ktls().await {
    return;
  }
  let (mut server_stream, _server_kernel, mut client_stream, _client_kernel) =
    ktls_pair(CipherSuite::TLS13_AES_128_GCM_SHA256).await;
  let server_fd = server_stream.as_raw_fd();
  let client_fd = client_stream.as_raw_fd();
  let tx0 = get_rec_seq(server_fd, true).unwrap();
  let rx0 = get_rec_seq(client_fd, false).unwrap();

  let payload = vec![0x5au8; 40 * 1024];
  server_stream.write_all(&payload).await.unwrap();
  server_stream.flush().await.unwrap();
  let mut got = vec![0u8; payload.len()];
  client_stream.read_exact(&mut got).await.unwrap();
  assert_eq!(got, payload);

  let tx1 = get_rec_seq(server_fd, true).unwrap();
  let rx1 = get_rec_seq(client_fd, false).unwrap();
  assert!(tx1 > tx0, "TX rec_seq must advance: {tx0} -> {tx1}");
  assert!(rx1 > rx0, "RX rec_seq must advance: {rx0} -> {rx1}");
  assert_eq!(tx1 - tx0, rx1 - rx0, "TX/RX record counts differ");
  assert_eq!(tx1 - tx0, 3, "40 KiB should split into 3 TLS records");
}

#[tokio::test]
async fn ktls_clienthello_split_replays_to_unbuffered_data_handshake() {
  if !require_ktls().await {
    return;
  }
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs, CipherSuite::TLS13_AES_128_GCM_SHA256);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let (ready_tx, ready_rx) = oneshot::channel::<()>();

  let server_fut = async {
    let (mut tcp, _) = listener.accept().await.unwrap();
    let sniffed = peek_client_hello(&mut tcp).await.unwrap();
    assert!(sniffed.offers(ALPN_DATA));
    let handoff = server_handshake_prefixed(tcp, server_cfg, sniffed.prefix)
      .await
      .unwrap();
    let _kernel = handoff.kernel;
    let mut stream = handoff.stream;
    install_ktls(stream.as_raw_fd(), &handoff.secrets).unwrap();
    let _ = ready_tx.send(());
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    stream.write_all(b"world").await.unwrap();
    stream.flush().await.unwrap();
  };

  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let handoff = client_handshake(tcp, client_cfg).await.unwrap();
    let _kernel = handoff.kernel;
    let mut stream = handoff.stream;
    install_ktls(stream.as_raw_fd(), &handoff.secrets).unwrap();
    ready_rx.await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"world");
  };

  tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn ktls_clienthello_split_replays_to_tokio_rustls_control() {
  if !require_ktls().await {
    return;
  }
  let certs = generate_test_certs();
  let server_cfg = server_tls_config(&certs).unwrap();
  let client_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server_fut = async {
    let (mut tcp, _) = listener.accept().await.unwrap();
    let sniffed = peek_client_hello(&mut tcp).await.unwrap();
    assert!(sniffed.offers(ALPN_CONTROL));
    let prefixed = PrefixedStream::new(sniffed.prefix, tcp);
    let mut tls = TlsAcceptor::from(server_cfg)
      .accept(prefixed)
      .await
      .unwrap();
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    tls.write_all(b"pong").await.unwrap();
    tls.flush().await.unwrap();
  };

  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = "localhost".try_into().unwrap();
    let mut tls = TlsConnector::from(client_cfg)
      .connect(name, tcp)
      .await
      .unwrap();
    tls.write_all(b"ping").await.unwrap();
    tls.flush().await.unwrap();
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
  };

  tokio::join!(server_fut, client_fut);
}

fn splice_to_pipe(src: RawFd, pipe_w: RawFd, len: usize) -> usize {
  let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
  let mut total = 0usize;
  while total < len {
    wait_fd(src, libc::POLLIN);
    let rc = unsafe {
      libc::splice(
        src,
        std::ptr::null_mut(),
        pipe_w,
        std::ptr::null_mut(),
        len - total,
        flags,
      )
    };
    if rc < 0 {
      let e = io::Error::last_os_error();
      if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted {
        continue;
      }
      panic!("splice_to_pipe failed: {e}");
    }
    assert!(rc > 0, "unexpected EOF from kTLS socket");
    total += rc as usize;
  }
  total
}

#[tokio::test]
async fn ktls_splice_rx_control_record_returns_einval_and_recovers() {
  if !require_ktls_rekey().await {
    return;
  }
  let (mut server_stream, mut server_kernel, client_stream, mut client_kernel) =
    ktls_pair(CipherSuite::TLS13_AES_128_GCM_SHA256).await;
  let server_fd = server_stream.as_raw_fd();
  let client_fd = client_stream.as_raw_fd();
  let payload = b"payload-after-control";
  let payload_len = payload.len();

  let server_task = tokio::spawn(async move {
    let msg = key_update_message(false);
    send_control_record(server_fd, RECORD_TYPE_HANDSHAKE, &msg).unwrap();
    let (new_seq, new_secret) = server_kernel.update_tx_secret().unwrap();
    install_tx(server_fd, &new_secret, new_seq).unwrap();
    server_stream.write_all(payload).await.unwrap();
    server_stream.flush().await.unwrap();
  });

  let got = tokio::task::spawn_blocking(move || {
    let (pr, pw) = make_pipe();
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    let err = loop {
      wait_fd(client_fd, libc::POLLIN);
      let rc = unsafe {
        libc::splice(
          client_fd,
          std::ptr::null_mut(),
          pw.as_raw_fd(),
          std::ptr::null_mut(),
          4096,
          flags,
        )
      };
      if rc >= 0 {
        panic!("expected EINVAL for pending control record, got {rc}");
      }
      let e = io::Error::last_os_error();
      if e.kind() == io::ErrorKind::WouldBlock {
        continue;
      }
      break e;
    };
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL), "err={err:?}");

    let mut buf = vec![0u8; 4096];
    let received = recv_record(client_fd, &mut buf).unwrap();
    let ReceivedRecord::Control {
      record_type,
      payload,
    } = received
    else {
      panic!("expected control record, got {received:?}");
    };
    assert_eq!(record_type, RECORD_TYPE_HANDSHAKE);
    assert_eq!(parse_key_update(&payload), Some(false));

    let (new_seq, new_secret) = client_kernel.update_rx_secret().unwrap();
    install_rx(client_fd, &new_secret, new_seq).unwrap();

    let copied = splice_to_pipe(client_fd, pw.as_raw_fd(), payload_len);
    assert_eq!(copied, payload_len);
    drop(pw);
    let mut f = std::fs::File::from(pr);
    let mut got = vec![0u8; payload_len];
    f.read_exact(&mut got).unwrap();
    got
  })
  .await
  .unwrap();

  assert_eq!(got.as_slice(), payload);
  server_task.await.unwrap();
  drop(client_stream);
}
