#![cfg(target_os = "linux")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use intrax_io::cert::{ALPN_CONTROL, ALPN_DATA, TestCerts, generate_test_certs, server_tls_config};
use intrax_io::linux::handshake::{client_handshake, server_handshake};
use intrax_io::linux::splice_relay::{SpliceMeters, relay_splice};
use intrax_io::linux::stream::KtlsTcpStream;
use rustls::client::ClientConfig;
use rustls::server::ServerConfig;
use rustls::{CipherSuite, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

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

fn build_configs(
  certs: &TestCerts,
  suite: CipherSuite,
  tickets: usize,
) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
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
  server.send_tls13_tickets = tickets;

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

async fn stream_pair(suite: CipherSuite, tickets: usize) -> (KtlsTcpStream, KtlsTcpStream) {
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs, suite, tickets);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let handoff = server_handshake(tcp, server_cfg).await.unwrap();
    KtlsTcpStream::from_server(handoff).unwrap()
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let handoff = client_handshake(tcp, client_cfg).await.unwrap();
    KtlsTcpStream::from_client(handoff).unwrap()
  };

  tokio::join!(server_fut, client_fut)
}

#[tokio::test]
async fn probe_reports_ktls_and_splice_support() {
  let basic = intrax_io::linux::probe::probe_basic().await;
  let full = intrax_io::linux::probe::probe().await;
  eprintln!("linux probe basic={basic:?} full={full:?}");
  if !basic.ktls {
    eprintln!("skipping: kernel kTLS unavailable");
    return;
  }
  assert!(basic.ktls, "kTLS basic probe failed");
  assert!(basic.splice, "splice probe failed");
}

#[tokio::test]
async fn stream_roundtrip_and_close_notify() {
  if !require_ktls().await {
    return;
  }
  let (server, client) = stream_pair(CipherSuite::TLS13_AES_128_GCM_SHA256, 0).await;

  let payload: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
  let expected = payload.clone();
  let reader = tokio::spawn({
    let client = client;
    let expected_len = payload.len();
    async move {
      let mut got = vec![0u8; expected_len];
      let mut read = 0;
      while read < expected_len {
        let n = client.read(&mut got[read..]).await.unwrap();
        assert!(n > 0, "unexpected EOF before payload complete");
        read += n;
      }
      assert_eq!(got, expected);
      // server 已发送 close_notify：下一次 read 返回 EOF。
      let mut tail = [0u8; 8];
      let n = client.read(&mut tail).await.unwrap();
      assert_eq!(n, 0);
      client
    }
  });

  server.write_all(&payload).await.unwrap();
  server.shutdown().await.unwrap();
  let client = reader.await.unwrap();

  let reply = b"client-reply";
  let reply_reader = tokio::spawn({
    let client = client;
    async move {
      client.write_all(reply).await.unwrap();
      client.shutdown().await.unwrap();
      client
    }
  });
  let mut got = [0u8; 12];
  let mut read = 0;
  while read < got.len() {
    let n = server.read(&mut got[read..]).await.unwrap();
    assert!(n > 0, "unexpected EOF before client reply");
    read += n;
  }
  assert_eq!(&got, reply);
  let n = server.read(&mut [0u8; 4]).await.unwrap();
  assert_eq!(n, 0, "expected client close_notify");
  let _client = reply_reader.await.unwrap();
}

#[tokio::test]
async fn stream_handles_legacy_peer_tickets() {
  if !require_ktls().await {
    return;
  }
  let certs = generate_test_certs();
  let server_cfg = server_tls_config(&certs).unwrap();
  let (_builder_cfg, client_cfg) = build_configs(&certs, CipherSuite::TLS13_AES_128_GCM_SHA256, 2);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut tls = TlsAcceptor::from(server_cfg).accept(tcp).await.unwrap();
    tls.write_all(b"legacy-stream-data").await.unwrap();
    tls.flush().await.unwrap();
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let handoff = client_handshake(tcp, client_cfg).await.unwrap();
    let stream = KtlsTcpStream::from_client(handoff).unwrap();
    let mut got = [0u8; 18];
    let mut read = 0;
    while read < got.len() {
      let n = stream.read(&mut got[read..]).await.unwrap();
      assert!(n > 0, "unexpected EOF");
      read += n;
    }
    assert_eq!(&got, b"legacy-stream-data");
  };

  tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn stream_pair_aes256_gcm() {
  if !require_ktls().await {
    return;
  }
  let (server, client) = stream_pair(CipherSuite::TLS13_AES_256_GCM_SHA384, 0).await;
  let reader = tokio::spawn(async move {
    let mut got = vec![0u8; 64 * 1024];
    let mut read = 0;
    while read < got.len() {
      let n = client.read(&mut got[read..]).await.unwrap();
      assert!(n > 0);
      read += n;
    }
    got
  });
  let data: Vec<u8> = (0..64 * 1024).map(|i| (i % 239) as u8).collect();
  server.write_all(&data).await.unwrap();
  assert_eq!(reader.await.unwrap(), data);
}

#[tokio::test]
async fn splice_relay_bidirectional_half_close_and_meters() {
  if !require_ktls().await {
    return;
  }
  let (tunnel_local, tunnel_peer) = stream_pair(CipherSuite::TLS13_AES_128_GCM_SHA256, 0).await;
  let prefix = b"PREFIX:".to_vec();
  let payload: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
  let reply: Vec<u8> = (0..200 * 1024).map(|i| (i % 239) as u8).collect();
  let expected_s2t = prefix.len() + payload.len();
  let expected_t2s = reply.len();

  let ext_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let ext_addr = ext_listener.local_addr().unwrap();
  let ext_task = tokio::spawn({
    let payload = payload.clone();
    let reply = reply.clone();
    async move {
      let stream = TcpStream::connect(ext_addr).await.unwrap();
      let (mut r, mut w) = tokio::io::split(stream);
      let write_fut = async move {
        w.write_all(&payload).await.unwrap();
        w.flush().await.unwrap();
        w.shutdown().await.unwrap();
      };
      let read_fut = async move {
        let mut got = vec![0u8; reply.len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, reply);
      };
      tokio::join!(write_fut, read_fut);
    }
  });
  let (ext_local, _) = ext_listener.accept().await.unwrap();

  let tunnel_task = tokio::spawn({
    let prefix = prefix.clone();
    let payload = payload.clone();
    let reply = reply.clone();
    async move {
      let mut got = vec![0u8; expected_s2t];
      let mut read = 0;
      while read < got.len() {
        let n = tunnel_peer.read(&mut got[read..]).await.unwrap();
        assert!(n > 0, "unexpected EOF from splice tunnel");
        read += n;
      }
      assert_eq!(&got[..prefix.len()], prefix.as_slice());
      assert_eq!(&got[prefix.len()..], payload.as_slice());
      tunnel_peer.write_all(&reply).await.unwrap();
      tunnel_peer.shutdown().await.unwrap();
    }
  });

  let t2s = Arc::new(AtomicU64::new(0));
  let s2t = Arc::new(AtomicU64::new(0));
  let meters = SpliceMeters {
    tunnel_to_socket: vec![t2s.clone()],
    socket_to_tunnel: vec![s2t.clone()],
    egress_handles: Vec::new(),
  };
  relay_splice(&tunnel_local, ext_local, prefix, meters)
    .await
    .unwrap();
  ext_task.await.unwrap();
  tunnel_task.await.unwrap();
  assert_eq!(t2s.load(Ordering::Relaxed), expected_t2s as u64);
  assert_eq!(s2t.load(Ordering::Relaxed), expected_s2t as u64);
}
