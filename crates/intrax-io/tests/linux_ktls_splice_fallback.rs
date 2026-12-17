#![cfg(target_os = "linux")]
#![cfg(debug_assertions)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use intrax_core::config::LimitSpec;
use intrax_io::cert::{ALPN_CONTROL, ALPN_DATA, TestCerts, generate_test_certs};
use intrax_io::limiter::Limiter;
use intrax_io::linux::handshake::{client_handshake, server_handshake};
use intrax_io::linux::splice_relay::{
  SpliceMeters, relay_splice, testing_force_s2t_fallback_once, testing_force_t2s_fallback_once,
};
use intrax_io::linux::stream::KtlsTcpStream;
use rustls::client::ClientConfig;
use rustls::server::ServerConfig;
use rustls::{CipherSuite, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

fn build_configs(certs: &TestCerts) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
  #[allow(deprecated)]
  let mut provider = rustls::crypto::ring::default_provider();
  provider
    .cipher_suites
    .retain(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256);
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

async fn stream_pair() -> (KtlsTcpStream, KtlsTcpStream) {
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs);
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

async fn run_scenario(payload_len: usize, reply_len: usize, arm: impl FnOnce()) {
  let (tunnel_local, tunnel_peer) = stream_pair().await;
  let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
  let reply: Vec<u8> = (0..reply_len).map(|i| (i % 239) as u8).collect();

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
    let payload = payload.clone();
    let reply = reply.clone();
    async move {
      let mut got = vec![0u8; payload.len()];
      let mut read = 0;
      while read < got.len() {
        let n = tunnel_peer.read(&mut got[read..]).await.unwrap();
        assert!(n > 0, "unexpected EOF before payload complete");
        read += n;
      }
      assert_eq!(got, payload);
      tunnel_peer.write_all(&reply).await.unwrap();
      tunnel_peer.shutdown().await.unwrap();
    }
  });

  let t2s = Arc::new(AtomicU64::new(0));
  let s2t = Arc::new(AtomicU64::new(0));
  let lim = Limiter::new(
    LimitSpec {
      daily_egress_bytes: reply.len() as u64 + 1,
      ..Default::default()
    },
    BTreeMap::new(),
  );
  let egress_handle = lim.handle_tunnel("tcp:1", intrax_io::limiter::now_unix());
  let meters = SpliceMeters {
    tunnel_to_socket: vec![t2s.clone()],
    socket_to_tunnel: vec![s2t.clone()],
    egress_handles: vec![egress_handle.clone()],
  };
  arm();
  relay_splice(&tunnel_local, ext_local, Vec::new(), meters)
    .await
    .unwrap();
  ext_task.await.unwrap();
  tunnel_task.await.unwrap();
  assert_eq!(t2s.load(Ordering::Relaxed), reply.len() as u64);
  assert_eq!(s2t.load(Ordering::Relaxed), payload.len() as u64);
  assert_eq!(
    egress_handle
      .status(intrax_io::limiter::now_unix())
      .used_today,
    reply.len() as u64
  );
}

#[tokio::test]
async fn splice_relay_falls_back_to_ktls_copy_midstream_preserving_pipe_data() {
  if !require_ktls().await {
    return;
  }
  // 两个方向分别注入“不支持 splice”：pipe 中已有未送达数据，验证排空后 copy 续传且计量/配额准确。
  run_scenario(220 * 1024, 180 * 1024, testing_force_t2s_fallback_once).await;
  run_scenario(230 * 1024, 170 * 1024, testing_force_s2t_fallback_once).await;
}
