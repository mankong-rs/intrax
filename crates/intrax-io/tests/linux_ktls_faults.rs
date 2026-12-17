#![cfg(target_os = "linux")]
#![cfg(debug_assertions)]

use std::sync::Arc;

use intrax_io::cert::{ALPN_CONTROL, ALPN_DATA, TestCerts, generate_test_certs};
use intrax_io::linux::handshake::{
  ClientHandoff, ServerHandoff, client_handshake, server_handshake,
};
use intrax_io::linux::ktls::{HandoffStage, testing_inject_handoff_fault};
use intrax_io::linux::stream::KtlsTcpStream;
use rustls::client::ClientConfig;
use rustls::server::ServerConfig;
use rustls::{CipherSuite, RootCertStore};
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

async fn handoff_pair() -> (ClientHandoff, ServerHandoff) {
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    server_handshake(tcp, server_cfg).await.unwrap()
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    client_handshake(tcp, client_cfg).await.unwrap()
  };
  tokio::join!(client_fut, server_fut)
}

async fn assert_stage_failure(stage: HandoffStage, expected: &str) {
  let (client_handoff, server_handoff) = handoff_pair().await;
  testing_inject_handoff_fault(stage);
  let err = KtlsTcpStream::from_client(client_handoff)
    .err()
    .expect("injected fault must fail handoff");
  let msg = err.to_string();
  assert!(
    msg.contains(expected) && msg.contains("injected"),
    "unexpected error for {stage:?}: {msg}"
  );
  drop(server_handoff);
}

#[tokio::test]
async fn handoff_faults_report_stage_and_close_connection() {
  if !require_ktls().await {
    return;
  }
  assert_stage_failure(HandoffStage::Ulp, "Ulp").await;
  assert_stage_failure(HandoffStage::Tx, "Tx").await;
  assert_stage_failure(HandoffStage::Rx, "Rx").await;

  // Extract 失败发生在 handshake 内部：连接对象未被消费，直接返回错误。
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  testing_inject_handoff_fault(HandoffStage::Extract);
  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    server_handshake(tcp, server_cfg).await
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    client_handshake(tcp, client_cfg).await
  };
  let (client_res, server_res) = tokio::join!(client_fut, server_fut);
  let err = client_res.err().expect("injected extract failure");
  assert!(err.to_string().contains("injected"), "{err}");
  let _ = server_res;
}
