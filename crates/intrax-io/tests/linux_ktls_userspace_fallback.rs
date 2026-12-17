#![cfg(target_os = "linux")]
#![cfg(debug_assertions)]

use std::sync::Arc;

use intrax_io::cert::{ALPN_CONTROL, ALPN_DATA, TestCerts, generate_test_certs};
use intrax_io::linux::handshake::{
  ClientTls, ServerTls, client_tls, server_tls_prefixed, testing_force_userspace_fallbacks,
};
use rustls::client::ClientConfig;
use rustls::server::ServerConfig;
use rustls::{CipherSuite, RootCertStore};
use tokio::net::{TcpListener, TcpStream};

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

#[tokio::test]
async fn unbuffered_userspace_fallback_roundtrip_and_close_notify() {
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  testing_force_userspace_fallbacks(2);
  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    match server_tls_prefixed(tcp, server_cfg, Vec::new())
      .await
      .unwrap()
    {
      ServerTls::Userspace(s) => s,
      ServerTls::Ktls(_) => panic!("server must use forced userspace fallback"),
    }
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    match client_tls(tcp, client_cfg).await.unwrap() {
      ClientTls::Userspace(s) => s,
      ClientTls::Ktls(_) => panic!("client must use forced userspace fallback"),
    }
  };
  let (mut server, mut client) = tokio::join!(server_fut, client_fut);

  let payload: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
  let expected = payload.clone();
  let reader = tokio::spawn(async move {
    let mut got = vec![0u8; expected.len()];
    let mut off = 0usize;
    while off < got.len() {
      let n = client.read(&mut got[off..]).await.unwrap();
      assert!(n > 0, "unexpected EOF before payload complete");
      off += n;
    }
    assert_eq!(got, expected);
    let mut tail = [0u8; 8];
    assert_eq!(client.read(&mut tail).await.unwrap(), 0);
    client
  });

  server.write(&payload).await.unwrap();
  server.shutdown().await.unwrap();
  let mut client = reader.await.unwrap();

  let reply: Vec<u8> = (0..200 * 1024).map(|i| (i % 239) as u8).collect();
  let expected_reply = reply.clone();
  let reply_writer = tokio::spawn(async move {
    client.write(&reply).await.unwrap();
    client.shutdown().await.unwrap();
  });
  let mut got = vec![0u8; expected_reply.len()];
  let mut off = 0usize;
  while off < got.len() {
    let n = server.read(&mut got[off..]).await.unwrap();
    assert!(n > 0, "unexpected EOF before reply complete");
    off += n;
  }
  assert_eq!(got, expected_reply);
  let mut tail = [0u8; 8];
  assert_eq!(server.read(&mut tail).await.unwrap(), 0);
  reply_writer.await.unwrap();
}
