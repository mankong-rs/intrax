#![cfg(target_os = "linux")]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

use intrax_io::cert::{ALPN_CONTROL, ALPN_DATA, TestCerts, generate_test_certs};
use intrax_io::linux::handshake::{client_handshake, server_handshake};
use intrax_io::linux::ktls::{install_ktls, install_tx};
use intrax_io::linux::record::{
  RECORD_TYPE_HANDSHAKE, ReceivedRecord, key_update_message, parse_key_update, recv_record,
  send_control_record,
};
use intrax_io::linux::stream::{KtlsTcpStream, SpliceRead};
use rustls::client::ClientConfig;
use rustls::kernel::KernelConnection;
use rustls::server::{ServerConfig, ServerConnectionData};
use rustls::{CipherSuite, RootCertStore};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

async fn require_ktls() -> bool {
  let probe = intrax_io::linux::probe::probe().await;
  if !probe.ktls {
    eprintln!("skipping: kernel kTLS key-update support unavailable");
  }
  probe.ktls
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

async fn raw_server_and_ktls_client() -> (
  TcpStream,
  KernelConnection<ServerConnectionData>,
  KtlsTcpStream,
) {
  let certs = generate_test_certs();
  let (server_cfg, client_cfg) = build_configs(&certs);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server_fut = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let handoff = server_handshake(tcp, server_cfg).await.unwrap();
    install_ktls(handoff.stream.as_raw_fd(), &handoff.secrets).unwrap();
    (handoff.stream, handoff.kernel)
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let handoff = client_handshake(tcp, client_cfg).await.unwrap();
    KtlsTcpStream::from_client(handoff).unwrap()
  };
  let ((server_sock, server_kernel), client) = tokio::join!(server_fut, client_fut);
  (server_sock, server_kernel, client)
}

fn make_pipe() -> (OwnedFd, OwnedFd) {
  let mut fds = [0 as libc::c_int; 2];
  let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
  assert_eq!(rc, 0);
  unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn read_pipe_exact(pr: &OwnedFd, len: usize) -> Vec<u8> {
  let mut out = vec![0u8; len];
  let mut off = 0usize;
  while off < len {
    let rc = unsafe {
      libc::read(
        pr.as_raw_fd(),
        out[off..].as_mut_ptr() as *mut libc::c_void,
        len - off,
      )
    };
    assert!(
      rc > 0,
      "pipe read failed: {}",
      std::io::Error::last_os_error()
    );
    off += rc as usize;
  }
  out
}

async fn rekey_and_consume_raw_control(
  server_sock: &mut TcpStream,
  server_kernel: &mut KernelConnection<ServerConnectionData>,
  client: &KtlsTcpStream,
  payload: &[u8],
) {
  let (seq, secret) = server_kernel.update_tx_secret().unwrap();
  let fd = server_sock.as_raw_fd();
  send_control_record(fd, RECORD_TYPE_HANDSHAKE, &key_update_message(false)).unwrap();
  install_tx(fd, &secret, seq).unwrap();
  server_sock.write_all(payload).await.unwrap();

  // 模拟上层只取走 KeyUpdate 控制记录但尚未安装新 RX 密钥：内核保持 key_update_pending，
  // 后续读取/splice 返回 EKEYEXPIRED，由 record driver 主动推进并恢复。
  let mut buf = [0u8; 4096];
  match recv_record(client.raw_fd(), &mut buf).unwrap() {
    ReceivedRecord::Control {
      record_type,
      payload: control,
    } => {
      assert_eq!(record_type, RECORD_TYPE_HANDSHAKE);
      assert_eq!(parse_key_update(&control), Some(false));
    }
    ReceivedRecord::Application(_) => panic!("expected KeyUpdate control record"),
  }
}

#[tokio::test]
async fn ekeyexpired_recovers_on_read_and_splice_paths() {
  if !require_ktls().await {
    return;
  }
  let payload = b"after-ekeyexpired-read";
  let (mut server_sock, mut server_kernel, client) = raw_server_and_ktls_client().await;
  rekey_and_consume_raw_control(&mut server_sock, &mut server_kernel, &client, payload).await;
  let mut got = vec![0u8; payload.len()];
  let mut off = 0usize;
  while off < got.len() {
    let n = client.read(&mut got[off..]).await.unwrap();
    assert!(n > 0, "unexpected EOF");
    off += n;
  }
  assert_eq!(&got, payload);
  let payload = b"after-ekeyexpired-splice";
  let (mut server_sock, mut server_kernel, client) = raw_server_and_ktls_client().await;
  rekey_and_consume_raw_control(&mut server_sock, &mut server_kernel, &client, payload).await;
  let (pr, pw) = make_pipe();
  let n = match client
    .splice_read_to_pipe(pw.as_raw_fd(), 1024)
    .await
    .unwrap()
  {
    SpliceRead::Data(n) => n,
    SpliceRead::Eof => panic!("unexpected EOF"),
  };
  assert_eq!(n, payload.len());
  assert_eq!(read_pipe_exact(&pr, n), payload);
}
