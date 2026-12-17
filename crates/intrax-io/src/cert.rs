use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CipherSuite, ClientConfig, RootCertStore, ServerConfig};

use crate::error::IoError;

pub const ALPN_CONTROL: &[u8] = b"intrax-ctl";
pub const ALPN_DATA: &[u8] = b"intrax-data";
pub const ALPN_QUIC: &[u8] = b"intrax-quic";

pub struct TestCerts {
  pub ca_der: CertificateDer<'static>,
  pub server_cert: CertificateDer<'static>,
  pub server_key: PrivateKeyDer<'static>,
  pub client_cert: CertificateDer<'static>,
  pub client_key: PrivateKeyDer<'static>,
}

pub fn generate_test_certs() -> TestCerts {
  let ca_key = KeyPair::generate().unwrap();
  let mut ca_params = CertificateParams::default();
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "intrax-test-ca");
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_cert = ca_params.self_signed(&ca_key).unwrap();
  let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

  let server_key = KeyPair::generate().unwrap();
  let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
  server_params
    .distinguished_name
    .push(DnType::CommonName, "intrax-test-server");
  let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();

  let client_key = KeyPair::generate().unwrap();
  let mut client_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
  client_params
    .distinguished_name
    .push(DnType::CommonName, "intrax-test-client");
  let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

  TestCerts {
    ca_der: ca_cert.der().clone(),
    server_cert: server_cert.der().clone(),
    server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
    client_cert: client_cert.der().clone(),
    client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
  }
}

fn root_store(certs: &TestCerts) -> RootCertStore {
  let mut roots = RootCertStore::empty();
  roots.add(certs.ca_der.clone()).unwrap();
  roots
}

/// 项目统一使用 ring（避免 aws-lc-rs 的 cmake/C 构建依赖）。
/// rustls 0.23.48+ 将 ring provider 标记为 deprecated（缺少后量子算法），
/// 这里显式传入配置并复用同一实例，避免依赖进程级默认 provider。
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
  static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
  PROVIDER
    .get_or_init(|| {
      #[allow(deprecated)]
      Arc::new(rustls::crypto::ring::default_provider())
    })
    .clone()
}

pub fn client_tls_config(certs: &TestCerts, alpn: &[u8]) -> Result<Arc<ClientConfig>, IoError> {
  let roots = root_store(certs);
  let mut config = ClientConfig::builder_with_provider(crypto_provider())
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_client_auth_cert(
      vec![certs.client_cert.clone()],
      certs.client_key.clone_key(),
    )?;
  config.alpn_protocols = vec![alpn.to_vec()];
  Ok(Arc::new(config))
}

pub fn server_tls_config(certs: &TestCerts) -> Result<Arc<ServerConfig>, IoError> {
  let provider = crypto_provider();
  let roots = Arc::new(root_store(certs));
  let verifier =
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
      .build()
      .map_err(|e| IoError::Tls(e.to_string()))?;
  let mut config = ServerConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .with_client_cert_verifier(verifier)
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )?;
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec()];
  Ok(Arc::new(config))
}

/// 测试用 kTLS 数据连接客户端配置（TLS 1.3 AES-GCM + secret extraction）。
pub fn client_data_tls_config(certs: &TestCerts) -> Result<Arc<ClientConfig>, IoError> {
  let roots = root_store(certs);
  let mut config = ClientConfig::builder_with_provider(ktls_data_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(
      vec![certs.client_cert.clone()],
      certs.client_key.clone_key(),
    )?;
  config.alpn_protocols = vec![ALPN_DATA.to_vec()];
  config.enable_secret_extraction = true;
  config.enable_early_data = false;
  config.resumption = rustls::client::Resumption::disabled();
  Ok(Arc::new(config))
}

/// 测试用 kTLS 数据连接服务端配置（TLS 1.3 AES-GCM + secret extraction）。
pub fn server_data_tls_config(certs: &TestCerts) -> Result<Arc<ServerConfig>, IoError> {
  let provider = ktls_data_provider();
  let roots = Arc::new(root_store(certs));
  let verifier =
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
      .build()
      .map_err(|e| IoError::Tls(e.to_string()))?;
  let mut config = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_client_cert_verifier(verifier)
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )?;
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec()];
  config.enable_secret_extraction = true;
  config.send_tls13_tickets = 0;
  Ok(Arc::new(config))
}

pub fn quic_client_config(certs: &TestCerts) -> Result<quinn::ClientConfig, IoError> {
  use quinn::crypto::rustls::QuicClientConfig;

  let roots = root_store(certs);
  let mut inner = ClientConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(
      vec![certs.client_cert.clone()],
      certs.client_key.clone_key(),
    )?;
  inner.alpn_protocols = vec![ALPN_QUIC.to_vec()];
  let quic = QuicClientConfig::try_from(inner).map_err(|e| IoError::Quic(format!("{e:?}")))?;
  let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
  cfg.transport_config(Arc::new(quinn::TransportConfig::default()));
  Ok(cfg)
}

pub fn quic_server_config(certs: &TestCerts) -> Result<quinn::ServerConfig, IoError> {
  use quinn::crypto::rustls::QuicServerConfig;

  let provider = crypto_provider();
  let roots = Arc::new(root_store(certs));
  let verifier =
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
      .build()
      .map_err(|e| IoError::Tls(e.to_string()))?;
  let mut inner = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_client_cert_verifier(verifier)
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )?;
  inner.alpn_protocols = vec![ALPN_QUIC.to_vec()];
  let quic = QuicServerConfig::try_from(inner).map_err(|e| IoError::Quic(format!("{e:?}")))?;
  Ok(quinn::ServerConfig::with_crypto(Arc::new(quic)))
}

pub fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, IoError> {
  let data = fs::read(path).map_err(IoError::Io)?;
  let certs = CertificateDer::pem_slice_iter(&data)
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| IoError::Tls(format!("invalid PEM in {}: {e}", path.display())))?;
  if certs.is_empty() {
    return Err(IoError::Tls(format!(
      "no certificates in {}",
      path.display()
    )));
  }
  Ok(certs)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, IoError> {
  let data = fs::read(path).map_err(IoError::Io)?;
  PrivateKeyDer::from_pem_slice(&data)
    .map_err(|e| IoError::Tls(format!("no private key in {}: {e}", path.display())))
}

fn root_store_from_path(path: &Path) -> Result<RootCertStore, IoError> {
  let mut roots = RootCertStore::empty();
  for c in load_cert_chain(path)? {
    roots.add(c).map_err(|e| IoError::Tls(e.to_string()))?;
  }
  Ok(roots)
}

pub fn client_tls_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
  alpn: &[u8],
) -> Result<Arc<ClientConfig>, IoError> {
  let roots = root_store_from_path(ca_path)?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ClientConfig::builder_with_provider(crypto_provider())
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_client_auth_cert(certs, key)?;
  config.alpn_protocols = vec![alpn.to_vec()];
  Ok(Arc::new(config))
}

pub fn server_tls_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<Arc<ServerConfig>, IoError> {
  let provider = crypto_provider();
  let roots = Arc::new(root_store_from_path(ca_path)?);
  let verifier =
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
      .build()
      .map_err(|e| IoError::Tls(e.to_string()))?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ServerConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)?;
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec()];
  Ok(Arc::new(config))
}

/// kTLS 数据连接专用 provider：只保留已验证的 TLS 1.3 AES-GCM 套件。
fn ktls_data_provider() -> Arc<rustls::crypto::CryptoProvider> {
  static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
  PROVIDER
    .get_or_init(|| {
      let mut provider = (*crypto_provider()).clone();
      provider.cipher_suites.retain(|suite| {
        matches!(
          suite.suite(),
          CipherSuite::TLS13_AES_128_GCM_SHA256 | CipherSuite::TLS13_AES_256_GCM_SHA384
        )
      });
      Arc::new(provider)
    })
    .clone()
}

/// kTLS 数据连接服务端 TLS 配置：TLS 1.3 AES-GCM、开启 secret extraction、禁发票据。
pub fn server_data_tls_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<Arc<ServerConfig>, IoError> {
  let provider = ktls_data_provider();
  let roots = Arc::new(root_store_from_path(ca_path)?);
  let verifier =
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
      .build()
      .map_err(|e| IoError::Tls(e.to_string()))?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)?;
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec()];
  config.enable_secret_extraction = true;
  config.send_tls13_tickets = 0;
  Ok(Arc::new(config))
}

/// kTLS 数据连接客户端 TLS 配置：TLS 1.3 AES-GCM、开启 secret extraction、禁用恢复/0-RTT。
pub fn client_data_tls_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<Arc<ClientConfig>, IoError> {
  let roots = root_store_from_path(ca_path)?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ClientConfig::builder_with_provider(ktls_data_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(certs, key)?;
  config.alpn_protocols = vec![ALPN_DATA.to_vec()];
  config.enable_secret_extraction = true;
  config.enable_early_data = false;
  config.resumption = rustls::client::Resumption::disabled();
  Ok(Arc::new(config))
}

/// 面向公网访客的服务端 TLS 配置（HTTPS 终结模式）：仅服务端认证，不校验客户端证书。
pub fn server_tls_config_visitor_from_pem(
  cert_path: &Path,
  key_path: &Path,
) -> Result<Arc<ServerConfig>, IoError> {
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let config = ServerConfig::builder_with_provider(crypto_provider())
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
  Ok(Arc::new(config))
}

/// QUIC 传输参数：开启原生 datagram（UDP 隧道承载用）。
fn quic_transport_with_datagrams() -> Arc<quinn::TransportConfig> {
  let mut t = quinn::TransportConfig::default();
  // 开启原生 datagram（UDP 隧道承载用）。单包上限 loopback 足够；跨网受路径 MTU 限制。
  t.datagram_receive_buffer_size(Some(60000));
  t.datagram_send_buffer_size(60000);
  Arc::new(t)
}

pub fn quic_client_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<quinn::ClientConfig, IoError> {
  use quinn::crypto::rustls::QuicClientConfig;

  let roots = root_store_from_path(ca_path)?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut inner = ClientConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(certs, key)?;
  inner.alpn_protocols = vec![ALPN_QUIC.to_vec()];
  let quic = QuicClientConfig::try_from(inner).map_err(|e| IoError::Quic(format!("{e:?}")))?;
  let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
  cfg.transport_config(quic_transport_with_datagrams());
  Ok(cfg)
}

pub fn quic_server_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<quinn::ServerConfig, IoError> {
  use quinn::crypto::rustls::QuicServerConfig;

  let provider = crypto_provider();
  let roots = Arc::new(root_store_from_path(ca_path)?);
  let verifier =
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
      .build()
      .map_err(|e| IoError::Tls(e.to_string()))?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut inner = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)?;
  inner.alpn_protocols = vec![ALPN_QUIC.to_vec()];
  let quic = QuicServerConfig::try_from(inner).map_err(|e| IoError::Quic(format!("{e:?}")))?;
  let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
  cfg.transport_config(quic_transport_with_datagrams());
  Ok(cfg)
}

pub fn gencert_files(dir: &Path) -> Result<String, IoError> {
  std::fs::create_dir_all(dir).map_err(IoError::Io)?;
  let certs = generate_test_certs();
  let write = |name: &str, der: &[u8], kind: &str| -> Result<(), IoError> {
    let p = pem::Pem::new(kind, der);
    std::fs::write(dir.join(name), pem::encode(&p).into_bytes()).map_err(IoError::Io)
  };
  write("ca.crt", certs.ca_der.as_ref(), "CERTIFICATE")?;
  write("server.crt", certs.server_cert.as_ref(), "CERTIFICATE")?;
  write(
    "server.key",
    &private_key_der_bytes(&certs.server_key),
    "PRIVATE KEY",
  )?;
  write("client.crt", certs.client_cert.as_ref(), "CERTIFICATE")?;
  write(
    "client.key",
    &private_key_der_bytes(&certs.client_key),
    "PRIVATE KEY",
  )?;
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_nanos())
    .unwrap_or(0);
  let token = format!("{now:032x}-{:04x}", std::process::id());
  std::fs::write(dir.join("token.txt"), token.as_bytes()).map_err(IoError::Io)?;
  Ok(token)
}

fn private_key_der_bytes(key: &PrivateKeyDer<'_>) -> Vec<u8> {
  match key {
    PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
    PrivateKeyDer::Sec1(k) => k.secret_sec1_der().to_vec(),
    PrivateKeyDer::Pkcs1(k) => k.secret_pkcs1_der().to_vec(),
    _ => Vec::new(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn certs_generate_and_configs_build() {
    let certs = generate_test_certs();
    assert!(client_tls_config(&certs, ALPN_CONTROL).is_ok());
    assert!(server_tls_config(&certs).is_ok());
    assert!(quic_client_config(&certs).is_ok());
    assert!(quic_server_config(&certs).is_ok());
  }

  #[test]
  fn pem_round_trip_configs_build() {
    let dir = std::env::temp_dir().join(format!("intrax-cert-test-{}", std::process::id()));
    let token = gencert_files(&dir).unwrap();
    assert!(!token.is_empty());
    assert!(dir.join("ca.crt").exists());
    assert!(dir.join("server.crt").exists());
    assert!(dir.join("client.key").exists());

    assert!(
      client_tls_config_from_pem(
        &dir.join("ca.crt"),
        &dir.join("client.crt"),
        &dir.join("client.key"),
        ALPN_CONTROL
      )
      .is_ok()
    );
    assert!(
      server_tls_config_from_pem(
        &dir.join("ca.crt"),
        &dir.join("server.crt"),
        &dir.join("server.key")
      )
      .is_ok()
    );
    assert!(
      quic_client_config_from_pem(
        &dir.join("ca.crt"),
        &dir.join("client.crt"),
        &dir.join("client.key")
      )
      .is_ok()
    );
    assert!(
      quic_server_config_from_pem(
        &dir.join("ca.crt"),
        &dir.join("server.crt"),
        &dir.join("server.key")
      )
      .is_ok()
    );
    let _ = std::fs::remove_dir_all(&dir);
  }
}
