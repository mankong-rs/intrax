use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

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

  let server_key = KeyPair::generate().unwrap();
  let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
  server_params
    .distinguished_name
    .push(DnType::CommonName, "intrax-test-server");
  let server_cert = server_params
    .signed_by(&server_key, &ca_cert, &ca_key)
    .unwrap();

  let client_key = KeyPair::generate().unwrap();
  let mut client_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
  client_params
    .distinguished_name
    .push(DnType::CommonName, "intrax-test-client");
  let client_cert = client_params
    .signed_by(&client_key, &ca_cert, &ca_key)
    .unwrap();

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

fn ensure_provider() {
  if rustls::crypto::CryptoProvider::get_default().is_none() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
  }
}

pub fn client_tls_config(certs: &TestCerts, alpn: &[u8]) -> Result<Arc<ClientConfig>, IoError> {
  ensure_provider();
  let roots = root_store(certs);
  let mut config = ClientConfig::builder()
    .with_root_certificates(roots)
    .with_client_auth_cert(
      vec![certs.client_cert.clone()],
      certs.client_key.clone_key(),
    )?;
  config.alpn_protocols = vec![alpn.to_vec()];
  Ok(Arc::new(config))
}

pub fn server_tls_config(certs: &TestCerts) -> Result<Arc<ServerConfig>, IoError> {
  ensure_provider();
  let roots = Arc::new(root_store(certs));
  let verifier = rustls::server::WebPkiClientVerifier::builder(roots)
    .build()
    .map_err(|e| IoError::Tls(e.to_string()))?;
  let mut config = ServerConfig::builder()
    .with_client_cert_verifier(verifier)
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )?;
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec()];
  Ok(Arc::new(config))
}

pub fn quic_client_config(certs: &TestCerts) -> Result<quinn::ClientConfig, IoError> {
  use quinn::crypto::rustls::QuicClientConfig;

  ensure_provider();
  let provider = rustls::crypto::aws_lc_rs::default_provider();
  let roots = root_store(certs);
  let mut inner = ClientConfig::builder_with_provider(provider.into())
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

  ensure_provider();
  let provider = rustls::crypto::aws_lc_rs::default_provider();
  let roots = Arc::new(root_store(certs));
  let verifier = rustls::server::WebPkiClientVerifier::builder(roots)
    .build()
    .map_err(|e| IoError::Tls(e.to_string()))?;
  let mut inner = ServerConfig::builder_with_provider(provider.into())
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
}
