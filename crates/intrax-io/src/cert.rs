use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use rcgen::{
  BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
  ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
  PKCS_ECDSA_P384_SHA384, PKCS_ED25519, SerialNumber,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CipherSuite, ClientConfig, RootCertStore, ServerConfig};
use serde::Serialize;
use time::OffsetDateTime;

use crate::error::IoError;

pub const ALPN_CONTROL: &[u8] = b"intrax-ctl";
pub const ALPN_DATA: &[u8] = b"intrax-data";
/// 数据面多路复用专用 ALPN（协议 v1.3）。
pub const ALPN_MUX: &[u8] = b"intrax-mux";
pub const ALPN_QUIC: &[u8] = b"intrax-quic";
/// 网关 HTTPS 终结 ALPN（HTTP/2 优先，保留 HTTP/1.1 fallback）。
pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP3: &[u8] = b"h3";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";
/// v0.15：客户端一次性注册/证书轮换专用 ALPN（独立 TCP 监听，不进入控制/数据面）。
pub const ALPN_ENROLL: &[u8] = b"intrax-enroll";

/// 证书剩余有效期 <= 30 天时产生 warming 告警（不阻止启动/就绪，除非已过期）。
pub const CERT_EXPIRY_WARN_DAYS: i64 = 30;

/// 证书有效期摘要（脱敏：不包含路径、私钥或证书原文）。
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct CertificateInfo {
  pub kind: String,
  pub subject: Option<String>,
  pub issuer: Option<String>,
  pub not_before: Option<i64>,
  pub not_after: Option<i64>,
  pub days_remaining: Option<i64>,
  pub expired: bool,
  pub expiring_soon: bool,
  pub error: Option<String>,
}

impl CertificateInfo {
  fn error(kind: &str, message: String) -> Self {
    Self {
      kind: kind.to_string(),
      error: Some(message),
      ..Default::default()
    }
  }

  pub fn is_healthy(&self) -> bool {
    self.error.is_none() && !self.expired
  }
}

fn now_unix() -> i64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0)
}

fn inspect_certificate_at(kind: &str, path: &Path, now: i64) -> CertificateInfo {
  let certs = match load_cert_chain(path) {
    Ok(certs) => certs,
    Err(e) => return CertificateInfo::error(kind, e.to_string()),
  };
  let Some(first) = certs.first() else {
    return CertificateInfo::error(kind, "empty certificate chain".into());
  };
  inspect_certificate_der_at(kind, first.as_ref(), now)
}

/// Inspect a peer certificate after the caller has verified its TLS chain/name.
pub fn inspect_certificate_der(kind: &str, der: &[u8]) -> CertificateInfo {
  inspect_certificate_der_at(kind, der, now_unix())
}

fn inspect_certificate_der_at(kind: &str, der: &[u8], now: i64) -> CertificateInfo {
  let (_, cert) = match x509_parser::parse_x509_certificate(der) {
    Ok(parsed) => parsed,
    Err(e) => return CertificateInfo::error(kind, format!("parse certificate: {e}")),
  };
  let not_before = cert.validity().not_before.timestamp();
  let not_after = cert.validity().not_after.timestamp();
  let remaining = not_after - now;
  let expired = remaining <= 0;
  let days_remaining = remaining.div_euclid(86_400);
  let expiring_soon = !expired && remaining <= CERT_EXPIRY_WARN_DAYS * 86_400;
  CertificateInfo {
    kind: kind.to_string(),
    subject: Some(cert.subject().to_string()),
    issuer: Some(cert.issuer().to_string()),
    not_before: Some(not_before),
    not_after: Some(not_after),
    days_remaining: Some(days_remaining),
    expired,
    expiring_soon,
    error: None,
  }
}

/// DNS-01 orders require every requested identifier in the leaf SAN extension.
pub fn certificate_has_dns_names(path: &Path, names: &[String]) -> bool {
  let Ok(chain) = load_cert_chain(path) else {
    return false;
  };
  let Some(leaf) = chain.first() else {
    return false;
  };
  let Ok((_, cert)) = x509_parser::parse_x509_certificate(leaf.as_ref()) else {
    return false;
  };
  let Ok(Some(san)) = cert.subject_alternative_name() else {
    return false;
  };
  names.iter().all(|name| san.value.general_names.iter().any(|item| {
    matches!(item, x509_parser::extensions::GeneralName::DNSName(value) if value.eq_ignore_ascii_case(name))
  }))
}

/// 计算任意字节的 SHA-256（64 位小写 hex）。
pub fn sha256_hex(data: &[u8]) -> String {
  let digest = ring::digest::digest(&ring::digest::SHA256, data);
  let mut out = String::with_capacity(64);
  for b in digest.as_ref() {
    use std::fmt::Write as _;
    let _ = write!(out, "{b:02x}");
  }
  out
}

/// 计算 DER 证书的 SHA-256 指纹（64 位小写 hex）。
pub fn fingerprint_sha256_der(der: &[u8]) -> String {
  sha256_hex(der)
}

/// 从证书链取叶子证书 SHA-256 指纹。
pub fn fingerprint_sha256_certs(certs: Option<&[CertificateDer<'static>]>) -> Option<String> {
  certs
    .and_then(|c| c.first())
    .map(|c| fingerprint_sha256_der(c.as_ref()))
}

/// v0.15：Enrollment 签发客户端证书时的错误分类（映射到对外 `csr_invalid` / 内部错误）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientCertIssueError {
  InvalidCsr(String),
  UnsupportedKey(String),
  InvalidCa(String),
  Crypto(String),
}

impl fmt::Display for ClientCertIssueError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidCsr(m) => write!(f, "invalid CSR: {m}"),
      Self::UnsupportedKey(m) => write!(f, "unsupported client key: {m}"),
      Self::InvalidCa(m) => write!(f, "invalid CA signer: {m}"),
      Self::Crypto(m) => write!(f, "certificate signing failed: {m}"),
    }
  }
}

impl std::error::Error for ClientCertIssueError {}

/// v0.15：签发结果（指纹为证书 DER 的 SHA-256 小写 hex）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedClientCert {
  pub cert_pem: String,
  pub fingerprint_sha256: String,
  pub not_before: u64,
  pub not_after: u64,
}

fn allowed_client_key_alg(alg: &rcgen::SignatureAlgorithm) -> bool {
  alg == &PKCS_ECDSA_P256_SHA256 || alg == &PKCS_ECDSA_P384_SHA384 || alg == &PKCS_ED25519
}

/// 限制私钥文件权限为仅属主可读写/执行（Unix 0600）；非 Unix 为 no-op。
pub fn restrict_private_file(path: &Path) -> Result<(), IoError> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(IoError::Io)?;
  }
  #[cfg(not(unix))]
  {
    let _ = path;
  }
  Ok(())
}

/// 校验 CA 私钥文件权限：Unix 上组/其他用户不得有任何权限位；其他平台跳过。
pub fn check_ca_key_permissions(path: &Path) -> Result<(), String> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path).map_err(|e| format!("read CA key metadata: {e}"))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
      return Err(format!(
        "CA key permissions {mode:o} are too open (expected 0600 / no group or other bits)"
      ));
    }
  }
  #[cfg(not(unix))]
  {
    let _ = path;
  }
  Ok(())
}

/// 校验 CA 证书与私钥：CA 约束、有效期、支持的算法以及公私钥匹配。
pub fn validate_ca_signer_files(ca_cert_path: &Path, ca_key_path: &Path) -> Result<(), String> {
  let cert_text =
    fs::read_to_string(ca_cert_path).map_err(|e| format!("read CA certificate: {e}"))?;
  let key_text = fs::read_to_string(ca_key_path).map_err(|e| format!("read CA key: {e}"))?;
  validate_ca_signer_pem(&cert_text, &key_text)
}

pub fn validate_ca_signer_pem(ca_cert_pem: &str, ca_key_pem: &str) -> Result<(), String> {
  let certs = CertificateDer::pem_slice_iter(ca_cert_pem.as_bytes())
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| format!("parse CA certificate PEM: {e}"))?;
  let Some(leaf) = certs.first() else {
    return Err("CA certificate PEM contains no certificate".into());
  };
  let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
    .map_err(|e| format!("parse CA certificate: {e}"))?;
  let is_ca = cert
    .basic_constraints()
    .map_err(|e| format!("parse CA basicConstraints: {e}"))?
    .is_some_and(|bc| bc.value.ca);
  if !is_ca {
    return Err("CA certificate is not a CA (basicConstraints CA=false/missing)".into());
  }
  if !cert.validity().is_valid() {
    return Err("CA certificate is expired or not yet valid".into());
  }
  let key = KeyPair::from_pem(ca_key_pem).map_err(|e| format!("parse CA key: {e}"))?;
  if !allowed_client_key_alg(key.algorithm()) {
    return Err(format!(
      "unsupported CA key algorithm {:?} (expected ECDSA P-256/P-384 or Ed25519)",
      key.algorithm()
    ));
  }
  if cert
    .tbs_certificate
    .subject_pki
    .subject_public_key
    .data
    .as_ref()
    != key.public_key_raw()
  {
    return Err("CA private key does not match CA certificate".into());
  }
  // 确认 rcgen 能按现有 CA 证书构造 issuer（subject/aki/key usage 解析）。
  let issuer_key = KeyPair::from_pem(ca_key_pem).map_err(|e| format!("parse CA key: {e}"))?;
  Issuer::from_ca_cert_pem(ca_cert_pem, issuer_key).map_err(|e| format!("load CA issuer: {e}"))?;
  Ok(())
}

/// v0.15：校验证书 PEM 与私钥 PEM 配对（用于客户端凭据原子替换前验证）。
pub fn validate_cert_key_pair(cert_pem: &str, key_pem: &str) -> Result<(), String> {
  let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| format!("parse certificate PEM: {e}"))?;
  let Some(leaf) = certs.first() else {
    return Err("certificate PEM contains no certificate".into());
  };
  let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
    .map_err(|e| format!("parse certificate: {e}"))?;
  let key = KeyPair::from_pem(key_pem).map_err(|e| format!("parse private key: {e}"))?;
  if cert
    .tbs_certificate
    .subject_pki
    .subject_public_key
    .data
    .as_ref()
    != key.public_key_raw()
  {
    return Err("private key does not match certificate".into());
  }
  Ok(())
}

/// 本地生成客户端 P-256 私钥与仅含 CN=client_id 的 CSR；返回 (key_pem, csr_pem)。
pub fn generate_client_key_and_csr(client_id: &str) -> Result<(String, String), String> {
  let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
    .map_err(|e| format!("generate client key: {e}"))?;
  let mut params = CertificateParams::default();
  params.distinguished_name = DistinguishedName::new();
  params
    .distinguished_name
    .push(DnType::CommonName, client_id);
  params.is_ca = IsCa::NoCa;
  params.subject_alt_names.clear();
  params.key_usages.clear();
  params.extended_key_usages.clear();
  let csr = params
    .serialize_request(&key)
    .map_err(|e| format!("build CSR: {e}"))?;
  let csr_pem = csr.pem().map_err(|e| format!("encode CSR PEM: {e}"))?;
  Ok((key.serialize_pem(), csr_pem))
}

fn random_cert_serial() -> Result<[u8; 16], ClientCertIssueError> {
  use ring::rand::{SecureRandom, SystemRandom};
  let mut serial = [0u8; 16];
  SystemRandom::new()
    .fill(&mut serial)
    .map_err(|_| ClientCertIssueError::Crypto("random unavailable".into()))?;
  serial[0] &= 0x7f;
  if serial.iter().all(|b| *b == 0) {
    serial[15] = 1;
  }
  Ok(serial)
}

/// 从 CSR 签发仅用于客户端认证的叶子证书（忽略/重建 CSR 中的 DN 与扩展）。
pub fn issue_client_cert_from_csr(
  ca_cert_pem: &str,
  ca_key_pem: &str,
  client_id: &str,
  csr_pem: &str,
  not_before: u64,
  not_after: u64,
) -> Result<IssuedClientCert, ClientCertIssueError> {
  if csr_pem.is_empty() || csr_pem.len() > 16 * 1024 {
    return Err(ClientCertIssueError::InvalidCsr(
      "CSR PEM empty or too large".into(),
    ));
  }
  if not_after <= not_before {
    return Err(ClientCertIssueError::Crypto(
      "invalid certificate validity window".into(),
    ));
  }
  let csr = CertificateSigningRequestParams::from_pem(csr_pem)
    .map_err(|e| ClientCertIssueError::InvalidCsr(e.to_string()))?;
  if !allowed_client_key_alg(csr.public_key.algorithm()) {
    return Err(ClientCertIssueError::UnsupportedKey(format!(
      "{:?}",
      csr.public_key.algorithm()
    )));
  }
  if !matches!(csr.params.is_ca, IsCa::NoCa) {
    return Err(ClientCertIssueError::InvalidCsr(
      "CSR must not request CA basicConstraints".into(),
    ));
  }
  let ca_key =
    KeyPair::from_pem(ca_key_pem).map_err(|e| ClientCertIssueError::InvalidCa(e.to_string()))?;
  let issuer = Issuer::from_ca_cert_pem(ca_cert_pem, ca_key)
    .map_err(|e| ClientCertIssueError::InvalidCa(e.to_string()))?;

  let not_before_dt = OffsetDateTime::from_unix_timestamp(not_before as i64)
    .map_err(|e| ClientCertIssueError::Crypto(e.to_string()))?;
  let not_after_dt = OffsetDateTime::from_unix_timestamp(not_after as i64)
    .map_err(|e| ClientCertIssueError::Crypto(e.to_string()))?;
  let mut params = CertificateParams::default();
  params.distinguished_name = DistinguishedName::new();
  params
    .distinguished_name
    .push(DnType::CommonName, client_id);
  params.not_before = not_before_dt;
  params.not_after = not_after_dt;
  params.serial_number = Some(SerialNumber::from_slice(&random_cert_serial()?));
  params.subject_alt_names.clear();
  params.is_ca = IsCa::NoCa;
  params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
  params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
  params.name_constraints = None;
  params.crl_distribution_points.clear();
  params.custom_extensions.clear();

  let req = CertificateSigningRequestParams {
    params,
    public_key: csr.public_key,
  };
  let cert = req
    .signed_by(&issuer)
    .map_err(|e| ClientCertIssueError::Crypto(e.to_string()))?;
  let cert_pem = cert.pem();
  let fingerprint_sha256 = fingerprint_sha256_der(cert.der().as_ref());
  Ok(IssuedClientCert {
    cert_pem,
    fingerprint_sha256,
    not_before,
    not_after,
  })
}

/// 解析 PEM 证书链叶子证书的有效期信息。
pub fn inspect_certificate(kind: &str, path: &Path) -> CertificateInfo {
  inspect_certificate_at(kind, path, now_unix())
}

/// 批量解析证书有效期。
pub fn inspect_certificates(specs: &[(&str, &Path)]) -> Vec<CertificateInfo> {
  specs
    .iter()
    .map(|(kind, path)| inspect_certificate(kind, path))
    .collect()
}

/// 启动日志告警：证书过期/临期/无法解析时输出明确 warning（不包含路径）。
pub fn log_certificate_warnings(certs: &[CertificateInfo]) {
  for c in certs {
    if let Some(err) = &c.error {
      tracing::warn!("certificate {} unreadable: {err}", c.kind);
    } else if c.expired {
      tracing::warn!(
        "certificate {} expired at {}",
        c.kind,
        c.not_after.unwrap_or(0)
      );
    } else if c.expiring_soon {
      tracing::warn!(
        "certificate {} expires in {} days",
        c.kind,
        c.days_remaining.unwrap_or(0)
      );
    }
  }
}

pub struct TestCerts {
  pub ca_der: CertificateDer<'static>,
  pub ca_key: PrivateKeyDer<'static>,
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
  let mut server_params = CertificateParams::new(vec![
    "localhost".to_string(),
    "127.0.0.1".to_string(),
    "::1".to_string(),
  ])
  .unwrap();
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
    ca_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ca_key.serialize_der())),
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
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec(), ALPN_MUX.to_vec()];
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
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec(), ALPN_MUX.to_vec()];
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
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec(), ALPN_MUX.to_vec()];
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
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec(), ALPN_MUX.to_vec()];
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
  server_tls_config_visitor_from_pem_with_h2(cert_path, key_path, true)
}

/// v0.15：Enrollment 服务端 TLS 配置（TLS 1.3 only、ALPN `intrax-enroll`、可选客户端证书）。
///
/// 新客户端注册时不携带客户端证书；续期时由应用层要求并校验现有客户端证书。
pub fn enrollment_server_tls_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<Arc<ServerConfig>, IoError> {
  let provider = crypto_provider();
  let roots = Arc::new(root_store_from_path(ca_path)?);
  let verifier =
    rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
      .allow_unauthenticated()
      .build()
      .map_err(|e| IoError::Tls(e.to_string()))?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)?;
  config.alpn_protocols = vec![ALPN_ENROLL.to_vec()];
  Ok(Arc::new(config))
}

/// v0.15：Enrollment 客户端 TLS 配置（TLS 1.3 only、ALPN `intrax-enroll`）。
///
/// `client_auth` 为 `Some((cert_path, key_path))` 时用于 `mode=renew` 的 mTLS 身份；
/// 新客户端 `mode=enroll` 使用 `None`。
pub fn enrollment_client_tls_config_from_pem(
  ca_path: &Path,
  client_auth: Option<(&Path, &Path)>,
) -> Result<Arc<ClientConfig>, IoError> {
  let roots = root_store_from_path(ca_path)?;
  let builder = ClientConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])?;
  let mut config = match client_auth {
    Some((cert_path, key_path)) => {
      let certs = load_cert_chain(cert_path)?;
      let key = load_private_key(key_path)?;
      builder
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?
    }
    None => builder.with_root_certificates(roots).with_no_client_auth(),
  };
  config.alpn_protocols = vec![ALPN_ENROLL.to_vec()];
  Ok(Arc::new(config))
}

/// v0.11：访客 HTTPS 终结 TLS 配置；`enable_h2=false` 时仅协商 HTTP/1.1 ALPN。
pub fn server_tls_config_visitor_from_pem_with_h2(
  cert_path: &Path,
  key_path: &Path,
  enable_h2: bool,
) -> Result<Arc<ServerConfig>, IoError> {
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ServerConfig::builder_with_provider(crypto_provider())
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
  config.alpn_protocols = if enable_h2 {
    vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
  } else {
    vec![ALPN_HTTP11.to_vec()]
  };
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

/// v0.13：HTTP/3 QUIC 传输参数（禁用 datagram/0-RTT；h3 控制/QPACK 单向流保留默认上限）。
pub fn http3_transport_config(
  max_concurrent_streams: u32,
  idle_timeout_secs: u64,
) -> Arc<quinn::TransportConfig> {
  let mut t = quinn::TransportConfig::default();
  t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(max_concurrent_streams.max(1)));
  // HTTP/3 需要至少 3 条单向流（control + QPACK encoder/decoder），显式给足。
  t.max_concurrent_uni_streams(quinn::VarInt::from_u32(16));
  if let Ok(idle) =
    quinn::IdleTimeout::try_from(std::time::Duration::from_secs(idle_timeout_secs.max(1)))
  {
    t.max_idle_timeout(Some(idle));
  }
  // 流/连接流控窗口（常量，避免单流大响应阻塞整个连接）。
  t.stream_receive_window(quinn::VarInt::from_u32(1_048_576));
  t.receive_window(quinn::VarInt::from_u32(8_388_608));
  t.send_window(1_048_576);
  // 不启用 QUIC datagram（默认关闭）；不启用 0-RTT（rustls max_early_data_size=0）。
  Arc::new(t)
}

/// v0.13：HTTP/3 访客终结 TLS/QUIC 服务端配置（TLS 1.3 only、ALPN h3、无客户端证书、无 0-RTT）。
pub fn http3_server_config_from_pem(
  cert_path: &Path,
  key_path: &Path,
) -> Result<quinn::ServerConfig, IoError> {
  use quinn::crypto::rustls::QuicServerConfig;

  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let provider = crypto_provider();
  let mut inner = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
  inner.alpn_protocols = vec![ALPN_HTTP3.to_vec()];
  inner.max_early_data_size = 0;
  let quic = QuicServerConfig::try_from(inner).map_err(|e| IoError::Quic(format!("{e:?}")))?;
  let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
  cfg.transport_config(http3_transport_config(128, 30));
  Ok(cfg)
}

/// v0.13：按配置的并发流/空闲超时构建 HTTP/3 QUIC 服务端配置（证书热替换时复用同一 transport）。
pub fn http3_server_config_from_pem_with_transport(
  cert_path: &Path,
  key_path: &Path,
  transport: Arc<quinn::TransportConfig>,
) -> Result<quinn::ServerConfig, IoError> {
  let mut cfg = http3_server_config_from_pem(cert_path, key_path)?;
  cfg.transport_config(transport);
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
  write(
    "ca.key",
    &private_key_der_bytes(&certs.ca_key),
    "PRIVATE KEY",
  )?;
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
  restrict_private_file(&dir.join("ca.key"))?;
  restrict_private_file(&dir.join("server.key"))?;
  restrict_private_file(&dir.join("client.key"))?;
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_nanos())
    .unwrap_or(0);
  let token = format!("{now:032x}-{:04x}", std::process::id());
  std::fs::write(dir.join("token.txt"), token.as_bytes()).map_err(IoError::Io)?;
  restrict_private_file(&dir.join("token.txt"))?;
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
    assert!(dir.join("ca.key").exists());
    assert!(dir.join("server.crt").exists());
    assert!(dir.join("client.key").exists());
    assert!(validate_ca_signer_files(&dir.join("ca.crt"), &dir.join("ca.key")).is_ok());
    assert!(check_ca_key_permissions(&dir.join("ca.key")).is_ok());
    assert!(
      enrollment_server_tls_config_from_pem(
        &dir.join("ca.crt"),
        &dir.join("server.crt"),
        &dir.join("server.key")
      )
      .is_ok()
    );
    assert!(enrollment_client_tls_config_from_pem(&dir.join("ca.crt"), None).is_ok());
    assert!(
      enrollment_client_tls_config_from_pem(
        &dir.join("ca.crt"),
        Some((&dir.join("client.crt"), &dir.join("client.key")))
      )
      .is_ok()
    );
    assert!(validate_ca_signer_files(&dir.join("ca.crt"), &dir.join("server.key")).is_err());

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

  #[test]
  fn fingerprint_sha256_matches_known_vector_and_leaf() {
    assert_eq!(
      fingerprint_sha256_der(b"abc"),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let certs = generate_test_certs();
    let fp = fingerprint_sha256_certs(Some(std::slice::from_ref(&certs.server_cert))).unwrap();
    assert_eq!(fp.len(), 64);
    assert!(fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
  }

  #[test]
  fn accepts_supported_client_keys_and_rejects_rsa_csr() {
    let dir = std::env::temp_dir().join(format!(
      "intrax-enroll-algs-{}-{}",
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    gencert_files(&dir).unwrap();
    let ca_cert = std::fs::read_to_string(dir.join("ca.crt")).unwrap();
    let ca_key = std::fs::read_to_string(dir.join("ca.key")).unwrap();
    let not_before = 1_800_000_000u64;
    let not_after = not_before + 30 * 86_400;

    for alg in [&PKCS_ECDSA_P384_SHA384, &PKCS_ED25519] {
      let key = KeyPair::generate_for(alg).unwrap();
      let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
      let issued =
        issue_client_cert_from_csr(&ca_cert, &ca_key, "alg-client", &csr, not_before, not_after)
          .unwrap();
      validate_cert_key_pair(&issued.cert_pem, &key.serialize_pem()).unwrap();
    }

    // 静态 RSA-2048 CSR（仅公钥）必须被拒绝。
    let rsa_csr = "-----BEGIN CERTIFICATE REQUEST-----\nMIICWjCCAUICAQAwFTETMBEGA1UEAwwKcnNhLWNsaWVudDCCASIwDQYJKoZIhvcN\nAQEBBQADggEPADCCAQoCggEBAKV1Jio9otI57OqH/qukn7yvfF4paVHAtnPX92Eg\nuG5RFfZ4PJjpkluP/Tk304xDt26t7xWnAgXqox6gYaOPp6RgXflTNHT9R5Rt99H7\ngJXZ3OA6Ktgufv/ZbYeNVsSEuQMJ0iWWNfNc2SEe99qjgYC3mbkNEUWHSb4J488v\niDCZmEJlwYP0ywcLzi5OHfFODT6yMqDfQSDSjyHHjiEbuI5LMDiSvdnYMr0jfTlo\nLm1zcw0XYaiibKVgPubVQuHfWluWdSw5rWyzQHHIHXzDoF4flrBQ0l6n9VT2aRUv\nZOMq9G2O13OGEfJVi/eIMGBvlQ/szAtJWnr+VojaTo84QMkCAwEAAaAAMA0GCSqG\nSIb3DQEBCwUAA4IBAQAePuqjJbxgCOX4788+yzaqURTANuhW1QxkJ1MZEF1FXOI2\njJaRC2vJ+EFewoRMKpH4VqDWQs+N2lWj+xNf6jcGVfACN14iDC5/OAc1jXDggQPO\nQMfj2ogBBxI3EToWsrgc0WdwjPzVPuXFqs2eQnLbibnPHV0L3915syZgO4Q2Kj2Q\nkz/hVu9Y1ESs6z/Ecm2wIHXdDwyTTahrfmndkNNlHbe+LDSr1+sFgzj17T3wdxdg\nKozD8DP+2rjniLvnN4EWMw4DI/3GMlwcnbEBx+CiTYxdZnBNzkswU9JUnNYf3bhd\nCHyoupSIqGcIrQaoWS/6LsU1P4JrdUwVslidrtLS\n-----END CERTIFICATE REQUEST-----\n";
    assert!(matches!(
      issue_client_cert_from_csr(
        &ca_cert,
        &ca_key,
        "rsa-client",
        rsa_csr,
        not_before,
        not_after
      ),
      Err(ClientCertIssueError::UnsupportedKey(_))
    ));

    // Ed25519 CA 也能通过 CA 签名者校验。
    let ed_ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "ed25519-test-ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ed_ca = ca_params.self_signed(&ed_ca_key).unwrap();
    validate_ca_signer_pem(&ed_ca.pem(), &ed_ca_key.serialize_pem()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn issues_client_cert_from_csr_with_enforced_fields() {
    let dir = std::env::temp_dir().join(format!(
      "intrax-enroll-cert-{}-{}",
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
    ));
    gencert_files(&dir).unwrap();
    let ca_cert = std::fs::read_to_string(dir.join("ca.crt")).unwrap();
    let ca_key = std::fs::read_to_string(dir.join("ca.key")).unwrap();

    // 客户端 CSR 自报的 CN 与扩展必须被忽略/重建。
    let attacker_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut csr_params = CertificateParams::default();
    csr_params
      .distinguished_name
      .push(DnType::CommonName, "spoofed-cn");
    let csr_pem = csr_params
      .serialize_request(&attacker_key)
      .unwrap()
      .pem()
      .unwrap();
    let not_before = 1_800_000_000u64;
    let not_after = not_before + 30 * 86_400;
    let issued = issue_client_cert_from_csr(
      &ca_cert,
      &ca_key,
      "office-nas",
      &csr_pem,
      not_before,
      not_after,
    )
    .unwrap();
    assert_eq!(issued.not_before, not_before);
    assert_eq!(issued.not_after, not_after);
    let certs = CertificateDer::pem_slice_iter(issued.cert_pem.as_bytes())
      .collect::<Result<Vec<_>, _>>()
      .unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(certs[0].as_ref()).unwrap();
    assert_eq!(cert.subject().to_string(), "CN=office-nas");
    assert!(
      cert
        .basic_constraints()
        .unwrap()
        .is_none_or(|bc| !bc.value.ca)
    );
    assert!(cert.issuer().to_string().contains("intrax-test-ca"));
    let fp = fingerprint_sha256_der(certs[0].as_ref());
    assert_eq!(issued.fingerprint_sha256, fp);
    // 签发证书能被正常客户端 TLS 栈配合原始私钥加载（验证公私钥匹配）。
    let key_pem = attacker_key.serialize_pem();
    let cert_path = dir.join("issued.crt");
    let key_path = dir.join("issued.key");
    std::fs::write(&cert_path, &issued.cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();
    assert!(
      client_tls_config_from_pem(&dir.join("ca.crt"), &cert_path, &key_path, ALPN_CONTROL).is_ok()
    );

    // 另一个密钥生成的 CSR 通过公开辅助函数签发也应得到 P-256 证书。
    let (generated_key, generated_csr) = generate_client_key_and_csr("edge-a").unwrap();
    let generated = issue_client_cert_from_csr(
      &ca_cert,
      &ca_key,
      "edge-a",
      &generated_csr,
      not_before,
      not_after,
    )
    .unwrap();
    assert_eq!(generated.fingerprint_sha256.len(), 64);
    assert!(generated_key.contains("PRIVATE KEY"));
    assert!(generated_csr.contains("CERTIFICATE REQUEST"));

    // 损坏 CSR / 试图请求 CA 的 CSR 必须拒绝。
    assert!(matches!(
      issue_client_cert_from_csr(&ca_cert, &ca_key, "bad", "not a csr", not_before, not_after),
      Err(ClientCertIssueError::InvalidCsr(_))
    ));
    let mut ca_req_params = CertificateParams::default();
    ca_req_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca_csr = ca_req_params
      .serialize_request(&attacker_key)
      .unwrap()
      .pem()
      .unwrap();
    assert!(matches!(
      issue_client_cert_from_csr(&ca_cert, &ca_key, "bad", &ca_csr, not_before, not_after),
      Err(ClientCertIssueError::InvalidCsr(_))
    ));
    // 把 server 证书当作 CA 必须拒绝。
    let server_pem = std::fs::read_to_string(dir.join("server.crt")).unwrap();
    assert!(validate_ca_signer_pem(&server_pem, &ca_key).is_err());
    assert!(validate_ca_signer_pem(&ca_cert, &ca_key).is_ok());
    assert!(validate_ca_signer_pem(&ca_cert, "bad key").is_err());
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  #[cfg(unix)]
  fn gencert_private_keys_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
      "intrax-cert-perm-{}-{}",
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
    ));
    gencert_files(&dir).unwrap();
    for name in ["ca.key", "server.key", "client.key", "token.txt"] {
      let mode = std::fs::metadata(dir.join(name))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
      assert_eq!(mode, 0o600, "{name} mode={mode:o}");
    }
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn certificate_info_reports_expiry_and_warning() {
    let dir = std::env::temp_dir().join(format!("intrax-cert-info-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    gencert_files(&dir).unwrap();
    let path = dir.join("server.crt");
    let info = inspect_certificate("tls", &path);
    assert!(info.error.is_none(), "error={:?}", info.error);
    assert!(!info.expired);
    assert!(!info.expiring_soon);
    let not_after = info.not_after.unwrap();
    let soon = inspect_certificate_at("tls", &path, not_after - 10 * 86_400);
    assert!(!soon.expired && soon.expiring_soon);
    assert_eq!(soon.days_remaining, Some(10));
    let expired = inspect_certificate_at("tls", &path, not_after + 86_400);
    assert!(expired.expired && !expired.expiring_soon);
    assert!(!expired.is_healthy());
    let missing = inspect_certificate("tls", &dir.join("missing.crt"));
    assert!(missing.error.is_some());
    assert!(!missing.is_healthy());
    let _ = std::fs::remove_dir_all(&dir);
  }
}
