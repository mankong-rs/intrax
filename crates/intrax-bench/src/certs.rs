//! 基准用测试 PKI：CA、服务端/客户端 mTLS 证书与注册 token。
//!
//! 与 `intrax-server gencert` 输出同名同格式文件，但允许指定 SAN，
//! 以便双机链路下客户端校验服务端 IP。

use std::path::Path;
use std::process::ExitCode;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

fn fail(msg: &str) -> ExitCode {
  eprintln!("intrax-bench gencert: {msg}");
  ExitCode::from(2)
}

fn write_pem(dir: &Path, name: &str, der: &[u8], kind: &str) -> Result<(), String> {
  let p = pem::Pem::new(kind, der);
  std::fs::write(dir.join(name), pem::encode(&p).into_bytes()).map_err(|e| e.to_string())
}

fn leaf(
  issuer: &Issuer<'_, &KeyPair>,
  sans: &[String],
  cn: &str,
) -> Result<(rcgen::Certificate, KeyPair), String> {
  let key = KeyPair::generate().map_err(|e| e.to_string())?;
  let mut params = CertificateParams::new(sans.to_vec()).map_err(|e| e.to_string())?;
  params.distinguished_name.push(DnType::CommonName, cn);
  let cert = params.signed_by(&key, issuer).map_err(|e| e.to_string())?;
  Ok((cert, key))
}

/// `intrax-bench gencert <dir> [--sans localhost,127.0.0.1]`
pub fn gencert(args: &[String]) -> ExitCode {
  let Some(dir) = args.first() else {
    return fail("usage: intrax-bench gencert <dir> [--sans name,ip]");
  };
  let sans: Vec<String> = args
    .iter()
    .position(|a| a == "--sans")
    .and_then(|i| args.get(i + 1))
    .cloned()
    .unwrap_or_else(|| "localhost,127.0.0.1".to_string())
    .split(',')
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_string)
    .collect();
  if sans.is_empty() {
    return fail("--sans must not be empty");
  }
  let dir = Path::new(dir);
  if let Err(e) = std::fs::create_dir_all(dir) {
    return fail(&format!("create {dir:?}: {e}"));
  }

  let ca_key = match KeyPair::generate() {
    Ok(k) => k,
    Err(e) => return fail(&e.to_string()),
  };
  let mut ca_params = CertificateParams::default();
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "intrax-bench-ca");
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_cert = match ca_params.self_signed(&ca_key) {
    Ok(c) => c,
    Err(e) => return fail(&e.to_string()),
  };
  let issuer = Issuer::from_params(&ca_params, &ca_key);
  let (server_cert, server_key) = match leaf(&issuer, &sans, "intrax-bench-server") {
    Ok(v) => v,
    Err(e) => return fail(&e),
  };
  let (client_cert, client_key) = match leaf(&issuer, &sans, "intrax-bench-client") {
    Ok(v) => v,
    Err(e) => return fail(&e),
  };

  let writes = [
    ("ca.crt", ca_cert.der().as_ref(), "CERTIFICATE"),
    ("server.crt", server_cert.der().as_ref(), "CERTIFICATE"),
    ("client.crt", client_cert.der().as_ref(), "CERTIFICATE"),
    ("server.key", &server_key.serialize_der(), "PRIVATE KEY"),
    ("client.key", &client_key.serialize_der(), "PRIVATE KEY"),
  ];
  for (name, der, kind) in writes {
    if let Err(e) = write_pem(dir, name, der, kind) {
      return fail(&format!("write {name}: {e}"));
    }
  }
  let nanos = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_nanos())
    .unwrap_or(0);
  let token = format!("{nanos:032x}-{:04x}", std::process::id());
  if let Err(e) = std::fs::write(dir.join("token.txt"), token.as_bytes()) {
    return fail(&format!("write token: {e}"));
  }
  println!("{token}");
  ExitCode::SUCCESS
}
