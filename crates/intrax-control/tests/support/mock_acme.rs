//! v0.12 M3 测试支持：进程内 RFC 8555 mock ACME CA（明文 HTTP）与极简 UDP DNS 应答器。
//!
//! - 真实校验 JWS：解析 flattened JWS，ES256 用 `ring` 验签，校验 `protected.url` 与一次性 nonce；
//! - DNS-01：按 RFC 8555 计算 `base64url(SHA-256(token "." jwk_thumbprint))`，经 UDP DNS 查询
//!   `_acme-challenge.<domain>` TXT（由测试 hook 写入 zone 文件）；
//! - `finalize`：`x509-parser` 解析 CSR 并核对 DNS SAN，`rcgen` 内存 CA 签发叶子证书（有效期可配置）；
//! - 每个响应都附带新的 `Replay-Nonce`。

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const B64URL: base64::engine::general_purpose::GeneralPurpose =
  base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Clone, Debug)]
struct Jwk {
  x: String,
  y: String,
}

#[derive(Clone, Debug)]
struct AccountRec {
  jwk: Jwk,
  thumb: String,
}

#[derive(Clone, Debug)]
struct AuthzRec {
  order_id: u64,
  base: String,
  wildcard: bool,
  token: String,
  auth_status: String,
  challenge_status: String,
  challenge_error: Option<Value>,
}

#[derive(Clone, Debug)]
struct OrderRec {
  identifiers: Vec<String>,
  authz_ids: Vec<u64>,
  status: String,
  error: Option<Value>,
  cert_pem: Option<String>,
  created_at: Instant,
  finalizes: usize,
  cert_downloads: usize,
}

struct CaState {
  ca: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
  ca_pem: String,
  accounts: HashMap<u64, AccountRec>,
  next_account: u64,
  authzs: HashMap<u64, AuthzRec>,
  next_authz: u64,
  orders: HashMap<u64, OrderRec>,
  next_order: u64,
  nonces: HashSet<String>,
  next_nonce: u64,
  leaf_validity_secs: i64,
  corrupt_signature: bool,
  issued: u64,
  last_order_status: String,
  ready_delays_ms: Vec<u128>,
  dns_addr: SocketAddr,
}

#[derive(Debug, Clone)]
struct HttpResponseSpec {
  status: u16,
  content_type: String,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
}

struct HttpReq {
  method: String,
  path: String,
  body: Vec<u8>,
}

struct Verified {
  account_id: Option<u64>,
  payload: Vec<u8>,
  jwk: Option<Jwk>,
}

/// 进程内 mock ACME CA（含独立 UDP DNS 应答器）。
pub struct MockAcme {
  base: String,
  state: Arc<Mutex<CaState>>,
  ca_pem: String,
  zone_path: PathBuf,
  accept_task: tokio::task::JoinHandle<()>,
  dns_task: tokio::task::JoinHandle<()>,
}

impl Drop for MockAcme {
  fn drop(&mut self) {
    // 请求处理子任务为 detached；accept/udp 循环退出后不再产生新连接。
    self.accept_task.abort();
    self.dns_task.abort();
  }
}

impl MockAcme {
  pub async fn start(zone_path: PathBuf) -> Self {
    if let Some(parent) = zone_path.parent() {
      let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&zone_path, b"");
    let (dns_addr, dns_task) = spawn_dns_responder(zone_path.clone()).await;

    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(rcgen::DnType::CommonName, "Intrax Mock ACME CA");
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = ca.pem();

    let state = Arc::new(Mutex::new(CaState {
      ca,
      ca_pem: ca_pem.clone(),
      accounts: HashMap::new(),
      next_account: 0,
      authzs: HashMap::new(),
      next_authz: 0,
      orders: HashMap::new(),
      next_order: 0,
      nonces: HashSet::new(),
      next_nonce: 0,
      leaf_validity_secs: 90 * 24 * 3600,
      corrupt_signature: false,
      issued: 0,
      last_order_status: String::new(),
      ready_delays_ms: Vec::new(),
      dns_addr,
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());
    let accept_state = state.clone();
    let accept_base = base.clone();
    let accept_task = tokio::spawn(async move {
      loop {
        let Ok((stream, _)) = listener.accept().await else {
          break;
        };
        let st = accept_state.clone();
        let b = accept_base.clone();
        tokio::spawn(async move {
          handle_connection(stream, st, b).await;
        });
      }
    });

    Self {
      base,
      state,
      ca_pem,
      zone_path,
      accept_task,
      dns_task,
    }
  }

  pub fn directory_url(&self) -> String {
    format!("{}/directory", self.base)
  }

  pub fn ca_cert_pem(&self) -> &str {
    &self.ca_pem
  }

  pub fn zone_path(&self) -> &Path {
    &self.zone_path
  }

  pub fn set_leaf_validity_secs(&self, secs: i64) {
    self.state.lock().unwrap().leaf_validity_secs = secs;
  }

  pub fn set_corrupt_signature(&self, corrupt: bool) {
    self.state.lock().unwrap().corrupt_signature = corrupt;
  }

  pub fn issued_count(&self) -> u64 {
    self.state.lock().unwrap().issued
  }

  pub fn last_order_status(&self) -> String {
    self.state.lock().unwrap().last_order_status.clone()
  }

  pub fn ready_delays_ms(&self) -> Vec<u128> {
    self.state.lock().unwrap().ready_delays_ms.clone()
  }
}

async fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<CaState>>, base: String) {
  let Some(req) = read_request(&mut stream).await else {
    return;
  };
  let mut resp = route(&state, &base, &req).await;
  {
    let mut st = state.lock().unwrap();
    let nonce = next_nonce(&mut st);
    resp.headers.push(("Replay-Nonce".into(), nonce));
  }
  write_response(&mut stream, resp).await;
}

fn next_nonce(state: &mut CaState) -> String {
  state.next_nonce += 1;
  let nonce = B64URL.encode(format!("intrax-nonce-{}", state.next_nonce));
  state.nonces.insert(nonce.clone());
  nonce
}

async fn read_request(stream: &mut TcpStream) -> Option<HttpReq> {
  let mut buf = Vec::new();
  let mut tmp = [0u8; 4096];
  let head_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    if buf.len() > 64 * 1024 {
      return None;
    }
    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
      Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return None,
      Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
    }
  };
  let head = std::str::from_utf8(&buf[..head_end]).ok()?;
  let mut lines = head.split("\r\n");
  let mut first = lines.next()?.split_whitespace();
  let method = first.next()?.to_string();
  let path = first.next()?.to_string();
  let mut content_len = 0usize;
  for line in lines {
    if let Some((k, v)) = line.split_once(':')
      && k.trim().eq_ignore_ascii_case("content-length")
    {
      content_len = v.trim().parse().unwrap_or(0);
    }
  }
  let mut body = buf[head_end + 4..].to_vec();
  while body.len() < content_len {
    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
      Ok(Ok(n)) if n > 0 => body.extend_from_slice(&tmp[..n]),
      _ => return None,
    }
  }
  body.truncate(content_len);
  Some(HttpReq { method, path, body })
}

async fn write_response(stream: &mut TcpStream, resp: HttpResponseSpec) {
  let reason = match resp.status {
    200 => "OK",
    201 => "Created",
    204 => "No Content",
    400 => "Bad Request",
    401 => "Unauthorized",
    403 => "Forbidden",
    404 => "Not Found",
    405 => "Method Not Allowed",
    _ => "Internal Server Error",
  };
  let mut out = format!(
    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
    resp.status,
    reason,
    resp.content_type,
    resp.body.len()
  );
  for (k, v) in &resp.headers {
    out.push_str(&format!("{k}: {v}\r\n"));
  }
  out.push_str("\r\n");
  let _ = stream.write_all(out.as_bytes()).await;
  let _ = stream.write_all(&resp.body).await;
  let _ = stream.flush().await;
}

fn json_response(status: u16, body: &Value) -> HttpResponseSpec {
  HttpResponseSpec {
    status,
    content_type: "application/json".into(),
    headers: Vec::new(),
    body: serde_json::to_vec(body).unwrap(),
  }
}

fn json_location_response(status: u16, body: &Value, location: String) -> HttpResponseSpec {
  let mut resp = json_response(status, body);
  resp.headers.push(("Location".into(), location));
  resp
}

fn problem(status: u16, typ: &str, detail: impl Into<String>) -> HttpResponseSpec {
  HttpResponseSpec {
    status,
    content_type: "application/problem+json".into(),
    headers: Vec::new(),
    body: serde_json::to_vec(&json!({
      "type": typ,
      "detail": detail.into(),
      "status": status,
    }))
    .unwrap(),
  }
}

fn parse_jwk(value: &Value) -> Result<Jwk, HttpResponseSpec> {
  if value["kty"].as_str() != Some("EC") || value["crv"].as_str() != Some("P-256") {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:badPublicKey",
      "only EC P-256 JWK is supported",
    ));
  }
  let Some(x) = value["x"].as_str() else {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      "JWK missing x",
    ));
  };
  let Some(y) = value["y"].as_str() else {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      "JWK missing y",
    ));
  };
  Ok(Jwk {
    x: x.to_string(),
    y: y.to_string(),
  })
}

fn jwk_thumb(jwk: &Jwk) -> String {
  let canonical = format!(
    r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
    jwk.x, jwk.y
  );
  let digest = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
  B64URL.encode(digest.as_ref())
}

fn jwk_uncompressed(jwk: &Jwk) -> Result<[u8; 65], HttpResponseSpec> {
  let x = B64URL.decode(&jwk.x).map_err(|_| {
    problem(
      400,
      "urn:ietf:params:acme:error:badPublicKey",
      "invalid JWK x",
    )
  })?;
  let y = B64URL.decode(&jwk.y).map_err(|_| {
    problem(
      400,
      "urn:ietf:params:acme:error:badPublicKey",
      "invalid JWK y",
    )
  })?;
  if x.len() != 32 || y.len() != 32 {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:badPublicKey",
      "P-256 JWK coordinates must be 32 bytes",
    ));
  }
  let mut out = [0u8; 65];
  out[0] = 4;
  out[1..33].copy_from_slice(&x);
  out[33..65].copy_from_slice(&y);
  Ok(out)
}

fn parse_and_verify(
  state: &mut CaState,
  base: &str,
  path_only: &str,
  body: &[u8],
  allow_jwk_only: bool,
) -> Result<Verified, HttpResponseSpec> {
  let value: Value = serde_json::from_slice(body).map_err(|e| {
    problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      format!("invalid JOSE JSON: {e}"),
    )
  })?;
  let Some(protected_b64) = value["protected"].as_str() else {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      "JWS missing protected",
    ));
  };
  let Some(payload_b64) = value["payload"].as_str() else {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      "JWS missing payload",
    ));
  };
  let Some(sig_b64) = value["signature"].as_str() else {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      "JWS missing signature",
    ));
  };
  let protected_bytes = B64URL.decode(protected_b64).map_err(|e| {
    problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      format!("invalid protected header: {e}"),
    )
  })?;
  let protected: Value = serde_json::from_slice(&protected_bytes).map_err(|e| {
    problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      format!("invalid protected header JSON: {e}"),
    )
  })?;
  if protected["alg"].as_str() != Some("ES256") {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:badSignatureAlgorithm",
      "only ES256 is supported",
    ));
  }
  let expected_url = format!("{base}{path_only}");
  if protected["url"].as_str() != Some(expected_url.as_str()) {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:unauthorized",
      format!(
        "JWS url mismatch: got {:?}, expected {expected_url}",
        protected["url"]
      ),
    ));
  }
  let nonce = protected["nonce"].as_str().unwrap_or("");
  if !state.nonces.remove(nonce) {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:badNonce",
      "unknown or missing Replay-Nonce",
    ));
  }
  let (jwk, account_id): (Jwk, Option<u64>) = if let Some(jwk_val) = protected.get("jwk") {
    if !allow_jwk_only {
      return Err(problem(
        400,
        "urn:ietf:params:acme:error:malformed",
        "jwk is only allowed for newAccount",
      ));
    }
    (parse_jwk(jwk_val)?, None)
  } else if let Some(kid) = protected["kid"].as_str() {
    if allow_jwk_only {
      return Err(problem(
        400,
        "urn:ietf:params:acme:error:malformed",
        "newAccount requires jwk",
      ));
    }
    let id = kid
      .strip_prefix(&format!("{base}/acct/"))
      .and_then(|s| s.parse::<u64>().ok())
      .ok_or_else(|| {
        problem(
          400,
          "urn:ietf:params:acme:error:malformed",
          "invalid account kid",
        )
      })?;
    let Some(acct) = state.accounts.get(&id) else {
      return Err(problem(
        400,
        "urn:ietf:params:acme:error:accountDoesNotExist",
        "unknown account kid",
      ));
    };
    (acct.jwk.clone(), Some(id))
  } else {
    return Err(problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      "JWS protected header missing jwk/kid",
    ));
  };
  let mut sig = B64URL.decode(sig_b64).map_err(|e| {
    problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      format!("invalid signature encoding: {e}"),
    )
  })?;
  if state.corrupt_signature && !sig.is_empty() {
    sig[0] ^= 0x01;
  }
  let verifying_key = jwk_uncompressed(&jwk)?;
  let signing_input = format!("{protected_b64}.{payload_b64}");
  ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, verifying_key)
    .verify(signing_input.as_bytes(), &sig)
    .map_err(|_| {
      problem(
        400,
        "urn:ietf:params:acme:error:unauthorized",
        "JWS signature verification failed",
      )
    })?;
  let payload = if payload_b64.is_empty() {
    Vec::new()
  } else {
    B64URL.decode(payload_b64).map_err(|e| {
      problem(
        400,
        "urn:ietf:params:acme:error:malformed",
        format!("invalid payload encoding: {e}"),
      )
    })?
  };
  Ok(Verified {
    account_id,
    payload,
    jwk: Some(jwk),
  })
}

fn order_json(base: &str, oid: u64, order: &OrderRec) -> Value {
  let mut value = json!({
    "status": order.status,
    "authorizations": order
      .authz_ids
      .iter()
      .map(|aid| format!("{base}/authz/{aid}"))
      .collect::<Vec<_>>(),
    "finalize": format!("{base}/finalize/{oid}"),
  });
  if let Some(err) = &order.error {
    value["error"] = err.clone();
  }
  if order.cert_pem.is_some() {
    value["certificate"] = json!(format!("{base}/cert/{oid}"));
  }
  value
}

fn authz_json(base: &str, aid: u64, authz: &AuthzRec) -> Value {
  let mut challenge = json!({
    "type": "dns-01",
    "url": format!("{base}/challenge/{aid}"),
    "token": authz.token,
    "status": authz.challenge_status,
  });
  if let Some(err) = &authz.challenge_error {
    challenge["error"] = err.clone();
  }
  json!({
    "identifier": {"type": "dns", "value": authz.base},
    "status": authz.auth_status,
    "challenges": [challenge],
    "wildcard": authz.wildcard,
  })
}

fn sign_leaf(
  ca: &rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
  ca_pem: &str,
  mut csr: rcgen::CertificateSigningRequestParams,
  validity_secs: i64,
) -> Result<String, String> {
  let now = time::OffsetDateTime::now_utc();
  csr.params.not_before = now - time::Duration::minutes(5);
  csr.params.not_after = now + time::Duration::seconds(validity_secs);
  let cert = csr
    .params
    .signed_by(&csr.public_key, ca)
    .map_err(|e| format!("rcgen sign leaf: {e}"))?;
  Ok(format!("{}\n{}", cert.pem(), ca_pem))
}

async fn route(state: &Arc<Mutex<CaState>>, base: &str, req: &HttpReq) -> HttpResponseSpec {
  let path_only = req.path.split('?').next().unwrap_or(&req.path);
  if req.method == "GET" && path_only == "/directory" {
    return json_response(
      200,
      &json!({
        "newNonce": format!("{base}/new-nonce"),
        "newAccount": format!("{base}/new-account"),
        "newOrder": format!("{base}/new-order"),
        "revokeCert": format!("{base}/revoke-cert"),
        "keyChange": format!("{base}/key-change"),
        "meta": {"termsOfService": format!("{base}/tos")},
      }),
    );
  }
  if path_only == "/new-nonce" && (req.method == "HEAD" || req.method == "GET") {
    return HttpResponseSpec {
      status: 200,
      content_type: "application/json".into(),
      headers: Vec::new(),
      body: Vec::new(),
    };
  }
  if req.method != "POST" {
    return problem(405, "urn:ietf:params:acme:error:malformed", "POST required");
  }
  if path_only == "/new-account" {
    let mut st = state.lock().unwrap();
    let verified = match parse_and_verify(&mut st, base, path_only, &req.body, true) {
      Ok(v) => v,
      Err(p) => return p,
    };
    let jwk = verified.jwk.unwrap();
    let thumb = jwk_thumb(&jwk);
    if let Some((&id, _)) = st.accounts.iter().find(|(_, a)| a.thumb == thumb) {
      return json_location_response(
        200,
        &json!({"status": "valid"}),
        format!("{base}/acct/{id}"),
      );
    }
    st.next_account += 1;
    let id = st.next_account;
    st.accounts.insert(id, AccountRec { jwk, thumb });
    return json_location_response(
      201,
      &json!({"status": "valid"}),
      format!("{base}/acct/{id}"),
    );
  }
  if path_only == "/new-order" {
    let mut st = state.lock().unwrap();
    let verified = match parse_and_verify(&mut st, base, path_only, &req.body, false) {
      Ok(v) => v,
      Err(p) => return p,
    };
    let payload: Value = serde_json::from_slice(&verified.payload).unwrap_or(Value::Null);
    let mut identifiers = Vec::new();
    if let Some(arr) = payload["identifiers"].as_array() {
      for item in arr {
        if item["type"].as_str() == Some("dns")
          && let Some(v) = item["value"].as_str()
        {
          identifiers.push(v.to_string());
        }
      }
    }
    if identifiers.is_empty() {
      return problem(
        400,
        "urn:ietf:params:acme:error:malformed",
        "newOrder requires at least one dns identifier",
      );
    }
    st.next_order += 1;
    let oid = st.next_order;
    let mut authz_ids = Vec::new();
    for ident in &identifiers {
      let (base_name, wildcard) = match ident.strip_prefix("*.") {
        Some(rest) => (rest.to_string(), true),
        None => (ident.clone(), false),
      };
      st.next_authz += 1;
      let aid = st.next_authz;
      let token = B64URL.encode(format!("intrax-token-{oid}-{aid}"));
      st.authzs.insert(
        aid,
        AuthzRec {
          order_id: oid,
          base: base_name,
          wildcard,
          token,
          auth_status: "pending".into(),
          challenge_status: "pending".into(),
          challenge_error: None,
        },
      );
      authz_ids.push(aid);
    }
    let order = OrderRec {
      identifiers,
      authz_ids,
      status: "pending".into(),
      error: None,
      cert_pem: None,
      created_at: Instant::now(),
      finalizes: 0,
      cert_downloads: 0,
    };
    let body = order_json(base, oid, &order);
    st.orders.insert(oid, order);
    st.last_order_status = "pending".into();
    return json_location_response(201, &body, format!("{base}/order/{oid}"));
  }
  let Some(rest) = path_only.strip_prefix('/') else {
    return problem(404, "urn:ietf:params:acme:error:malformed", "unknown path");
  };
  let segments: Vec<&str> = rest.split('/').collect();
  if segments.len() != 2 {
    return problem(404, "urn:ietf:params:acme:error:malformed", "unknown path");
  }
  let Ok(id) = segments[1].parse::<u64>() else {
    return problem(404, "urn:ietf:params:acme:error:malformed", "bad id");
  };
  match segments[0] {
    "order" => handle_order(state, base, path_only, id, &req.body),
    "authz" => handle_authz(state, base, path_only, id, &req.body),
    "challenge" => handle_challenge(state, base, path_only, id, &req.body).await,
    "finalize" => handle_finalize(state, base, path_only, id, &req.body),
    "cert" => handle_cert(state, base, path_only, id, &req.body),
    "acct" => {
      let mut st = state.lock().unwrap();
      match parse_and_verify(&mut st, base, path_only, &req.body, false) {
        Ok(_) => json_response(200, &json!({"status": "valid"})),
        Err(p) => p,
      }
    }
    _ => problem(
      404,
      "urn:ietf:params:acme:error:malformed",
      "unknown resource",
    ),
  }
}

fn handle_order(
  state: &Arc<Mutex<CaState>>,
  base: &str,
  path_only: &str,
  oid: u64,
  body: &[u8],
) -> HttpResponseSpec {
  let mut st = state.lock().unwrap();
  if let Err(p) = parse_and_verify(&mut st, base, path_only, body, false) {
    return p;
  }
  let Some(order) = st.orders.get(&oid) else {
    return problem(404, "urn:ietf:params:acme:error:malformed", "unknown order");
  };
  json_response(200, &order_json(base, oid, order))
}

fn handle_authz(
  state: &Arc<Mutex<CaState>>,
  base: &str,
  path_only: &str,
  aid: u64,
  body: &[u8],
) -> HttpResponseSpec {
  let mut st = state.lock().unwrap();
  if let Err(p) = parse_and_verify(&mut st, base, path_only, body, false) {
    return p;
  }
  let Some(authz) = st.authzs.get(&aid) else {
    return problem(
      404,
      "urn:ietf:params:acme:error:malformed",
      "unknown authorization",
    );
  };
  json_response(200, &authz_json(base, aid, authz))
}

async fn handle_challenge(
  state: &Arc<Mutex<CaState>>,
  base: &str,
  path_only: &str,
  aid: u64,
  body: &[u8],
) -> HttpResponseSpec {
  let (pending, token, name, expected, dns_addr) = {
    let mut st = state.lock().unwrap();
    let verified = match parse_and_verify(&mut st, base, path_only, body, false) {
      Ok(v) => v,
      Err(p) => return p,
    };
    let Some(authz) = st.authzs.get(&aid).cloned() else {
      return problem(
        404,
        "urn:ietf:params:acme:error:malformed",
        "unknown challenge",
      );
    };
    let account_id = verified.account_id.unwrap_or(0);
    let thumb = st
      .accounts
      .get(&account_id)
      .map(|a| a.thumb.clone())
      .unwrap_or_default();
    let pending = authz.challenge_status == "pending";
    if pending && let Some(order) = st.orders.get(&authz.order_id) {
      let delay = order.created_at.elapsed().as_millis();
      st.ready_delays_ms.push(delay);
    }
    let expected = {
      let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("{}.{}", authz.token, thumb).as_bytes(),
      );
      B64URL.encode(digest.as_ref())
    };
    let name = format!("_acme-challenge.{}", authz.base);
    (pending, authz.token, name, expected, st.dns_addr)
  };

  if pending {
    let values = dns_query_txt(dns_addr, &name).await;
    let matched = values.iter().any(|v| v == &expected);
    let mut st = state.lock().unwrap();
    let mismatch = json!({
      "type": "urn:ietf:params:acme:error:unauthorized",
      "detail": format!("DNS-01 TXT record mismatch for {name}"),
      "status": 403,
    });
    let (oid, new_status) = {
      let Some(authz) = st.authzs.get_mut(&aid) else {
        return problem(
          404,
          "urn:ietf:params:acme:error:malformed",
          "unknown challenge",
        );
      };
      if matched {
        authz.challenge_status = "valid".into();
        authz.auth_status = "valid".into();
        authz.challenge_error = None;
      } else {
        authz.challenge_status = "invalid".into();
        authz.auth_status = "invalid".into();
        authz.challenge_error = Some(mismatch.clone());
      }
      let oid = authz.order_id;
      let all_valid = st
        .authzs
        .values()
        .filter(|a| a.order_id == oid)
        .all(|a| a.auth_status == "valid");
      let any_invalid = st
        .authzs
        .values()
        .filter(|a| a.order_id == oid)
        .any(|a| a.auth_status == "invalid");
      let new_status = if any_invalid {
        "invalid"
      } else if all_valid {
        "ready"
      } else {
        "pending"
      };
      (oid, new_status.to_string())
    };
    if let Some(order) = st.orders.get_mut(&oid) {
      order.status = new_status.clone();
      if new_status == "invalid" {
        order.error = Some(mismatch);
      } else {
        order.error = None;
      }
    }
    st.last_order_status = new_status;
  }

  let st = state.lock().unwrap();
  let Some(authz) = st.authzs.get(&aid) else {
    return problem(
      404,
      "urn:ietf:params:acme:error:malformed",
      "unknown challenge",
    );
  };
  let mut challenge = json!({
    "type": "dns-01",
    "url": format!("{base}/challenge/{aid}"),
    "token": token,
    "status": authz.challenge_status,
  });
  if let Some(err) = &authz.challenge_error {
    challenge["error"] = err.clone();
  }
  json_response(200, &challenge)
}

fn handle_finalize(
  state: &Arc<Mutex<CaState>>,
  base: &str,
  path_only: &str,
  oid: u64,
  body: &[u8],
) -> HttpResponseSpec {
  let mut st = state.lock().unwrap();
  let verified = match parse_and_verify(&mut st, base, path_only, body, false) {
    Ok(v) => v,
    Err(p) => return p,
  };
  let payload: Value = serde_json::from_slice(&verified.payload).unwrap_or(Value::Null);
  let Some(csr_b64) = payload["csr"].as_str() else {
    return problem(
      400,
      "urn:ietf:params:acme:error:malformed",
      "finalize requires csr",
    );
  };
  let csr_der = match B64URL.decode(csr_b64) {
    Ok(der) => der,
    Err(e) => {
      return problem(
        400,
        "urn:ietf:params:acme:error:badCSR",
        format!("invalid csr encoding: {e}"),
      );
    }
  };
  let csr = match rcgen::CertificateSigningRequestParams::from_der(&csr_der.clone().into()) {
    Ok(csr) => csr,
    Err(e) => {
      return problem(
        400,
        "urn:ietf:params:acme:error:badCSR",
        format!("CSR parse/verify failed: {e}"),
      );
    }
  };
  let submitted_sans: Vec<String> = csr
    .params
    .subject_alt_names
    .iter()
    .filter_map(|san| match san {
      rcgen::SanType::DnsName(name) => Some(name.as_str().to_string()),
      _ => None,
    })
    .collect();
  if submitted_sans.is_empty() {
    return problem(
      400,
      "urn:ietf:params:acme:error:badCSR",
      "CSR has no DNS subjectAltName",
    );
  }
  let Some(order) = st.orders.get(&oid).cloned() else {
    return problem(404, "urn:ietf:params:acme:error:malformed", "unknown order");
  };
  if order.status != "ready" {
    return problem(
      403,
      "urn:ietf:params:acme:error:orderNotReady",
      format!("order status is {}", order.status),
    );
  }
  let mut expected = order.identifiers.clone();
  expected.sort();
  let mut submitted = submitted_sans.clone();
  submitted.sort();
  if expected != submitted {
    return problem(
      400,
      "urn:ietf:params:acme:error:badCSR",
      format!("CSR SAN mismatch: submitted {submitted:?}, expected {expected:?}"),
    );
  }
  let leaf_pem = match sign_leaf(&st.ca, &st.ca_pem, csr, st.leaf_validity_secs) {
    Ok(pem) => pem,
    Err(e) => {
      return problem(
        500,
        "urn:ietf:params:acme:error:serverInternal",
        format!("sign leaf: {e}"),
      );
    }
  };
  let response = {
    let Some(order) = st.orders.get_mut(&oid) else {
      return problem(404, "urn:ietf:params:acme:error:malformed", "unknown order");
    };
    order.status = "valid".into();
    order.error = None;
    order.cert_pem = Some(leaf_pem);
    order.finalizes += 1;
    order_json(base, oid, order)
  };
  st.issued += 1;
  st.last_order_status = "valid".into();
  json_response(200, &response)
}

fn handle_cert(
  state: &Arc<Mutex<CaState>>,
  base: &str,
  path_only: &str,
  oid: u64,
  body: &[u8],
) -> HttpResponseSpec {
  let mut st = state.lock().unwrap();
  if let Err(p) = parse_and_verify(&mut st, base, path_only, body, false) {
    return p;
  }
  let Some(order) = st.orders.get_mut(&oid) else {
    return problem(404, "urn:ietf:params:acme:error:malformed", "unknown order");
  };
  let Some(pem) = order.cert_pem.clone() else {
    return problem(
      404,
      "urn:ietf:params:acme:error:malformed",
      "certificate not issued",
    );
  };
  order.cert_downloads += 1;
  HttpResponseSpec {
    status: 200,
    content_type: "application/pem-certificate-chain".into(),
    headers: Vec::new(),
    body: pem.into_bytes(),
  }
}

async fn spawn_dns_responder(zone_path: PathBuf) -> (SocketAddr, tokio::task::JoinHandle<()>) {
  let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let addr = sock.local_addr().unwrap();
  let task = tokio::spawn(async move {
    let mut buf = [0u8; 512];
    loop {
      let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
        break;
      };
      if let Some(resp) = build_dns_response(&buf[..n], &zone_path) {
        let _ = sock.send_to(&resp, peer).await;
      }
    }
  });
  (addr, task)
}

fn parse_dns_qname(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
  let mut labels = Vec::new();
  loop {
    let len = *buf.get(pos)? as usize;
    pos += 1;
    if len == 0 {
      break;
    }
    if len & 0xC0 != 0 {
      return None;
    }
    let label = std::str::from_utf8(buf.get(pos..pos + len)?).ok()?;
    labels.push(label.to_string());
    pos += len;
  }
  Some((labels.join("."), pos))
}

fn build_dns_response(query: &[u8], zone: &Path) -> Option<Vec<u8>> {
  if query.len() < 12 {
    return None;
  }
  let (qname, after_name) = parse_dns_qname(query, 12)?;
  let qtype = u16::from_be_bytes([*query.get(after_name)?, *query.get(after_name + 1)?]);
  let question = query[12..after_name + 4].to_vec();
  let mut answers = Vec::new();
  if qtype == 16 {
    let text = std::fs::read_to_string(zone).unwrap_or_default();
    for line in text.lines() {
      let mut parts = line.split_whitespace();
      let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
        continue;
      };
      if !name
        .trim_end_matches('.')
        .eq_ignore_ascii_case(qname.trim_end_matches('.'))
      {
        continue;
      }
      let mut rr = vec![0xC0, 0x0C];
      rr.extend_from_slice(&16u16.to_be_bytes());
      rr.extend_from_slice(&1u16.to_be_bytes());
      rr.extend_from_slice(&0u32.to_be_bytes());
      let mut rdata = Vec::new();
      let mut rest = value.as_bytes();
      while !rest.is_empty() {
        let take = rest.len().min(255);
        rdata.push(take as u8);
        rdata.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
      }
      rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
      rr.extend_from_slice(&rdata);
      answers.push(rr);
    }
  }
  let mut resp = Vec::with_capacity(512);
  resp.extend_from_slice(&query[0..2]);
  resp.extend_from_slice(&[0x85, 0x80]);
  resp.extend_from_slice(&1u16.to_be_bytes());
  resp.extend_from_slice(&(answers.len() as u16).to_be_bytes());
  resp.extend_from_slice(&0u16.to_be_bytes());
  resp.extend_from_slice(&0u16.to_be_bytes());
  resp.extend_from_slice(&question);
  for answer in answers {
    resp.extend_from_slice(&answer);
  }
  Some(resp)
}

async fn dns_query_txt(addr: SocketAddr, name: &str) -> Vec<String> {
  let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
    return Vec::new();
  };
  let mut query = Vec::new();
  query.extend_from_slice(&0x1234u16.to_be_bytes());
  query.extend_from_slice(&[0x01, 0x00]);
  query.extend_from_slice(&1u16.to_be_bytes());
  query.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
  for label in name.split('.') {
    if !label.is_empty() {
      query.push(label.len() as u8);
      query.extend_from_slice(label.as_bytes());
    }
  }
  query.push(0);
  query.extend_from_slice(&16u16.to_be_bytes());
  query.extend_from_slice(&1u16.to_be_bytes());
  if sock.send_to(&query, addr).await.is_err() {
    return Vec::new();
  }
  let mut buf = [0u8; 1024];
  match tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await {
    Ok(Ok(n)) => parse_dns_txt_response(&buf[..n]),
    _ => Vec::new(),
  }
}

fn parse_dns_txt_response(buf: &[u8]) -> Vec<String> {
  let mut out = Vec::new();
  if buf.len() < 12 {
    return out;
  }
  let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
  let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
  let mut pos = 12;
  for _ in 0..qd {
    let Some((_, next)) = parse_dns_qname(buf, pos) else {
      return out;
    };
    pos = next + 4;
  }
  for _ in 0..an {
    let Some(&first) = buf.get(pos) else {
      return out;
    };
    if first & 0xC0 == 0xC0 {
      pos += 2;
    } else {
      let Some((_, next)) = parse_dns_qname(buf, pos) else {
        return out;
      };
      pos = next;
    }
    if pos + 10 > buf.len() {
      return out;
    }
    let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
    pos += 10;
    if pos + rdlen > buf.len() {
      return out;
    }
    if rtype == 16 {
      let mut i = pos;
      let end = pos + rdlen;
      let mut value = String::new();
      while i < end {
        let len = buf[i] as usize;
        i += 1;
        if i + len > end {
          break;
        }
        value.push_str(&String::from_utf8_lossy(&buf[i..i + len]));
        i += len;
      }
      out.push(value);
    }
    pos += rdlen;
  }
  out
}
