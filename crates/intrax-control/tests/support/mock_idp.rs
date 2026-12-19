#![allow(dead_code)]
//! v0.13.2：进程内最小 OIDC IdP（Discovery/JWKS/Token；EdDSA JWT + PKCE 校验），用于 HTTP/3 OIDC 全流程 e2e。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use intrax_control::oidc::parse_query_map;
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
struct IdpState {
  challenge: Option<String>,
  nonce: String,
  email: String,
  groups: Vec<String>,
  token_requests: u32,
  last_auth_header: Option<String>,
  last_verifier: Option<String>,
}

pub struct MockIdp {
  issuer: String,
  state: Arc<Mutex<IdpState>>,
  task: tokio::task::JoinHandle<()>,
}

impl Drop for MockIdp {
  fn drop(&mut self) {
    self.task.abort();
  }
}

fn sha256_b64(input: &[u8]) -> String {
  let d = digest::digest(&digest::SHA256, input);
  URL_SAFE_NO_PAD.encode(d.as_ref())
}

fn sign_eddsa(
  header: &serde_json::Value,
  claims: &serde_json::Value,
  kp: &Ed25519KeyPair,
) -> String {
  let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
  let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
  let input = format!("{h}.{p}");
  let sig = kp.sign(input.as_bytes());
  format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

async fn read_head_and_body(
  stream: &mut TcpStream,
  buf: &mut VecDeque<u8>,
) -> Option<(String, String)> {
  loop {
    let slice: Vec<u8> = buf.iter().copied().collect();
    if let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_bytes: Vec<u8> = buf.drain(..pos + 4).collect();
      let head = String::from_utf8_lossy(&head_bytes).into_owned();
      let cl = head
        .lines()
        .find_map(|l| {
          let (k, v) = l.split_once(':')?;
          if k.eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
          } else {
            None
          }
        })
        .unwrap_or(0);
      let mut got = 0usize;
      while buf.len() < cl {
        let mut tmp = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
          .await
          .ok()?
          .ok()?;
        if n == 0 {
          break;
        }
        buf.extend(&tmp[..n]);
        got += n;
        if got > 1024 * 1024 {
          return None;
        }
      }
      let body: Vec<u8> = buf.drain(..cl.min(buf.len())).collect();
      return Some((head, String::from_utf8_lossy(&body).into_owned()));
    }
    let mut tmp = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
      .await
      .ok()?
      .ok()?;
    if n == 0 {
      return None;
    }
    buf.extend(&tmp[..n]);
  }
}

impl MockIdp {
  pub async fn start() -> Self {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
    let pub_b64 = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let state = Arc::new(Mutex::new(IdpState::default()));
    let st = state.clone();
    let issuer_task = issuer.clone();
    let task = tokio::spawn(async move {
      loop {
        let Ok((mut stream, _)) = listener.accept().await else {
          break;
        };
        let st = st.clone();
        let issuer = issuer_task.clone();
        let kp = kp.clone();
        let pub_b64 = pub_b64.clone();
        tokio::spawn(async move {
          let mut buf = VecDeque::new();
          let Some((head, body)) = read_head_and_body(&mut stream, &mut buf).await else {
            return;
          };
          let path = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/")
            .to_string();
          let (status, payload) = if path == "/.well-known/openid-configuration" {
            (
              "200 OK",
              serde_json::json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
              })
              .to_string(),
            )
          } else if path == "/jwks" {
            (
              "200 OK",
              serde_json::json!({"keys": [{
                "kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig", "x": pub_b64
              }]})
              .to_string(),
            )
          } else if path == "/token" {
            let form = parse_query_map(Some(body.as_str()));
            let code = form.get("code").cloned().unwrap_or_default();
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let auth_header = head.lines().find_map(|l| {
              let (k, v) = l.split_once(':')?;
              if k.eq_ignore_ascii_case("authorization") {
                Some(v.trim().to_string())
              } else {
                None
              }
            });
            let mut s = st.lock().unwrap();
            s.token_requests += 1;
            s.last_auth_header = auth_header;
            s.last_verifier = Some(verifier.clone());
            let expected = s.challenge.clone();
            if code != "test-code"
              || expected.as_deref() != Some(sha256_b64(verifier.as_bytes()).as_str())
            {
              drop(s);
              (
                "400 Bad Request",
                "{\"error\":\"invalid_grant\"}".to_string(),
              )
            } else {
              let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
              let claims = serde_json::json!({
                "iss": issuer,
                "sub": "user-123",
                "aud": "client-1",
                "exp": now + 300,
                "iat": now,
                "nonce": s.nonce,
                "email": s.email,
                "groups": s.groups,
              });
              let token = sign_eddsa(
                &serde_json::json!({"alg": "EdDSA", "kid": "k1"}),
                &claims,
                &kp,
              );
              drop(s);
              (
                "200 OK",
                serde_json::json!({"id_token": token, "access_token": "ignored"}).to_string(),
              )
            }
          } else {
            ("404 Not Found", "{}".to_string())
          };
          let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
          );
          let _ = stream.write_all(resp.as_bytes()).await;
          let _ = stream.shutdown().await;
        });
      }
    });
    Self {
      issuer,
      state,
      task,
    }
  }

  pub fn issuer(&self) -> &str {
    &self.issuer
  }

  pub fn set_login(&self, challenge: String, nonce: String, email: &str, groups: &[&str]) {
    let mut s = self.state.lock().unwrap();
    s.challenge = Some(challenge);
    s.nonce = nonce;
    s.email = email.to_string();
    s.groups = groups.iter().map(|g| g.to_string()).collect();
  }

  pub fn token_requests(&self) -> u32 {
    self.state.lock().unwrap().token_requests
  }

  pub fn last_auth_header(&self) -> Option<String> {
    self.state.lock().unwrap().last_auth_header.clone()
  }

  pub fn last_verifier(&self) -> Option<String> {
    self.state.lock().unwrap().last_verifier.clone()
  }
}
