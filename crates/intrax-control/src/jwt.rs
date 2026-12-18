//! v0.10：OIDC ID Token 的最小 JWT/JWK 校验（ring，无额外 JWT 依赖）。
//! 仅支持非对称算法：RS256/RS384/RS512、ES256/ES384、EdDSA；拒绝 none/HS*。

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
  Malformed,
  UnsupportedAlg,
  UnknownKey,
  BadSignature,
}

impl std::fmt::Display for JwtError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let s = match self {
      JwtError::Malformed => "malformed jwt",
      JwtError::UnsupportedAlg => "unsupported jwt alg",
      JwtError::UnknownKey => "unknown signing key",
      JwtError::BadSignature => "invalid jwt signature",
    };
    f.write_str(s)
  }
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedJwt {
  pub alg: String,
  pub kid: Option<String>,
  pub claims: Value,
}

#[derive(Debug, Clone)]
enum JwkKey {
  Rsa { n: Vec<u8>, e: Vec<u8> },
  EcP256 { x: Vec<u8>, y: Vec<u8> },
  EcP384 { x: Vec<u8>, y: Vec<u8> },
  Ed25519 { public: Vec<u8> },
}

#[derive(Debug, Clone)]
struct Jwk {
  kid: Option<String>,
  alg: Option<String>,
  key: JwkKey,
}

#[derive(Debug, Clone, Default)]
pub struct Jwks {
  keys: Vec<Jwk>,
}

fn decode_b64(s: &str) -> Result<Vec<u8>, String> {
  URL_SAFE_NO_PAD
    .decode(s.as_bytes())
    .map_err(|_| "invalid base64url".to_string())
}

fn decode_jwk_bytes(value: &Value, field: &str) -> Result<Vec<u8>, String> {
  let s = value
    .get(field)
    .and_then(Value::as_str)
    .ok_or_else(|| format!("jwk missing {field}"))?;
  decode_b64(s)
}

fn pad_left(v: Vec<u8>, len: usize) -> Option<Vec<u8>> {
  if v.len() > len {
    return None;
  }
  if v.len() == len {
    return Some(v);
  }
  let mut out = vec![0u8; len - v.len()];
  out.extend_from_slice(&v);
  Some(out)
}

impl Jwks {
  pub fn from_json(value: &Value) -> Result<Self, String> {
    let keys = value
      .get("keys")
      .and_then(Value::as_array)
      .ok_or_else(|| "jwks missing keys".to_string())?;
    let mut out = Vec::new();
    for item in keys {
      let Some(obj) = item.as_object() else {
        continue;
      };
      let Some(kty) = obj.get("kty").and_then(Value::as_str) else {
        continue;
      };
      let kid = obj.get("kid").and_then(Value::as_str).map(str::to_string);
      let alg = obj.get("alg").and_then(Value::as_str).map(str::to_string);
      let use_ = obj.get("use").and_then(Value::as_str).map(str::to_string);
      if use_.as_deref().is_some_and(|u| u != "sig") {
        continue;
      }
      let key = match kty {
        "RSA" => {
          let n = match decode_jwk_bytes(item, "n") {
            Ok(v) if !v.is_empty() => v,
            _ => continue,
          };
          let e = match decode_jwk_bytes(item, "e") {
            Ok(v) if !v.is_empty() => v,
            _ => continue,
          };
          JwkKey::Rsa { n, e }
        }
        "EC" => {
          let crv = obj.get("crv").and_then(Value::as_str).unwrap_or("");
          let x = match decode_jwk_bytes(item, "x") {
            Ok(v) => v,
            Err(_) => continue,
          };
          let y = match decode_jwk_bytes(item, "y") {
            Ok(v) => v,
            Err(_) => continue,
          };
          match crv {
            "P-256" => {
              let (Some(x), Some(y)) = (pad_left(x, 32), pad_left(y, 32)) else {
                continue;
              };
              JwkKey::EcP256 { x, y }
            }
            "P-384" => {
              let (Some(x), Some(y)) = (pad_left(x, 48), pad_left(y, 48)) else {
                continue;
              };
              JwkKey::EcP384 { x, y }
            }
            _ => continue,
          }
        }
        "OKP" => {
          let crv = obj.get("crv").and_then(Value::as_str).unwrap_or("");
          if crv != "Ed25519" {
            continue;
          }
          let public = match decode_jwk_bytes(item, "x") {
            Ok(v) if v.len() == 32 => v,
            _ => continue,
          };
          JwkKey::Ed25519 { public }
        }
        _ => continue,
      };
      let _ = use_;
      out.push(Jwk { kid, alg, key });
    }
    Ok(Self { keys: out })
  }

  pub fn len(&self) -> usize {
    self.keys.len()
  }

  pub fn is_empty(&self) -> bool {
    self.keys.is_empty()
  }
}

fn supported_alg(alg: &str) -> bool {
  matches!(
    alg,
    "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "EdDSA"
  )
}

fn verify_with_key(key: &JwkKey, alg: &str, msg: &[u8], sig: &[u8]) -> bool {
  match (key, alg) {
    (JwkKey::Rsa { n, e }, "RS256") => RsaPublicKeyComponents { n, e }
      .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
      .is_ok(),
    (JwkKey::Rsa { n, e }, "RS384") => RsaPublicKeyComponents { n, e }
      .verify(&signature::RSA_PKCS1_2048_8192_SHA384, msg, sig)
      .is_ok(),
    (JwkKey::Rsa { n, e }, "RS512") => RsaPublicKeyComponents { n, e }
      .verify(&signature::RSA_PKCS1_2048_8192_SHA512, msg, sig)
      .is_ok(),
    (JwkKey::EcP256 { x, y }, "ES256") => {
      let mut point = Vec::with_capacity(65);
      point.push(0x04);
      point.extend_from_slice(x);
      point.extend_from_slice(y);
      UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &point)
        .verify(msg, sig)
        .is_ok()
    }
    (JwkKey::EcP384 { x, y }, "ES384") => {
      let mut point = Vec::with_capacity(97);
      point.push(0x04);
      point.extend_from_slice(x);
      point.extend_from_slice(y);
      UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, &point)
        .verify(msg, sig)
        .is_ok()
    }
    (JwkKey::Ed25519 { public }, "EdDSA") => UnparsedPublicKey::new(&signature::ED25519, public)
      .verify(msg, sig)
      .is_ok(),
    _ => false,
  }
}

/// 解析并验证 JWT 签名；不校验 claims（由调用方按 OIDC 规则校验）。
pub fn parse_and_verify(token: &str, jwks: &Jwks) -> Result<VerifiedJwt, JwtError> {
  let mut parts = token.split('.');
  let (Some(header_b64), Some(payload_b64), Some(sig_b64)) =
    (parts.next(), parts.next(), parts.next())
  else {
    return Err(JwtError::Malformed);
  };
  if parts.next().is_some() || header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty()
  {
    return Err(JwtError::Malformed);
  }
  let header_bytes = decode_b64(header_b64).map_err(|_| JwtError::Malformed)?;
  let header: Value = serde_json::from_slice(&header_bytes).map_err(|_| JwtError::Malformed)?;
  let alg = header
    .get("alg")
    .and_then(Value::as_str)
    .ok_or(JwtError::UnsupportedAlg)?;
  if !supported_alg(alg) {
    return Err(JwtError::UnsupportedAlg);
  }
  let kid = header
    .get("kid")
    .and_then(Value::as_str)
    .map(str::to_string);
  let payload_bytes = decode_b64(payload_b64).map_err(|_| JwtError::Malformed)?;
  let claims: Value = serde_json::from_slice(&payload_bytes).map_err(|_| JwtError::Malformed)?;
  if !claims.is_object() {
    return Err(JwtError::Malformed);
  }
  let sig = decode_b64(sig_b64).map_err(|_| JwtError::Malformed)?;
  let signing_input = format!("{header_b64}.{payload_b64}");
  let candidates: Vec<&Jwk> = jwks
    .keys
    .iter()
    .filter(|k| {
      if let Some(want) = &kid
        && k.kid.as_deref() != Some(want.as_str())
      {
        return false;
      }
      if let Some(ka) = &k.alg
        && ka != alg
      {
        return false;
      }
      true
    })
    .collect();
  if candidates.is_empty() {
    return Err(JwtError::UnknownKey);
  }
  if candidates
    .iter()
    .any(|k| verify_with_key(&k.key, alg, signing_input.as_bytes(), &sig))
  {
    Ok(VerifiedJwt {
      alg: alg.to_string(),
      kid,
      claims,
    })
  } else {
    Err(JwtError::BadSignature)
  }
}

#[cfg(test)]
pub(crate) fn sign_eddsa(header: &Value, claims: &Value, kp: &signature::Ed25519KeyPair) -> String {
  let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
  let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
  let input = format!("{h}.{p}");
  let sig = kp.sign(input.as_bytes());
  format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

#[cfg(test)]
mod tests {
  use super::*;
  use ring::rand::SystemRandom;
  use ring::signature::{Ed25519KeyPair, KeyPair};

  fn ed25519_fixture() -> (Ed25519KeyPair, Jwks) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
    let jwks = Jwks::from_json(&serde_json::json!({
      "keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "e1", "use": "sig", "alg": "EdDSA", "x": pub_b64}]
    }))
    .unwrap();
    (kp, jwks)
  }

  #[test]
  fn verifies_eddsa_jwt_and_rejects_tampering() {
    let (kp, jwks) = ed25519_fixture();
    assert_eq!(jwks.len(), 1);
    let token = sign_eddsa(
      &serde_json::json!({"alg": "EdDSA", "kid": "e1"}),
      &serde_json::json!({"sub": "user-1", "iss": "idp"}),
      &kp,
    );
    let v = parse_and_verify(&token, &jwks).unwrap();
    assert_eq!(v.alg, "EdDSA");
    assert_eq!(v.kid.as_deref(), Some("e1"));
    assert_eq!(v.claims["sub"], "user-1");

    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    parts[1] = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"attacker\"}");
    let tampered = parts.join(".");
    assert_eq!(
      parse_and_verify(&tampered, &jwks),
      Err(JwtError::BadSignature)
    );
  }

  #[test]
  fn rejects_none_hs_and_unknown_kid() {
    let (_kp, jwks) = ed25519_fixture();
    let h = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
    let p = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"x\"}");
    assert_eq!(
      parse_and_verify(&format!("{h}.{p}.x"), &jwks),
      Err(JwtError::UnsupportedAlg)
    );
    let h = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\",\"kid\":\"e1\"}");
    let p = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"x\"}");
    assert_eq!(
      parse_and_verify(&format!("{h}.{p}.AAAA"), &jwks),
      Err(JwtError::UnsupportedAlg)
    );
    let h = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"EdDSA\",\"kid\":\"other\"}");
    let p = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"x\"}");
    assert_eq!(
      parse_and_verify(&format!("{h}.{p}.AAAA"), &jwks),
      Err(JwtError::UnknownKey)
    );
  }

  #[test]
  fn verifies_rs256_and_es256_fixtures() {
    // 测试专用固定夹具（非生产密钥）：RS256（RSA-2048）与 ES256（P-256）
    let rsa_jwks = Jwks::from_json(&serde_json::json!({
      "keys": [{
        "kty": "RSA", "kid": "r1", "alg": "RS256", "use": "sig",
        "n": "y5pLJZ5siOcr372EDLs7rG9HGRD4X8cKUt9Ewzr1kV3xlcFKggz55TwFWZaQFgs3WqPu686lI9m_fvQXHHju4aThd3WFChRUyK0yk7jd1qx0vlY6dllHM62BCetNNWlI59nFFN5O_oKJFfzMlLxM36hhmJ_SFfwfiOnQGxiUueJjdCznZqsSufsjrO4ENrldLTjBOJ-ndlGb0g9XBhTv9GExpr7QMdSvBJzTS7aEe41_j-nAbIFFZOqbB-97dp8m1Ip8wO_WgclivEAcANNJUEcOWZEKFxJXeAb0SGFeQINvS1dbGByuwpequj-EGaBh1QTHEL6luXWdDrc2x0nzkw",
        "e": "AQAB"
      }]
    }))
    .unwrap();
    let rsa_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InIxIn0.eyJzdWIiOiJyc2EtdXNlciIsImlzcyI6ImlkcCIsImF1ZCI6ImNsaWVudCJ9.B99llF1mHMl07Xq2GZIEDtu6xspaTuhQa0jhLEoed2roT1okhpBBMOsyFwhNUi4qDdbSVZF8rSLShpQUZB-XPgGzJv41GLJQfrZqKwZIXR7pZQkbemtnLay1JBCDsxYpf7_FywRVNFzZVKiDhgzFTmgzI4gw3TR9gho2H-wORN4__8pM4dteFonhdPiaXdW0LNW8D43yudblMxykDJt6GlEqPrceU_rEefZ2Y4sfzUAN16pzgXA1AYNL0UnVanIP7dFBXqsi8HNjPixI_taWwfZK7zxfqpyrIMm6JHFyJ_tscOYwpaKevIOpR15s8yYi69FrGlYu-gl3gjTtsjs6lA";
    let v = parse_and_verify(rsa_token, &rsa_jwks).unwrap();
    assert_eq!(v.alg, "RS256");
    assert_eq!(v.claims["sub"], "rsa-user");
    let mut parts: Vec<&str> = rsa_token.split('.').collect();
    let bad_payload =
      URL_SAFE_NO_PAD.encode(b"{\"sub\":\"attacker\",\"iss\":\"idp\",\"aud\":\"client\"}");
    parts[1] = &bad_payload;
    assert_eq!(
      parse_and_verify(&parts.join("."), &rsa_jwks),
      Err(JwtError::BadSignature)
    );

    let ec_jwks = Jwks::from_json(&serde_json::json!({
      "keys": [{
        "kty": "EC", "crv": "P-256", "kid": "e1", "alg": "ES256", "use": "sig",
        "x": "BAocCHqrNezCCPfYGPI0_T7LnjQBh6Az4i29bjXkZaw",
        "y": "yYP2QNin-k3YmSyuawH0_I8mKWiQu4RJjc2WtgT9uJc"
      }]
    }))
    .unwrap();
    let ec_token = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImUxIn0.eyJzdWIiOiJlYy11c2VyIiwiaXNzIjoiaWRwIiwiYXVkIjoiY2xpZW50In0.cAjP_9T4IPX72a9lo49N_U2YWC3x28kD4RkOE_NTuzziUP2ZPfxKUlZkyc26nbJIi4Da7J6cHE8LJEqjhS0V-g";
    let v = parse_and_verify(ec_token, &ec_jwks).unwrap();
    assert_eq!(v.alg, "ES256");
    assert_eq!(v.claims["sub"], "ec-user");
  }

  #[test]
  fn jwks_skips_encryption_and_bad_keys() {
    let jwks = Jwks::from_json(&serde_json::json!({
      "keys": [
        {"kty": "RSA", "use": "enc", "n": "AQAB", "e": "AQAB"},
        {"kty": "RSA", "use": "sig", "n": "AQAB"},
        "garbage"
      ]
    }))
    .unwrap();
    assert!(jwks.is_empty());
  }
}
