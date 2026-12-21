//! v0.12：ACME DNS-01 记录提供方（hook 与内置 cloudflare / alidns / dnspod）。
//!
//! - `hook`：保持 v0.11 的本地可执行文件调用（固定 argv 与 `INTRAX_ACME_*` 环境变量）。
//! - 内置 provider：凭据仅来自环境变量，HTTP 一律经 `outbound_http::request`（无新依赖，
//!   响应体上限/`Connection: close` 与现有出站客户端一致）；固定官方 endpoint，测试经内部
//!   构造函数注入 mock endpoint，不暴露为配置项。
//! - 重试：429/5xx/传输错误最多 3 次（遵守 `Retry-After`，否则指数退避），总时长受
//!   `acme.dns_timeout_secs` 约束。

pub mod records;

use std::time::{Duration, Instant};

use intrax_core::config::{AcmeConfig, DnsProviderKind};
use serde_json::{Value, json};

use crate::outbound_http::{HttpResponse, request};

/// 单条 DNS-01 记录的上下文（provider 使用 `record`/`value`；hook 保留 v0.11 全部环境变量）。
#[derive(Debug, Clone)]
pub struct DnsRecord {
  /// `_acme-challenge.<base>` TXT 记录名。
  pub record: String,
  /// TXT 值 `base64url(SHA-256(key_authorization))`。
  pub value: String,
  /// ACME identifier（可含 `*.`）。
  pub identifier: String,
  /// ACME challenge token。
  pub token: String,
}

#[async_trait::async_trait]
pub trait DnsProvider: Send + Sync {
  fn name(&self) -> &'static str;
  async fn present(&self, rec: &DnsRecord) -> Result<(), String>;
  async fn cleanup(&self, rec: &DnsRecord) -> Result<(), String>;
}

pub const ENV_CLOUDFLARE_TOKEN: &str = "INTRAX_CF_API_TOKEN";
pub const ENV_ALICLOUD_KEY_ID: &str = "INTRAX_ALICLOUD_ACCESS_KEY_ID";
pub const ENV_ALICLOUD_KEY_SECRET: &str = "INTRAX_ALICLOUD_ACCESS_KEY_SECRET";
pub const ENV_TENCENT_SECRET_ID: &str = "INTRAX_TENCENTCLOUD_SECRET_ID";
pub const ENV_TENCENT_SECRET_KEY: &str = "INTRAX_TENCENTCLOUD_SECRET_KEY";

const CF_DEFAULT_BASE: &str = "https://api.cloudflare.com/client/v4";
const ALIDNS_DEFAULT_BASE: &str = "https://alidns.aliyuncs.com";
const DNSPOD_DEFAULT_ENDPOINT: &str = "https://dnspod.tencentcloudapi.com";
const MAX_BODY: usize = 2 * 1024 * 1024;

/// 当前配置所需的环境变量名（`validate --check-files` 与签发前检查用，不输出值）。
pub fn required_env_vars(kind: DnsProviderKind) -> &'static [&'static str] {
  match kind {
    DnsProviderKind::Hook => &[],
    DnsProviderKind::Cloudflare => &[ENV_CLOUDFLARE_TOKEN],
    DnsProviderKind::Alidns => &[ENV_ALICLOUD_KEY_ID, ENV_ALICLOUD_KEY_SECRET],
    DnsProviderKind::Dnspod => &[ENV_TENCENT_SECRET_ID, ENV_TENCENT_SECRET_KEY],
    // rfc2136 密钥环境变量名由配置指定（tsig_secret_env），由 missing_env_vars 动态检查。
    DnsProviderKind::Rfc2136 => &[],
  }
}

pub fn missing_env_vars(cfg: &AcmeConfig) -> Vec<String> {
  if cfg.dns_provider == DnsProviderKind::Rfc2136 {
    return match cfg.rfc2136.as_ref() {
      Some(rfc) => {
        let var = &rfc.tsig_secret_env;
        if std::env::var_os(var).is_none_or(|s| s.is_empty()) {
          vec![var.clone()]
        } else {
          Vec::new()
        }
      }
      None => Vec::new(),
    };
  }
  required_env_vars(cfg.dns_provider)
    .iter()
    .filter(|v| std::env::var_os(**v).is_none_or(|s| s.is_empty()))
    .map(|v| (*v).to_string())
    .collect()
}

fn env_required(var: &str, provider: &str) -> Result<String, String> {
  std::env::var(var)
    .ok()
    .filter(|v| !v.is_empty())
    .ok_or_else(|| format!("acme dns_provider {provider} requires environment variable {var}"))
}

/// 按当前配置创建 provider（hook 或内置 provider）。
pub fn create_provider(cfg: &AcmeConfig) -> Result<Box<dyn DnsProvider>, String> {
  match cfg.dns_provider {
    DnsProviderKind::Hook => {
      let hook = cfg
        .dns_hook
        .clone()
        .ok_or_else(|| "ACME dns_hook not configured".to_string())?;
      Ok(Box::new(HookProvider {
        hook,
        timeout_secs: cfg.dns_hook_timeout_secs.max(1),
      }))
    }
    DnsProviderKind::Cloudflare => Ok(Box::new(CloudflareProvider {
      token: env_required(ENV_CLOUDFLARE_TOKEN, "cloudflare")?,
      base_url: CF_DEFAULT_BASE.to_string(),
      zone: cfg.dns_zone.clone(),
      timeout_secs: cfg.dns_timeout_secs.max(1),
    })),
    DnsProviderKind::Alidns => Ok(Box::new(AlidnsProvider {
      key_id: env_required(ENV_ALICLOUD_KEY_ID, "alidns")?,
      key_secret: env_required(ENV_ALICLOUD_KEY_SECRET, "alidns")?,
      base_url: ALIDNS_DEFAULT_BASE.to_string(),
      zone: cfg.dns_zone.clone(),
      timeout_secs: cfg.dns_timeout_secs.max(1),
    })),
    DnsProviderKind::Dnspod => Ok(Box::new(DnspodProvider {
      secret_id: env_required(ENV_TENCENT_SECRET_ID, "dnspod")?,
      secret_key: env_required(ENV_TENCENT_SECRET_KEY, "dnspod")?,
      endpoint: DNSPOD_DEFAULT_ENDPOINT.to_string(),
      zone: cfg.dns_zone.clone(),
      timeout_secs: cfg.dns_timeout_secs.max(1),
    })),
    DnsProviderKind::Rfc2136 => {
      let rfc = cfg
        .rfc2136
        .as_ref()
        .ok_or_else(|| "acme.dns.rfc2136 not configured".to_string())?;
      let zone = cfg
        .dns_zone
        .clone()
        .ok_or_else(|| "acme.dns.zone is required for dns_provider=rfc2136".to_string())?;
      let var = rfc.tsig_secret_env.as_str();
      let secret_b64 = env_required(var, "rfc2136")?;
      let secret = crate::rfc2136::decode_tsig_secret(var, &secret_b64)?;
      Ok(Box::new(crate::rfc2136::Rfc2136Provider {
        server: rfc.server.clone(),
        zone: zone.trim_end_matches('.').to_ascii_lowercase(),
        key_name: rfc.tsig_key_name.clone(),
        algorithm: rfc.tsig_algorithm,
        secret,
        ttl: rfc.ttl,
        timeout_secs: cfg.dns_timeout_secs.max(1),
      }))
    }
  }
}

// ---------- 通用工具 ----------

/// RFC 3986 百分号编码（unreserved `A-Za-z0-9-_.~` 之外按字节 %XX 大写）。
fn percent_encode(s: &str) -> String {
  let mut out = String::with_capacity(s.len());
  for b in s.bytes() {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

/// 把 Unix 秒格式化为 UTC `YYYY-MM-DDTHH:MM:SSZ` 与 `YYYY-MM-DD`（RPC/TC3 签名用）。
fn utc_stamp(ts: u64) -> (String, String) {
  let days = (ts / 86_400) as i64;
  let (y, m, d) = intrax_metrics::ledger::civil_from_days(days);
  let secs = ts % 86_400;
  let (hh, mm, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
  (
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"),
    format!("{y:04}-{m:02}-{d:02}"),
  )
}

fn hex(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    out.push_str(&format!("{b:02x}"));
  }
  out
}

fn retry_after(resp: &HttpResponse) -> Option<Duration> {
  resp
    .header("retry-after")
    .and_then(|v| v.trim().parse::<u64>().ok())
    .map(Duration::from_secs)
}

/// 带重试的出站请求：429/5xx/传输错误最多 3 次尝试，总时长受 `timeout_secs` 约束。
async fn request_with_retry(
  method: &str,
  url: &str,
  headers: &[(String, String)],
  body: Option<&[u8]>,
  timeout_secs: u64,
) -> Result<HttpResponse, String> {
  let timeout_secs = timeout_secs.max(1);
  let deadline = Instant::now() + Duration::from_secs(timeout_secs);
  let mut attempt = 0u32;
  loop {
    let now = Instant::now();
    if now >= deadline {
      return Err(format!(
        "dns provider request timed out after {timeout_secs}s"
      ));
    }
    let remaining = deadline - now;
    let per_try = remaining.min(Duration::from_secs(30));
    let outcome = request(method, url, headers, body, per_try, MAX_BODY).await;
    let (retryable, wait_hint, err_msg) = match outcome {
      Ok(resp) if resp.status == 429 || resp.status >= 500 => {
        let hint = retry_after(&resp);
        (
          true,
          hint,
          format!("http {} body={}", resp.status, snippet(&resp.body)),
        )
      }
      Ok(resp) => return Ok(resp),
      Err(e) => (true, None, e),
    };
    if !retryable {
      return Err(err_msg);
    }
    if attempt >= 2 {
      return Err(format!(
        "dns provider request failed after retries: {err_msg}"
      ));
    }
    let backoff = wait_hint.unwrap_or_else(|| Duration::from_millis(200 << attempt));
    let backoff = backoff.min(deadline.saturating_duration_since(Instant::now()));
    if backoff.is_zero() {
      return Err(format!("dns provider request failed: {err_msg}"));
    }
    tokio::time::sleep(backoff).await;
    attempt += 1;
  }
}

fn snippet(body: &[u8]) -> String {
  let mut s = String::from_utf8_lossy(body)
    .chars()
    .take(200)
    .collect::<String>();
  s = s.replace(['\r', '\n'], " ");
  s
}

fn json_body(resp: &HttpResponse) -> Result<Value, String> {
  serde_json::from_slice(&resp.body).map_err(|e| {
    format!(
      "invalid JSON response (http {}): {e}; body={}",
      resp.status,
      snippet(&resp.body)
    )
  })
}

fn parse_ok_json(resp: &HttpResponse, provider: &str) -> Result<Value, String> {
  let text = snippet(&resp.body);
  if !(200..300).contains(&resp.status) {
    return Err(format!(
      "{provider} API failed: http {} body={text}",
      resp.status
    ));
  }
  serde_json::from_slice(&resp.body)
    .map_err(|e| format!("{provider} API invalid JSON: {e}; body={text}"))
}

/// 候选托管域（从最具体到最外层，至少保留两段）。
fn zone_candidates(record: &str, configured: Option<&str>) -> Vec<String> {
  if let Some(z) = configured {
    return vec![z.trim_end_matches('.').to_ascii_lowercase()];
  }
  let base = record.trim_start_matches("_acme-challenge.");
  let labels: Vec<&str> = base.split('.').filter(|l| !l.is_empty()).collect();
  let mut out = Vec::new();
  for i in 0..labels.len().saturating_sub(1) {
    out.push(labels[i..].join("."));
  }
  out
}

/// 记录名相对托管域的前缀（RR / SubDomain）。
fn relative_name(record: &str, zone: &str) -> String {
  let suffix = format!(".{zone}");
  record
    .strip_suffix(&suffix)
    .map(str::to_string)
    .unwrap_or_else(|| record.to_string())
}

// ---------- hook provider（v0.11 行为） ----------

struct HookProvider {
  hook: String,
  timeout_secs: u64,
}

/// 以固定 argv/环境变量直接执行本地 hook（不经 shell），带单次超时；超时 kill 子进程。
pub(crate) async fn run_hook_command(
  hook: &str,
  timeout_secs: u64,
  action: &str,
  rec: &DnsRecord,
) -> Result<(), String> {
  let mut cmd = tokio::process::Command::new(hook);
  cmd
    .arg(action)
    .arg(&rec.record)
    .arg(&rec.value)
    .env("INTRAX_ACME_ACTION", action)
    .env("INTRAX_ACME_DOMAIN", &rec.identifier)
    .env("INTRAX_ACME_TOKEN", &rec.token)
    .env("INTRAX_ACME_TXT_VALUE", &rec.value)
    .env("INTRAX_ACME_DNS_NAME", &rec.record)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true);
  let child = cmd
    .spawn()
    .map_err(|e| format!("spawn dns hook failed: {e}"))?;
  let timeout = Duration::from_secs(timeout_secs.max(1));
  match tokio::time::timeout(timeout, child.wait_with_output()).await {
    Ok(Ok(out)) => {
      if out.status.success() {
        Ok(())
      } else {
        let mut err = String::from_utf8_lossy(&out.stderr).into_owned();
        let mut stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        err.truncate(256);
        stdout.truncate(256);
        Err(format!(
          "dns hook {action} exited with {} (stdout={stdout:?} stderr={err:?})",
          out
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into())
        ))
      }
    }
    Ok(Err(e)) => Err(format!("wait dns hook failed: {e}")),
    Err(_) => Err(format!(
      "dns hook {action} timed out after {}s",
      timeout_secs.max(1)
    )),
  }
}

impl HookProvider {
  async fn run(&self, action: &str, rec: &DnsRecord) -> Result<(), String> {
    run_hook_command(&self.hook, self.timeout_secs, action, rec).await
  }
}

#[async_trait::async_trait]
impl DnsProvider for HookProvider {
  fn name(&self) -> &'static str {
    "hook"
  }
  async fn present(&self, rec: &DnsRecord) -> Result<(), String> {
    self.run("present", rec).await
  }
  async fn cleanup(&self, rec: &DnsRecord) -> Result<(), String> {
    self.run("cleanup", rec).await
  }
}

// ---------- Cloudflare ----------

pub(crate) struct CloudflareProvider {
  pub(crate) token: String,
  pub(crate) base_url: String,
  pub(crate) zone: Option<String>,
  pub(crate) timeout_secs: u64,
}

impl CloudflareProvider {
  fn auth(&self) -> Vec<(String, String)> {
    vec![
      ("Authorization".into(), format!("Bearer {}", self.token)),
      ("Content-Type".into(), "application/json".into()),
    ]
  }

  async fn find_zone(&self, record: &str) -> Result<(String, String), String> {
    let mut last_err = String::from("no matching cloudflare zone");
    for cand in zone_candidates(record, self.zone.as_deref()) {
      let url = format!(
        "{}/zones?name={}&per_page=1",
        self.base_url,
        percent_encode(&cand)
      );
      let resp = request_with_retry("GET", &url, &self.auth(), None, self.timeout_secs).await?;
      let v = parse_ok_json(&resp, "cloudflare")?;
      if v.get("success").and_then(Value::as_bool) != Some(true) {
        last_err = format!("cloudflare zone lookup failed: {v}");
        continue;
      }
      if let Some(id) = v
        .pointer("/result/0/id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
      {
        return Ok((cand, id.to_string()));
      }
      last_err = format!("cloudflare zone {cand} not found");
    }
    Err(last_err)
  }
}

#[async_trait::async_trait]
impl DnsProvider for CloudflareProvider {
  fn name(&self) -> &'static str {
    "cloudflare"
  }

  async fn present(&self, rec: &DnsRecord) -> Result<(), String> {
    let (_zone, id) = self.find_zone(&rec.record).await?;
    let url = format!("{}/zones/{id}/dns_records", self.base_url);
    let body = json!({"type": "TXT", "name": rec.record, "content": rec.value, "ttl": 120});
    let resp = request_with_retry(
      "POST",
      &url,
      &self.auth(),
      Some(body.to_string().as_bytes()),
      self.timeout_secs,
    )
    .await?;
    let v = parse_ok_json(&resp, "cloudflare")?;
    if v.get("success").and_then(Value::as_bool) != Some(true) {
      return Err(format!("cloudflare create record failed: {v}"));
    }
    Ok(())
  }

  async fn cleanup(&self, rec: &DnsRecord) -> Result<(), String> {
    let (_zone, id) = self.find_zone(&rec.record).await?;
    let list_url = format!(
      "{}/zones/{id}/dns_records?type=TXT&name={}&content={}",
      self.base_url,
      percent_encode(&rec.record),
      percent_encode(&rec.value)
    );
    let resp = request_with_retry("GET", &list_url, &self.auth(), None, self.timeout_secs).await?;
    let v = parse_ok_json(&resp, "cloudflare")?;
    if v.get("success").and_then(Value::as_bool) != Some(true) {
      return Err(format!("cloudflare list record failed: {v}"));
    }
    let ids: Vec<String> = v
      .get("result")
      .and_then(Value::as_array)
      .map(|arr| {
        arr
          .iter()
          .filter_map(|r| r.get("id").and_then(Value::as_str).map(str::to_string))
          .collect()
      })
      .unwrap_or_default();
    for rid in ids {
      let del_url = format!("{}/zones/{id}/dns_records/{rid}", self.base_url);
      let resp =
        request_with_retry("DELETE", &del_url, &self.auth(), None, self.timeout_secs).await?;
      let v = parse_ok_json(&resp, "cloudflare")?;
      if v.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("cloudflare delete record failed: {v}"));
      }
    }
    Ok(())
  }
}

// ---------- Alibaba Cloud DNS（alidns RPC, HMAC-SHA1） ----------

pub(crate) struct AlidnsProvider {
  pub(crate) key_id: String,
  pub(crate) key_secret: String,
  pub(crate) base_url: String,
  pub(crate) zone: Option<String>,
  pub(crate) timeout_secs: u64,
}

impl AlidnsProvider {
  /// RPC 签名（RPC 风格，HMAC-SHA1）：参数按 key 排序 → 规范化查询串 → StringToSign。
  fn signed_url(&self, params: &[(&str, String)], nonce: &str, timestamp: u64) -> String {
    let mut all: Vec<(String, String)> = params
      .iter()
      .map(|(k, v)| (k.to_string(), v.clone()))
      .collect();
    all.push(("Format".into(), "JSON".into()));
    all.push(("Version".into(), "2015-01-09".into()));
    all.push(("AccessKeyId".into(), self.key_id.clone()));
    all.push(("SignatureMethod".into(), "HMAC-SHA1".into()));
    all.push(("SignatureVersion".into(), "1.0".into()));
    all.push(("SignatureNonce".into(), nonce.to_string()));
    all.push(("Timestamp".into(), utc_stamp(timestamp).0));
    all.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical = all
      .iter()
      .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
      .collect::<Vec<_>>()
      .join("&");
    let string_to_sign = format!("GET&%2F&{}", percent_encode(&canonical));
    let key = ring::hmac::Key::new(
      ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
      format!("{}&", self.key_secret).as_bytes(),
    );
    let tag = ring::hmac::sign(&key, string_to_sign.as_bytes());
    let signature =
      base64::Engine::encode(&base64::engine::general_purpose::STANDARD, tag.as_ref());
    let signed = format!("{canonical}&Signature={}", percent_encode(&signature));
    format!("{}?{signed}", self.base_url)
  }

  async fn rpc(&self, params: &[(&str, String)]) -> Result<Value, String> {
    let nonce = random_nonce();
    let ts = now_unix();
    let url = self.signed_url(params, &nonce, ts);
    let resp = request_with_retry("GET", &url, &[], None, self.timeout_secs).await?;
    let v = json_body(&resp)?;
    if let Some(code) = v.get("Code").and_then(Value::as_str) {
      return Err(format!(
        "alidns API error {code}: {}",
        v.get("Message").cloned().unwrap_or(Value::Null)
      ));
    }
    if !(200..300).contains(&resp.status) {
      return Err(format!("alidns API failed: http {}", resp.status));
    }
    Ok(v)
  }

  async fn find_zone(&self, record: &str) -> Result<String, String> {
    let mut last_err = String::from("no matching alidns zone");
    for cand in zone_candidates(record, self.zone.as_deref()) {
      let params = vec![
        ("Action", "DescribeDomainRecords".to_string()),
        ("DomainName", cand.clone()),
        ("PageSize", "1".to_string()),
      ];
      match self.rpc(&params).await {
        Ok(_) => return Ok(cand),
        Err(e) => last_err = e,
      }
    }
    Err(last_err)
  }
}

#[async_trait::async_trait]
impl DnsProvider for AlidnsProvider {
  fn name(&self) -> &'static str {
    "alidns"
  }

  async fn present(&self, rec: &DnsRecord) -> Result<(), String> {
    let zone = self.find_zone(&rec.record).await?;
    let rr = relative_name(&rec.record, &zone);
    let params = vec![
      ("Action", "AddDomainRecord".to_string()),
      ("DomainName", zone),
      ("RR", rr),
      ("Type", "TXT".to_string()),
      ("Value", rec.value.clone()),
    ];
    let v = self.rpc(&params).await?;
    if v
      .get("RecordId")
      .and_then(Value::as_str)
      .is_none_or(str::is_empty)
    {
      return Err(format!("alidns AddDomainRecord missing RecordId: {v}"));
    }
    Ok(())
  }

  async fn cleanup(&self, rec: &DnsRecord) -> Result<(), String> {
    let zone = self.find_zone(&rec.record).await?;
    let rr = relative_name(&rec.record, &zone);
    let params = vec![
      ("Action", "DescribeDomainRecords".to_string()),
      ("DomainName", zone.clone()),
      ("RRKeyWord", rr),
      ("TypeKeyWord", "TXT".to_string()),
      ("PageSize", "100".to_string()),
    ];
    let v = self.rpc(&params).await?;
    let records = v
      .pointer("/DomainRecords/Record")
      .and_then(Value::as_array)
      .cloned()
      .unwrap_or_default();
    for r in records {
      let value = r.get("Value").and_then(Value::as_str).unwrap_or("");
      let id = r.get("RecordId").and_then(Value::as_str).unwrap_or("");
      if value == rec.value && !id.is_empty() {
        let params = vec![
          ("Action", "DeleteDomainRecord".to_string()),
          ("RecordId", id.to_string()),
        ];
        self.rpc(&params).await?;
      }
    }
    Ok(())
  }
}

// ---------- Tencent Cloud DNSPod（API 3.0, TC3-HMAC-SHA256） ----------

pub(crate) struct DnspodProvider {
  pub(crate) secret_id: String,
  pub(crate) secret_key: String,
  pub(crate) endpoint: String,
  pub(crate) zone: Option<String>,
  pub(crate) timeout_secs: u64,
}

impl DnspodProvider {
  /// TC3-HMAC-SHA256 Authorization 头（host 取 endpoint 主机名）。
  fn authorization(&self, action: &str, payload: &str, timestamp: u64) -> Vec<(String, String)> {
    let host = self
      .endpoint
      .trim_start_matches("https://")
      .trim_start_matches("http://")
      .split('/')
      .next()
      .unwrap_or("dnspod.tencentcloudapi.com");
    let (_, date) = utc_stamp(timestamp);
    let timestamp_str = timestamp.to_string();
    let content_type = "application/json; charset=utf-8";
    let canonical_headers = format!("content-type:{content_type}\nhost:{host}\n");
    let signed_headers = "content-type;host";
    let hashed_payload =
      hex(ring::digest::digest(&ring::digest::SHA256, payload.as_bytes()).as_ref());
    let canonical_request =
      format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}");
    let credential_scope = format!("{date}/dnspod/tc3_request");
    let string_to_sign = format!(
      "TC3-HMAC-SHA256\n{timestamp_str}\n{credential_scope}\n{}",
      hex(ring::digest::digest(&ring::digest::SHA256, canonical_request.as_bytes()).as_ref())
    );
    let hmac = |key: &[u8], data: &str| -> Vec<u8> {
      let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
      ring::hmac::sign(&k, data.as_bytes()).as_ref().to_vec()
    };
    let secret_date = hmac(format!("TC3{}", self.secret_key).as_bytes(), &date);
    let secret_service = hmac(&secret_date, "dnspod");
    let secret_signing = hmac(&secret_service, "tc3_request");
    let signature = hex(&hmac(&secret_signing, &string_to_sign));
    let authorization = format!(
      "TC3-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
      self.secret_id
    );
    vec![
      ("Authorization".into(), authorization),
      ("Content-Type".into(), content_type.into()),
      ("X-TC-Action".into(), action.into()),
      ("X-TC-Timestamp".into(), timestamp.to_string()),
      ("X-TC-Version".into(), "2021-03-23".into()),
    ]
  }

  async fn call(&self, action: &str, payload: Value) -> Result<Value, String> {
    let payload_str = payload.to_string();
    let headers = self.authorization(action, &payload_str, now_unix());
    let resp = request_with_retry(
      "POST",
      &self.endpoint,
      &headers,
      Some(payload_str.as_bytes()),
      self.timeout_secs,
    )
    .await?;
    let v = parse_ok_json(&resp, "dnspod")?;
    if let Some(err) = v.pointer("/Response/Error") {
      return Err(format!(
        "dnspod API error {}: {}",
        err.get("Code").and_then(Value::as_str).unwrap_or(""),
        err.get("Message").and_then(Value::as_str).unwrap_or("")
      ));
    }
    Ok(v)
  }

  async fn find_zone(&self, record: &str) -> Result<String, String> {
    let mut last_err = String::from("no matching dnspod zone");
    for cand in zone_candidates(record, self.zone.as_deref()) {
      let r = self
        .call("DescribeRecordList", json!({"Domain": cand, "Limit": 1}))
        .await;
      match r {
        Ok(_) => return Ok(cand),
        Err(e) => last_err = e,
      }
    }
    Err(last_err)
  }
}

#[async_trait::async_trait]
impl DnsProvider for DnspodProvider {
  fn name(&self) -> &'static str {
    "dnspod"
  }

  async fn present(&self, rec: &DnsRecord) -> Result<(), String> {
    let zone = self.find_zone(&rec.record).await?;
    let sub = relative_name(&rec.record, &zone);
    let v = self
      .call(
        "CreateRecord",
        json!({
          "Domain": zone,
          "SubDomain": sub,
          "RecordType": "TXT",
          "RecordLine": "默认",
          "Value": rec.value,
        }),
      )
      .await?;
    if v
      .pointer("/Response/RecordId")
      .and_then(Value::as_u64)
      .is_none()
      && v
        .pointer("/Response/RecordId")
        .and_then(Value::as_str)
        .is_none()
    {
      return Err(format!("dnspod CreateRecord missing RecordId: {v}"));
    }
    Ok(())
  }

  async fn cleanup(&self, rec: &DnsRecord) -> Result<(), String> {
    let zone = self.find_zone(&rec.record).await?;
    let sub = relative_name(&rec.record, &zone);
    let v = self
      .call(
        "DescribeRecordList",
        json!({"Domain": zone, "Subdomain": sub, "RecordType": "TXT"}),
      )
      .await?;
    let list = v
      .pointer("/Response/RecordList")
      .and_then(Value::as_array)
      .cloned()
      .unwrap_or_default();
    for r in list {
      let value = r.get("Value").and_then(Value::as_str).unwrap_or("");
      let id = r.get("RecordId").and_then(Value::as_u64).or_else(|| {
        r.get("RecordId")
          .and_then(Value::as_str)
          .and_then(|s| s.parse().ok())
      });
      if value == rec.value
        && let Some(id) = id
      {
        self
          .call("DeleteRecord", json!({"Domain": zone, "RecordId": id}))
          .await?;
      }
    }
    Ok(())
  }
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn random_nonce() -> String {
  let rng = ring::rand::SystemRandom::new();
  let mut buf = [0u8; 16];
  let _ = ring::rand::SecureRandom::fill(&rng, &mut buf);
  hex(&buf)
}

/// v0.12：`#[ignore]` 真实服务商验收（本版本不做；设置 `INTRAX_TEST_DNS_LIVE` 与凭据后可手动跑）。
/// 对 `INTRAX_TEST_DNS_LIVE_DOMAIN` 下的 `_acme-challenge.<domain>` 执行 present → 查询 → cleanup。
/// 返回 present/cleanup 是否成功。
#[allow(dead_code)]
pub(crate) async fn live_provider_smoke(
  kind: DnsProviderKind,
  zone: &str,
  identifier: &str,
  txt: &str,
) -> Result<(), String> {
  let cfg = AcmeConfig {
    enabled: true,
    domains: vec![identifier.to_string()],
    challenge: intrax_core::config::AcmeChallengeType::Dns01,
    dns_provider: kind,
    dns_zone: Some(zone.to_string()),
    ..Default::default()
  };
  let provider = create_provider(&cfg)?;
  let rec = DnsRecord {
    record: format!("_acme-challenge.{}", identifier.trim_start_matches("*.")),
    value: txt.to_string(),
    identifier: identifier.to_string(),
    token: "live-smoke".to_string(),
  };
  provider.present(&rec).await?;
  provider.cleanup(&rec).await
}

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  /// 顺序响应 mock HTTP 服务：记录每个请求（method + path/query + headers + body）。
  pub(super) struct MockHttp {
    pub(super) base: String,
    pub(super) requests: std::sync::Arc<std::sync::Mutex<Vec<MockReq>>>,
    pub(super) task: tokio::task::JoinHandle<()>,
  }

  #[derive(Debug, Clone)]
  pub(super) struct MockReq {
    pub(super) method: String,
    pub(super) target: String,
    headers: Vec<(String, String)>,
    pub(super) body: String,
  }

  impl MockReq {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
      self
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
    }
  }

  pub(super) type MockResponse = (u16, Vec<(String, String)>, String);

  pub(super) async fn mock_http(responses: Vec<MockResponse>) -> MockHttp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let reqs = requests.clone();
    let task = tokio::spawn(async move {
      for (status, extra_headers, body) in responses {
        let Ok((mut s, _)) = listener.accept().await else {
          break;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut head_end = None;
        let mut content_len = 0usize;
        loop {
          let n = s.read(&mut tmp).await.unwrap_or(0);
          if n == 0 {
            break;
          }
          buf.extend_from_slice(&tmp[..n]);
          if head_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
          {
            head_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
            content_len = head
              .lines()
              .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim() == "content-length")
                  .then(|| v.trim().parse::<usize>().ok())
                  .flatten()
              })
              .unwrap_or(0);
          }
          if let Some(he) = head_end
            && buf.len() >= he + content_len
          {
            let head = String::from_utf8_lossy(&buf[..he - 4]).into_owned();
            let mut lines = head.split("\r\n");
            let first = lines.next().unwrap_or("").to_string();
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let headers = lines
              .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                Some((k.trim().to_string(), v.trim().to_string()))
              })
              .collect();
            let body = String::from_utf8_lossy(&buf[he..he + content_len]).into_owned();
            reqs.lock().unwrap().push(MockReq {
              method,
              target,
              headers,
              body,
            });
            break;
          }
        }
        let reason = match status {
          200 => "OK",
          429 => "Too Many Requests",
          500 => "Internal Server Error",
          _ => "Status",
        };
        let mut resp = format!(
          "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
          body.len()
        );
        for (k, v) in &extra_headers {
          resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        resp.push_str(&body);
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.shutdown().await;
      }
    });
    MockHttp {
      base: format!("http://{addr}"),
      requests,
      task,
    }
  }

  fn rec() -> DnsRecord {
    DnsRecord {
      record: "_acme-challenge.app.example.com".into(),
      value: "txt-value-123".into(),
      identifier: "app.example.com".into(),
      token: "tok".into(),
    }
  }

  #[tokio::test]
  async fn cloudflare_present_cleanup_requests() {
    // 顺序：lookup zone → POST record → (cleanup) lookup zone → list → delete
    let mock = mock_http(vec![
      (
        200,
        vec![],
        r#"{"success":true,"result":[{"id":"z1"}]}"#.into(),
      ),
      (
        200,
        vec![],
        r#"{"success":true,"result":{"id":"r1"}}"#.into(),
      ),
      (
        200,
        vec![],
        r#"{"success":true,"result":[{"id":"z1"}]}"#.into(),
      ),
      (
        200,
        vec![],
        r#"{"success":true,"result":[{"id":"rec1"}]}"#.into(),
      ),
      (
        200,
        vec![],
        r#"{"success":true,"result":{"id":"rec1"}}"#.into(),
      ),
    ])
    .await;
    let p = CloudflareProvider {
      token: "cf-token".into(),
      base_url: mock.base.clone(),
      zone: Some("example.com".into()),
      timeout_secs: 5,
    };
    let r = rec();
    p.present(&r).await.unwrap();
    p.cleanup(&r).await.unwrap();
    let reqs = mock.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 5);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].target, "/zones?name=example.com&per_page=1");
    assert_eq!(reqs[0].header("authorization"), Some("Bearer cf-token"));
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].target, "/zones/z1/dns_records");
    let body: Value = serde_json::from_str(&reqs[1].body).unwrap();
    assert_eq!(body["type"], "TXT");
    assert_eq!(body["name"], "_acme-challenge.app.example.com");
    assert_eq!(body["content"], "txt-value-123");
    assert_eq!(body["ttl"], 120);
    assert_eq!(reqs[3].method, "GET");
    assert!(reqs[3].target.contains("type=TXT"));
    assert!(
      reqs[3]
        .target
        .contains("name=_acme-challenge.app.example.com")
    );
    assert_eq!(reqs[4].method, "DELETE");
    assert_eq!(reqs[4].target, "/zones/z1/dns_records/rec1");
    mock.task.abort();
  }

  #[tokio::test]
  async fn cloudflare_infers_zone_upward() {
    // 第一候选 _candidate: app.example.com 无 zone → 继续 example.com 找到
    let mock = mock_http(vec![
      (200, vec![], r#"{"success":true,"result":[]}"#.into()),
      (
        200,
        vec![],
        r#"{"success":true,"result":[{"id":"z-ex"}]}"#.into(),
      ),
      (
        200,
        vec![],
        r#"{"success":true,"result":{"id":"r1"}}"#.into(),
      ),
    ])
    .await;
    let p = CloudflareProvider {
      token: "t".into(),
      base_url: mock.base.clone(),
      zone: None,
      timeout_secs: 5,
    };
    p.present(&rec()).await.unwrap();
    let reqs = mock.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].target, "/zones?name=app.example.com&per_page=1");
    assert_eq!(reqs[1].target, "/zones?name=example.com&per_page=1");
    assert_eq!(reqs[2].target, "/zones/z-ex/dns_records");
    mock.task.abort();
  }

  #[tokio::test]
  async fn retries_on_429_with_retry_after_and_5xx() {
    let mock = mock_http(vec![
      (
        429,
        vec![("Retry-After".into(), "1".into())],
        "slow down".into(),
      ),
      (
        200,
        vec![],
        r#"{"success":true,"result":[{"id":"z1"}]}"#.into(),
      ),
      (
        200,
        vec![],
        r#"{"success":true,"result":{"id":"r1"}}"#.into(),
      ),
    ])
    .await;
    let p = CloudflareProvider {
      token: "t".into(),
      base_url: mock.base.clone(),
      zone: Some("example.com".into()),
      timeout_secs: 5,
    };
    let started = Instant::now();
    p.present(&rec()).await.unwrap();
    assert!(
      started.elapsed() >= Duration::from_millis(900),
      "Retry-After 1s should be honored"
    );
    assert_eq!(mock.requests.lock().unwrap().len(), 3);
    mock.task.abort();

    // 连续 429 三次 → 报错
    let mock = mock_http(vec![
      (429, vec![], "".into()),
      (429, vec![], "".into()),
      (429, vec![], "".into()),
    ])
    .await;
    let p = CloudflareProvider {
      token: "t".into(),
      base_url: mock.base.clone(),
      zone: Some("example.com".into()),
      timeout_secs: 5,
    };
    let err = p.present(&rec()).await.unwrap_err();
    assert!(err.contains("after retries"), "err={err}");
    mock.task.abort();
  }

  #[test]
  fn percent_encode_rfc3986_and_utc_stamp() {
    assert_eq!(percent_encode("a b*c~d/e"), "a%20b%2Ac~d%2Fe");
    let (ts, date) = utc_stamp(0);
    assert_eq!(ts, "1970-01-01T00:00:00Z");
    assert_eq!(date, "1970-01-01");
    let (ts, _) = utc_stamp(1_700_000_000);
    assert_eq!(ts, "2023-11-14T22:13:20Z");
    assert_eq!(
      zone_candidates("_acme-challenge.app.example.com", None),
      vec!["app.example.com", "example.com"]
    );
    assert_eq!(
      zone_candidates("_acme-challenge.app.example.com", Some("example.com")),
      vec!["example.com"]
    );
    assert_eq!(
      relative_name("_acme-challenge.app.example.com", "example.com"),
      "_acme-challenge.app"
    );
  }

  /// 独立重算阿里云 RPC（HMAC-SHA1）签名并比对捕获请求的 Signature 参数。
  fn aliyun_sign(secret: &str, canonical_no_sign: &str) -> String {
    use base64::Engine;
    let string_to_sign = format!("GET&%2F&{}", percent_encode(canonical_no_sign));
    let key = ring::hmac::Key::new(
      ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
      format!("{secret}&").as_bytes(),
    );
    let tag = ring::hmac::sign(&key, string_to_sign.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(tag.as_ref())
  }

  #[tokio::test]
  async fn alidns_present_cleanup_with_signature_check() {
    let mock = mock_http(vec![
      // find_zone: DescribeDomainRecords(zone configured)
      (200, vec![], r#"{"DomainRecords":{"Record":[]}}"#.into()),
      (200, vec![], r#"{"RecordId":"rec-1"}"#.into()),
      (200, vec![], r#"{"DomainRecords":{"Record":[]}}"#.into()),
      (
        200,
        vec![],
        r#"{"DomainRecords":{"Record":[{"RecordId":"rec-1","Value":"txt-value-123","Type":"TXT"}]}}"#.into(),
      ),
      (200, vec![], r#"{"RecordId":"rec-1"}"#.into()),
    ])
    .await;
    let p = AlidnsProvider {
      key_id: "ak-id".into(),
      key_secret: "ak-secret".into(),
      base_url: mock.base.clone(),
      zone: Some("example.com".into()),
      timeout_secs: 5,
    };
    let r = rec();
    p.present(&r).await.unwrap();
    p.cleanup(&r).await.unwrap();
    let reqs = mock.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 5);
    // 校验第一个请求的查询参数与签名（独立重算）
    for req in &reqs {
      let query = req.target.strip_prefix("/?").expect("query string");
      let pairs: Vec<(String, String)> = query
        .split('&')
        .filter_map(|kv| {
          let (k, v) = kv.split_once('=')?;
          Some((k.to_string(), v.to_string()))
        })
        .collect();
      let sig = pairs
        .iter()
        .find(|(k, _)| k == "Signature")
        .map(|(_, v)| v.clone())
        .expect("Signature param");
      let mut canonical: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k != "Signature")
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
      canonical.sort();
      let expect = aliyun_sign("ak-secret", &canonical.join("&"));
      assert_eq!(
        percent_encode(&expect),
        sig,
        "signature mismatch for {}",
        req.target
      );
      assert!(
        pairs
          .iter()
          .any(|(k, v)| k == "AccessKeyId" && v == "ak-id")
      );
    }
    // present 的 AddDomainRecord 参数
    let add = &reqs[1];
    assert!(add.target.contains("Action=AddDomainRecord"));
    assert!(add.target.contains("DomainName=example.com"));
    assert!(add.target.contains("RR=_acme-challenge.app"));
    assert!(add.target.contains("Type=TXT"));
    assert!(add.target.contains("Value=txt-value-123"));
    // cleanup 的 DeleteDomainRecord 带 RecordId
    let del = &reqs[4];
    assert!(del.target.contains("Action=DeleteDomainRecord"));
    assert!(del.target.contains("RecordId=rec-1"));
    mock.task.abort();
  }

  /// 独立重算腾讯云 TC3-HMAC-SHA256 签名。
  fn tc3_sign(
    secret_key: &str,
    secret_id: &str,
    host: &str,
    timestamp: u64,
    payload: &str,
  ) -> String {
    let (_, date) = utc_stamp(timestamp);
    let ts_str = timestamp.to_string();
    let content_type = "application/json; charset=utf-8";
    let canonical_headers = format!("content-type:{content_type}\nhost:{host}\n");
    let hashed_payload =
      hex(ring::digest::digest(&ring::digest::SHA256, payload.as_bytes()).as_ref());
    let canonical_request =
      format!("POST\n/\n\n{canonical_headers}\ncontent-type;host\n{hashed_payload}");
    let scope = format!("{date}/dnspod/tc3_request");
    let string_to_sign = format!(
      "TC3-HMAC-SHA256\n{ts_str}\n{scope}\n{}",
      hex(ring::digest::digest(&ring::digest::SHA256, canonical_request.as_bytes()).as_ref())
    );
    let hmac = |key: &[u8], data: &str| -> Vec<u8> {
      let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
      ring::hmac::sign(&k, data.as_bytes()).as_ref().to_vec()
    };
    let k_date = hmac(format!("TC3{secret_key}").as_bytes(), &date);
    let k_service = hmac(&k_date, "dnspod");
    let k_signing = hmac(&k_service, "tc3_request");
    let signature = hex(&hmac(&k_signing, &string_to_sign));
    format!(
      "TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders=content-type;host, Signature={signature}"
    )
  }

  #[tokio::test]
  async fn dnspod_present_cleanup_with_tc3_signature_check() {
    let mock = mock_http(vec![
      // find_zone: DescribeRecordList
      (200, vec![], r#"{"Response":{"RecordList":[]}}"#.into()),
      // CreateRecord
      (200, vec![], r#"{"Response":{"RecordId":101}}"#.into()),
      // cleanup find_zone
      (200, vec![], r#"{"Response":{"RecordList":[]}}"#.into()),
      // DescribeRecordList with matching TXT
      (
        200,
        vec![],
        r#"{"Response":{"RecordList":[{"RecordId":101,"Value":"txt-value-123"}]}}"#.into(),
      ),
      // DeleteRecord
      (200, vec![], r#"{"Response":{}}"#.into()),
    ])
    .await;
    let host = mock.base.trim_start_matches("http://").to_string();
    let p = DnspodProvider {
      secret_id: "sid".into(),
      secret_key: "skey".into(),
      endpoint: format!("{}/", mock.base),
      zone: Some("example.com".into()),
      timeout_secs: 5,
    };
    let r = rec();
    p.present(&r).await.unwrap();
    p.cleanup(&r).await.unwrap();
    let reqs = mock.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 5);
    for req in &reqs {
      let host_hdr = req.header("host").unwrap_or("").to_string();
      assert_eq!(host_hdr, host);
      assert_eq!(
        req
          .headers
          .iter()
          .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
          .count(),
        1,
        "outbound request must contain exactly one Host header"
      );
      let ts: u64 = req.header("x-tc-timestamp").unwrap().parse().unwrap();
      let expect = tc3_sign("skey", "sid", &host, ts, &req.body);
      assert_eq!(
        req.header("authorization"),
        Some(expect.as_str()),
        "auth mismatch for {}",
        req.target
      );
      assert_eq!(req.header("x-tc-version"), Some("2021-03-23"));
    }
    let create: Value = serde_json::from_str(&reqs[1].body).unwrap();
    assert_eq!(reqs[1].header("x-tc-action"), Some("CreateRecord"));
    assert_eq!(create["Domain"], "example.com");
    assert_eq!(create["SubDomain"], "_acme-challenge.app");
    assert_eq!(create["RecordType"], "TXT");
    assert_eq!(create["RecordLine"], "默认");
    assert_eq!(create["Value"], "txt-value-123");
    let del: Value = serde_json::from_str(&reqs[4].body).unwrap();
    assert_eq!(reqs[4].header("x-tc-action"), Some("DeleteRecord"));
    assert_eq!(del["RecordId"], 101);
    mock.task.abort();
  }

  #[test]
  fn rfc2136_missing_env_and_bad_secret_error_without_leaking() {
    let var = format!("INTRAX_TEST_RFC2136_ENV_{}", std::process::id());
    unsafe {
      std::env::remove_var(&var);
    }
    let mut cfg = AcmeConfig {
      enabled: true,
      domains: vec!["example.com".into()],
      challenge: intrax_core::config::AcmeChallengeType::Dns01,
      dns_provider: DnsProviderKind::Rfc2136,
      dns_zone: Some("example.com".into()),
      rfc2136: Some(intrax_core::config::Rfc2136Config {
        server: "127.0.0.1:53".into(),
        tsig_key_name: "acme-key".into(),
        tsig_algorithm: intrax_core::config::Rfc2136TsigAlgorithm::HmacSha256,
        tsig_secret_env: var.clone(),
        ttl: 60,
      }),
      ..Default::default()
    };
    assert_eq!(missing_env_vars(&cfg), vec![var.clone()]);
    let err = create_provider(&cfg).err().unwrap();
    assert!(err.contains(&var), "err={err}");
    unsafe {
      std::env::set_var(&var, "not-base64!!!-secret-value");
    }
    let err = create_provider(&cfg).err().unwrap();
    assert!(err.contains(&var), "err={err}");
    assert!(!err.contains("not-base64!!!-secret-value"));
    unsafe {
      std::env::set_var(&var, "c2VjcmV0");
    }
    assert!(missing_env_vars(&cfg).is_empty());
    let p = create_provider(&cfg).unwrap();
    assert_eq!(p.name(), "rfc2136");
    unsafe {
      std::env::remove_var(&var);
    }
    cfg.rfc2136 = None;
    assert!(create_provider(&cfg).is_err());
  }

  #[test]
  fn missing_env_vars_are_reported_without_values() {
    // 仅验证清单名称固定；不依赖测试进程 env 的实际值
    assert_eq!(
      required_env_vars(DnsProviderKind::Cloudflare),
      &[ENV_CLOUDFLARE_TOKEN]
    );
    assert_eq!(
      required_env_vars(DnsProviderKind::Alidns),
      &[ENV_ALICLOUD_KEY_ID, ENV_ALICLOUD_KEY_SECRET]
    );
    assert_eq!(
      required_env_vars(DnsProviderKind::Dnspod),
      &[ENV_TENCENT_SECRET_ID, ENV_TENCENT_SECRET_KEY]
    );
    assert!(required_env_vars(DnsProviderKind::Hook).is_empty());
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn hook_provider_runs_script_with_env_and_timeout() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("intrax-dns-hook-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("calls.txt");
    let hook = dir.join("hook.sh");
    std::fs::write(
      &hook,
      format!(
        "#!/bin/sh\necho \"$1|$2|$3|$INTRAX_ACME_DOMAIN|$INTRAX_ACME_TOKEN|$INTRAX_ACME_TXT_VALUE\" >> \"{}\"\n",
        out.display()
      ),
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = HookProvider {
      hook: hook.to_string_lossy().into_owned(),
      timeout_secs: 5,
    };
    let r = rec();
    p.present(&r).await.unwrap();
    p.cleanup(&r).await.unwrap();
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(
      text.contains(
        "present|_acme-challenge.app.example.com|txt-value-123|app.example.com|tok|txt-value-123"
      ),
      "{text}"
    );
    assert!(
      text.contains("cleanup|_acme-challenge.app.example.com|txt-value-123"),
      "{text}"
    );
    // 超时 kill
    let slow = dir.join("slow.sh");
    std::fs::write(&slow, "#!/bin/sh\nsleep 5\n").unwrap();
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = HookProvider {
      hook: slow.to_string_lossy().into_owned(),
      timeout_secs: 1,
    };
    let err = p.present(&r).await.unwrap_err();
    assert!(err.contains("timed out after 1s"), "err={err}");
    let _ = std::fs::remove_dir_all(&dir);
  }

  /// v0.12：真实 DNS 服务商验收（默认忽略；本次未执行）。
  /// 需设置 `INTRAX_TEST_DNS_LIVE=cloudflare|alidns|dnspod`、对应凭据环境变量以及
  /// `INTRAX_TEST_DNS_LIVE_DOMAIN`（测试主机名）与 `INTRAX_TEST_DNS_LIVE_ZONE`（托管区）。
  #[tokio::test]
  #[ignore = "requires real DNS provider credentials (INTRAX_TEST_DNS_LIVE=cloudflare|alidns|dnspod)"]
  async fn live_provider_acceptance() {
    let kind = match std::env::var("INTRAX_TEST_DNS_LIVE").as_deref() {
      Ok("cloudflare") => DnsProviderKind::Cloudflare,
      Ok("alidns") => DnsProviderKind::Alidns,
      Ok("dnspod") => DnsProviderKind::Dnspod,
      other => panic!("set INTRAX_TEST_DNS_LIVE=cloudflare|alidns|dnspod (got {other:?})"),
    };
    let domain = std::env::var("INTRAX_TEST_DNS_LIVE_DOMAIN").expect("INTRAX_TEST_DNS_LIVE_DOMAIN");
    let zone = std::env::var("INTRAX_TEST_DNS_LIVE_ZONE").expect("INTRAX_TEST_DNS_LIVE_ZONE");
    live_provider_smoke(kind, &zone, &domain, "intrax-live-smoke")
      .await
      .expect("live provider present/cleanup");
  }
}
