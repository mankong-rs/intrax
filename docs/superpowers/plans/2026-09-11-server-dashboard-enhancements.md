# 服务端面板完善 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 给服务端面板加鉴权（默认 loopback、远程需 token）、`[limits]` 在线编辑（写回 `server.toml` + 热应用）、在线会话管理（列表/查看隧道/断开）。

**Architecture:** 共享鉴权中间件放 `intrax-dashboard-web`；`Limiter` 支持运行时改规格；`server.rs` 的 `clients` 升级为会话表并支持 `kick`；`intrax-dashboard` 新增 limits/sessions API；前端 server 角色加 Limits 页并增强 Clients 页。

**Tech Stack:** axum 0.8、tokio、serde、toml_edit、现有 Recharts/Zustand 前端。

**Spec:** `docs/superpowers/specs/2026-09-11-server-dashboard-enhancements-design.md`

---

## File Structure

**Modify**
- `crates/intrax-core/src/config.rs` — `ServerConfig.dashboard_bind/dashboard_token` + `validate`。
- `crates/intrax-control/src/config_file.rs` — `ServerToml` 新字段 + `write_server_limits()`（toml_edit）。
- `crates/intrax-control/Cargo.toml` — `toml_edit`。
- `crates/intrax-io/src/limiter.rs` — `Limiter::set_default/set_tunnel`，`TunnelHandle.spec` 内部可变。
- `crates/intrax-dashboard-web/src/lib.rs` — `with_auth` + 常量时间比较。
- `crates/intrax-dashboard/src/lib.rs` — 接入 auth/bind；limits/sessions API；新 ctx 参数。
- `crates/intrax-dashboard/Cargo.toml` — 依赖 `intrax-control`。
- `crates/intrax-control/src/server.rs` — 会话表 + kick + `outbound_rx` None break + `session_snapshot`/`disconnect`。
- `server/main.rs` — 传 `config_path`、`Limiter`、`ServerCore` 句柄给 dashboard。
- `web/src/lib/api.ts`、`web/src/main.tsx`（token 注入）、`web/src/pages/Clients.tsx`、新增 `web/src/pages/Limits.tsx`、`web/src/App.tsx`、`web/src/app/Sidebar.tsx`。
- `.github/workflows/ci.yml`? 无需改。`README.md`。

---

### Task 1: 服务端 dashboard 绑定与鉴权配置

**Files:**
- Modify: `crates/intrax-core/src/config.rs`, `crates/intrax-control/src/config_file.rs`

- [ ] **Step 1: 写失败测试**

`crates/intrax-control/src/config_file.rs` 的 `mod tests` 追加：
```rust
  const SERVER_TOML_WITH_AUTH: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
dashboard_port = 7500
dashboard_bind = "0.0.0.0"
dashboard_token = "panel-secret"
"#;
  const SERVER_TOML_NO_TOKEN: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
dashboard_port = 7500
dashboard_bind = "0.0.0.0"
"#;

  #[test]
  fn parse_server_dashboard_auth() {
    let (cfg, _) = parse_server_toml(SERVER_TOML_WITH_AUTH).unwrap();
    assert_eq!(cfg.dashboard_bind.as_deref(), Some("0.0.0.0"));
    assert_eq!(cfg.dashboard_token.as_deref(), Some("panel-secret"));
    assert!(parse_server_toml(SERVER_TOML_NO_TOKEN).is_err());
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control parse_server_dashboard_auth`
Expected: FAIL（字段不存在）。

- [ ] **Step 3: 加字段与校验**

`crates/intrax-core/src/config.rs` `ServerConfig` 加：
```rust
  pub dashboard_bind: Option<String>,
  pub dashboard_token: Option<String>,
```
`Default` 加 `dashboard_bind: None, dashboard_token: None`。
`ServerConfig::validate` 末尾加：
```rust
    if let Some(bind) = &self.dashboard_bind {
      let is_loopback = bind == "127.0.0.1" || bind == "::1" || bind == "localhost";
      if !is_loopback && self.dashboard_token.as_deref().unwrap_or("").is_empty() {
        return Err(IntraxError::InvalidData(
          "server: dashboard_token required when dashboard_bind is non-loopback".into(),
        ));
      }
    }
```

- [ ] **Step 4: 解析**

`ServerToml` 加：
```rust
  #[serde(default)]
  pub dashboard_bind: Option<String>,
  #[serde(default)]
  pub dashboard_token: Option<String>,
```
`parse_server_toml` 构造 `ServerConfig` 时补：
```rust
    dashboard_bind: t.dashboard_bind,
    dashboard_token: t.dashboard_token,
```
> 注意：现有 `ServerConfig` 字面量构造（`crates/intrax-core/src/config.rs` 测试、e2e 测试）需加 `..Default::default()`。执行时用 `rg -n "ServerConfig \{"` 找到全部补 `..Default::default()`。

- [ ] **Step 5: 运行通过**

Run: `cargo test -p intrax-control parse_server_dashboard_auth && cargo test -p intrax-core`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-core crates/intrax-control
git commit -m "feat(config): server.toml 支持 dashboard 绑定与鉴权"
```

---

### Task 2: 共享鉴权中间件（`intrax-dashboard-web`）

**Files:**
- Modify: `crates/intrax-dashboard-web/src/lib.rs`

- [ ] **Step 1: 写失败测试**

`crates/intrax-dashboard-web/src/lib.rs` 追加：
```rust
/// 常量时间比较。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut diff = 0u8;
  for (x, y) in a.iter().zip(b.iter()) {
    diff |= x ^ y;
  }
  diff == 0
}

/// 校验 header/query 提供的 token。
pub fn token_ok(auth_header: Option<&str>, query: Option<&str>, expected: &str) -> bool {
  if let Some(h) = auth_header
    && let Some(t) = h.strip_prefix("Bearer ")
    && constant_time_eq(t.as_bytes(), expected.as_bytes())
  {
    return true;
  }
  if let Some(q) = query
    && constant_time_eq(q.as_bytes(), expected.as_bytes())
  {
    return true;
  }
  false
}

#[cfg(test)]
mod auth_tests {
  use super::*;

  #[test]
  fn constant_time_eq_basic() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
  }

  #[test]
  fn token_ok_accepts_header_and_query() {
    assert!(token_ok(Some("Bearer s3cr3t"), None, "s3cr3t"));
    assert!(token_ok(None, Some("s3cr3t"), "s3cr3t"));
    assert!(!token_ok(Some("Bearer nope"), None, "s3cr3t"));
    assert!(!token_ok(None, None, "s3cr3t"));
  }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-dashboard-web`
Expected: 先因未定义而失败（若直接写实现则跳过；本步实现常量时间与 `token_ok`）。

- [ ] **Step 3: 实现 `with_auth`**

在 `lib.rs` 增加：
```rust
use axum::extract::Request;
use axum::middleware::Next;

/// 给 Router 叠加 Bearer 鉴权（仅保护 /api 与 /ws；`token=None` 放行）。
pub fn with_auth<S>(router: Router<S>, token: Option<String>) -> Router<S>
where
  S: Clone + Send + Sync + 'static,
{
  let Some(token) = token else {
    return router;
  };
  router.layer(axum::middleware::from_fn(
    move |req: Request, next: Next| {
      let token = token.clone();
      async move {
        let path = req.uri().path();
        let protected = path.starts_with("/api") || path.starts_with("/ws");
        if !protected {
          return next.run(req).await;
        }
        let header = req
          .headers()
          .get(axum::http::header::AUTHORIZATION)
          .and_then(|v| v.to_str().ok());
        let query = req.uri().query().and_then(|q| {
          q.split('&').find_map(|kv| kv.strip_prefix("token="))
        });
        if token_ok(header, query, &token) {
          next.run(req).await
        } else {
          StatusCode::UNAUTHORIZED.into_response()
        }
      }
    },
  ))
}
```

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-dashboard-web`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-dashboard-web
git commit -m "feat(dashboard-web): 共享 Bearer 鉴权中间件"
```

---

### Task 3: Limiter 运行时改规格

**Files:**
- Modify: `crates/intrax-io/src/limiter.rs`

- [ ] **Step 1: 写失败测试**

`limiter.rs` 的 `mod tests` 追加：
```rust
  #[test]
  fn set_tunnel_and_default_hot_apply() {
    let lim = Limiter::new(
      LimitSpec { daily_egress_bytes: 100, ..Default::default() },
      BTreeMap::new(),
    );
    // 已存在句柄按默认 100
    let h = lim.handle("tcp:1", 0);
    h.record_egress(100, 0);
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::DenyQuota);
    // 热应用：把该隧道提到 1000
    lim.set_tunnel("tcp:1", LimitSpec { daily_egress_bytes: 1000, ..Default::default() });
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::Allow);
    // 默认变更影响新隧道
    lim.set_default(LimitSpec { daily_egress_bytes: 5, ..Default::default() });
    let h2 = lim.handle("tcp:2", 0);
    h2.record_egress(5, 0);
    assert_eq!(lim.check_admission("tcp:2", 0), Admission::DenyQuota);
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-io limiter::tests::set_tunnel_and_default_hot_apply`
Expected: FAIL（无方法）。

- [ ] **Step 3: 改造 `TunnelHandle` 规格可变**

- `struct TunnelHandle { id: String, spec: RwLock<LimitSpec>, state: Mutex<TunnelState> }`（移除 `burst` 字段）。
- 每处读 `self.spec` 改为 `let spec = self.spec.read().unwrap().clone();`；`acquire_delay` 用 `spec.burst_bytes.max(spec.egress_bps) as f64` 作为 burst。
- 新增：
```rust
  pub fn set_spec(&self, spec: LimitSpec) {
    *self.spec.write().unwrap() = spec;
  }
```
`import std::sync::RwLock`。

- [ ] **Step 4: `Limiter` 支持热应用**

- `struct Limiter { default: RwLock<LimitSpec>, tunnels: RwLock<BTreeMap<String, LimitSpec>>, handles: Mutex<HashMap<String, Arc<TunnelHandle>>> }`。
- `handle()` 读锁取 spec；若句柄已存在，确保其 spec 与映射一致（可在 `set_*` 时更新）。
- 新增：
```rust
  pub fn set_default(&self, spec: LimitSpec) {
    *self.default.write().unwrap() = spec;
  }
  pub fn set_tunnel(&self, id: &str, spec: LimitSpec) {
    self.tunnels.write().unwrap().insert(id.to_string(), spec.clone());
    if let Some(h) = self.handles.lock().unwrap().get(id).cloned() {
      h.set_spec(spec);
    }
  }
```

- [ ] **Step 5: 运行通过**

Run: `cargo test -p intrax-io limiter`
Expected: PASS（含既有测试）。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-io/src/limiter.rs
git commit -m "feat(io): Limiter 支持运行时改限额规格"
```

---

### Task 4: `[limits]` 写回（toml_edit）+ API

**Files:**
- Modify: `crates/intrax-control/Cargo.toml`, `crates/intrax-control/src/config_file.rs`
- Modify: `crates/intrax-dashboard/Cargo.toml`, `crates/intrax-dashboard/src/lib.rs`

- [ ] **Step 1: 写失败测试（写回保留注释）**

`crates/intrax-control/src/config_file.rs` 测试追加：
```rust
  #[test]
  fn write_server_limits_preserves_comments() {
    let dir = std::env::temp_dir().join(format!("intrax-limits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.toml");
    std::fs::write(
      &path,
      "# top comment\nbind = \"0.0.0.0\"\ncontrol_port = 7000\n# keep me\ntoken = \"x\"\n",
    )
    .unwrap();
    let mut limits = intrax_core::config::LimitsConfig::default();
    limits.default.daily_egress_bytes = 1234;
    limits.tunnels.insert(
      "tcp:2222".into(),
      intrax_core::config::LimitSpec { egress_bps: 999, ..Default::default() },
    );
    write_server_limits(&path, &limits).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# top comment"));
    assert!(text.contains("# keep me"));
    assert!(text.contains("daily_egress_bytes = 1234"));
    assert!(text.contains("egress_bps = 999"));
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control write_server_limits_preserves_comments`
Expected: FAIL。

- [ ] **Step 3: 依赖与实现**

`crates/intrax-control/Cargo.toml` 加 `toml_edit = "0.22"`。
`config_file.rs` 加：
```rust
use intrax_core::config::{LimitSpec, LimitsConfig};

/// 仅更新 server.toml 的 [limits] 段，保留其它内容与注释；原子写。
pub fn write_server_limits(path: &std::path::Path, limits: &LimitsConfig) -> Result<(), String> {
  let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
  let mut doc = text.parse::<toml_edit::DocumentMut>().map_err(|e| e.to_string())?;
  let mut limits_tbl = toml_edit::Table::new();
  limits_tbl.insert("default", limit_to_inline(&limits.default));
  let mut tunnels = toml_edit::Table::new();
  for (id, spec) in &limits.tunnels {
    tunnels.insert(id, toml_edit::Item::Value(toml_edit::Value::InlineTable(limit_inline(spec))));
  }
  limits_tbl.insert("tunnels", toml_edit::Item::Table(tunnels));
  doc["limits"] = toml_edit::Item::Table(limits_tbl);
  let tmp = path.with_extension("toml.tmp");
  std::fs::write(&tmp, doc.to_string()).map_err(|e| e.to_string())?;
  std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  Ok(())
}

fn limit_inline(spec: &LimitSpec) -> toml_edit::InlineTable {
  let mut t = toml_edit::InlineTable::new();
  t.insert("daily_egress_bytes", spec.daily_egress_bytes.into());
  t.insert("egress_bps", spec.egress_bps.into());
  t.insert("burst_bytes", spec.burst_bytes.into());
  t
}

fn limit_to_inline(spec: &LimitSpec) -> toml_edit::Item {
  toml_edit::Item::Value(toml_edit::Value::InlineTable(limit_inline(spec)))
}
```

- [ ] **Step 4: dashboard 接入 limits API**

`crates/intrax-dashboard/Cargo.toml` 加 `intrax-control = { path = "../intrax-control" }`、`intrax-core = { path = "../intrax-core" }`、`toml = "0.8"`（如无）。

`intrax-dashboard/src/lib.rs`：
- `serve` 增加参数 `config_path: Option<std::path::PathBuf>` 与 `limiter` 已有的 `Option<Arc<Limiter>>`。
- `AppState` 增加 `config_path: Option<PathBuf>`。
- 路由加：
```rust
      .route("/api/v1/limits/config", get(get_limits_config).put(put_limits_config))
```
- handler：
```rust
async fn get_limits_config(State(state): State<AppState>) -> Response {
  match &state.limiter {
    Some(l) => Json(l.limits_config()).into_response(),
    None => (StatusCode::NOT_IMPLEMENTED, "limits not enabled").into_response(),
  }
}

#[derive(serde::Deserialize)]
struct LimitsBody {
  default: intrax_core::config::LimitSpec,
  tunnels: std::collections::BTreeMap<String, intrax_core::config::LimitSpec>,
}

async fn put_limits_config(
  State(state): State<AppState>,
  Json(body): Json<LimitsBody>,
) -> Response {
  let (Some(l), Some(path)) = (&state.limiter, &state.config_path) else {
    return (StatusCode::NOT_IMPLEMENTED, "limits not enabled").into_response();
  };
  let cfg = intrax_core::config::LimitsConfig {
    default: body.default,
    tunnels: body.tunnels,
  };
  if let Err(e) = intrax_control::config_file::write_server_limits(path, &cfg) {
    return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
  }
  l.set_default(cfg.default.clone());
  for (id, spec) in &cfg.tunnels {
    l.set_tunnel(id, spec.clone());
  }
  Json(l.limits_config()).into_response()
}
```
- `Limiter` 需新增 `pub fn limits_config(&self) -> LimitsConfig`（返回 default + tunnels 快照）。在 Task 3 的 `limiter.rs` 一并加：
```rust
  pub fn limits_config(&self) -> intrax_core::config::LimitsConfig {
    intrax_core::config::LimitsConfig {
      default: self.default.read().unwrap().clone(),
      tunnels: self.tunnels.read().unwrap().clone(),
    }
  }
```

- [ ] **Step 5: 运行通过**

Run: `cargo test -p intrax-control write_server_limits_preserves_comments && cargo build -p intrax-dashboard`
Expected: PASS / 编译通过（`serve` 参数变化由 Task 6/9 接线）。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-control crates/intrax-dashboard
git commit -m "feat(dashboard): [limits] 在线编辑 API 与写回"
```

---

### Task 5: 会话表 + kick（`server.rs`）

**Files:**
- Modify: `crates/intrax-control/src/server.rs`

- [ ] **Step 1: 写失败测试**

`crates/intrax-control/src/server.rs` 追加（`#[cfg(test)]`）：
```rust
#[cfg(test)]
mod session_tests {
  use super::*;

  #[test]
  fn session_table_disconnect_flags() {
    // 仅校验：clients 表能被读出与移除（不依赖传输）。
    let core = ServerCore {
      token: "t".into(),
      registry: Arc::new(RwLock::new(TunnelRegistry::new())),
      pending: Arc::new(Mutex::new(HashMap::new())),
      stream_id: Arc::new(AtomicU64::new(1)),
      session_id: Arc::new(AtomicU64::new(1)),
      clients: Arc::new(RwLock::new(HashMap::new())),
      routes: Arc::new(RwLock::new(HashMap::new())),
      http_port: None,
      https_port: None,
      https_cert_path: String::new(),
      https_key_path: String::new(),
      metrics: None,
      terminator: None,
      limiter: None,
    };
    let (_tx, _rx) = mpsc::unbounded_channel();
    core.insert_session_for_test("session-1", 1, _tx);
    assert_eq!(core.sessions_snapshot_for_test().len(), 1);
    core.disconnect_session("session-1");
    // 断开仅触发 kick；表项由会话循环清理
  }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control session_table_disconnect_flags`
Expected: FAIL。

- [ ] **Step 3: 会话表实现**

`server.rs`：
- 类型改为：
```rust
pub struct Session {
  pub session_id: u64,
  pub connected_since: u64,
  pub outbound: mpsc::UnboundedSender<Message>,
  pub kick: Arc<tokio::sync::Notify>,
}
type Clients = Arc<RwLock<HashMap<String, Arc<Session>>>>;
```
（`connected_since` 用 `crate::state::now_unix()`。）
- `begin_flow` 中取 outbound 改为 `get(&owner).map(|s| s.outbound.clone())`。
- `handle_control`：
  - 建 `let kick = Arc::new(tokio::sync::Notify::new());`
  - 插入 `Session { session_id, connected_since: now_unix(), outbound: outbound_tx.clone(), kick: kick.clone() }`。
  - select 增加分支：`_ = kick.notified() => break,`
  - `outbound = outbound_rx.recv() => { match outbound { Some(msg) => control.send(&msg).await?, None => break } }`
- 新增测试辅助与操作：
```rust
  #[cfg(test)]
  pub(crate) fn insert_session_for_test(&self, owner: &str, sid: u64, tx: mpsc::UnboundedSender<Message>) {
    let s = Session { session_id: sid, connected_since: 0, outbound: tx, kick: Arc::new(tokio::sync::Notify::new()) };
    // 测试中无异步上下文，用 try_write
    self.clients.try_write().unwrap().insert(owner.to_string(), Arc::new(s));
  }
  #[cfg(test)]
  pub(crate) fn sessions_snapshot_for_test(&self) -> Vec<String> {
    self.clients.try_read().unwrap().keys().cloned().collect()
  }

  /// 会话快照（含隧道 id）。
  pub async fn sessions(&self) -> Vec<SessionInfo> {
    let clients = self.clients.read().await;
    let registry = self.registry.read().await;
    clients
      .iter()
      .map(|(owner, s)| SessionInfo {
        owner: owner.clone(),
        session_id: s.session_id,
        connected_since: s.connected_since,
        tunnels: registry.tunnels_of(owner),
      })
      .collect()
  }

  /// 断开某会话。
  pub fn disconnect_session(&self, owner: &str) {
    if let Ok(map) = self.clients.try_read()
      && let Some(s) = map.get(owner)
    {
      s.kick.notify_one();
    }
  }
```
- `TunnelRegistry` 增加 `pub fn tunnels_of(&self, owner: &str) -> Vec<String>`（按 owner 过滤，映射为 `metrics_id`；若 `metrics_id` 不可从 registry 拿，则在 server 层用 key 计算）。为避免 registry 依赖 metrics_id，改为 `tunnels_of` 返回 `Vec<TunnelKey>`，server 层转 id。实现：
```rust
  pub fn tunnels_of(&self, owner: &str) -> Vec<TunnelKey> {
    self.by_key.values().filter(|s| s.owner == owner).map(|s| s.key.clone()).collect()
  }
```
（按 `registry.rs` 实际字段结构调整。）

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-control`
Expected: PASS（既有 e2e 不回归）。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/server.rs crates/intrax-control/src/registry.rs
git commit -m "feat(control): 会话表与断开(kick)"
```

---

### Task 6: Sessions API + 接线

**Files:**
- Modify: `crates/intrax-control/src/server.rs`（导出 `SessionInfo`）
- Modify: `crates/intrax-dashboard/src/lib.rs`, `server/main.rs`

- [ ] **Step 1: 定义 `SessionInfo`（序列化）**

`server.rs`：
```rust
#[derive(serde::Serialize)]
pub struct SessionInfo {
  pub owner: String,
  pub session_id: u64,
  pub connected_since: u64,
  pub tunnels: Vec<String>,
}
```
`intrax-control/Cargo.toml` 已有 serde？有（`serde = { version = "1", features = ["derive"] }`）。确保 serde derive 可用。

- [ ] **Step 2: dashboard 会话 API**

`intrax-dashboard/src/lib.rs`：
- `serve` 增加参数 `core: Option<intrax_control::server::ServerCore>`。
- `AppState` 增加 `core: Option<ServerCore>`。
- 路由：
```rust
      .route("/api/v1/sessions", get(sessions_handler))
      .route("/api/v1/sessions/{owner}/disconnect", axum::routing::post(disconnect_handler))
```
- handler：
```rust
async fn sessions_handler(State(state): State<AppState>) -> Response {
  match &state.core {
    Some(core) => Json(core.sessions().await).into_response(),
    None => (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response(),
  }
}

async fn disconnect_handler(
  State(state): State<AppState>,
  axum::extract::Path(owner): axum::extract::Path<String>,
) -> Response {
  match &state.core {
    Some(core) => {
      core.disconnect_session(&owner);
      StatusCode::NO_CONTENT.into_response()
    }
    None => (StatusCode::NOT_IMPLEMENTED, "sessions not enabled").into_response(),
  }
}
```
- `sessions()` 里 `tunnels` 转成 id：用 `intrax_control::server::metrics_id(&key)`。

- [ ] **Step 3: server/main.rs 接线**

- `intrax-dashboard::serve(bind, port, registry, ledger, limiter, config_path, core)`：
  - `bind` 取 `config.dashboard_bind.clone().unwrap_or("127.0.0.1")`。
  - `token` 取 `config.dashboard_token.clone()`。
  - `config_path` 取运行参数路径（`run(config_path)` 已有）。
  - `core`：`Server` 暴露 `core_handle()`（返回 `ServerCore` clone）——在 `server.rs` 增加：
    ```rust
    impl Server {
      pub fn core_handle(&self) -> ServerCore { self.core.clone() }
    }
    ```
  - 需在 `Server::new(config)` 之前 clone `core`？不能（core 在 Server 内）。改为：先 `let server = Server::new(config)...`；再 `let core = server.core_handle();` 再 dashboard spawn；再 `server.run(...)`。注意 dashboard spawn 需在 run 前启动。
- 鉴权与 bind：`intrax-dashboard::serve` 内部用 `intrax_dashboard_web::with_auth(app, token)`（Task 2）并绑定 `bind`。

- [ ] **Step 4: 编译 + 测试**

Run: `cargo build -p intrax-server && cargo test -p intrax-control`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/server.rs crates/intrax-dashboard/src/lib.rs server/main.rs
git commit -m "feat(dashboard): 会话 API 与接线（含鉴权/bind）"
```

---

### Task 7: 前端 token + Clients 增强 + Limits 页

**Files:**
- Modify: `web/src/lib/api.ts`, `web/src/lib/ws.ts`, `web/src/pages/Clients.tsx`, `web/src/App.tsx`, `web/src/app/Sidebar.tsx`
- Create: `web/src/pages/Limits.tsx`

- [ ] **Step 1: token 注入**

`web/src/lib/api.ts`：
```ts
function authHeaders(): HeadersInit {
  const t = localStorage.getItem("intrax_token");
  return t ? { Authorization: `Bearer ${t}` } : {};
}
```
`getJson` 与 `fetchReport` 用 `fetch(path, { headers: authHeaders() })`；新增：
```ts
export interface LimitSpec {
  daily_egress_bytes: number;
  egress_bps: number;
  burst_bytes: number;
}
export interface LimitsConfig {
  default: LimitSpec;
  tunnels: Record<string, LimitSpec>;
}
export function fetchLimitsConfig(): Promise<LimitsConfig> {
  return getJson("/api/v1/limits/config");
}
export async function saveLimitsConfig(cfg: LimitsConfig): Promise<LimitsConfig> {
  const res = await fetch("/api/v1/limits/config", {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders() },
    body: JSON.stringify(cfg),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`save limits -> ${res.status}`);
  return (await res.json()) as LimitsConfig;
}
export interface SessionInfo {
  owner: string;
  session_id: number;
  connected_since: number;
  tunnels: string[];
}
export function fetchSessions(): Promise<SessionInfo[]> {
  return getJson("/api/v1/sessions");
}
export async function disconnectSession(owner: string): Promise<void> {
  await fetch(`/api/v1/sessions/${encodeURIComponent(owner)}/disconnect`, {
    method: "POST",
    headers: authHeaders(),
  });
}
```

`web/src/lib/ws.ts`：连接 URL 追加 token：
```ts
const token = localStorage.getItem("intrax_token");
const url = `${proto}//${location.host}/ws${token ? `?token=${encodeURIComponent(token)}` : ""}`;
```

- [ ] **Step 2: Clients 页增强**

`web/src/pages/Clients.tsx`：轮询 `fetchSessions()`；表格列 `owner / session / 连接时长 / 隧道数 / 操作`；「断开」按钮调用 `disconnectSession(owner)` 后刷新。保留原指标列可选。

- [ ] **Step 3: Limits 页**

`web/src/pages/Limits.tsx`：加载 `fetchLimitsConfig()`；编辑 `default` 三个数值 + per-tunnel（列出已有隧道，支持编辑/新增 id 行）；保存 `saveLimitsConfig`；错误提示（401 → 提示输入 token）。

- [ ] **Step 4: 路由与侧栏**

`App.tsx` server 分支加 `<Route path="limits" element={<Limits />} />`；`Sidebar.tsx` server 项加 `{ to: "/limits", label: "Limits", icon: Gauge }`。

- [ ] **Step 5: 验证**

Run: `cd web && npm run check && npm run test && npm run build`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add web
git commit -m "feat(web): token 注入、会话断开与 Limits 页"
```

---

### Task 8: 前端测试 + 全量验证 + 文档

**Files:**
- Create: `web/src/lib/api.server.test.ts`
- Modify: `README.md`

- [ ] **Step 1: 前端测试**

`web/src/lib/api.server.test.ts`：
```ts
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchSessions, saveLimitsConfig } from "./api";

afterEach(() => vi.restoreAllMocks());

describe("fetchSessions", () => {
  it("parses sessions", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify([{ owner: "session-1", session_id: 1, connected_since: 0, tunnels: [] }]),
        { status: 200 },
      ),
    );
    expect((await fetchSessions())[0].owner).toBe("session-1");
  });
});

describe("saveLimitsConfig", () => {
  it("throws on 401", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 401 }));
    await expect(
      saveLimitsConfig({ default: { daily_egress_bytes: 0, egress_bps: 0, burst_bytes: 0 }, tunnels: {} }),
    ).rejects.toThrow("unauthorized");
  });
});
```

- [ ] **Step 2: README**

在服务端配置章节补：
```markdown
### 服务端面板鉴权与在线管理

- `dashboard_bind`（默认 `127.0.0.1`）与 `dashboard_token`：绑定非 loopback 时必须配置 token，否则拒绝启动。
- 面板（server 角色）支持：编辑 `[limits]`（写回 `server.toml` 并热应用）、查看在线会话并断开。
> 行为变更：`dashboard` 默认绑定由 `0.0.0.0` 改为 `127.0.0.1`；远程访问请显式设置 `dashboard_bind = "0.0.0.0"` 且配置 `dashboard_token`。
```

- [ ] **Step 3: 全量验证**

Run:
```bash
export PATH="$HOME/.vite-plus/bin:$PATH"
cd web && npm run check && npm run test && npm run build && cd ..
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```
Expected: 全绿。

- [ ] **Step 4: Commit**

```bash
git add web README.md
git commit -m "test+docs: 服务端面板鉴权/会话/限额"
```

---

## Self-Review Checklist

- [ ] **Spec 覆盖**：配置（T1）、共享鉴权（T2）、Limiter 热应用（T3）、limits 写回+API（T4）、会话表+kick（T5）、sessions API+接线（T6）、前端（T7）、测试/文档（T8）。
- [ ] **占位符**：无 TBD；`ServerConfig` 字面量补 `..Default::default()` 为确切指令。
- [ ] **类型一致性**：`with_auth`/`token_ok`/`constant_time_eq`、`Limiter::{set_default,set_tunnel,limits_config}`、`Session`、`SessionInfo`、`ServerCore::{sessions,disconnect_session,core_handle}`、`write_server_limits` 在定义与调用处一致。
- [ ] **边界**：默认 bind 变更记录于 README；先写盘后热应用。
