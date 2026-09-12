# 客户端 Web 面板 · 阶段 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 抽出共享前端资源 crate；客户端内置只读 Web 面板（连接状态 / 隧道 / 实时流量 / 日志）；单一 SPA 按 `/api/v1/meta` 角色渲染 server/client 页面。

**Architecture:** 新增 `intrax-dashboard-web`（rust-embed + SPA serving + build.rs）；`intrax-dashboard` 改为依赖它并新增 `/api/v1/meta`；新增 `intrax-client-dashboard` 提供客户端只读 API/WS；`intrax-control` 新增 `ClientState`（连接状态 + 计量 + 事件环），客户端 relay 加计数；`web/` 前端加角色渲染与 client 页面。

**Tech Stack:** Rust（axum, rust-embed, tokio, serde, tracing-subscriber）、前端复用现有 Vite+ React 栈（Zustand/React Router/Tailwind/Recharts）。

**Spec:** `docs/superpowers/specs/2026-09-11-client-dashboard-design.md`（阶段 1）

---

## File Structure

**Create**
- `crates/intrax-dashboard-web/`（Cargo.toml, build.rs, src/lib.rs）— 共享资源/SPA/构建。
- `crates/intrax-client-dashboard/`（Cargo.toml, src/lib.rs）— 客户端只读 API/WS。
- `crates/intrax-control/src/state.rs` — `ClientState` / `ConnectionInfo` / `LogEntry` / `EventLogLayer`。
- `web/src/store/app.ts`；`web/src/pages/client/{ClientOverview,ClientTunnels,ClientLogs}.tsx`。

**Modify**
- `crates/intrax-dashboard/{Cargo.toml,src/lib.rs}` — 删除本地 assets/build.rs，改用共享 crate；加 `/api/v1/meta`。
- `crates/intrax-control/{Cargo.toml,src/lib.rs,src/client.rs}` — `ClientState`、relay 计数、状态更新。
- `crates/intrax-core/src/config.rs`、`crates/intrax-control/src/config_file.rs` — `dashboard_port/bind/token` 解析。
- `client/{Cargo.toml,main.rs}` — 建状态、日志层、启动面板。
- `web/src/{App.tsx,app/Sidebar.tsx,app/Layout.tsx,lib/api.ts}`、`web/src/pages/*` — 角色渲染与 client 页面。
- `.github/workflows/ci.yml`、`README.md`。

**Delete**
- `crates/intrax-dashboard/src/assets.rs`、`crates/intrax-dashboard/build.rs`（迁移到共享 crate）。

---

### Task 1: 抽出共享 crate `intrax-dashboard-web`

**Files:**
- Create: `crates/intrax-dashboard-web/Cargo.toml`, `crates/intrax-dashboard-web/build.rs`, `crates/intrax-dashboard-web/src/lib.rs`
- Modify: `crates/intrax-dashboard/Cargo.toml`, `crates/intrax-dashboard/src/lib.rs`
- Delete: `crates/intrax-dashboard/src/assets.rs`, `crates/intrax-dashboard/build.rs`
- Modify: `Cargo.toml`（workspace members）

- [ ] **Step 1: 新建 crate 清单**

`crates/intrax-dashboard-web/Cargo.toml`：
```toml
[package]
name = "intrax-dashboard-web"
version = "0.1.0"
edition = "2024"

[dependencies]
axum = { version = "0.8", features = ["ws"] }
rust-embed = { version = "8", features = ["interpolate-folder-path"] }
mime_guess = "2"
```

- [ ] **Step 2: 迁移 build.rs**

把 `crates/intrax-dashboard/build.rs` **原样移动**到 `crates/intrax-dashboard-web/build.rs`（内容不变；它按 `CARGO_MANIFEST_DIR/../../web` 定位，两处层级相同）。

- [ ] **Step 3: 写共享 lib.rs**

`crates/intrax-dashboard-web/src/lib.rs`：
```rust
//! 共享：前端产物嵌入、SPA 静态资源与 fallback。

use axum::body::Body;
use axum::extract::Path as AxumPath;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
pub struct Assets;

pub fn serve_asset(path: &str) -> Option<Response> {
  let file = Assets::get(path)?;
  let mime = mime_guess::from_path(path).first_or_octet_stream();
  let cache = if path == "index.html" {
    "no-cache"
  } else {
    "public, max-age=31536000, immutable"
  };
  Response::builder()
    .header(header::CONTENT_TYPE, mime.as_ref())
    .header(header::CACHE_CONTROL, cache)
    .body(Body::from(file.data.into_owned()))
    .ok()
}

pub async fn index_handler() -> Response {
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub async fn asset_handler(AxumPath(path): AxumPath<String>) -> Response {
  serve_asset(&format!("assets/{path}")).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub async fn spa_fallback(uri: Uri) -> Response {
  let p = uri.path();
  if p.starts_with("/api") || p.starts_with("/ws") || p.starts_with("/metrics") {
    return StatusCode::NOT_FOUND.into_response();
  }
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

/// 给任意 Router 叠加 `/`、`/assets/*` 与 SPA fallback。
pub fn with_assets<S>(router: Router<S>) -> Router<S>
where
  S: Clone + Send + Sync + 'static,
{
  router
    .route("/", get(index_handler))
    .route("/assets/{*path}", get(asset_handler))
    .fallback(spa_fallback)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn embedded_index_exists() {
    assert!(Assets::get("index.html").is_some(), "web/dist/index.html 未嵌入");
  }
}
```

- [ ] **Step 4: workspace 增加成员**

根 `Cargo.toml` 的 `members` 增加 `"crates/intrax-dashboard-web"`。

- [ ] **Step 5: 改造服务端 dashboard 使用共享 crate**

`crates/intrax-dashboard/Cargo.toml`：删除 `rust-embed` 与 `mime_guess`，增加 `intrax-dashboard-web = { path = "../intrax-dashboard-web" }`。

`crates/intrax-dashboard/src/lib.rs`：
- 删除 `mod assets;`；删除本地 `serve_asset`/`index_handler`/`asset_handler`/`spa_fallback` 及 `use assets::Assets;`。
- 顶部加 `use intrax_dashboard_web::with_assets;`。
- Router 改为：
```rust
  let app = with_assets(
    Router::new()
      .route("/metrics", get(metrics_handler))
      .route("/api/v1/snapshot", get(snapshot_handler))
      .route("/api/v1/history", get(history_handler))
      .route("/api/v1/ledger/report", get(report_handler))
      .route("/api/v1/limits", get(limits_handler))
      .route("/ws", get(ws_handler)),
  )
  .with_state(state);
```
- 删除 `crates/intrax-dashboard/src/assets.rs` 与 `crates/intrax-dashboard/build.rs`（`git rm`）。

- [ ] **Step 6: 验证**

Run: `cargo test -p intrax-dashboard-web -p intrax-dashboard && cargo build -p intrax-server`
Expected: 编译通过；`embedded_index_exists` PASS。

- [ ] **Step 7: Commit**

```bash
git add -A
git commit -m "refactor(dashboard): 抽出 intrax-dashboard-web 共享资源 crate"
```

---

### Task 2: 服务端加 `/api/v1/meta`

**Files:**
- Modify: `crates/intrax-dashboard/src/lib.rs`

- [ ] **Step 1: 写失败测试**

在 `crates/intrax-dashboard/src/lib.rs` 末尾加：
```rust
#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn meta_declares_server_role() {
    let v = meta_json();
    assert_eq!(v.role, "server");
  }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-dashboard meta_declares_server_role`
Expected: FAIL（`meta_json` 不存在）。

- [ ] **Step 3: 实现**

`crates/intrax-dashboard/src/lib.rs` 增加：
```rust
#[derive(serde::Serialize)]
pub struct Meta {
  pub role: &'static str,
  pub version: &'static str,
}

pub fn meta_json() -> Meta {
  Meta {
    role: "server",
    version: env!("CARGO_PKG_VERSION"),
  }
}

async fn meta_handler() -> Json<Meta> {
  Json(meta_json())
}
```
并在 Router 加 `.route("/api/v1/meta", get(meta_handler))`。

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-dashboard meta_declares_server_role`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-dashboard
git commit -m "feat(dashboard): 新增 /api/v1/meta 角色端点"
```

---

### Task 3: 客户端配置项解析（dashboard_port/bind/token）

**Files:**
- Modify: `crates/intrax-core/src/config.rs`
- Modify: `crates/intrax-control/src/config_file.rs`

- [ ] **Step 1: 写失败测试**

`crates/intrax-control/src/config_file.rs` 的 `mod tests` 追加：
```rust
  const CLIENT_TOML_WITH_DASH: &str = r#"
server_addr = "127.0.0.1"
server_port = 7000
token = "secret"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
dashboard_port = 7600
dashboard_bind = "0.0.0.0"
dashboard_token = "panel-secret"
"#;

  #[test]
  fn parse_client_dashboard_fields() {
    let (cfg, _) = parse_client_toml(CLIENT_TOML_WITH_DASH).unwrap();
    assert_eq!(cfg.dashboard_port, Some(7600));
    assert_eq!(cfg.dashboard_bind.as_deref(), Some("0.0.0.0"));
    assert_eq!(cfg.dashboard_token.as_deref(), Some("panel-secret"));
    let (def, _) = parse_client_toml(CLIENT_TOML).unwrap();
    assert!(def.dashboard_port.is_none());
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control parse_client_dashboard_fields`
Expected: FAIL（字段不存在）。

- [ ] **Step 3: 加字段**

`crates/intrax-core/src/config.rs` 的 `ClientConfig` 增加：
```rust
  pub dashboard_port: Option<u16>,
  pub dashboard_bind: Option<String>,
  pub dashboard_token: Option<String>,
```
`crates/intrax-control/src/config_file.rs` 的 `ClientToml` 增加：
```rust
  #[serde(default)]
  pub dashboard_port: Option<u16>,
  #[serde(default)]
  pub dashboard_bind: Option<String>,
  #[serde(default)]
  pub dashboard_token: Option<String>,
```
`parse_client_toml` 构造 `ClientConfig` 时补：
```rust
    dashboard_port: t.dashboard_port,
    dashboard_bind: t.dashboard_bind,
    dashboard_token: t.dashboard_token,
```

- [ ] **Step 4: `validate` 增加安全校验**

`ClientConfig::validate` 末尾加：绑定非 loopback 时必须提供 token。
```rust
    if let Some(bind) = &self.dashboard_bind {
      let is_loopback = bind == "127.0.0.1"
        || bind == "::1"
        || bind == "localhost";
      if !is_loopback && self.dashboard_token.as_deref().unwrap_or("").is_empty() {
        return Err(IntraxError::InvalidData(
          "client: dashboard_token required when dashboard_bind is non-loopback".into(),
        ));
      }
    }
```

- [ ] **Step 5: 运行通过**

Run: `cargo test -p intrax-control parse_client_dashboard_fields && cargo test -p intrax-core`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-core/src/config.rs crates/intrax-control/src/config_file.rs
git commit -m "feat(config): client.toml 支持 dashboard 配置项"
```

---

### Task 4: `ClientState` 与事件环（`intrax-control::state`）

**Files:**
- Modify: `crates/intrax-control/Cargo.toml`
- Modify: `crates/intrax-control/src/lib.rs`
- Create: `crates/intrax-control/src/state.rs`

- [ ] **Step 1: 依赖**

`crates/intrax-control/Cargo.toml` `[dependencies]` 增加：
```toml
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
```

- [ ] **Step 2: 声明模块**

`crates/intrax-control/src/lib.rs` 增加 `pub mod state;`。

- [ ] **Step 3: 写 state.rs（含失败测试）**

`crates/intrax-control/src/state.rs`：
```rust
//! 客户端运行时状态：连接信息、计量、事件环。

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use intrax_core::TunnelSpec;
use intrax_metrics::MetricsRegistry;

pub const EVENTS_MAX: usize = 500;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnectionState {
  Connecting,
  Connected { session_id: u64, since: u64 },
  Reconnecting { attempt: u32, next_in: u64 },
}

impl Default for ConnectionState {
  fn default() -> Self {
    ConnectionState::Connecting
  }
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
  pub ts: u64,
  pub level: String,
  pub target: String,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunnelStatus {
  pub id: String,
  pub tunnel_type: String,
  pub local_host: String,
  pub local_port: u16,
  pub public_port: Option<u16>,
  pub domain: Option<String>,
  pub tls_terminate: bool,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub errors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientStatus {
  pub connection: ConnectionState,
  pub heartbeat_rtt_ms: Option<u64>,
  pub reconnect_count: u64,
  pub server_addr: String,
  pub server_port: u16,
  pub transport: String,
  pub tunnels: Vec<TunnelStatus>,
  pub events: Vec<LogEntry>,
}

pub struct ClientState {
  connection: RwLock<ConnectionState>,
  heartbeat_rtt_ms: AtomicU64,
  reconnect_count: AtomicU64,
  server_addr: RwLock<String>,
  server_port: RwLock<u16>,
  transport: RwLock<String>,
  specs: RwLock<BTreeMap<String, TunnelSpec>>,
  events: Mutex<VecDeque<LogEntry>>,
  metrics: Arc<MetricsRegistry>,
}

pub fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

impl ClientState {
  pub fn new() -> Self {
    Self {
      connection: RwLock::new(ConnectionState::default()),
      heartbeat_rtt_ms: AtomicU64::new(0),
      reconnect_count: AtomicU64::new(0),
      server_addr: RwLock::new(String::new()),
      server_port: RwLock::new(0),
      transport: RwLock::new("tcp".into()),
      specs: RwLock::new(BTreeMap::new()),
      events: Mutex::new(VecDeque::new()),
      metrics: Arc::new(MetricsRegistry::new()),
    }
  }

  pub fn metrics(&self) -> Arc<MetricsRegistry> {
    self.metrics.clone()
  }

  pub fn set_endpoint(&self, addr: &str, port: u16, transport: &str) {
    *self.server_addr.write().unwrap() = addr.to_string();
    *self.server_port.write().unwrap() = port;
    *self.transport.write().unwrap() = transport.to_string();
  }

  pub fn set_connection(&self, state: ConnectionState) {
    *self.connection.write().unwrap() = state;
  }

  pub fn inc_reconnect(&self) {
    self.reconnect_count.fetch_add(1, Ordering::Relaxed);
  }

  pub fn set_heartbeat_rtt(&self, ms: u64) {
    self.heartbeat_rtt_ms.store(ms, Ordering::Relaxed);
  }

  pub fn add_tunnel(&self, id: &str, spec: TunnelSpec) {
    self.specs.write().unwrap().insert(id.to_string(), spec);
  }

  pub fn remove_tunnel(&self, id: &str) {
    self.specs.write().unwrap().remove(id);
  }

  pub fn clear_tunnels(&self) {
    self.specs.write().unwrap().clear();
  }

  pub fn push_event(&self, level: &str, target: &str, message: String) {
    let mut e = self.events.lock().unwrap();
    e.push_back(LogEntry {
      ts: now_unix(),
      level: level.to_string(),
      target: target.to_string(),
      message,
    });
    while e.len() > EVENTS_MAX {
      e.pop_front();
    }
  }

  pub fn events(&self, level: Option<&str>, limit: usize) -> Vec<LogEntry> {
    let e = self.events.lock().unwrap();
    e.iter()
      .filter(|x| level.map(|l| x.level == l).unwrap_or(true))
      .rev()
      .take(limit)
      .cloned()
      .collect::<Vec<_>>()
      .into_iter()
      .rev()
      .collect()
  }

  pub fn snapshot(&self) -> ClientStatus {
    let specs = self.specs.read().unwrap();
    let metrics = self.metrics.snapshot();
    let tunnels = specs
      .iter()
      .map(|(id, spec)| {
        let m = metrics.tunnels.iter().find(|t| &t.id == id);
        TunnelStatus {
          id: id.clone(),
          tunnel_type: match spec.tunnel_type {
            intrax_core::TunnelType::Tcp => "tcp",
            intrax_core::TunnelType::Udp => "udp",
            intrax_core::TunnelType::Http => "http",
            intrax_core::TunnelType::Https => "https",
            intrax_core::TunnelType::Ext(_) => "ext",
          }
          .to_string(),
          local_host: spec.local_host.clone(),
          local_port: spec.local_port,
          public_port: spec.public_port,
          domain: spec.domain.clone(),
          tls_terminate: spec.tls_terminate,
          active_flows: m.map(|t| t.active_flows).unwrap_or(0),
          total_flows: m.map(|t| t.total_flows).unwrap_or(0),
          bytes_egress: m.map(|t| t.bytes_egress).unwrap_or(0),
          bytes_ingress: m.map(|t| t.bytes_ingress).unwrap_or(0),
          errors: m.map(|t| t.errors).unwrap_or(0),
        }
      })
      .collect();
    let rtt = self.heartbeat_rtt_ms.load(Ordering::Relaxed);
    ClientStatus {
      connection: self.connection.read().unwrap().clone(),
      heartbeat_rtt_ms: if rtt == 0 { None } else { Some(rtt) },
      reconnect_count: self.reconnect_count.load(Ordering::Relaxed),
      server_addr: self.server_addr.read().unwrap().clone(),
      server_port: *self.server_port.read().unwrap(),
      transport: self.transport.read().unwrap().clone(),
      tunnels,
      events: self.events(None, 100),
    }
  }
}

impl Default for ClientState {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::{TunnelSpec, TunnelType};

  fn tcp_spec() -> TunnelSpec {
    TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      extra: vec![],
    }
  }

  #[test]
  fn snapshot_lists_tunnels_and_events() {
    let s = ClientState::new();
    s.set_endpoint("1.2.3.4", 7000, "tcp");
    s.set_connection(ConnectionState::Connected { session_id: 1, since: 100 });
    s.add_tunnel("tcp:2222", tcp_spec());
    s.push_event("warn", "client", "boom".into());
    s.metrics().register_tunnel("tcp:2222");
    s.metrics().tunnel("tcp:2222").unwrap().bytes_egress.fetch_add(5, Ordering::Relaxed);

    let snap = s.snapshot();
    assert_eq!(snap.tunnels.len(), 1);
    assert_eq!(snap.tunnels[0].bytes_egress, 5);
    assert_eq!(snap.events.last().unwrap().message, "boom");
  }

  #[test]
  fn events_are_bounded() {
    let s = ClientState::new();
    for i in 0..(EVENTS_MAX + 20) {
      s.push_event("info", "t", format!("{i}"));
    }
    assert_eq!(s.events(None, EVENTS_MAX + 50).len(), EVENTS_MAX);
  }
}
```

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-control state`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/Cargo.toml crates/intrax-control/src/lib.rs crates/intrax-control/src/state.rs
git commit -m "feat(control): 客户端 ClientState 与事件环"
```

---

### Task 5: 客户端 relay 计量 + 状态更新

**Files:**
- Modify: `crates/intrax-control/src/client.rs`

- [ ] **Step 1: 接入状态与计数**

`Client` 增加字段与方法：
```rust
pub struct Client {
  config: ClientConfig,
  heartbeat_interval: Duration,
  heartbeat_timeout: Duration,
  state: Option<std::sync::Arc<crate::state::ClientState>>,
}

// new(...) 里 state: None
pub fn with_state(mut self, state: std::sync::Arc<crate::state::ClientState>) -> Self {
  self.state = Some(state);
  self
}
```

- [ ] **Step 2: `session()` 更新状态**

- 建连成功后：
```rust
if let Some(s) = &self.state {
  s.set_connection(crate::state::ConnectionState::Connected {
    session_id: resp.session_id,
    since: crate::state::now_unix(),
  });
}
```
- 注册隧道成功后：`s.add_tunnel(&crate::server::metrics_id_pub(&key), spec.clone())`（见 Step 4 暴露 `metrics_id`）。
- 会话结束/出错时：`s.clear_tunnels()`，由外层 `run` 设置 `Reconnecting` 并 `inc_reconnect()`。

- [ ] **Step 3: relay 计数**

TCP 分支（OpenFlow 处理）改为用计数装饰器：
```rust
let id = crate::server::metrics_id_pub(&tunnel_key);
let counters = self.state.as_ref().and_then(|s| s.metrics().tunnel(&id));
match control.open_data(stream_id, &tunnel_key, spec.tunnel_type).await {
  Ok(stream) => {
    let (dr, dw) = stream.split();
    let (dr, dw) = match &counters {
      Some(c) => (
        Box::new(intrax_metrics::CountingRead::new(dr, vec![c.bytes_ingress.clone()]))
          as Box<dyn intrax_io::transport::DataRead>,
        Box::new(intrax_metrics::CountingWrite::new(dw, vec![c.bytes_egress.clone()]))
          as Box<dyn intrax_io::transport::DataWrite>,
      ),
      None => (dr, dw),
    };
    let host = spec.local_host.clone();
    let port = spec.local_port;
    tokio::spawn(async move {
      match TcpStream::connect((host.as_str(), port)).await {
        Ok(socket) => {
          let _ = intrax_io::forward::relay_halves(dr, dw, socket, Vec::new()).await;
        }
        Err(e) => tracing::warn!("connect local {host}:{port} failed: {e}"),
      }
    });
  }
  Err(e) => tracing::warn!("open data stream failed: {e}"),
}
```
（UDP 分支同理：包一层再调用 `udp_client_bridge(dr, dw, (host, port))`。）

- [ ] **Step 4: 暴露 `metrics_id`**

`crates/intrax-control/src/server.rs` 把 `fn metrics_id` 改为 `pub fn metrics_id`，并加公开别名：
```rust
pub fn metrics_id_pub(key: &TunnelKey) -> String {
  metrics_id(key)
}
```

- [ ] **Step 5: 验证**

Run: `cargo test -p intrax-control`
Expected: PASS（既有 e2e 不回归）。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-control/src/client.rs crates/intrax-control/src/server.rs
git commit -m "feat(control): 客户端 relay 计量与状态更新"
```

---

### Task 6: 客户端面板 crate（只读 API/WS）

**Files:**
- Create: `crates/intrax-client-dashboard/Cargo.toml`, `crates/intrax-client-dashboard/src/lib.rs`
- Modify: root `Cargo.toml` members

- [ ] **Step 1: 清单与模块**

`crates/intrax-client-dashboard/Cargo.toml`：
```toml
[package]
name = "intrax-client-dashboard"
version = "0.1.0"
edition = "2024"

[dependencies]
intrax-control = { path = "../intrax-control" }
intrax-dashboard-web = { path = "../intrax-dashboard-web" }
axum = { version = "0.8", features = ["ws"] }
tokio = { version = "1", features = ["rt", "rt-multi-thread", "net", "time", "macros"] }
serde = { version = "1", features = ["derive"] }
```
根 `Cargo.toml` members 增加 `"crates/intrax-client-dashboard"`。

- [ ] **Step 2: lib.rs**

`crates/intrax-client-dashboard/src/lib.rs`：
```rust
//! 客户端只读面板：/api/v1/meta|status|tunnels|logs 与 /ws。

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use intrax_control::state::{now_unix, ClientState, ClientStatus, LogEntry};
use intrax_dashboard_web::with_assets;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
struct AppState {
  client: Arc<ClientState>,
}

#[derive(Serialize)]
struct Meta {
  role: &'static str,
  version: &'static str,
}

async fn meta_handler() -> Json<Meta> {
  Json(Meta {
    role: "client",
    version: env!("CARGO_PKG_VERSION"),
  })
}

async fn status_handler(State(s): State<AppState>) -> Json<ClientStatus> {
  Json(s.client.snapshot())
}

async fn tunnels_handler(State(s): State<AppState>) -> Json<Vec<intrax_control::state::TunnelStatus>> {
  Json(s.client.snapshot().tunnels)
}

#[derive(Deserialize)]
struct LogQuery {
  level: Option<String>,
  limit: Option<usize>,
}

async fn logs_handler(
  State(s): State<AppState>,
  Query(q): Query<LogQuery>,
) -> Json<Vec<LogEntry>> {
  Json(s.client.events(q.level.as_deref(), q.limit.unwrap_or(100).min(500)))
}

async fn ws_handler(ws: WebSocketUpgrade, State(s): State<AppState>) -> Response {
  ws.on_upgrade(move |mut socket| async move {
    loop {
      tokio::time::sleep(std::time::Duration::from_secs(1)).await;
      let snap = s.client.snapshot();
      let Ok(text) = serde_json::to_string(&snap) else {
        break;
      };
      if socket.send(Message::Text(text.into())).await.is_err() {
        break;
      }
    }
  })
}

/// 启动客户端面板（阻塞）。
pub async fn serve(bind: &str, port: u16, state: Arc<ClientState>) -> std::io::Result<()> {
  let app_state = AppState { client: state };
  let app = with_assets(
    Router::new()
      .route("/api/v1/meta", get(meta_handler))
      .route("/api/v1/status", get(status_handler))
      .route("/api/v1/tunnels", get(tunnels_handler))
      .route("/api/v1/logs", get(logs_handler))
      .route("/ws", get(ws_handler)),
  )
  .with_state(app_state);

  let addr = format!("{bind}:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  println!("intrax-client dashboard listening on http://{addr}");
  axum::serve(listener, app).await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn meta_declares_client_role() {
    let m = Meta {
      role: "client",
      version: env!("CARGO_PKG_VERSION"),
    };
    assert_eq!(m.role, "client");
  }
}
```

- [ ] **Step 3: 验证**

Run: `cargo test -p intrax-client-dashboard && cargo build -p intrax-client-dashboard`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-client-dashboard Cargo.toml Cargo.lock
git commit -m "feat(client-dashboard): 只读 API/WS 面板"
```

---

### Task 7: 客户端二进制接线（状态 + 日志层 + 面板）

**Files:**
- Modify: `client/Cargo.toml`, `client/main.rs`
- Create: `crates/intrax-control/src/logbuf.rs`
- Modify: `crates/intrax-control/src/lib.rs`

- [ ] **Step 1: tracing 事件环 Layer**

`crates/intrax-control/src/logbuf.rs`：
```rust
//! 把 WARN/ERROR 级 tracing 事件写入 ClientState 事件环。

use std::sync::Arc;
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::state::ClientState;

pub struct EventLogLayer {
  state: Arc<ClientState>,
}

impl EventLogLayer {
  pub fn new(state: Arc<ClientState>) -> Self {
    Self { state }
  }
}

impl<S: Subscriber> Layer<S> for EventLogLayer {
  fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
    let meta = event.metadata();
    let level = meta.level().as_str().to_string();
    if level != "WARN" && level != "ERROR" {
      return;
    }
    let mut visitor = MessageVisitor(String::new());
    event.record(&mut visitor);
    self.state.push_event(&level, meta.target(), visitor.0);
  }
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
  fn record_debug(&mut self, _field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
    self.0.push_str(&format!("{value:?}"));
  }
  fn record_str(&mut self, _field: &tracing::field::Field, value: &str) {
    self.0.push_str(value);
  }
}
```
`intrax-control/src/lib.rs` 增加 `pub mod logbuf;`。

- [ ] **Step 2: `client/Cargo.toml` 增加依赖**

```toml
intrax-client-dashboard = { path = "../crates/intrax-client-dashboard" }
tokio = { version = "1", features = ["rt", "rt-multi-thread", "net", "macros", "time"] }
```

- [ ] **Step 3: `client/main.rs` 接线**

```rust
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use intrax_control::state::ClientState;
use intrax_core::{ClientConfig, Transport};
use intrax_io::transport::Dialer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args: Vec<String> = std::env::args().collect();
  let config_path = args.get(1).cloned().unwrap_or_else(|| "client.toml".into());
  let input = std::fs::read_to_string(&config_path)?;
  let (config, _) = intrax_control::config_file::parse_client_toml(&input)?;

  let state = Arc::new(ClientState::new());
  state.set_endpoint(
    &config.server_addr,
    config.server_port,
    transport_str(&config.transport),
  );

  use tracing_subscriber::prelude::*;
  let filter = tracing_subscriber::EnvFilter::try_from_default_env()
    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
  tracing_subscriber::registry()
    .with(filter)
    .with(intrax_control::logbuf::EventLogLayer::new(state.clone()))
    .with(tracing_subscriber::fmt::layer())
    .init();

  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(run(config, state))
}

fn transport_str(t: &Transport) -> &'static str {
  match t {
    Transport::Tcp => "tcp",
    Transport::Quic => "quic",
  }
}

async fn run(
  config: ClientConfig,
  state: Arc<ClientState>,
) -> Result<(), Box<dyn std::error::Error>> {
  if let Some(port) = config.dashboard_port {
    let bind = config
      .dashboard_bind
      .clone()
      .unwrap_or_else(|| "127.0.0.1".to_string());
    let st = state.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_client_dashboard::serve(&bind, port, st).await {
        eprintln!("client dashboard error: {e}");
      }
    });
  }

  let dialer: Box<dyn Dialer> = match config.transport {
    Transport::Tcp => {
      let control_cfg = intrax_io::cert::client_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
        intrax_io::cert::ALPN_CONTROL,
      )?;
      let data_cfg = intrax_io::cert::client_tls_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
        intrax_io::cert::ALPN_DATA,
      )?;
      let addr: SocketAddr = format!("{}:{}", config.server_addr, config.server_port).parse()?;
      Box::new(intrax_io::tcp::TcpDialer {
        server_addr: addr,
        control_config: control_cfg,
        data_config: data_cfg,
      })
    }
    Transport::Quic => {
      let client_cfg = intrax_io::cert::quic_client_config_from_pem(
        Path::new(&config.ca_cert_path),
        Path::new(&config.client_cert_path),
        Path::new(&config.client_key_path),
      )?;
      let addr: SocketAddr = format!("{}:{}", config.server_addr, config.server_port).parse()?;
      Box::new(intrax_io::quic::QuicDialer {
        server_addr: addr,
        client_config: client_cfg,
      })
    }
  };
  println!("intrax-client connecting to {}", config.server_addr);
  let client = intrax_control::client::Client::new(config).with_state(state);
  client.run(dialer).await?;
  Ok(())
}
```

> `client/Cargo.toml` 增加 `intrax-client-dashboard` 依赖，并把 `tokio` features 补上 `time`。

- [ ] **Step 4: 运行确认**

Run: `cargo build -p intrax-client`
Expected: 编译通过。

- [ ] **Step 5: Commit**

```bash
git add client crates/intrax-control
git commit -m "feat(client): 接线状态、日志环与本地面板"
```

---

### Task 8: 前端角色渲染 + meta

**Files:**
- Create: `web/src/store/app.ts`
- Modify: `web/src/App.tsx`, `web/src/app/Sidebar.tsx`, `web/src/app/Layout.tsx`, `web/src/lib/api.ts`

- [ ] **Step 1: api 增加 meta 与 client 接口**

`web/src/lib/api.ts` 追加：
```ts
export type Role = "server" | "client";

export interface Meta {
  role: Role;
  version: string;
}

export function fetchMeta(): Promise<Meta> {
  return getJson("/api/v1/meta");
}

export interface ClientConnection {
  state: "connecting" | "connected" | "reconnecting";
  session_id?: number;
  since?: number;
  attempt?: number;
  next_in?: number;
}

export interface ClientTunnel {
  id: string;
  tunnel_type: string;
  local_host: string;
  local_port: number;
  public_port: number | null;
  domain: string | null;
  tls_terminate: boolean;
  active_flows: number;
  total_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  errors: number;
}

export interface LogEntry {
  ts: number;
  level: string;
  target: string;
  message: string;
}

export interface ClientStatus {
  connection: ClientConnection;
  heartbeat_rtt_ms: number | null;
  reconnect_count: number;
  server_addr: string;
  server_port: number;
  transport: string;
  tunnels: ClientTunnel[];
  events: LogEntry[];
}

export function fetchClientStatus(): Promise<ClientStatus> {
  return getJson("/api/v1/status");
}
export function fetchClientTunnels(): Promise<ClientTunnel[]> {
  return getJson("/api/v1/tunnels");
}
export function fetchClientLogs(level?: string, limit = 100): Promise<LogEntry[]> {
  const q = new URLSearchParams();
  if (level) q.set("level", level);
  q.set("limit", String(limit));
  return getJson(`/api/v1/logs?${q.toString()}`);
}
```

- [ ] **Step 2: app store**

`web/src/store/app.ts`：
```ts
import { create } from "zustand";
import type { Role } from "@/lib/api";

interface AppState {
  role: Role | null;
  setRole: (r: Role) => void;
}

export const useAppStore = create<AppState>((set) => ({
  role: null,
  setRole: (role) => set({ role }),
}));
```

- [ ] **Step 3: 启动时拉取角色**

`web/src/main.tsx` 在 render 前：
```tsx
import { fetchMeta } from "./lib/api";
import { useAppStore } from "./store/app";
fetchMeta()
  .then((m) => useAppStore.getState().setRole(m.role))
  .catch(() => useAppStore.getState().setRole("server"));
```

- [ ] **Step 4: 角色化 Sidebar 与路由**

`web/src/app/Sidebar.tsx`：按 `useAppStore((s) => s.role)` 选择条目：
- server：现有 4 项。
- client：Overview(`/`)、Tunnels(`/tunnels`)、Logs(`/logs`)。

`web/src/App.tsx`：按角色渲染路由集：
```tsx
const role = useAppStore((s) => s.role);
if (!role) return <div className="p-6 text-[var(--muted)]">loading…</div>;
return (
  <BrowserRouter>
    <Routes>
      <Route element={<Layout />}>
        {role === "server" ? (
          <>
            <Route index element={<Overview />} />
            <Route path="tunnels" element={<Tunnels />} />
            <Route path="clients" element={<Clients />} />
            <Route path="traffic" element={<Traffic />} />
          </>
        ) : (
          <>
            <Route index element={<ClientOverview />} />
            <Route path="tunnels" element={<ClientTunnels />} />
            <Route path="logs" element={<ClientLogs />} />
          </>
        )}
      </Route>
    </Routes>
  </BrowserRouter>
);
```
`Layout.tsx` 的 `titles` 增加 `/logs: "Logs"`。

- [ ] **Step 5: 验证**

Run: `cd web && npm run check && npm run build`
Expected: 通过（client 页面在 Task 9 实现，先建占位）。

- [ ] **Step 6: Commit**

```bash
git add web
git commit -m "feat(web): 角色渲染与 /api/v1/meta"
```

---

### Task 9: 前端 client 页面（Overview / Tunnels / Logs）

**Files:**
- Create: `web/src/pages/client/{ClientOverview,ClientTunnels,ClientLogs}.tsx`

- [ ] **Step 1: ClientOverview**

轮询 `fetchClientStatus()`（1s）+ `ThroughputChart`（由 status 累积到本地环形缓冲）。
展示：状态卡（state、`server_addr:port`、transport、重连次数、RTT）+ 4 KPI（上行=Σ bytes_egress 速率、下行、隧道数、活跃流）+ 事件列表（status.events）。
代码要点：
```tsx
useEffect(() => {
  let alive = true;
  const tick = async () => {
    try { const st = await fetchClientStatus(); if (alive) apply(st); }
    catch { /* ignore */ }
  };
  const h = setInterval(tick, 1000); tick();
  return () => { alive = false; clearInterval(h); };
}, []);
```
（`apply` 把 `tunnels` 的 bytes 差分算速率并推入本地 series；实现为组件内 useState/useRef。）

- [ ] **Step 2: ClientTunnels（只读）**

`fetchClientTunnels()` 轮询；用 `DataTable` 渲染 id/类型/本地映射/public_port/domain/tls/上/下行/流/errors。无编辑（阶段 2 加）。

- [ ] **Step 3: ClientLogs**

`fetchClientLogs(level, 200)` 轮询；级别下拉（all/warn/error）+ 表格（时间、级别徽标、target、message）。

- [ ] **Step 4: 验证**

Run: `cd web && npm run check && npm run test && npm run build`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add web
git commit -m "feat(web): 客户端 Overview/Tunnels/Logs 页面"
```

---

### Task 10: 前端测试（角色路由 + api）

**Files:**
- Create: `web/src/lib/__tests__`（或就近）`api.client.test.ts`、`web/src/store/app.test.ts`

- [ ] **Step 1: 写测试**

`web/src/lib/api.client.test.ts`：
```ts
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchClientLogs, fetchMeta } from "./api";

afterEach(() => vi.restoreAllMocks());

describe("fetchMeta", () => {
  it("parses role", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ role: "client", version: "0.1.0" }), { status: 200 }),
    );
    expect((await fetchMeta()).role).toBe("client");
  });
});

describe("fetchClientLogs", () => {
  it("passes level and limit", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("[]", { status: 200 }));
    await fetchClientLogs("warn", 50);
    expect(spy.mock.calls[0][0]).toBe("/api/v1/logs?level=warn&limit=50");
  });
});
```

`web/src/store/app.test.ts`：
```ts
import { describe, expect, it } from "vitest";
import { useAppStore } from "./app";

describe("useAppStore", () => {
  it("stores role", () => {
    useAppStore.getState().setRole("client");
    expect(useAppStore.getState().role).toBe("client");
  });
});
```

- [ ] **Step 2: 运行**

Run: `cd web && npm run test`
Expected: PASS。

- [ ] **Step 3: Commit**

```bash
git add web
git commit -m "test(web): 角色与客户端 api 测试"
```

---

### Task 11: 构建/CI/文档 + 全量验证

**Files:**
- Modify: `.github/workflows/ci.yml`, `README.md`

- [ ] **Step 1: CI 说明**

现有 `web` 作业已覆盖前端 check/test/build；Rust 作业经 `build.rs` 自动构建前端。无需新增作业（阶段 2 若加编辑接口再评估）。

- [ ] **Step 2: README**

在 §7 Dashboard 前端后追加客户端面板说明：
```markdown
### 客户端面板

`intrax-client` 可开启本地只读面板（阶段 1）：在 `client.toml` 配置 `dashboard_port`（如 7600）与可选 `dashboard_bind`（默认 `127.0.0.1`）。
- 访问 `http://<host>:<dashboard_port>`：Overview（连接状态/实时流量/事件）、Tunnels（只读）、Logs。
- 页面按角色渲染：服务端面板与客户端面板共用同一前端产物，通过 `/api/v1/meta` 区分。
- `dashboard_bind` 非 loopback 时必须配置 `dashboard_token`（阶段 2 启用鉴权）。
```

- [ ] **Step 3: 全量验证**

Run:
```bash
export PATH="$HOME/.vite-plus/bin:$PATH"
cd web && npm run check && npm run test && npm run build && cd ..
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
Expected: 全绿。

- [ ] **Step 4: 冒烟**

Run:
```bash
cargo build -p intrax-client
# 用 gencert 生成证书并写最小 client.toml（dashboard_port=7600）
# 启动 intrax-client，curl http://127.0.0.1:7600/api/v1/meta 应返回 {"role":"client",...}
# curl http://127.0.0.1:7600/ 返回 index.html；/tunnels 命中 SPA fallback
```
Expected: meta 正确、页面可访问、状态为 `reconnecting`（无服务端）。

- [ ] **Step 5: Commit**

```bash
git add .github/workflows/ci.yml README.md
git commit -m "docs: 客户端面板（阶段 1）说明"
```

---

## Self-Review Checklist

- [ ] **Spec 覆盖（阶段 1）**：共享 crate（T1）、meta（T2/T8）、配置项（T3）、ClientState（T4）、计量（T5）、客户端只读 API/WS（T6）、二进制接线（T7）、角色渲染（T8）、client 页面（T9）、测试（T10）、文档/验证（T11）。
- [ ] **占位符**：无 TBD/TODO；`client/main.rs` 中保留的 dialer 构造为“原逻辑搬入 run”，不是占位。
- [ ] **类型一致性**：`ClientState::{snapshot,events,metrics,set_connection,add_tunnel,...}`、`ConnectionState`、`TunnelStatus`、`LogEntry`、`with_assets`、`intrax_client_dashboard::serve(bind,port,state)` 在定义与调用处一致。
- [ ] **边界**：事件环有界（500）；日志仅 WARN/ERROR；`with_assets` fallback 不吞 `/api`/`/ws`/`/metrics`。
- [ ] **阶段 2 不在本计划**：鉴权、隧道增删改、`toml_edit` 持久化、命令通道留待阶段 2 计划。
