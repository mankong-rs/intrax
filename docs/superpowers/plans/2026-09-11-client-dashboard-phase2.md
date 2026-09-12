# 客户端面板 · 阶段 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 客户端面板支持鉴权、隧道增删改（热应用 + 写回 `client.toml`）、手动重连。

**Architecture:** `Client` 增加命令通道（`ClientCommand`）；`ClientManager`（config 路径 + 当前隧道 + 命令发送）负责校验/写盘/下发；`intrax-client-dashboard` 增写接口并接入共享鉴权；前端加隧道编辑表单。

**Tech Stack:** axum、tokio、serde、toml_edit、React/Zustand。

**Spec:** `docs/superpowers/specs/2026-09-11-client-dashboard-design.md`（阶段 2），复用 `2026-09-11-server-dashboard-enhancements-design.md` 第 3 节共享鉴权中间件与 `toml_edit` 约定。

**前置：** 需先完成「服务端面板完善」计划的 Task 2（`intrax-dashboard-web::with_auth`）。若尚未完成，先执行该计划。

---

## File Structure

**Modify**
- `crates/intrax-control/src/client.rs` — `ClientCommand`/`ClientHandle`、会话循环命令处理。
- `crates/intrax-control/src/config_file.rs` — `write_client_tunnels()`（toml_edit）。
- `crates/intrax-client-dashboard/Cargo.toml`、`src/lib.rs` — 写接口 + 鉴权 + manager。
- Create `crates/intrax-client-dashboard/src/manager.rs` — `ClientManager`。
- `client/main.rs` — 建通道/manager，接线。
- `web/src/lib/api.ts`、`web/src/pages/client/ClientTunnels.tsx` — 增删改。
- `README.md`。

---

### Task 1: 命令通道（`ClientCommand` / `ClientHandle`）

**Files:**
- Modify: `crates/intrax-control/src/client.rs`

- [ ] **Step 1: 写失败测试**

`client.rs` 追加：
```rust
#[cfg(test)]
mod cmd_tests {
  use super::*;

  #[test]
  fn handle_sends_commands() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let h = ClientHandle::new(tx);
    h.reconnect();
    assert!(matches!(rx.try_recv(), Ok(ClientCommand::Reconnect)));
  }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control cmd_tests`
Expected: FAIL。

- [ ] **Step 3: 定义命令与句柄**

`client.rs` 顶部加 `use tokio::sync::mpsc;`，并：
```rust
pub enum ClientCommand {
  AddTunnel(TunnelSpec),
  RemoveTunnel(TunnelKey),
  Reconnect,
}

#[derive(Clone)]
pub struct ClientHandle {
  tx: mpsc::UnboundedSender<ClientCommand>,
}

impl ClientHandle {
  pub fn new(tx: mpsc::UnboundedSender<ClientCommand>) -> Self {
    Self { tx }
  }
  pub fn add_tunnel(&self, spec: TunnelSpec) -> Result<(), ()> {
    self.tx.send(ClientCommand::AddTunnel(spec)).map_err(|_| ())
  }
  pub fn remove_tunnel(&self, key: TunnelKey) -> Result<(), ()> {
    self.tx.send(ClientCommand::RemoveTunnel(key)).map_err(|_| ())
  }
  pub fn reconnect(&self) {
    let _ = self.tx.send(ClientCommand::Reconnect);
  }
}
```

- [ ] **Step 4: `Client` 接收命令**

- `Client` 增加字段 `cmd_rx: Option<mpsc::UnboundedReceiver<ClientCommand>>`，`new` 置 `None`；新增：
```rust
  pub fn with_commands(mut self, rx: mpsc::UnboundedReceiver<ClientCommand>) -> Self {
    self.cmd_rx = Some(rx);
    self
  }
```
- `session` 主循环的 `select!` 增加分支（`self.cmd_rx` 存在时）。因为 `select!` 不能条件编译分支，改为在 `session` 开头取出 `let mut cmd_rx = self.cmd_rx.take();` 并用 `if let Some(rx) = cmd_rx.as_mut()` 包裹一个 `recv` 分支的模式较繁琐；采用如下通用写法：
```rust
    let mut cmd_rx = self.cmd_rx.take();
    // ...
    loop {
      let cmd = async {
        match cmd_rx.as_mut() {
          Some(rx) => rx.recv().await,
          None => std::future::pending().await,
        }
      };
      tokio::select! {
        _ = hb.tick() => { /* 原逻辑 */ }
        incoming = control.recv() => { /* 原逻辑；新增 Message::TunnelOpened 处理 */ }
        maybe = cmd => {
          match maybe {
            Some(ClientCommand::Reconnect) => return Err(IoError::Closed),
            Some(ClientCommand::AddTunnel(spec)) => {
              control.send(&Message::OpenTunnel(OpenTunnel { spec })).await?;
              // 结果在下面的 TunnelOpened 分支处理
            }
            Some(ClientCommand::RemoveTunnel(key)) => {
              control.send(&Message::TunnelClosed(TunnelClosed { tunnel_key: key.clone() })).await?;
              specs.remove(&key);
              if let Some(s) = &self.state {
                s.remove_tunnel(&metrics_id(&key));
              }
            }
            None => return Err(IoError::Closed),
          }
        }
      }
    }
```
- 在 `incoming` 分支的 `match msg` 内新增：
```rust
            Message::TunnelOpened(t) => {
              if let (Some(key), None) = (&t.tunnel_key, &t.error) {
                let spec = /* 需要知道是哪个 spec；用注册表查 */
                  registered_specs.get(key).cloned();
                if let Some(spec) = spec {
                  specs.insert(key.clone(), spec.clone());
                  if let Some(s) = &self.state {
                    let id = metrics_id(key);
                    s.metrics().register_tunnel(&id);
                    s.add_tunnel(&id, spec);
                  }
                }
              } else if let Some(e) = &t.error {
                tracing::warn!("tunnel open rejected: code={} msg={}", e.code, e.message);
              }
            }
```
> `AddTunnel` 需要保留待注册 spec：命令分支里把 `spec.clone()` 存入 `let mut pending_specs: HashMap<TunnelKey, TunnelSpec>`（key 由 spec 预计算：`spec_id(&spec)` 返回 `Option<TunnelKey>`）。在该分支：`let spec2 = spec.clone(); control.send(...); if let Some(k)=spec_id(&spec){ pending_specs.insert(k, spec2); }`。`TunnelOpened` 时从 `pending_specs` 取。
- 新增**纯函数**并加测试：
```rust
/// 由 spec 预计算隧道键（与 server 的 metrics_id 对齐）。
pub fn spec_id(spec: &TunnelSpec) -> Option<TunnelKey> {
  use TunnelSelector::*;
  match spec.tunnel_type {
    TunnelType::Tcp | TunnelType::Udp => spec.public_port.map(|p| TunnelKey {
      tunnel_type: spec.tunnel_type,
      selector: Port(p),
    }),
    TunnelType::Http | TunnelType::Https => spec.domain.clone().map(|d| TunnelKey {
      tunnel_type: spec.tunnel_type,
      selector: Domain(d),
    }),
    TunnelType::Ext(_) => None,
  }
}
```
测试：
```rust
  #[test]
  fn spec_id_matches_metrics_id() {
    use intrax_core::TunnelType;
    let tcp = TunnelSpec { tunnel_type: TunnelType::Tcp, local_host: "127.0.0.1".into(), local_port: 22, public_port: Some(2222), domain: None, tls_terminate: false, extra: vec![] };
    let k = spec_id(&tcp).unwrap();
    assert_eq!(metrics_id(&k), "tcp:2222");
  }
```
（需 `use intrax_core::TunnelSelector;`。）

- [ ] **Step 5: 运行通过**

Run: `cargo test -p intrax-control cmd_tests && cargo build -p intrax-client`
Expected: PASS（`client/main.rs` 仍可编译，`with_commands` 未用）。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-control/src/client.rs
git commit -m "feat(control): 客户端命令通道（增删隧道/重连）"
```

---

### Task 2: `client.toml` 隧道写回（toml_edit）

**Files:**
- Modify: `crates/intrax-control/src/config_file.rs`

- [ ] **Step 1: 写失败测试**

```rust
  #[test]
  fn write_client_tunnels_preserves_comments() {
    let dir = std::env::temp_dir().join(format!("intrax-ctun-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client.toml");
    std::fs::write(&path, "# client\nserver_addr = \"s\"\ntunnels = []\n# tail\n").unwrap();
    let spec = intrax_core::TunnelSpec {
      tunnel_type: intrax_core::TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      extra: vec![],
    };
    write_client_tunnels(&path, &[spec.clone()]).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# client"));
    assert!(text.contains("# tail"));
    assert!(text.contains("[[tunnels]]"));
    assert!(text.contains("public_port = 2222"));
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control write_client_tunnels_preserves_comments`
Expected: FAIL。

- [ ] **Step 3: 实现**

`config_file.rs`：
```rust
/// 仅重写 client.toml 的 [[tunnels]]，保留其它内容与注释；原子写。
pub fn write_client_tunnels(
  path: &std::path::Path,
  tunnels: &[intrax_core::TunnelSpec],
) -> Result<(), String> {
  use intrax_core::TunnelType;
  let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
  let mut doc = text.parse::<toml_edit::DocumentMut>().map_err(|e| e.to_string())?;
  let mut aot = toml_edit::ArrayOfTables::new();
  for spec in tunnels {
    let mut t = toml_edit::Table::new();
    let ty = match spec.tunnel_type {
      TunnelType::Tcp => "tcp",
      TunnelType::Udp => "udp",
      TunnelType::Http => "http",
      TunnelType::Https => "https",
      TunnelType::Ext(_) => "tcp",
    };
    t.insert("type", toml_edit::value(ty));
    t.insert("local_host", toml_edit::value(spec.local_host.as_str()));
    t.insert("local_port", toml_edit::value(spec.local_port as i64));
    if let Some(p) = spec.public_port {
      t.insert("public_port", toml_edit::value(p as i64));
    }
    if let Some(d) = &spec.domain {
      t.insert("domain", toml_edit::value(d.as_str()));
    }
    t.insert("tls_terminate", toml_edit::value(spec.tls_terminate));
    aot.push(t);
  }
  doc["tunnels"] = toml_edit::Item::ArrayOfTables(aot);
  let tmp = path.with_extension("toml.tmp");
  std::fs::write(&tmp, doc.to_string()).map_err(|e| e.to_string())?;
  std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  Ok(())
}
```

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-control write_client_tunnels_preserves_comments`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/config_file.rs
git commit -m "feat(config): client.toml 隧道写回（toml_edit）"
```

---

### Task 3: `ClientManager`

**Files:**
- Create: `crates/intrax-client-dashboard/src/manager.rs`
- Modify: `crates/intrax-client-dashboard/src/lib.rs`

- [ ] **Step 1: 写失败测试**

`manager.rs`：
```rust
#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::{TunnelSpec, TunnelType};

  fn tcp(port: u16) -> TunnelSpec {
    TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: port,
      public_port: Some(port),
      domain: None,
      tls_terminate: false,
      extra: vec![],
    }
  }

  #[test]
  fn add_remove_persists_and_sends() {
    let dir = std::env::temp_dir().join(format!("intrax-mgr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client.toml");
    std::fs::write(&path, "server_addr = \"s\"\ntunnels = []\n").unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let h = intrax_control::client::ClientHandle::new(tx);
    let mgr = ClientManager::new(path.clone(), vec![], h);

    mgr.add(tcp(2222)).unwrap();
    assert!(matches!(rx.try_recv().unwrap(), intrax_control::client::ClientCommand::AddTunnel(_)));
    assert_eq!(mgr.list().len(), 1);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("public_port = 2222"));

    mgr.remove("tcp:2222").unwrap();
    assert!(matches!(rx.try_recv().unwrap(), intrax_control::client::ClientCommand::RemoveTunnel(_)));
    assert_eq!(mgr.list().len(), 0);
  }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-client-dashboard manager`
Expected: FAIL。

- [ ] **Step 3: 实现 manager**

`crates/intrax-client-dashboard/Cargo.toml` 增加 `intrax-core = { path = "../intrax-core" }`。`lib.rs` 加 `mod manager; pub use manager::ClientManager;`。

`manager.rs`：
```rust
use std::path::PathBuf;
use std::sync::Mutex;

use intrax_control::client::{spec_id, ClientCommand, ClientHandle};
use intrax_core::{TunnelSpec, TunnelKey};

pub struct ClientManager {
  config_path: PathBuf,
  tunnels: Mutex<Vec<TunnelSpec>>,
  handle: ClientHandle,
}

impl ClientManager {
  pub fn new(config_path: PathBuf, tunnels: Vec<TunnelSpec>, handle: ClientHandle) -> Self {
    Self { config_path, tunnels: Mutex::new(tunnels), handle }
  }

  /// (id, spec) 列表。
  pub fn list(&self) -> Vec<(String, TunnelSpec)> {
    self
      .tunnels
      .lock()
      .unwrap()
      .iter()
      .filter_map(|s| spec_id(s).map(|k| (intrax_control::server::metrics_id(&k), s.clone())))
      .collect()
  }

  fn persist(&self, tunnels: &[TunnelSpec]) -> Result<(), String> {
    intrax_control::config_file::write_client_tunnels(&self.config_path, tunnels)
  }

  pub fn add(&self, spec: TunnelSpec) -> Result<(), String> {
    spec.validate().map_err(|e| e.to_string())?;
    let key = spec_id(&spec).ok_or("invalid tunnel (missing public_port/domain)")?;
    {
      let list = self.tunnels.lock().unwrap();
      if list.iter().any(|s| spec_id(s).as_ref() == Some(&key)) {
        return Err("tunnel already exists".into());
      }
    }
    let mut next = self.tunnels.lock().unwrap().clone();
    next.push(spec.clone());
    self.persist(&next)?;
    *self.tunnels.lock().unwrap() = next;
    self.handle.add_tunnel(spec).map_err(|_| "client not running".to_string())
  }

  pub fn remove(&self, id: &str) -> Result<(), String> {
    let mut next = self.tunnels.lock().unwrap().clone();
    let before = next.len();
    let mut removed_key: Option<TunnelKey> = None;
    next.retain(|s| match spec_id(s) {
      Some(k) if intrax_control::server::metrics_id(&k) == id => {
        removed_key = Some(k);
        false
      }
      _ => true,
    });
    if next.len() == before {
      return Err("tunnel not found".into());
    }
    self.persist(&next)?;
    *self.tunnels.lock().unwrap() = next;
    if let Some(k) = removed_key {
      self.handle.remove_tunnel(k).map_err(|_| "client not running".to_string())?;
    }
    Ok(())
  }

  pub fn update(&self, id: &str, spec: TunnelSpec) -> Result<(), String> {
    self.remove(id)?;
    self.add(spec)
  }

  pub fn reconnect(&self) {
    self.handle.reconnect();
  }
}
```
> `ClientCommand` 需在 client.rs 标记 `pub`（已是）。

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-client-dashboard manager`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-client-dashboard
git commit -m "feat(client-dashboard): ClientManager（增删改+持久化+下发）"
```

---

### Task 4: 写接口 + 鉴权 + bind 校验

**Files:**
- Modify: `crates/intrax-client-dashboard/Cargo.toml`, `src/lib.rs`

- [ ] **Step 1: 依赖与路由**

`Cargo.toml` 增加 `intrax-dashboard-web`（已有）、`toml_edit` 无需（在 config_file）。`lib.rs`：
- `use axum::routing::{delete, get, post, put};`
- `use intrax_dashboard_web::{with_auth, with_assets};`
- `AppState` 增加 `manager: Option<Arc<ClientManager>>`。
- `serve(bind, port, state, token: Option<String>, manager: Option<Arc<ClientManager>>)`：先 `with_assets(...)`，再 `with_auth(app, token)`，最后 `.with_state(app_state)`。
  > `with_auth` 在 `with_state` 之前或之后都可（`with_auth<S>` 泛型）。顺序：`with_auth(with_assets(router), token).with_state(state)`。
- 路由新增：
```rust
      .route("/api/v1/tunnels", get(tunnels_handler).post(add_tunnel_handler))
      .route("/api/v1/tunnels/{id}", put(update_tunnel_handler).delete(remove_tunnel_handler))
      .route("/api/v1/reconnect", post(reconnect_handler))
```
- handler：
```rust
async fn add_tunnel_handler(State(s): State<AppState>, Json(spec): Json<intrax_core::TunnelSpec>) -> Response {
  match &s.manager {
    Some(m) => match m.add(spec) {
      Ok(()) => StatusCode::NO_CONTENT.into_response(),
      Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    },
    None => (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response(),
  }
}
async fn remove_tunnel_handler(State(s): State<AppState>, AxumPath(id): AxumPath<String>) -> Response {
  match &s.manager {
    Some(m) => match m.remove(&id) {
      Ok(()) => StatusCode::NO_CONTENT.into_response(),
      Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    },
    None => (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response(),
  }
}
async fn update_tunnel_handler(State(s): State<AppState>, AxumPath(id): AxumPath<String>, Json(spec): Json<intrax_core::TunnelSpec>) -> Response {
  match &s.manager {
    Some(m) => match m.update(&id, spec) {
      Ok(()) => StatusCode::NO_CONTENT.into_response(),
      Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    },
    None => (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response(),
  }
}
async fn reconnect_handler(State(s): State<AppState>) -> Response {
  match &s.manager {
    Some(m) => { m.reconnect(); StatusCode::NO_CONTENT.into_response() }
    None => (StatusCode::NOT_IMPLEMENTED, "manager not enabled").into_response(),
  }
}
```
- `TunnelSpec` 需要 `Deserialize`：`intrax-core` 的 `TunnelSpec` 当前未派生 serde。**改用请求 DTO** 避免改动 core：
```rust
#[derive(serde::Deserialize)]
struct TunnelBody {
  r#type: String,
  local_host: String,
  local_port: u16,
  public_port: Option<u16>,
  domain: Option<String>,
  #[serde(default)]
  tls_terminate: bool,
}
impl TunnelBody {
  fn to_spec(&self) -> Result<intrax_core::TunnelSpec, String> {
    let ty = match self.r#type.as_str() {
      "tcp" => intrax_core::TunnelType::Tcp,
      "udp" => intrax_core::TunnelType::Udp,
      "http" => intrax_core::TunnelType::Http,
      "https" => intrax_core::TunnelType::Https,
      other => return Err(format!("unknown type {other}")),
    };
    Ok(intrax_core::TunnelSpec {
      tunnel_type: ty,
      local_host: self.local_host.clone(),
      local_port: self.local_port,
      public_port: self.public_port,
      domain: self.domain.clone(),
      tls_terminate: self.tls_terminate,
      extra: vec![],
    })
  }
}
```
handler 用 `Json(body): Json<TunnelBody>` 并 `body.to_spec()?`。

- [ ] **Step 2: bind/token 校验**

`client/main.rs`（Task 5）根据 config：若 `dashboard_bind` 非 loopback 且无 token → 已在 `ClientConfig::validate` 报错（阶段 1 已加），故 main 不会启动到面板。`serve` 传 `config.dashboard_token.clone()`。

- [ ] **Step 3: 编译**

Run: `cargo build -p intrax-client-dashboard`
Expected: 因 `serve` 签名变化，`client/main.rs` 报错——Task 5 修复。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-client-dashboard
git commit -m "feat(client-dashboard): 隧道写接口与鉴权接入"
```

---

### Task 5: 客户端二进制接线

**Files:**
- Modify: `client/main.rs`

- [ ] **Step 1: 接线**

`client/main.rs::run`：
```rust
  let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
  let handle = intrax_control::client::ClientHandle::new(cmd_tx);

  if let Some(port) = config.dashboard_port {
    let bind = config.dashboard_bind.clone().unwrap_or_else(|| "127.0.0.1".to_string());
    let st = state.clone();
    let mgr = Arc::new(intrax_client_dashboard::ClientManager::new(
      std::path::PathBuf::from(&config_path),
      config.tunnels.clone(),
      handle.clone(),
    ));
    let token = config.dashboard_token.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_client_dashboard::serve(&bind, port, st, token, Some(mgr)).await {
        eprintln!("client dashboard error: {e}");
      }
    });
  }

  // ...dialer 构造不变...
  let client = intrax_control::client::Client::new(config)
    .with_state(state)
    .with_commands(cmd_rx);
  client.run(dialer).await?;
```
> `run` 需能访问 `config_path`：把 `run(config, state)` 改为 `run(config, state, config_path)`，`main` 调用传入。

- [ ] **Step 2: 验证**

Run: `cargo build -p intrax-client && cargo test -p intrax-control`
Expected: 编译通过、测试 PASS。

- [ ] **Step 3: Commit**

```bash
git add client/main.rs
git commit -m "feat(client): 接线命令通道与可管理面板"
```

---

### Task 6: 前端隧道编辑

**Files:**
- Modify: `web/src/lib/api.ts`, `web/src/pages/client/ClientTunnels.tsx`

- [ ] **Step 1: api**

`api.ts` 追加：
```ts
export interface TunnelInput {
  type: string;
  local_host: string;
  local_port: number;
  public_port?: number | null;
  domain?: string | null;
  tls_terminate: boolean;
}
export async function addTunnel(t: TunnelInput): Promise<void> {
  await postJson("/api/v1/tunnels", t);
}
export async function updateTunnel(id: string, t: TunnelInput): Promise<void> {
  await putJson(`/api/v1/tunnels/${encodeURIComponent(id)}`, t);
}
export async function removeTunnel(id: string): Promise<void> {
  await del(`/api/v1/tunnels/${encodeURIComponent(id)}`);
}
export async function reconnectClient(): Promise<void> {
  await postJson("/api/v1/reconnect", {});
}
```
并实现 `postJson/putJson/del`（带 `authHeaders`，401 抛 "unauthorized"，非 2xx 抛错误）。

- [ ] **Step 2: ClientTunnels 增删改**

在只读表格基础上加：顶部「新增」按钮 → 表单弹窗（type 选择、local_host/port、public_port/domain、tls_terminate）；每行「编辑/删除」；「重连」按钮。提交调用对应 api 后刷新。校验：tcp/udp 需要 public_port，http/https 需要 domain。

- [ ] **Step 3: 验证**

Run: `cd web && npm run check && npm run build`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add web
git commit -m "feat(web): 客户端隧道增删改与重连"
```

---

### Task 7: 测试 + 全量验证 + 文档

**Files:**
- Create: `web/src/lib/api.client-write.test.ts`
- Modify: `README.md`

- [ ] **Step 1: 前端测试**

```ts
import { afterEach, describe, expect, it, vi } from "vitest";
import { addTunnel } from "./api";

afterEach(() => vi.restoreAllMocks());

describe("addTunnel", () => {
  it("posts to /api/v1/tunnels", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 204 }));
    await addTunnel({ type: "tcp", local_host: "127.0.0.1", local_port: 22, public_port: 2222, tls_terminate: false });
    expect(spy.mock.calls[0][0]).toBe("/api/v1/tunnels");
    expect((spy.mock.calls[0][1] as RequestInit).method).toBe("POST");
  });
});
```

- [ ] **Step 2: README**

在客户端面板一节补：
```markdown
- 阶段 2：面板支持**增删改隧道**（热应用 + 写回 `client.toml`）与**手动重连**；`dashboard_bind` 非 loopback 时 `dashboard_token` 生效（401 时前端提示输入）。
```

- [ ] **Step 3: 全量验证**

Run:
```bash
export PATH="$HOME/.vite-plus/bin:$PATH"
cd web && npm run check && npm run test && npm run build && cd ..
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```
Expected: 全绿。

- [ ] **Step 4: 冒烟**

```bash
cargo build -p intrax-client
# 写带 dashboard_port 的 client.toml；启动；curl -X POST /api/v1/tunnels（tcp:2222）
# 断言 204 且 client.toml 出现 [[tunnels]] public_port=2222
# curl -X DELETE /api/v1/tunnels/tcp:2222 后文件恢复
```

- [ ] **Step 5: Commit**

```bash
git add web README.md
git commit -m "test+docs: 客户端隧道管理"
```

---

## Self-Review Checklist

- [ ] **Spec 覆盖（阶段 2）**：鉴权（T4 复用中间件）、命令通道（T1）、持久化（T2）、manager（T3）、写接口（T4）、接线（T5）、前端编辑（T6）、测试/文档（T7）。
- [ ] **占位符**：无 TBD；`ClientCommand` 等类型在定义与调用处一致。
- [ ] **边界**：校验复用 `TunnelSpec::validate`；先写盘后下发；重复 id 拒绝。
