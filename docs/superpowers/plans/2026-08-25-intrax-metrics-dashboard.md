# intrax 指标与仪表盘实施计划（计划 E）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 `intrax-metrics`（原子计数器采集、Prometheus 文本导出、字节计数装饰器）与 `intrax-dashboard`（axum：`/metrics`、`/api/v1/*`、`/ws` 实时推送、内嵌页面 + 时间序列环形缓冲），接入服务端流生命周期。

**Architecture:** `MetricsRegistry` 持有每隧道/每客户端 `Counters`（纯原子，无锁采集）；字节计数用 `CountingRead`/`CountingWrite` 装饰器包裹数据流读写半部（转发期间实时累加）；`relay_halves` 允许调用方先 split 再包装；全局总量由隧道求和导出。仪表盘为独立 crate（避免 control→dashboard 依赖）：`/metrics` Prometheus、`/api/v1/snapshot` 当前快照、`/api/v1/history` 环形缓冲（5s 采样 × 720 点 = 1h）、`/ws` 每秒推送快照、`/` 内嵌单页。

**范围说明**：图表历史采样间隔 5s（spec 的 1h 保留不变）；HTTPS 终结等应用层指标不计；客户端"注册隧道数"由隧道表 owner 推导暂不展示。

**Tech Stack:** 新增 axum 0.8（features=["ws"]）、serde_json；复用 intrax-core/intrax-io/intrax-control。

**Spec:** `docs/superpowers/specs/2026-08-25-intrax-design.md`（指标与仪表盘节）

---

## 文件结构

```
crates/intrax-io/src/forward.rs       # 改：relay_halves（接受已 split 半部）
crates/intrax-control/src/udp.rs      # 改：两端桥改收 (dr, dw) 半部
crates/intrax-control/src/server.rs   # 改：with_metrics + 流生命周期埋点 + metrics_id
crates/intrax-control/src/client.rs   # 改：UDP 桥调用点适配
crates/intrax-metrics/
├── Cargo.toml
└── src/
    ├── lib.rs          # CountingRead/CountingWrite 装饰器 + 再导出
    ├── registry.rs     # MetricsRegistry / Counters / Snapshot
    └── prometheus.rs   # Prometheus 文本渲染
crates/intrax-dashboard/
├── Cargo.toml
└── src/
    ├── lib.rs          # axum serve：路由 + 历史采样 + WS 推送
    └── page.rs         # 内嵌 HTML 单页
server/main.rs             # 改：创建 registry、启动仪表盘
crates/intrax-control/tests/metrics_e2e.rs  # 新：TCP 隧道流量产生指标
```

---

## Task 0: intrax-io —— relay_halves

**Files:**
- Modify: `crates/intrax-io/src/forward.rs`
- Test: 复用现有测试（行为不变）

- [ ] **Step 1: 重构**

新增并改造：

```rust
/// 使用已 split 的读/写半部转发（调用方可先行包装计数层）。
pub async fn relay_halves(
  mut dr: Box<dyn DataRead>,
  mut dw: Box<dyn DataWrite>,
  socket: TcpStream,
  prefix: Vec<u8>,
) -> Result<(), IoError> {
  let (mut sr, mut sw) = tokio::io::split(socket);
  tokio::select! {
    r = stream_to_socket(&mut *dr, &mut sw) => r,
    r = socket_to_stream_with_prefix(&mut sr, &mut dw, prefix) => r,
  }
}

pub async fn relay_with_prefix(
  stream: Box<dyn DataStream>,
  socket: TcpStream,
  prefix: Vec<u8>,
) -> Result<(), IoError> {
  let (dr, dw) = stream.split();
  relay_halves(dr, dw, socket, prefix).await
}
```

- [ ] **Step 2: 导出并验证**

`lib.rs` 加 `pub use forward::{relay, relay_halves, relay_with_prefix};`。

Run: `cargo test -p intrax-io`
Expected: 全部 PASS。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-io/src
git commit -m "feat: relay_halves 支持调用方包装半部"
```

---

## Task 1: intrax-control —— UDP 桥改收半部

**Files:**
- Modify: `crates/intrax-control/src/udp.rs`
- Modify: `crates/intrax-control/src/server.rs`
- Modify: `crates/intrax-control/src/client.rs`

- [ ] **Step 1: 签名改为半部**

```rust
pub async fn udp_tunnel_server(
  udp: UdpSocket,
  dr: Box<dyn DataRead>,
  dw: Box<dyn DataWrite>,
) -> Result<(), IoError>
```
（函数体开头删除 `let (mut dr, mut dw) = stream.split();`）

```rust
pub async fn udp_client_bridge(
  dr: Box<dyn DataRead>,
  dw: Box<dyn DataWrite>,
  local: (&str, u16),
) -> Result<(), IoError>
```

- [ ] **Step 2: 调用点适配**

`server.rs` `spawn_udp_listener`：
```rust
let (dr, dw) = stream.split();
let _ = udp_tunnel_server(udp, dr, dw).await;
```

`client.rs` UDP 分支：
```rust
tokio::spawn(async move {
  let (dr, dw) = stream.split();
  let _ = udp_client_bridge(dr, dw, (host.as_str(), port)).await;
});
```

- [ ] **Step 3: 验证 + 提交**

Run: `cargo test --workspace`
Expected: 全部 PASS。

```bash
git add crates/intrax-control crates/intrax-io
git commit -m "refactor: UDP 两端桥改收已 split 半部"
```

---

## Task 2: intrax-metrics —— 注册表 + 计数装饰器

**Files:**
- Create: `crates/intrax-metrics/Cargo.toml`、`src/lib.rs`、`src/registry.rs`
- Modify: 根 `Cargo.toml` members
- Test: `registry.rs` 内测试

- [ ] **Step 1: Cargo.toml**

```toml
[package]
name = "intrax-metrics"
version = "0.1.0"
edition = "2024"

[dependencies]
intrax-core = { path = "../intrax-core" }
intrax-io = { path = "../intrax-io" }
async-trait = "0.1"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["sync"] }

[dev-dependencies]
tokio = { version = "1", features = ["full", "macros"] }
```

members 加 `"crates/intrax-metrics"`。

- [ ] **Step 2: registry.rs + 测试**

```rust
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use tokio::sync::RwLock;

#[derive(Debug, Default)]
pub struct Counters {
  pub active_flows: AtomicU64,
  pub total_flows: AtomicU64,
  pub bytes_in: AtomicU64,
  pub bytes_out: AtomicU64,
  pub errors: AtomicU64,
}

impl Counters {
  pub fn flow_started(&self) {
    self.active_flows.fetch_add(1, Ordering::Relaxed);
    self.total_flows.fetch_add(1, Ordering::Relaxed);
  }

  pub fn flow_ended(&self, failed: bool) {
    self.active_flows.fetch_sub(1, Ordering::Relaxed);
    if failed {
      self.errors.fetch_add(1, Ordering::Relaxed);
    }
  }

  fn load(&self) -> (u64, u64, u64, u64, u64) {
    (
      self.active_flows.load(Ordering::Relaxed),
      self.total_flows.load(Ordering::Relaxed),
      self.bytes_in.load(Ordering::Relaxed),
      self.bytes_out.load(Ordering::Relaxed),
      self.errors.load(Ordering::Relaxed),
    )
  }
}

#[derive(Serialize, Clone)]
pub struct TunnelSnap {
  pub id: String,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_in: u64,
  pub bytes_out: u64,
  pub errors: u64,
}

#[derive(Serialize, Clone)]
pub struct ClientSnap {
  pub id: String,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_in: u64,
  pub bytes_out: u64,
  pub errors: u64,
}

#[derive(Serialize, Clone)]
pub struct Snapshot {
  pub uptime_secs: u64,
  pub total_active_flows: u64,
  pub total_bytes_in: u64,
  pub total_bytes_out: u64,
  pub tunnels: Vec<TunnelSnap>,
  pub clients: Vec<ClientSnap>,
}

#[derive(Debug, Clone)]
pub struct MetricsRegistry {
  started_at: Instant,
  tunnels: Arc<RwLock<BTreeMap<String, Arc<Counters>>>>,
  clients: Arc<RwLock<BTreeMap<String, Arc<Counters>>>>,
}

impl MetricsRegistry {
  pub fn new() -> Self {
    Self {
      started_at: Instant::now(),
      tunnels: Arc::new(RwLock::new(BTreeMap::new())),
      clients: Arc::new(RwLock::new(BTreeMap::new())),
    }
  }

  /// 注册隧道指标（重连重复注册保留累计值）。
  pub fn register_tunnel(&self, id: impl Into<String>) {
    self.tunnels.write().entry(id.into()).or_default();
  }

  pub fn unregister_tunnel(&self, id: &str) {
    self.tunnels.write().remove(id);
  }

  pub fn tunnel(&self, id: &str) -> Option<Arc<Counters>> {
    self.tunnels.read().get(id).cloned()
  }

  pub fn register_client(&self, id: impl Into<String>) {
    self.clients.write().entry(id.into()).or_default();
  }

  pub fn unregister_client(&self, id: &str) {
    self.clients.write().remove(id);
  }

  pub fn client(&self, id: &str) -> Option<Arc<Counters>> {
    self.clients.read().get(id).cloned()
  }

  pub async fn snapshot(&self) -> Snapshot {
    let tunnels = self.tunnels.read().await;
    let clients = self.clients.read().await;
    let mut tsnaps = Vec::new();
    let (mut ta, mut ti, mut to) = (0u64, 0u64, 0u64);
    for (id, c) in tunnels.iter() {
      let (a, tf, bi, bo, er) = c.load();
      ta += a;
      ti += bi;
      to += bo;
      tsnaps.push(TunnelSnap {
        id: id.clone(),
        active_flows: a,
        total_flows: tf,
        bytes_in: bi,
        bytes_out: bo,
        errors: er,
      });
    }
    let mut csnaps = Vec::new();
    for (id, c) in clients.iter() {
      let (a, tf, bi, bo, er) = c.load();
      csnaps.push(ClientSnap {
        id: id.clone(),
        active_flows: a,
        total_flows: tf,
        bytes_in: bi,
        bytes_out: bo,
        errors: er,
      });
    }
    Snapshot {
      uptime_secs: self.started_at.elapsed().as_secs(),
      total_active_flows: ta,
      total_bytes_in: ti,
      total_bytes_out: to,
      tunnels: tsnaps,
      clients: csnaps,
    }
  }
}

use std::time::Instant;
```

- [ ] **Step 3: lib.rs —— 计数装饰器 + 测试**

`lib.rs`：

```rust
//! intrax-metrics：原子计数器采集、Prometheus 导出、字节计数装饰器。

pub mod prometheus;
pub mod registry;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use intrax_io::error::IoError;
use intrax_io::transport::{DataRead, DataStream, DataWrite};

pub use registry::{ClientSnap, Counters, MetricsRegistry, Snapshot, TunnelSnap};

/// 读半部字节计数装饰器。
pub struct CountingRead {
  inner: Box<dyn DataRead>,
  targets: Vec<Arc<AtomicU64>>,
}

impl CountingRead {
  pub fn new(inner: Box<dyn DataRead>, targets: Vec<Arc<AtomicU64>>) -> Self {
    Self { inner, targets }
  }
}

#[async_trait]
impl DataRead for CountingRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    let n = self.inner.read(buf).await?;
    for t in &self.targets {
      t.fetch_add(n as u64, Ordering::Relaxed);
    }
    Ok(n)
  }
}

/// 写半部字节计数装饰器。
pub struct CountingWrite {
  inner: Box<dyn DataWrite>,
  targets: Vec<Arc<AtomicU64>>,
}

impl CountingWrite {
  pub fn new(inner: Box<dyn DataWrite>, targets: Vec<Arc<AtomicU64>>) -> Self {
    Self { inner, targets }
  }
}

#[async_trait]
impl DataWrite for CountingWrite {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.inner.write(buf).await?;
    for t in &self.targets {
      t.fetch_add(buf.len() as u64, Ordering::Relaxed);
    }
    Ok(())
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.inner.shutdown().await
  }
}

/// split 后按方向包装计数（bytes_in=读流，bytes_out=写流）。
pub fn counted_split(
  stream: Box<dyn DataStream>,
  bytes_in: Vec<Arc<AtomicU64>>,
  bytes_out: Vec<Arc<AtomicU64>>,
) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
  let (dr, dw) = stream.split();
  (
    Box::new(CountingRead::new(dr, bytes_in)),
    Box::new(CountingWrite::new(dw, bytes_out)),
  )
}

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::io::{duplex, AsyncWriteExt};

  struct NullWrite;

  #[async_trait]
  impl DataWrite for NullWrite {
    async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
      // 消费写入以驱动计数
      let _ = buf;
      Ok(())
    }
    async fn shutdown(&mut self) -> Result<(), IoError> {
      Ok(())
    }
  }

  #[tokio::test]
  async fn counting_write_accumulates() {
    let counter = Arc::new(AtomicU64::new(0));
    let mut w = CountingWrite::new(Box::new(NullWrite), vec![counter.clone()]);
    w.write(b"hello").await.unwrap();
    w.write(b" world").await.unwrap();
    assert_eq!(counter.load(Ordering::Relaxed), 11);
  }
}
```

- [ ] **Step 4: 运行测试 + 提交**

Run: `cargo test -p intrax-metrics`
Expected: 1 个测试 PASS。

```bash
git add Cargo.toml crates/intrax-metrics
git commit -m "feat: MetricsRegistry 注册表 + 字节计数装饰器"
```

---

## Task 3: prometheus 渲染

**Files:**
- Create: `crates/intrax-metrics/src/prometheus.rs`
- Test: `prometheus.rs` 内测试

- [ ] **Step 1: 实现 + 测试**

```rust
use crate::registry::MetricsRegistry;

/// 渲染 Prometheus 文本格式。
pub async fn render(registry: &MetricsRegistry) -> String {
  let snap = registry.snapshot().await;
  let mut out = String::with_capacity(2048);
  out.push_str("# TYPE intrax_uptime_seconds gauge\n");
  out.push_str(&format!("intrax_uptime_seconds {}\n", snap.uptime_secs));
  out.push_str("# TYPE intrax_total_active_flows gauge\n");
  out.push_str(&format!("intrax_total_active_flows {}\n", snap.total_active_flows));
  out.push_str("# TYPE intrax_total_bytes counter\n");
  out.push_str(&format!("intrax_total_bytes{{direction=\"in\"}} {}\n", snap.total_bytes_in));
  out.push_str(&format!("intrax_total_bytes{{direction=\"out\"}} {}\n", snap.total_bytes_out));

  out.push_str("# TYPE intrax_tunnel_active_flows gauge\n");
  for t in &snap.tunnels {
    out.push_str(&format!("intrax_tunnel_active_flows{{id=\"{}\"}} {}\n", t.id, t.active_flows));
  }
  out.push_str("# TYPE intrax_tunnel_total_flows counter\n");
  for t in &snap.tunnels {
    out.push_str(&format!("intrax_tunnel_total_flows{{id=\"{}\"}} {}\n", t.id, t.total_flows));
  }
  out.push_str("# TYPE intrax_tunnel_bytes counter\n");
  for t in &snap.tunnels {
    out.push_str(&format!("intrax_tunnel_bytes{{id=\"{}\",direction=\"in\"}} {}\n", t.id, t.bytes_in));
    out.push_str(&format!("intrax_tunnel_bytes{{id=\"{}\",direction=\"out\"}} {}\n", t.id, t.bytes_out));
  }
  out.push_str("# TYPE intrax_tunnel_errors counter\n");
  for t in &snap.tunnels {
    out.push_str(&format!("intrax_tunnel_errors{{id=\"{}\"}} {}\n", t.id, t.errors));
  }
  out.push_str("# TYPE intrax_client_active_flows gauge\n");
  for c in &snap.clients {
    out.push_str(&format!("intrax_client_active_flows{{id=\"{}\"}} {}\n", c.id, c.active_flows));
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::Arc;

  #[tokio::test]
  async fn render_contains_series() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    let c = reg.tunnel("tcp:2222").unwrap();
    c.flow_started();
    c.bytes_in.fetch_add(10, std::sync::atomic::Ordering::Relaxed);
    let text = render(&reg).await;
    assert!(text.contains("intrax_tunnel_active_flows{id=\"tcp:2222\"} 1"));
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"in\"} 10"));
    assert!(text.contains("intrax_total_active_flows 1"));
  }
}
```

`lib.rs` 已声明 `pub mod prometheus;`。

- [ ] **Step 2: 运行测试 + 提交**

Run: `cargo test -p intrax-metrics`
Expected: 2 个测试 PASS。

```bash
git add crates/intrax-metrics/src
git commit -m "feat: Prometheus 文本格式渲染"
```

---

## Task 4: server.rs 埋点

**Files:**
- Modify: `crates/intrax-control/Cargo.toml`（依赖加 intrax-metrics）
- Modify: `crates/intrax-control/src/server.rs`

- [ ] **Step 1: 依赖与字段**

Cargo.toml dependencies 加 `intrax-metrics = { path = "../intrax-metrics" }`。

server.rs：

```rust
use intrax_metrics::MetricsRegistry;

fn metrics_id(key: &TunnelKey) -> String {
  let t = match key.tunnel_type {
    TunnelType::Tcp => "tcp",
    TunnelType::Udp => "udp",
    TunnelType::Http => "http",
    TunnelType::Https => "https",
    TunnelType::Ext(v) => return format!("ext:{v}"),
  };
  match &key.selector {
    TunnelSelector::Port(p) => format!("{t}:{p}"),
    TunnelSelector::Domain(d) => format!("{t}:{d}"),
  }
}
```

`ServerCore` 加字段 `metrics: Option<Arc<MetricsRegistry>>`；`Server` 加：

```rust
pub fn with_metrics(mut self, metrics: Arc<MetricsRegistry>) -> Self {
  self.core.metrics = Some(metrics);
  self
}
```

- [ ] **Step 2: 生命周期埋点**

`handle_control`：
- 握手成功后：`if let Some(m) = &self.metrics { m.register_client(owner.clone()); }`
- `OpenTunnel` 成功：`if let Some(m) = &self.metrics { m.register_tunnel(metrics_id(&key)); }`
- `TunnelClosed` 与断连清理：对应 `unregister_tunnel(metrics_id(&key))` / 断连时对 `removed` 逐个 unregister，且 `m.unregister_client(&owner)`

`handle_flow`：

```rust
let tcounters = self.metrics.as_ref().and_then(|m| m.tunnel(&metrics_id(&key)));
if let Some(c) = &tcounters {
  c.flow_started();
}
let stream = match rx.await {
  Ok(s) => s,
  Err(_) => {
    if let Some(c) = &tcounters {
      c.flow_ended(true);
    }
    return;
  }
};
let (dr, dw) = stream.split();
let (dr, dw) = match &tcounters {
  Some(c) => (
    Box::new(CountingRead::new(dr, vec![c.bytes_in.clone()])) as Box<dyn DataRead>,
    Box::new(CountingWrite::new(dw, vec![c.bytes_out.clone()])) as Box<dyn DataWrite>,
  ),
  None => (dr, dw),
};
let res = relay_halves(dr, dw, socket, prefix).await;
if let Some(c) = &tcounters {
  c.flow_ended(res.is_err());
}
```

导入 `use intrax_metrics::{CountingRead, CountingWrite};` 与 `use intrax_io::forward::relay_halves;`。

`spawn_udp_listener` 同样包装：

```rust
let (dr, dw) = stream.split();
let tcounters = core.metrics.as_ref().and_then(|m| m.tunnel(&metrics_id(&key)));
let (dr, dw) = match &tcounters {
  Some(c) => (
    Box::new(CountingRead::new(dr, vec![c.bytes_in.clone()])) as Box<dyn DataRead>,
    Box::new(CountingWrite::new(dw, vec![c.bytes_out.clone()])) as Box<dyn DataWrite>,
  ),
  None => (dr, dw),
};
let _ = udp_tunnel_server(udp, dr, dw).await;
```

- [ ] **Step 3: 验证 + 提交**

Run: `cargo build --workspace && cargo test --workspace`
Expected: 全部 PASS。

```bash
git add crates/intrax-control
git commit -m "feat: 服务端流生命周期指标埋点"
```

---

## Task 4b: 客户端桥调用点适配（并入 Task 1 已完成则跳过）

若 Task 1 中 client.rs 已适配半部签名则本任务无操作。

---

## Task 5: intrax-dashboard —— axum 服务

**Files:**
- Create: `crates/intrax-dashboard/Cargo.toml`、`src/lib.rs`、`src/page.rs`
- Modify: 根 `Cargo.toml` members

- [ ] **Step 1: Cargo.toml**

```toml
[package]
name = "intrax-dashboard"
version = "0.1.0"
edition = "2024"

[dependencies]
intrax-metrics = { path = "../intrax-metrics" }
axum = { version = "0.8", features = ["ws"] }
tokio = { version = "1", features = ["rt", "net", "time", "macros"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

members 加 `"crates/intrax-dashboard"`。

- [ ] **Step 2: page.rs 内嵌页**

```rust
pub const PAGE: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>intrax dashboard</title>
<style>
 body{font-family:system-ui;margin:24px;background:#10151b;color:#e6edf3}
 table{border-collapse:collapse;margin-bottom:28px}
 th,td{padding:6px 16px;border-bottom:1px solid #2b3540;text-align:left;font-variant-numeric:tabular-nums}
 th{color:#79b8ff;font-weight:600}
 h1,h2{color:#79b8ff} h1 span{color:#e6edf3}
 canvas{background:#0b0f13;border:1px solid #2b3540}
</style></head><body>
<h1>intrax <span id="flows"></span></h1>
<h2>tunnels</h2>
<table id="tunnels"><thead><tr><th>id</th><th>active</th><th>total</th><th>bytes in</th><th>bytes out</th><th>errors</th></tr></thead><tbody></tbody></table>
<h2>clients</h2>
<table id="clients"><thead><tr><th>id</th><th>active</th><th>total</th><th>bytes in</th><th>bytes out</th></tr></thead><tbody></tbody></table>
<h2>cumulative traffic</h2>
<canvas id="chart" width="860" height="220"></canvas>
<script>
function fill(id,items,keys){const tb=document.querySelector('#'+id+' tbody');tb.innerHTML='';
 for(const it of items){const tr=document.createElement('tr');
  for(const k of keys){const td=document.createElement('td');td.textContent=String(it[k]);tr.appendChild(td);}
  tb.appendChild(tr);}}
function drawChart(hist){const cv=document.getElementById('chart'),ctx=cv.getContext('2d');
 ctx.clearRect(0,0,cv.width,cv.height);if(hist.length<2)return;
 const max=Math.max(1,...hist.map(p=>p.bytes_in+p.bytes_out));
 for(const [k,color] of [['bytes_in','#4ad'],['bytes_out','#fa6']]){
  ctx.strokeStyle=color;ctx.beginPath();
  hist.forEach((p,i)=>{const x=i/(hist.length-1)*cv.width;
   const y=cv.height-p[k]/max*(cv.height-12)-6;i?ctx.lineTo(x,y):ctx.moveTo(x,y);});
  ctx.stroke();}
 ctx.fillStyle='#556';ctx.font='11px monospace';
 ctx.fillText('max '+max,6,12);}
fetch('/api/v1/history').then(r=>r.json()).then(drawChart);
setInterval(()=>fetch('/api/v1/history').then(r=>r.json()).then(drawChart),5000);
const ws=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/ws');
ws.onmessage=e=>{const s=JSON.parse(e.data);
 fill('tunnels',s.tunnels,['id','active_flows','total_flows','bytes_in','bytes_out','errors']);
 fill('clients',s.clients,['id','active_flows','total_flows','bytes_in','bytes_out']);
 document.getElementById('flows').textContent='— active flows '+s.total_active_flows;};
</script></body></html>"#;
```

- [ ] **Step 3: lib.rs**

```rust
//! intrax-dashboard：axum 服务——/metrics、/api/v1/*、/ws 实时推送、内嵌页面。

mod page;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{State, WebSocketUpgrade};
use axum::extract::ws::Message;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use intrax_metrics::MetricsRegistry;
use tokio::sync::Mutex;

pub use intrax_metrics::{ClientSnap, Snapshot, TunnelSnap};

/// 历史采样点。
#[derive(serde::Serialize, Clone)]
pub struct HistoryPoint {
  pub ts: u64,
  pub bytes_in: u64,
  pub bytes_out: u64,
  pub active_flows: u64,
}

const HISTORY_MAX: usize = 720; // 5s × 720 = 1h
const HISTORY_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct AppState {
  registry: Arc<MetricsRegistry>,
  history: Arc<Mutex<VecDeque<HistoryPoint>>>,
}

fn now_ts() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 启动仪表盘 HTTP 服务（阻塞至进程退出）。
pub async fn serve(port: u16, registry: Arc<MetricsRegistry>) -> std::io::Result<()> {
  let state = AppState { registry, history: Arc::new(Mutex::new(VecDeque::new())) };

  let hs = state.clone();
  tokio::spawn(async move {
    let mut tick = tokio::time::interval(HISTORY_INTERVAL);
    loop {
      tick.tick().await;
      let snap = hs.registry.snapshot().await;
      let mut h = hs.history.lock().await;
      h.push_back(HistoryPoint {
        ts: now_ts(),
        bytes_in: snap.total_bytes_in,
        bytes_out: snap.total_bytes_out,
        active_flows: snap.total_active_flows,
      });
      while h.len() > HISTORY_MAX {
        h.pop_front();
      }
    }
  });

  let app = Router::new()
    .route("/", get(|| async { Html(page::PAGE) }))
    .route("/metrics", get(metrics_handler))
    .route("/api/v1/snapshot", get(snapshot_handler))
    .route("/api/v1/history", get(history_handler))
    .route("/ws", get(ws_handler))
    .with_state(state);

  let addr = format!("0.0.0.0:{port}");
  let listener = tokio::net::TcpListener::bind(&addr).await?;
  println!("intrax-dashboard listening on http://{addr}");
  axum::serve(listener, app).await
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
  let text = intrax_metrics::prometheus::render(&state.registry).await;
  ([("content-type", "text/plain; version=0.0.4")], text)
}

async fn snapshot_handler(State(state): State<AppState>) -> Json<Snapshot> {
  Json(state.registry.snapshot().await)
}

async fn history_handler(State(state): State<AppState>) -> Json<Vec<HistoryPoint>> {
  Json(state.history.lock().await.iter().cloned().collect())
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
  ws.on_upgrade(move |socket| async move {
    use futures_util::SinkExt;
    let (mut sender, _receiver) = socket.split();
    loop {
      let snap = state.registry.snapshot().await;
      let Ok(text) = serde_json::to_string(&snap) else { break };
      if sender.send(Message::Text(text.into())).await.is_err() {
        break;
      }
      tokio::time::sleep(Duration::from_secs(1)).await;
    }
  })
}
```

> **注意**：`socket.split()` 需要 `futures_util`。将 `futures-util = "0.3"` 加入依赖；或不 split 直接 `mut socket.send(...)`（WebSocket 未分半时可直接 await send）。**采用后者**：把循环体改为 `let mut socket = socket; ... socket.send(...)` 并移除 futures_util 依赖。

修正后的 ws 循环体：

```rust
ws.on_upgrade(move |mut socket| async move {
  loop {
    let snap = state.registry.snapshot().await;
    let Ok(text) = serde_json::to_string(&snap) else { break };
    if socket.send(Message::Text(text.into())).await.is_err() {
      break;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
  }
})
```

- [ ] **Step 4: 构建验证 + 提交**

Run: `cargo build -p intrax-dashboard`
Expected: 编译通过（axum API 若有出入按提示调整，如 Message::Text 的 Utf8Bytes 转换）。

```bash
git add Cargo.toml crates/intrax-dashboard
git commit -m "feat: intrax-dashboard axum 服务（metrics/API/WS/内嵌页）"
```

---

## Task 6: 二进制接线

**Files:**
- Modify: `server/Cargo.toml`、`server/main.rs`

- [ ] **Step 1: 依赖与启动**

`server/Cargo.toml` dependencies 加：

```toml
intrax-metrics = { path = "../crates/intrax-metrics" }
intrax-dashboard = { path = "../crates/intrax-dashboard" }
```

`server/main.rs` 的 `run`：

```rust
let input = std::fs::read_to_string(config_path)?;
let (config, transport) = intrax_control::config_file::parse_server_toml(&input)?;
let metrics = Arc::new(intrax_metrics::MetricsRegistry::new());
let dashboard_port = config.dashboard_port;
```

acceptor 建立后：

```rust
if let Some(port) = dashboard_port {
  let m = metrics.clone();
  tokio::spawn(async move { let _ = intrax_dashboard::serve(port, m).await; });
}
println!("intrax-server control listening on {addr}");
let server = intrax_control::server::Server::new(config).with_metrics(metrics);
```

（需 `use std::sync::Arc;`）

- [ ] **Step 2: 构建 + 冒烟**

Run: `cargo build -p intrax-server`
Expected: 编译通过。

- [ ] **Step 3: 提交**

```bash
git add server
git commit -m "feat: intrax-server 接入指标与仪表盘"
```

---

## Task 7: 指标端到端集成测试

**Files:**
- Create: `crates/intrax-control/tests/metrics_e2e.rs`
- Modify: `crates/intrax-control/Cargo.toml` dev-dependencies 加 `intrax-metrics = { path = "../intrax-metrics" }`

- [ ] **Step 1: 写测试**

```rust
use std::net::SocketAddr;
use std::sync::Arc;

use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  generate_test_certs, client_tls_config, server_tls_config, ALPN_CONTROL, ALPN_DATA,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, DataAcceptor, Dialer};
use intrax_metrics::MetricsRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use intrax_control::client::Client;
use intrax_control::server::Server;

#[tokio::test]
async fn tcp_tunnel_records_metrics() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) =
    TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls).await.unwrap();

  // 本地 echo
  let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_addr = echo_listener.local_addr().unwrap();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo_listener.accept().await.unwrap();
      tokio::spawn(async move {
        let mut b = [0u8; 4096];
        loop {
          let n = s.read(&mut b).await.unwrap();
          if n == 0 { break; }
          s.write_all(&b[..n]).await.unwrap();
        }
      });
    }
  });

  let registry = Arc::new(MetricsRegistry::new());
  let public_port = {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
  };

  let server_cfg = ServerConfig { token: "t".into(), ..ServerConfig::default() };
  tokio::spawn(
    Server::new(server_cfg)
      .with_metrics(registry.clone())
      .run(c_acc, d_acc),
  );

  let client_cfg = ClientConfig {
    server_addr: ctrl_addr.ip().to_string(),
    server_port: ctrl_addr.port(),
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: Some(public_port),
      domain: None,
      tls_terminate: false,
      extra: vec![],
    }],
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  })));

  // 经隧道打流量
  let payload = b"metrics-e2e-payload";
  let mut done = false;
  for _ in 0..200 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      s.write_all(payload).await.unwrap();
      let mut buf = [0u8; payload.len()];
      if s.read_exact(&mut buf).await.is_ok() && &buf == payload {
        done = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(done, "tunnel traffic failed");

  // 等待计数落账
  tokio::time::sleep(std::time::Duration::from_millis(100)).await;

  let snap = registry.snapshot().await;
  assert_eq!(snap.tunnels.len(), 1);
  let t = &snap.tunnels[0];
  assert!(t.id.starts_with("tcp:"), "unexpected tunnel id {}", t.id);
  assert!(t.total_flows >= 1);
  assert!(t.bytes_out >= payload.len() as u64, "bytes_out={} ", t.bytes_out);
  assert!(t.bytes_in >= payload.len() as u64, "bytes_in={}", t.bytes_in);

  let text = intrax_metrics::prometheus::render(&registry).await;
  assert!(text.contains("intrax_tunnel_bytes"));
  assert!(text.contains("intrax_total_active_flows"));
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p intrax-control --test metrics_e2e`
Expected: PASS。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-control
git commit -m "test: TCP 隧道流量指标端到端集成测试"
```

---

## Task 8: 最终验证

**Files:**
- Modify: 无（仅验证）

- [ ] **Step 1: 全量测试**

Run: `cargo test`
Expected: 全部 PASS。

- [ ] **Step 2: clippy**

Run: `cargo clippy --all-targets -- -D warnings`
Expected: 无告警。若有修复。

- [ ] **Step 3: rustfmt**

Run: `cargo fmt --check`
Expected: 无 diff。若有 `cargo fmt` 后提交。

- [ ] **Step 4: 二进制冒烟（gencert + server/client + curl /metrics）**

```bash
# 手工流程：gencert、写 server.toml（含 dashboard_port）、起 server+client+本地服务，
# curl http://127.0.0.1:<dashboard_port>/metrics 应返回 intrax_ 序列；
# curl /api/v1/snapshot 应返回 JSON；/ 应返回 HTML。
```

- [ ] **Step 5: 提交并记录**

```bash
git add -A
git commit -m "chore: 计划 E 完成（指标+仪表盘，测试/clippy/fmt 全绿）" || true
git log --oneline -10
git status --short
```

---

## Self-Review 记录

**1. Spec 覆盖度**（对照 `2026-08-25-intrax-design.md` 指标与仪表盘节）：
- 每隧道/每客户端/全局计数器（连接数、活动数、字节、错误）→ Task 2, 4
- 原子计数零成本采集 → Task 2（无锁）
- `GET /metrics` Prometheus 文本 → Task 3, 5
- `GET /api/v1/*` JSON → Task 5（snapshot/history）
- 仪表盘：隧道列表/客户端列表/WS 实时刷新/时间序列（内存环形缓冲）→ Task 5
- **偏离记录**：环形缓冲采样 5s×720=1h（spec 仅要求 1h 保留，未定采样率）；全局字节由隧道求和；客户端"注册隧道数"列未展示

**2. Placeholder 扫描**：无 TBD/TODO；Task 5 含一处"采用后者"的实现决策说明（非占位）。

**3. 类型一致性**：
- `relay_halves(Box<dyn DataRead>, Box<dyn DataWrite>, TcpStream, Vec<u8>)`（Task 0）在 Task 4 一致。
- `udp_tunnel_server(udp, dr, dw)` / `udp_client_bridge(dr, dw, local)`（Task 1）在 Task 4 一致。
- `MetricsRegistry::{register_tunnel, unregister_tunnel, tunnel, register_client, unregister_client, client, snapshot}`（Task 2）在 Task 4/5/7 一致。
- `CountingRead::new(Box<dyn DataRead>, Vec<Arc<AtomicU64>>)` / `CountingWrite` 同（Task 2）在 Task 4 一致。
- `Server::new(config).with_metrics(Arc<MetricsRegistry>)`（Task 4）在 Task 6/7 一致；现有测试不受影响（builder 可选）。
- axum 0.8 API（Message::Text 接受 Utf8Bytes，`String.into()` 可用）如编译报错按提示调整。