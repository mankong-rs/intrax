# 加固 Batch 3（运维 / 测试 / 文档）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 补齐许可/协议文档、CI 与发布加固、工具链与依赖收敛、健康检查与可观测、前端健壮性与可访问性、关键测试、打包资产。

**Architecture:** 以配置/文档/CI 改动为主；少量 Rust 增补（`/healthz`、指标、tracing）；前端加错误边界与 a11y。

**Tech Stack:** GitHub Actions、cargo-deny、tokio/axum、React。

**Spec:** `docs/superpowers/specs/2026-09-11-hardening-remediation-design.md`（§4）

**前置：** Batch 1、2 已合入且全绿。

---

### Task 1: LICENSE 与 README 更正

**Files:** 新建 `LICENSE`；改 `README.md`

- [ ] **Step 1: LICENSE**

新增根 `LICENSE`（标准 MIT 文本，版权行 `Copyright (c) 2026 intrax contributors`）。

- [ ] **Step 2: README 更正**

- 顶部加 `[![License: MIT](...)](LICENSE)` 或“License: MIT”小节。
- 修正 `--features io-uring` 用法：`cargo zigbuild --release --target x86_64-unknown-linux-gnu -p intrax-io --features io-uring`（feature 定义在 `intrax-io`）。
- 服务端配置表补 `dashboard_bind`、`dashboard_token`、`ledger_dir`、`ledger_flush_secs`、`ledger_retain_days`、`[limits.*]`。
- 说明 dashboard 默认绑定由 `0.0.0.0` 改为 `127.0.0.1`（已在 §7，确认无遗漏）。
- 同步 `scripts/cross-build.sh` 的 `--features io-uring` 用法。

- [ ] **Step 3: Commit**

```bash
git add LICENSE README.md scripts/cross-build.sh
git commit -m "docs: 增加 LICENSE 并更正 README（io-uring/配置表）"
```

---

### Task 2: 协议文档 `docs/protocol.md`

**Files:** 新建 `docs/protocol.md`

- [ ] **Step 1: 写文档**

依据代码生成稳定参考（不逐字复制实现，给出契约）：
- 帧：8 字节头（`len u32 BE | version u8 | mtype u16 BE | flags u8`），`FRAMING_VERSION=1`，`MAX_FRAME_BODY=64KiB`。
- TLV：`tag u16 | flags u8 | len u16 BE | value`；critical 位语义；未知非 critical 忽略、critical 报错。
- 消息类型表（`intrax-core/src/tags.rs` 的 `MTYPE_*`）与各消息字段（Hello/HelloResponse/OpenTunnel/TunnelOpened/TunnelClosed/OpenFlow/FlowClosed/DataOpen/Heartbeat/Ping/Pong/Error）。
- 隧道键：`tunnel_type` + `Port(u16)`/`Domain(String)`；`DataOpen` 含 `tunnel_type`。
- 版本协商：major 相等取 min minor，否则 `VersionMismatch`。
- ALPN：`intrax-ctl` / `intrax-data`。
- 数据连接绑定：`DataOpen.stream_id` 必须匹配控制会话发起的 pending，且 tunnel owner 一致。
- 方向语义：`egress`（服务端→访客）/`ingress`。

- [ ] **Step 2: Commit**

```bash
git add docs/protocol.md
git commit -m "docs: 新增协议参考 protocol.md"
```

---

### Task 3: 工具链与依赖收敛

**Files:** 新建 `rust-toolchain.toml`；改根 `Cargo.toml` 与各 crate `Cargo.toml`；改 `web/package.json`

- [ ] **Step 1: 工具链**

新建 `rust-toolchain.toml`：
```toml
[toolchain]
channel = "stable"
components = ["rustfmt", "clippy"]
```

- [ ] **Step 2: 根 workspace.dependencies**

根 `Cargo.toml`：
```toml
[workspace.dependencies]
intrax-core = { path = "crates/intrax-core" }
intrax-io = { path = "crates/intrax-io" }
intrax-control = { path = "crates/intrax-control" }
intrax-metrics = { path = "crates/intrax-metrics" }
intrax-dashboard = { path = "crates/intrax-dashboard" }
intrax-dashboard-web = { path = "crates/intrax-dashboard-web" }
intrax-client-dashboard = { path = "crates/intrax-client-dashboard" }
tokio = "1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"
toml_edit = "0.22"
tracing = "0.1"
tracing-subscriber = "0.3"
async-trait = "0.1"
```
各 crate 的内部依赖改为 `intrax-core = { workspace = true }` 等（`cargo` 版本与 features 就地保留在等价位置）。逐 crate 替换后 `cargo check --workspace` 必须通过。

- [ ] **Step 3: MSRV 与前端版本固定**

各可发布 crate（`server`、`client`）加 `rust-version = "1.85"`。
`web/package.json`：`vite-plus` 与 override 的 `@voidzero-dev/vite-plus-core` 去掉 `latest`，改精确版本（用 `cd web && node -e "console.log(require('vite-plus/package.json').version)"` 取当前版本填入）。

- [ ] **Step 4: 验证**

Run: `cargo check --workspace && cargo tree -d | head`
Expected: 通过；重复版本减少。

- [ ] **Step 5: Commit**

```bash
git add rust-toolchain.toml Cargo.toml Cargo.lock crates server client web/package.json web/package-lock.json
git commit -m "chore: 工具链/工作区依赖收敛，前端版本固定"
```

---

### Task 4: CI 加固

**Files:** 改 `.github/workflows/ci.yml`；新建 `deny.toml`；改 `release.yml`

- [ ] **Step 1: cargo-deny**

新建 `deny.toml`：
```toml
[advisories]
ignore = []
[licenses]
allow = ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unicode-3.0", "MPL-2.0", "Zlib", "CC0-1.0"]
[bans]
multiple-versions = "warn"
[sources]
unknown-registry = "deny"
unknown-git = "deny"
```
CI `test` 作业增加步骤：
```yaml
      - name: cargo-deny
        uses: EmbarkStudios/cargo-deny-action@v2
```

- [ ] **Step 2: `--locked` 与缓存**

`ci.yml` 的 `cargo fmt/clippy/test/build` 增加 `--locked`；`web` 作业 `setup-node` 加 `cache: npm`、`cache-dependency-path: web/package-lock.json`。

- [ ] **Step 3: Linux `--all-features` 作业**

新增：
```yaml
  linux-features:
    name: linux io-uring
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: dtolnay/rust-toolchain@master
        with: { toolchain: stable }
      - uses: Swatinem/rust-cache@v2
      - run: cargo test -p intrax-io --features io-uring
```

- [ ] **Step 4: release 依赖测试 + 显式 Node**

`release.yml` 的 `plan` 作业增加 `needs: []`（或说明），并给 `build-local-artifacts` 增加 Node 安装与 `npm ci` 步骤（在 dist build 前）；或将 `needs` 指向一个 `test` 作业。最小改动：在 `build-local-artifacts` 步骤前加
```yaml
      - uses: actions/setup-node@v4
        with: { node-version: "22", cache: npm, cache-dependency-path: web/package-lock.json }
      - run: npm ci
        working-directory: web
```

- [ ] **Step 5: Commit**

```bash
git add .github deny.toml
git commit -m "ci: cargo-deny、--locked、缓存、linux --all-features"
```

---

### Task 5: 健康检查与结构化日志

**Files:** 改 `crates/intrax-dashboard/src/lib.rs`、`intrax-client-dashboard/src/lib.rs`、`server/main.rs`、`client/main.rs`

- [ ] **Step 1: 健康端点**

两端 Router 加：
```rust
      .route("/healthz", get(|| async { StatusCode::OK }))
      .route("/readyz", get(|| async { StatusCode::OK }))
```
（`/healthz`、`/readyz` 不在 `is_protected` 前缀内，保持公开。）

- [ ] **Step 2: println → tracing**

`server/main.rs`、`client/main.rs`、两个 dashboard crate 的 `println!`/`eprintln!` 改为 `tracing::info!`/`tracing::error!`；client `main` 的 fmt 订阅器已存在，server 增加 `tracing_subscriber` 初始化（`fmt().with_env_filter(...)`）以承载这些日志。

- [ ] **Step 3: 验证**

Run: `cargo build -p intrax-server -p intrax-client`
Expected: 通过。

- [ ] **Step 4: Commit**

```bash
git add server client crates/intrax-dashboard crates/intrax-client-dashboard
git commit -m "feat: /healthz /readyz 与 tracing 化日志"
```

---

### Task 6: 观测指标增补与标签转义

**Files:** 改 `crates/intrax-metrics/src/prometheus.rs`

- [ ] **Step 1: 测试**

```rust
  #[test]
  fn escapes_label_values() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:\"bad\"\n");
    let t = reg.tunnel("tcp:\"bad\"\n").unwrap();
    t.bytes_egress.fetch_add(1, Ordering::Relaxed);
    let text = render(&reg);
    assert!(!text.contains("\"bad\"\n\""), "label not escaped");
  }
```

- [ ] **Step 2: 实现**

新增 `fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n") }`；所有 `id=\"{}\"` 改为 `id=\"{}\"` 用 `esc(&t.id)`。

- [ ] **Step 3: 运行确认**

Run: `cargo test -p intrax-metrics prometheus`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-metrics/src/prometheus.rs
git commit -m "fix(metrics): Prometheus 标签值转义"
```

---

### Task 7: 前端健壮性与可访问性

**Files:** `web/src/App.tsx`、`web/src/main.tsx`、`web/src/components/{ErrorBoundary,DataTable,ConnBar,Empty,ErrorState,ThroughputChart}.tsx`、`web/src/pages/client/ClientTunnels.tsx`、`ClientOverview.tsx`、`ClientLogs.tsx`、`Clients.tsx`

- [ ] **Step 1: 错误边界与未知角色**

- 新增 `ErrorBoundary`（class 组件，`componentDidCatch` 显示错误）。
- `main.tsx`：`fetchMeta` 失败时 `setRole("unknown")`（不再默认 server）。
- `App.tsx`：`role === "unknown"` 显示明确提示（“无法连接面板 API”）。

- [ ] **Step 2: 不再吞异常**

各页面 `catch(() => {})` 改为设置 `error` state 并渲染 `ErrorState`（客户端 Overview/Tunnels/Logs、Clients、Limits）。

- [ ] **Step 3: 可访问性**

- `DataTable`：可排序表头用 `<button>` 包裹 + `aria-sort`。
- `ConnBar`：外层加 `role="status" aria-live="polite"`。
- `Tunnels.tsx` 过滤输入加 `<label>`/`aria-label`。
- `ThroughputChart`：外层容器加 `role="img" aria-label="吞吐（egress/ingress）"`。

- [ ] **Step 4: 验证**

Run: `cd web && npm run check && npm run build`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add web
git commit -m "feat(web): 错误边界、错误提示与可访问性"
```

---

### Task 8: Dashboard HTTP 集成测试

**Files:** 新增 `crates/intrax-dashboard/tests/http.rs`；改 `crates/intrax-dashboard/Cargo.toml`（dev-deps）

- [ ] **Step 1: dev-deps**

`[dev-dependencies]` 加 `tower = "0.5"`、`http-body-util = "0.1"`、`tokio = { version = "1", features = ["full"] }`。

- [ ] **Step 2: 测试**

```rust
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

#[tokio::test]
async fn meta_and_auth() {
  // 复用 dashboard 内部：直接构造最小 Router 验证 with_auth
  // （若 serve 不易内联，改为对 intrax-dashboard-web 的 with_auth 做路由级测试）
}
```
> 由于 `intrax-dashboard::serve` 绑定端口，测试改为对 `intrax-dashboard-web` 的 `with_auth` 做路由级断言：构造 `Router::new().route("/metrics", get(|| async { "ok" }))`，`with_auth(router, Some("t".into()))`，`oneshot` 无 token → 401、带 `Bearer t` → 200。

- [ ] **Step 3: 运行确认**

Run: `cargo test -p intrax-dashboard-web`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-dashboard-web crates/intrax-dashboard
git commit -m "test: with_auth 路由级 401/200 测试"
```

---

### Task 9: 打包资产

**Files:** 新建 `packaging/server.toml.example`、`packaging/client.toml.example`、`packaging/intrax-server.service`、`Dockerfile`

- [ ] **Step 1: 配置示例**

`packaging/server.toml.example` / `client.toml.example`：包含全部字段与注释（含 `dashboard_*`、`ledger_*`、`[limits.*]`、`[[tunnels]]`）。

- [ ] **Step 2: 加固 systemd**

```ini
[Unit]
Description=intrax server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/intrax-server /etc/intrax/server.toml
WorkingDirectory=/etc/intrax
User=intrax
Group=intrax
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/intrax

[Install]
WantedBy=multi-user.target
```

- [ ] **Step 3: Dockerfile**

```dockerfile
FROM rust:1-slim AS build
RUN apt-get update && apt-get install -y nodejs npm pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release -p intrax-server -p intrax-client

FROM debian:bookworm-slim
RUN useradd -r -u 10001 intrax
COPY --from=build /src/target/release/intrax-server /usr/local/bin/
COPY --from=build /src/target/release/intrax-client /usr/local/bin/
USER intrax
ENTRYPOINT ["intrax-server"]
```
（构建期 `build.rs` 需要 Node 构建前端，已在 build 阶段安装。）

- [ ] **Step 4: Commit**

```bash
git add packaging Dockerfile
git commit -m "chore: 打包示例配置、加固 systemd、Dockerfile"
```

---

### Task 10: 全量验证 + 冒烟

- [ ] **Step 1: 全量验证**

Run:
```bash
export PATH="$HOME/.vite-plus/bin:$PATH"
cd web && npm run check && npm run test && npm run build && cd ..
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked
```
Expected: 全绿。

- [ ] **Step 2: 冒烟**

- 起服务端：`curl /healthz`、`/readyz` → 200；`/metrics` 无 token → 401。
- `cargo zigbuild --target x86_64-unknown-linux-gnu -p intrax-io --features io-uring` 通过。
- Dockerfile 语法检查（`docker build --check .` 若可用，否则跳过）。

- [ ] **Step 3: Commit（如有）**

```bash
git add -A
git commit -m "chore: Batch 3 收尾" || true
```

---

## Self-Review Checklist

- [ ] **Spec §4 覆盖**：文档/许可（T1/T2）、工具链依赖（T3）、CI（T4）、健康/日志（T5）、指标（T6）、前端（T7）、测试（T8）、打包（T9）、验证（T10）。
- [ ] **占位符**：T8 的“若 serve 不易内联”给出明确替代（对 `with_auth` 路由级测试），非含糊。
- [ ] **类型一致性**：`esc`、`with_auth` 路由测试、`role="unknown"`、`/healthz` 一致。
- [ ] **边界**：`/healthz`/`/readyz` 保持公开；release 显式 Node。
