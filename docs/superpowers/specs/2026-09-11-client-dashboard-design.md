# intrax 客户端 Web 管理面板 设计

- 状态：设计定稿，待评审后进入实施计划
- 日期：2026-09-11
- 关联：`docs/superpowers/specs/2026-09-11-dashboard-frontend-redesign-design.md`（前端技术栈与单 SPA）；`crates/intrax-dashboard`（服务端面板）。

## 1. 背景与目标

服务端 `intrax-server` 已有 Web 面板（`dashboard_port`）；客户端 `intrax-client` 只能改 `client.toml` 并重启，没有可观测/可操作界面。

**目标**：客户端自带一个**本地 Web 面板**：
- 查看：连接状态、已注册隧道与本地映射、客户端侧实时流量、最近日志/事件。
- 管理：**仅客户端自身配置**——隧道增/删/改，手动重连；变更**热应用**并写回 `client.toml`。
- 服务端面板保持现状；客户端面板**不触达服务端配置**。

**非目标**：服务端远程管理客户端；在面板里编辑连接参数/证书/token 路径（避免写坏后连不上）；服务端面板鉴权（可后续）。

## 2. 架构

保留**单一前端 SPA**（`web/`），**按角色渲染**：

| 组成 | 说明 |
|------|------|
| `intrax-dashboard-web`（新 crate） | 共享：`rust-embed` 嵌入 `web/dist`、SPA fallback、静态资源服务、`build.rs` 自动构建、可选 Bearer 鉴权中间件 |
| `intrax-dashboard`（服务端，改造） | 依赖共享 crate；保留 snapshot/ledger/limits/ws 路由；新增 `/api/v1/meta` |
| `intrax-client-dashboard`（新 crate） | 依赖共享 crate；提供客户端 status/tunnels/logs/ws 路由 |

- 两端都嵌入同一 `web/dist`（由共享 crate 统一嵌入与构建，避免重复）。
- 前端启动时 `GET /api/v1/meta → { "role": "server" | "client", "version": "..." }`，存入 Zustand `appStore.role`，据此渲染导航与路由。
- 开发期沿用 `vp dev` proxy（`/api`、`/ws`、`/metrics`）。

## 3. 客户端状态与计量

在 `intrax-control`（客户端）新增共享状态，由 `Client` 更新、由面板读取：

```rust
pub struct ClientState {
  pub connection: RwLock<ConnectionState>,   // Connecting | Connected{session_id,since} | Reconnecting{attempt,next_in}
  pub heartbeat_rtt_ms: AtomicU64,
  pub reconnect_count: AtomicU64,
  pub events: Mutex<VecDeque<LogEntry>>,     // 有界（默认 500）
  pub metrics: Arc<MetricsRegistry>,         // 复用 intrax-metrics
}
pub struct LogEntry { pub ts: u64, pub level: String, pub target: String, pub message: String }
```

- **计量**：客户端 relay 包装 `CountingRead`/`CountingWrite`（复用 `intrax-metrics` 装饰器）。方向口径：
  - `egress` = 客户端**上行**到服务端（本地服务发出的响应）；
  - `ingress` = 服务端**下发**到客户端（访客请求）。
- **日志**：为客户端 `tracing` 订阅器加一个**环缓冲 Layer**，记录 WARN/ERROR 及显式事件（连接、隧道开通/关闭、错误）。
- **命令通道**：`Client::run` 接收 `mpsc` 命令，`session()` 的 `select!` 处理：

```rust
pub enum ClientCommand {
  AddTunnel(TunnelSpec),
  RemoveTunnel(TunnelKey),
  UpdateTunnel { old: TunnelKey, spec: TunnelSpec }, // = Remove + Add
  Reconnect,
}
```
  - `AddTunnel` → 发 `OpenTunnel`；`RemoveTunnel` → 发 `TunnelClosed`；`Reconnect` → 结束当前会话，外层重连。
  - 命令经单一通道串行进入会话循环，避免与重连竞态。

## 4. 配置与持久化（`client.toml`）

`ClientToml` / `ClientConfig` 新增：
```toml
dashboard_port = 7600        # 可选；设置才启用面板
dashboard_bind = "127.0.0.1" # 可选；默认 127.0.0.1
dashboard_token = "..."      # 非 loopback 绑定时必填
```

- 写回使用 **`toml_edit`**（保留注释与字段顺序），仅编辑 `tunnels` 数组；原子写（`tmp` + `rename`）。
- 并发：写操作经 `Mutex` 串行；内存中的 `ClientConfig.tunnels` 同步更新。
- 校验：复用 `TunnelSpec::validate()`（端口、domain 唯一、http/https 必填 domain、tcp/udp 必填 public_port），并对增删改做冲突检查（同 key 重复）。
- 写回失败：返回 500，且不改变正在运行的隧道（先写盘成功再热应用，或反之——**采用“先写盘、成功后再热应用”**，保证磁盘与运行态最终一致）。

## 5. 鉴权

- `dashboard_bind` 为 loopback（`127.0.0.1`/`::1`）→ 免登录。
- 非 loopback → **必须**配置 `dashboard_token`，否则**拒绝启动**并报错。
- 保护范围：`/api/*` 与 `/ws` 要求 `Authorization: Bearer <token>`（WS 支持 `?token=` 查询参数）；`/` 与 `/assets/*` 公开。
- 常量时间比较；前端未授权时提示输入 token，存 `localStorage`，随请求携带。

## 6. HTTP / WS API（客户端 `intrax-client-dashboard`）

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/meta` | `{role:"client",version}` |
| GET | `/api/v1/status` | 连接状态 + 汇总（totals） |
| GET | `/api/v1/tunnels` | 隧道列表（含实时计量与速率） |
| POST | `/api/v1/tunnels` | 新增隧道（body=spec）；写盘 + 热应用 |
| PUT | `/api/v1/tunnels/{id}` | 编辑隧道（按 `metrics_id` 定位） |
| DELETE | `/api/v1/tunnels/{id}` | 删除隧道 |
| POST | `/api/v1/reconnect` | 触发重连 |
| GET | `/api/v1/logs?level=&limit=` | 最近事件 |
| GET | `/ws` | 1s 推送 `{status, tunnels, totals}`（含 `egress_bps`/`ingress_bps`） |

隧道 `id` 复用 `metrics_id`（`tcp:2222` / `http:a.example.com`）。

服务端 `intrax-dashboard` 增加 `GET /api/v1/meta → {role:"server"}`。

## 7. 前端页面（按角色）

- **公共**：请求 `/api/v1/meta` 决定 `role`；`appStore.role` 驱动路由与侧栏。
- **server 角色**：Overview / Tunnels / Clients / Traffic（现状不变）。
- **client 角色**：
  - **Overview**：状态卡（状态、`server_addr:port`、transport、已连接时长、重连次数、心跳 RTT）+ 4 KPI（上行/下行、隧道数、活跃流）+ 吞吐图 + 最近事件。
  - **Tunnels**：表格（key/类型、本地映射、public_port/domain、tls_terminate、上/下行、流、状态）+ 新增/编辑/删除（表单弹窗，前端校验）。
  - **Logs**：最近事件 + 级别过滤。
- 复用现有组件（Card/Table/DataTable/KpiCard/ThroughputChart/Badge/Empty/ErrorState）与令牌。

## 8. 测试

**Rust**
- `/api/v1/meta` 返回正确角色（两端）。
- 鉴权：loopback 放行；非 loopback 无 token → 拒绝启动；请求无 token → 401；正确 token → 200。
- `toml_edit` 写回：保留注释、隧道内容正确、原子写。
- 命令处理：`AddTunnel` 触发 `OpenTunnel`、`RemoveTunnel` 触发 `TunnelClosed`（在会话循环内可观测）。
- 客户端 relay 计量非零（复用 `CountingRead/Write`）。

**前端**
- 角色路由：`role=client` 渲染 client 页面，`role=server` 渲染 server 页面。
- Tunnels 表单校验（端口/domain/必填）。
- `api.ts` 新增方法解析与错误分支。

**冒烟**
- 起 `intrax-client`（无服务端也可）→ 面板可访问、状态显示“重连中”、新增隧道写入 `client.toml` 且热应用被调用。

## 9. 拆分（体量较大，分两阶段）

- **阶段 1**：共享 crate 抽取（`intrax-dashboard-web`）+ `/api/v1/meta` + 客户端只读面板（状态/计量/日志/HTTP+WS）+ 前端角色渲染。
- **阶段 2**：鉴权中间件 + 隧道增删改 + 热应用命令通道 + `toml_edit` 持久化 + Tunnels 编辑 UI。

## 10. 风险

1. **写配置丢注释/格式** → `toml_edit`。
2. **写坏导致重启连不上** → 严格校验（复用 `TunnelSpec::validate`）+ 原子写 + 只允许客户端作用域字段。
3. **热应用与重连竞态** → 命令经单一通道串行进入会话循环。
4. **日志环内存增长** → 有界（默认 500 条）。
5. **共享 crate 抽取回归** → 服务端现有测试与运行时冒烟必须保持绿。

## 11. 后续

- 服务端面板鉴权；连接参数/证书编辑；服务端集中下发策略（如统一限额）。
