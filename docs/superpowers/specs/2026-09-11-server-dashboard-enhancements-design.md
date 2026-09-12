# intrax 服务端面板完善 设计

- 状态：设计定稿，待评审后进入实施计划
- 日期：2026-09-11
- 关联：`docs/superpowers/specs/2026-09-11-dashboard-frontend-redesign-design.md`、`2026-09-11-quota-rate-limit-design.md`、`2026-09-11-client-dashboard-design.md`。

## 1. 目标 / 非目标

**目标**（服务端面板）：
1. **鉴权**：绑定非 loopback 时要求 Token，与客户端面板一致。
2. **限额在线编辑**：面板编辑 `[limits]`，写回 `server.toml` 并热应用。
3. **会话管理**：列出在线客户端会话、查看其隧道、断开（踢下线）。

**非目标**：扩展控制协议（服务端强制关闭客户端隧道）；多租户；操作审计日志。

## 2. 配置（`server.toml`）

新增：
```toml
dashboard_bind = "127.0.0.1"   # 缺省 127.0.0.1
dashboard_token = "..."         # 非 loopback 绑定时必填，否则拒绝启动
dashboard_port = 7500           # 现有字段保留
```
- `ServerConfig` 增加 `dashboard_bind: Option<String>`、`dashboard_token: Option<String>`；`validate` 增加与客户端相同的校验（非 loopback 必须有 token）。
- `intrax-dashboard::serve` 签名由硬编码 `0.0.0.0` 改为接收 `bind: &str`。
- **行为变更**：默认由 `0.0.0.0` 改为 `127.0.0.1`（远程访问需显式配置 bind + token）。

## 3. 共享鉴权中间件（`intrax-dashboard-web`）

- 新增 `pub fn with_auth<S>(router: Router<S>, token: Option<String>) -> Router<S>`，使用 `axum::middleware::from_fn_with_state` 或等价方式，仅拦截 `/api/*` 与 `/ws`；`/`、`/assets/*` 公开。
- 校验 `Authorization: Bearer <token>`；`/ws` 额外接受 `?token=` 查询参数。
- **常量时间比较**（逐字节异或累加）。
- `token` 为 `None`（loopback 场景不鉴权）：放行。
- 未授权返回 `401 Unauthorized`。
- 服务端本阶段接入；客户端阶段 2 复用。

## 4. 限额在线编辑

### 4.1 API
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/limits/config` | 返回当前 `LimitsConfig`（default + per-tunnel） |
| PUT | `/api/v1/limits/config` | 接收 `{ default: LimitSpec, tunnels: {id: LimitSpec} }`；校验 → 写盘 → 热应用 |

请求体 `LimitSpec = { daily_egress_bytes, egress_bps, burst_bytes }`（u64，缺省 0）。

### 4.2 持久化
- 用 `toml_edit` 载入 `server.toml`，**仅**更新 `[limits]` 段（`default` 与 `tunnels` 表），保留注释与其它字段；原子写（tmp+rename）。
- 写盘 `Mutex` 串行化；**先写盘成功、再热应用**。

### 4.3 热应用
- `Limiter` 增加：
  - `set_default(&self, spec: LimitSpec)`；
  - `set_tunnel(&self, id: &str, spec: LimitSpec)`；
  - 内部更新 `default`/`tunnels` 映射；若已存在 `TunnelHandle`，同步其规格（`TunnelHandle.spec` 改为内部可变，如 `RwLock<LimitSpec>`，并重算 `burst`）。
- 效果：`GET /api/v1/limits` 立即反映新配额/速率。

### 4.4 接线
- `server/main.rs` 已持有 `config_path` 与 `Arc<Limiter>`；把两者传给 `intrax-dashboard::serve`（新增参数，如 `DashboardCtx { config_path, limiter }`）。

## 5. 会话管理

### 5.1 会话表
`ServerCore` 的 `clients: HashMap<String, UnboundedSender<Message>>` 扩展为：
```rust
pub struct Session {
  pub session_id: u64,
  pub connected_since: u64,
  pub outbound: mpsc::UnboundedSender<Message>,
  pub kick: Arc<tokio::sync::Notify>,
}
// clients: Arc<RwLock<HashMap<String, Arc<Session>>>>
```
- `handle_control` 在 `select!` 中增加 `_ = session.kick.notified() => return Ok(())`；返回即丢弃 `control`，控制通道关闭，走现有清理路径。
- 顺带修复：`outbound_rx.recv()` 返回 `None` 时应 `break`（避免忙轮询）。

### 5.2 API
| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/sessions` | `[{ owner, session_id, connected_since, tunnels: [id...], bytes_egress, bytes_ingress }]` |
| POST | `/api/v1/sessions/{owner}/disconnect` | 触发 `kick.notify_one()`（成功后会话从列表消失） |

隧道 id 取自注册表（`registry` 按 owner 过滤）+ 指标 id。

### 5.3 接线
- `Server` 暴露 `session_manager()` 返回可克隆的 `ServerCore`（Arc 字段）或专门的 `SessionHandle`，传给 dashboard。

## 6. 前端（server 角色）

- **Clients 页增强**：显示在线会话（owner、`session_id`、连接时长、隧道数、字节），行内「断开」按钮，调用 `disconnect` 后从列表消失。
- **Limits 页（新）**：`GET /api/v1/limits/config` 填充表单；编辑 `default` 与各 per-tunnel 限额；保存调用 `PUT`；校验 u64 非负并给出错误。
- **鉴权**：请求 401 时弹出 Token 输入，存 `localStorage`，`api.ts` 统一附 `Authorization`；WS 附 `?token=`。
- 侧栏 server 角色新增 `Limits` 项。

## 7. 测试

**Rust**
- 鉴权：loopback 放行；非 loopback 无 token → 拒绝启动；无 token 请求 401；正确 token 200；`/ws` 无 token 拒绝。
- Limits：`PUT` 后 `server.toml` 保留注释且 `[limits]` 正确；`Limiter` 热应用后 `/api/v1/limits` 反映新值。
- 会话：`GET /api/v1/sessions` 含在线会话；`disconnect` 后会话消失、控制通道关闭。
- 共享中间件常量时间比较函数单测。

**前端**
- Limits 表单校验；Clients 断开会话调用；`api.ts` 附 token 与 401 处理。

## 8. 风险

1. 写 `server.toml` 丢失注释/格式 → `toml_edit`。
2. 热应用与并发 → `Limiter` 内部锁 + 写盘 `Mutex`，先写盘后热应用。
3. 断开会话清理竞态 → `Notify` + 现有清理路径；补 `outbound_rx` 关闭时 `break`。
4. 默认 bind 从 `0.0.0.0` 改 `127.0.0.1` 是行为变更 → README 说明。

## 9. 与客户端阶段 2 的关系

- 客户端阶段 2（鉴权 + 隧道增删改 + `toml_edit` 持久化）按 `2026-09-11-client-dashboard-design.md` 执行，**复用本 spec 第 3 节的共享鉴权中间件**与相同的 `toml_edit` 写回约定。
