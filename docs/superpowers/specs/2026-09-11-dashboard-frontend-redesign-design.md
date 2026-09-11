# intrax Dashboard 前端重设计 设计

- 状态：设计定稿，待评审后进入实施计划
- 日期：2026-09-11
- 关联：`crates/intrax-dashboard`、`docs/superpowers/specs/2026-09-11-traffic-accounting-ledger-design.md`、`2026-09-11-quota-rate-limit-design.md`（本前端消费其 API）。

## 1. 背景与目标

现有 dashboard 前端是 `crates/intrax-dashboard/src/page.rs` 里的一段内嵌 HTML/JS（两张表 + 一条 canvas 折线），难以维护、观感粗糙。用现代前端栈重做成一个 SPA：

- **React 19 + TypeScript**，**Vite+**（`vp`）构建，**pnpm** 包管理。
- **Zustand** 管理实时状态，**React Router** 做多页路由。
- **Tailwind CSS v4 + shadcn/ui** 作为样式与组件层，**Recharts** 画图。
- 通过 `rust-embed` 把 `web/dist` **嵌入 Rust 二进制**，保持单文件部署；axum 提供静态资源 + SPA fallback。

**非目标**：管理类写操作（改配置/关会话）、登录鉴权、国际化、暗色主题（均可后续追加）。

## 2. 技术栈与目录

```
web/                      # 独立前端工程，不加入 cargo workspace
  index.html
  vite.config.ts          # Vite+ 配置（单一配置文件）
  package.json            # scripts: dev/build/check/test
  pnpm-lock.yaml
  tsconfig.json
  src/
    main.tsx
    app/                  # Router、Layout(Sidebar/TopBar/ConnBar)
    pages/                # Overview / Tunnels / Clients / Traffic
    components/           # ui/(shadcn) + KpiCard / ThroughputChart / DataTable / QuotaBar / Empty / ErrorState
    lib/                  # api.ts / ws.ts / format.ts
    store/                # live.ts / connection.ts
    styles/               # tailwind 入口 + 设计令牌
```

包管理：**pnpm**（本机已有）。构建集成见 §6。

## 3. 数据层

### 3.1 REST（`lib/api.ts`）
- `GET /api/v1/snapshot` → 当前 `Snapshot`（tunnels/clients/累计）。
- `GET /api/v1/history` → `HistoryPoint[]`（最近 1h，5s 粒度）。
- `GET /api/v1/ledger/report?from&to` → 区间报表（Traffic 页）。
- `GET /api/v1/limits` → `(id, LimitStatus)[]`（限额用量）。
- 类型集中定义在 `lib/api.ts`，与后端 JSON 字段严格对应（`bytes_egress`/`bytes_ingress`/`daily_quota`/`used_today`/`remaining`/`limited` 等）。

### 3.2 实时（`lib/ws.ts`）
- 连接 `ws://<host>/ws`；服务端 1s 推送 `LiveView`（tunnels 含 `egress_bps`/`ingress_bps` 与 quota 字段）。
- 写入 Zustand `useLiveStore`；连接状态写入 `useConnectionStore`。
- **断线重连**：指数退避（1s→2s→…→15s 封顶），`ConnBar` 顶部提示“已断开，重连中…”。
- **环形缓冲**：吞吐图仅保留最近 N 点（默认 300 ≈ 5 分钟），避免内存增长。

### 3.3 状态（Zustand）
- `useLiveStore`：`tunnels`、`clients`、`totals`、`limits`、`series`（环形缓冲）、`lastUpdated`。
- `useConnectionStore`：`connected`、`lastError`、`retryIn`。
- 选择器 + 浅比较避免全表重渲染；表行按 `id` 稳定 key。

## 4. 页面

- **Overview**：4 个 KPI 卡（egress/s、ingress/s、活跃流、uptime）+ 双线实时吞吐图（egress/ingress）+ Top 隧道（按 egress 排序）+ 最近客户端。
- **Tunnels**：完整表（id、类型、活跃/总流、egress/ingress、速率、quota 进度、remaining、limited 徽标、errors）；支持排序与按 id 过滤。
- **Clients**：客户端表（id、活跃/总流、egress/ingress、errors）。
- **Traffic**：区间选择（今日 / 自定义起止日期）+ 汇总表（per-tunnel/per-client）+ 图；`/api/v1/ledger/report` 返回 501（未配 `ledger_dir`）时显示空态与配置提示。

## 5. 视觉系统（Clean SaaS，浅色）

- 背景 `#f6f7f9`，卡片 `#ffffff`，边框 `#e5e7eb`，圆角 12px，柔和阴影。
- 文本 `#0f172a` / 次要 `#64748b`；主色靛蓝 `#4f46e5`；egress 折线 `#6366f1`、ingress 折线 `#22c55e`。
- 状态色：ok 绿、warn 琥珀、danger 红（`limited`/错误）。
- 字体：`Inter, system-ui, sans-serif`；数字用 tabular-nums。
- 布局：左侧栏固定导航（Overview/Tunnels/Clients/Traffic）+ 顶栏（标题、endpoint、连接状态）+ 内容区。
- 以 Tailwind v4 CSS 变量承载令牌，shadcn/ui 组件基于同一令牌。

## 6. 集成与构建

### 6.1 生产（嵌入）
- `crates/intrax-dashboard` 新增依赖 `rust-embed`、`mime_guess`。
- `#[derive(RustEmbed)] #[folder = "$CARGO_MANIFEST_DIR/../../web/dist"] struct Assets;`
- 路由：
  - 保留 `/metrics`、`/api/v1/*`、`/ws`。
  - `/assets/*` 与其它静态路径：从 `Assets` 读取，`Content-Type` 由 `mime_guess` 推断；带 `Cache-Control`（hash 文件名可长缓存）。
  - **SPA fallback**：未匹配到文件且非 `/api`、`/ws`、`/metrics` 前缀的请求返回 `index.html`（React Router 客户端路由）。
- **删除** `src/page.rs` 与 `mod page;`；`/` 由嵌入的 `index.html` 提供。

### 6.2 构建（build.rs 自动）
`crates/intrax-dashboard/build.rs`：
1. 前端源清单（`web/src/**`、`web/index.html`、`web/package.json`、`web/vite.config.ts`、`pnpm-lock.yaml`）通过 `println!("cargo:rerun-if-changed=…")` 注册。
2. 若 `web/dist/index.html` 缺失，或任一源文件 mtime 新于它 → 依次尝试包管理器命令 `pnpm` → `corepack pnpm` → `npx --yes pnpm@9`，执行 `install --frozen-lockfile` 与 `build`；均不可用则 `panic!` 并提示安装 Node/pnpm。
3. 构建成功后 `web/dist` 存在，`rust-embed` 正常嵌入。
4. dev 构建下 `rust-embed` 默认从磁盘读取 `web/dist`，改前端无需重编（但仍需 `vp dev` 或一次 build）。

### 6.3 开发工作流
- 终端 A：`cargo run -p intrax-server server.toml`（提供 API/WS）。
- 终端 B：`cd web && vp dev`（Vite dev server，proxy `/api`、`/ws`、`/metrics` → `http://localhost:<dashboard_port>`）。
- 前端 HMR，后端不重编。

## 7. 测试

- **Vitest**（Vite+ 内置）：
  - `format.ts`：字节/速率/时长的格式化。
  - `store`：WS 消息合并、环形缓冲截断、连接状态迁移。
  - `api.ts`：JSON 解析与错误分支（含 501 空态）。
  - 组件（React Testing Library）：`DataTable` 渲染与排序、`QuotaBar` 的 limited 状态、`Empty` 空态。
- 不引入 e2e（YAGNI）。
- Rust 侧：新增单测断言 `Assets::get("index.html").is_some()`，防止嵌入路径写错。

## 8. CI

- 新增 web 作业：`setup-vp`（或 `corepack enable` + pnpm）→ `vp check`（Oxlint+Oxfmt+tsgo）→ `vp test` → `vp build`。
- Rust 作业：依赖前端产物或在 `build.rs` 中自动构建（§6.2）。CI 环境需 Node（GitHub runner 预装）+ pnpm（`corepack enable`）。
- 保持现有 `fmt`/`clippy`/`test` 作业不变。

## 9. 迁移步骤（概要）

1. 初始化 `web/` 工程（Vite+ React+TS 模板），配置 Tailwind + shadcn/ui + Recharts。
2. 实现数据层（api/ws/store）与 4 个页面。
3. `intrax-dashboard` 接入 `rust-embed` + SPA fallback，删除 `page.rs`。
4. 加 `build.rs` 与 CI web 作业。
5. 更新 README（前端开发/构建说明）。

## 10. 风险

1. **构建耦合 Node**：`cargo build` 依赖 node+pnpm。缓解：build.rs 的包管理器回退链 + 清晰报错；`rerun-if-changed` 使其仅在必要时运行。
2. **cargo-dist 发布环境**：release runner 需 node+pnpm。缓解：GitHub runner 预装 Node，`corepack enable` 或用 `npx pnpm` 回退；README/CI 记明。
3. **Vite+ beta**：`vp` 仍在 beta；锁定 `vite-plus` 版本，CI 用 `setup-vp`。
4. **rust-embed 路径**：相对 `CARGO_MANIFEST_DIR`，跨平台需正斜杠；用单测守卫。
5. **实时渲染性能**：1s 推送 + 表/图重渲染。缓解：Zustand 选择器细粒度订阅、环形缓冲、`memo` 行组件。

## 11. 后续

- 暗色主题、管理写操作（配合后端新接口）、登录鉴权、告警配置。
