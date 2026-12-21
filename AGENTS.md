# AGENTS.md

本文件面向在 intrax 仓库工作的 AI 编码代理。开始改动前先阅读本文件、`README.md`
以及与本任务相关的 `docs/` 文档。详细版本开发与发布流程见
`docs/development-workflow.md`。

## 1. 仓库概览

- intrax 是 Rust workspace（edition 2024，MSRV 1.88）的内网穿透/反向隧道工具，
  支持 TCP、UDP/QUIC、HTTP、HTTPS，强制 mTLS。
- 主要 crate：
  - `crates/intrax-core`：协议帧/消息/TLV/配置/错误（无 I/O）
  - `crates/intrax-io`：TCP+TLS、QUIC、证书、转发、限额器、Linux kTLS/splice 快路径
  - `crates/intrax-control`：服务端会话/流、客户端重连、隧道注册、配置解析/写回
  - `crates/intrax-metrics`：计数、Prometheus、账本
  - `crates/intrax-dashboard*` / `crates/intrax-client-dashboard`：面板后端与共享前端嵌入
  - `server/`、`client/`：二进制入口
- `web/` 是 React 19 + TypeScript + Vite+ + Tailwind v4 + shadcn/ui 的共享 SPA。
- 根 `Cargo.toml` 的 `[workspace.package].version` 是唯一版本来源；workspace 依赖统一在
  `[workspace.dependencies]` 管理。

## 2. 必读约束

### 分支与提交

- 新版本、中大型功能必须从最新 `main` 新建分支（如 `feat/v0.3-linux-optimization`），
  不要直接堆在 `main`。
- 缺陷修复从 `main` 新建 `fix/<topic>` 分支；文档/构建改动可用 `docs/`、`build/` 分支。
- 小步及时提交并推送，不要长期保留大量未提交改动。
- 使用 Conventional Commits（如 `feat(io): ...`、`fix(ktls): ...`、`build(release): ...`）。
- 合并到 `main` 前必须完成本地验证；已发布 tag 不得移动，发布后问题走 patch 版本前向修复。
- 不要提交 token、私钥、私网测试机地址、代理配置等环境私有信息。

### 验证门禁

提交/合并/打 tag 前在本地执行（全部带 `--locked`）：

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check

cd web && npm run check && npm run test && npm run build && cd ..

cargo dist plan --tag=vX.Y.Z
cargo dist generate --check

# 发布前强制门禁（最终 SHA 的完整 CI 成功后运行；见“发布顺序”）
scripts/release-preflight.sh vX.Y.Z
```

- 不要等 CI 才发现格式、编译、lint、依赖或 dist 配置问题。
- macOS 本地不会编译/运行 `#[cfg(target_os = "linux")]` 模块；涉及 Linux 改动必须同步到
  Linux x86_64 测试环境执行 `cargo clippy --workspace --all-targets --locked -- -D warnings`
  与 `cargo test --workspace --locked`，并运行对应 `linux_ktls_*` 集成测试（需要内核
  `tls` 模块：`sudo modprobe tls`）。
- 涉及内核能力差异时遵循 `probe_basic`（基础握手/splice）与 `probe`（含在线 TX/RX 换钥）
  的分级；在不支持的内核上必须输出明确 skip 原因，不得把 skip 当作已通过验证。
- 报告结果时如实说明实际执行的命令、失败/跳过项和未完成门禁。

### 跨平台测试与 TOML 路径（强制）

- **禁止把文件系统路径直接写入 TOML 基本字符串（双引号）**：不得把
  `Path::display()`、`to_string_lossy()`、`certs.join(...).display()` 等直接作为 `format!`
  参数拼进包含 TOML 路径键（`tls_cert_path`/`tls_key_path`/`ca_cert_path`/`https_cert_path`/
  `https_key_path`/`client_cert_path`/`client_key_path`/`storage_dir`/`registry_file`/
  `ledger_dir`/`audit_log`/`dns_hook` 等）的双引号字符串；Windows 反斜杠会被 TOML 当作
  转义序列，v0.11.0/v0.11.1 曾因此连续出现 Windows CI 失败与补丁发布。
- 统一使用 `intrax_control::config_file::toml_path_value(&path)`（返回不含引号的 TOML
  转义值）或 `toml_basic_string_escape(&str)`；静态路径可用 TOML 单引号字面量 `'...'`
  （值不能含 `'` 或换行）。
- 需要平台绝对路径的测试（尤其用 `Path::is_absolute()` 校验的 `dns_hook`）必须按平台
  构造（Windows 盘符路径、Unix `/tmp/...`）；Unix 专属权限/执行位断言必须使用
  `#[cfg(unix)]`。
- 测试与实现不得依赖“连接被拒绝立即返回”这类平台相关的网络时序（Windows 上回环连接被拒
  约 2 秒才返回）；判断本地目标是否可达必须以显式结果为准（v0.11.3 起客户端在本地拨号成功后
  才打开数据流）。CI 的 `cargo test` 使用 `--no-fail-fast`，本地排查 Windows 失败时同样加上，
  避免一个失败掩盖后续失败。
- `crates/intrax-control/tests/toml_path_guard.rs` 会随 `cargo test --workspace` 扫描仓库并
  拦截上述危险插值，并拦截 `dns_hook` 硬编码 `"/...` 的 Unix 绝对路径字面量（它是唯一用
  `Path::is_absolute()` 校验的字段）；不得删除、跳过或放宽该守卫。新增 TOML/配置测试必须先在
  最终 SHA 的 Ubuntu/macOS/Windows CI 全绿后才能合并。

### 发布顺序（强制）

- 每个最终 commit SHA 只跑一次完整 CI，禁止在分支 push 和 `main` push 各重复跑一遍。
  固定顺序：
  1. 在功能/fix 分支正常开发和提交；普通 push 不触发 CI，先完成本地全量门禁；
  2. 冻结最终 SHA 后只触发一次完整跨平台 CI（含 Windows）。可执行
     `gh workflow run ci.yml --ref <final-branch>`，或把 draft PR 转为 ready for review
     触发 `ready_for_review`。修改代码后 final SHA 会变化，才需要为新 SHA 再跑一次；
  3. 该 SHA 的 CI 全部作业成功后，在本地用 **fast-forward** 把同一 SHA 合入 `main` 并推送。
     禁止 squash、rebase 或额外 merge commit，否则 SHA 会变化，CI 结果不能复用。
     `main` push 不再触发重复 CI；
  4. 在 `main` 上运行 `scripts/release-preflight.sh vX.Y.Z`（校验 tag 不存在、版本一致、
     精确 HEAD SHA 已有一条成功 CI，以及本地 Rust/前端/deny/dist/配置归档确定性）；
  5. 才允许 `git tag vX.Y.Z && git push origin vX.Y.Z`。
- 已发布 tag 不得移动/删除；坏 tag 只能 patch 前向修复，且每个 patch 也必须完整走上述
  门禁，禁止凭猜测连续补丁发布。

### 前端规则

- 前端必须使用 shadcn CLI 安装官方组件与 block（当前使用官方 `dashboard-01` block 和
  neutral 主题 tokens），不要手写仿 shadcn 组件、布局或自定义主题。
- 修改前端后必须运行 `npm run check`、`npm run test`、`npm run build`。
- 通过接口变更同步更新 `web/src/lib/api.ts` 与测试；共享 SPA 按 `/api/v1/meta` 角色渲染。

### 配置、文档与发布

- 配置字段/默认值变更必须同步更新 `crates/intrax-core/src/config.rs`、解析/写回逻辑、
  `packaging/server.toml.example`、`packaging/client.toml.example`、`README.md`、
  `docs/usage.md`。
- 中大型功能先在 `docs/superpowers/specs/` 写设计，验证实验记录在 `docs/experiments/`；
  不要把未验证能力默认启用。
- Linux 快路径配置 `[linux] ktls/zero_copy` 当前默认 `off`；在完成性能基准、ARM64 强制
  环境验证和默认值决策前不要改成默认 `auto`。
- 发布配置要点：
  - `dist-workspace.toml`：cargo-dist 0.31.0，`github-build-setup` 指向
    `.github/workflows/dist/build-setup.yml`（必须位于 `dist/` 子目录）；
  - 配置示例附件由 `scripts/package-config-examples.sh` 生成到
    `target/distrib-extra/`（不要写到 `target/distrib/`，否则 dist 复制时会把文件截断为 0）；
  - 附件只配置在 `server/Cargo.toml` 的 `[package.metadata.dist]` 中，同时列出
    `.tar.gz` 与 `.sha256`，避免在两个 app 下重复上传；
  - 生成归档需要 GNU tar（macOS 用 `TAR=gtar`）；连续两次生成必须 SHA-256 一致；
  - 推送 tag 后观察 `CI` 与 `Release` 全绿，并检查 Release 资产、校验和与归档 `VERSION`。
- 完整流程、检查清单和发布后事故处理见 `docs/development-workflow.md`。

### 环境相关

- 依赖下载或 GitHub 访问受限时，可使用本机环境已有的 HTTP/SOCKS 代理环境变量
  （例如 `HTTPS_PROXY`/`HTTP_PROXY`）；不要把代理地址和凭据写入仓库。
- 需要 Linux 实测时使用可用的 Linux 测试环境（如内网 PVE 测试机），只在本机指令中
  使用其地址，不要写入仓库文档或提交。
- 本地联调常用端口：Vite 前端 `5173`、服务端面板 `7500`、客户端面板 `7600`；
  Vite 将 `/api`、`/ws`、`/metrics` 代理到 `localhost:7500`。

## 3. 常用命令

```bash
# 本机构建
cargo build --locked -p intrax-server -p intrax-client

# 本地生成证书
./target/debug/intrax-server gencert ./certs

# 前端开发
cd web && npm ci && npm run dev -- --host 127.0.0.1

# Linux kTLS/splice 测试（Linux）
cargo test -p intrax-io --test linux_ktls_m0 --test linux_ktls_stream \
  --test linux_ktls_transport --test linux_ktls_faults \
  --test linux_ktls_splice_fallback --test linux_ktls_userspace_fallback \
  --test linux_ktls_rekey --locked -- --test-threads=1
cargo test -p intrax-control --test linux_ktls_splice_e2e --locked

# 发布前观察
gh workflow run ci.yml --ref <final-branch>
gh run list --limit 5
gh run watch <run-id> --exit-status
gh release view vX.Y.Z --json tagName,isDraft,isPrerelease,assets
```

## 4. 关键参考文档

- `README.md`：构建、配置、Linux 部署与发布概览
- `docs/usage.md`：完整使用指南与故障排查
- `docs/development-workflow.md`：版本开发、验证、发布与补丁流程
- `docs/roadmap.md`：架构与演进方向
- `docs/superpowers/specs/`：版本设计文档
- `docs/experiments/`：Linux 实测与验证报告
- `packaging/README.md`：配置示例与 systemd 部署说明
