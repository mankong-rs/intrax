# intrax 版本开发与发布流程

本文把 intrax 的版本规划、分支提交、本地验证、Linux 实测、前端协作和
cargo-dist 发布固化为可重复执行的流程。版本发布前按本文逐项执行，避免把问题留到
发布之后。

相关文档：[README](../README.md) · [使用指南](usage.md) · [协议参考](protocol.md) · [路线图](roadmap.md) · [安全策略](../SECURITY.md) · [贡献指南](../CONTRIBUTING.md) · [变更日志](../CHANGELOG.md)

---

## 1. 分支与提交模型

### 1.1 分支约定

- `main` 始终是可构建、可发布的稳定分支；不要在 `main` 上直接开发新版本或较大改动。
- 新版本 / 中大型功能从最新 `main` 新建分支：`feat/vX.Y-<topic>`（如
  `feat/v0.15-client-enrollment`）。
- 缺陷修复从 `main` 新建分支：`fix/<topic>`（如 `fix/ktls-rekey-probe`）。
- 纯文档 / 构建配置改动可用 `docs/<topic>`、`build/<topic>` 分支。
- 合并前先同步 `main`；允许时使用 fast-forward 保持线性历史。已发布 tag 不得移动或
  强制重写；发现问题按补丁版本前向修复（例如 v0.3.0 → v0.3.1）。

### 1.2 提交粒度与信息

- 小步提交，完成一个可验证的子目标就提交并推送，避免长期堆积未提交改动。
- 使用 Conventional Commits 前缀并带作用域，例如：
  - `feat(io): ...`、`fix(ktls): ...`、`feat(config): ...`
  - `build(release): ...`、`chore(release): ...`
  - `docs: ...`、`test(...): ...`
- 提交正文简要说明行为变化、验证方式和已知限制；一次提交尽量只包含一个主题。
- 不提交私网 IP、测试机地址、token、私钥、本地代理配置等环境私有信息。

### 1.3 版本号约定

- 版本号唯一来源：根 `Cargo.toml` 的 `[workspace.package].version`；所有 crate 使用
  `version.workspace = true`。
- 升版本时同时更新 `Cargo.lock`（`cargo check --workspace --all-targets --offline`
  或等价命令），并使用 `--locked` 验证。
- 版本号采用 SemVer：`MAJOR.MINOR.PATCH`；对外发布 tag 为 `vX.Y.Z`（轻量 tag，与
  现有 v0.2.0/v0.3.x 一致）。

---

## 2. 版本开发流程

### 阶段 0：需求与设计

1. 明确目标、非目标、验收标准和里程碑门禁。
2. 中大型改动先在 `docs/superpowers/specs/` 写下设计（文件名：
   `YYYY-MM-DD-vX.Y-<topic>-design.md`），包括：
   - 现状与约束、配置开关及默认值；
   - 状态机、失败/回退边界、安全限制；
   - 测试矩阵、性能/资源预算、发行交付物。
3. 需要验证的关键技术假设先做可独立运行的实验，报告放入
   `docs/experiments/YYYY-MM-DD-...md`，不要把未验证的能力默认打开。

### 阶段 1：建立分支与任务拆分

```bash
git checkout main
git pull --ff-only origin main
git checkout -b feat/vX.Y-<topic>
```

- 按设计里程碑拆成可独立提交/验证的任务。
- 先改配置模型、类型和测试，再接入生产路径；涉及行为变化的改动同步更新文档。
- 每个里程碑结束运行最小验证集并提交推送。

### 阶段 2：实现与单元/集成测试

- Rust workspace 依赖版本与共用特性统一放在根 `Cargo.toml` 的
  `[workspace.dependencies]`，成员 crate 用 `{ workspace = true }` 继承。
- 所有构建/测试命令带 `--locked`，保持 `Cargo.lock` 可复现。
- 新行为必须配测试；Linux 专属模块放在 `#[cfg(target_os = "linux")]` 下，并在 Linux
  上真实编译与运行，不能只在 macOS/Windows 编译通过就认为完成。
- 涉及失败回退、配额、并发、协议边界的改动，需要故障注入/端到端测试，而不仅是
  路径覆盖。
- 配置变更同步更新：
  - `crates/intrax-core/src/config.rs` 与解析/写回逻辑
  - `packaging/server.toml.example` / `packaging/client.toml.example`
  - `README.md`、`docs/usage.md`
- 可观测性变更同步增加 Prometheus 指标与测试。

### 阶段 3：文档与示例同步

版本交付前确认：

- [ ] `README.md` 与 `docs/usage.md` 的配置字段、默认值、限制、排障与发布说明一致
- [ ] `packaging/` 示例配置与 systemd 单元可用且与服务端/客户端配置解析一致
- [ ] 设计文档/实验报告记录最终实现与未完成门禁
- [ ] 版本号、示例归档内 `VERSION` 与 tag 一致

---

## 3. 本地验证门禁

提交合并或打 tag 前，必须在本地执行以下检查；发布与测试不再依赖 GitHub-hosted CI：

```bash
# Rust 格式、静态检查与测试
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast

# 依赖与供应链（需要 cargo-deny；Linux 上可运行，其他平台可按环境执行）
cargo deny check

# 前端
cd web
npm run check
npm run test
npm run build
cd ..

# cargo-dist 配置与产物规划
cargo dist plan --tag=vX.Y.Z
cargo dist generate --check
```

要求：

- 所有检查必须实际通过；不能把 skip/未运行当作通过，必须在结论中说明。
- macOS 本地不会编译/运行 `cfg(target_os = "linux")` 模块，涉及 Linux 改动必须额外在
  Linux 环境验证（见第 4 节）。
- 涉及依赖/特性/平台条件编译改动时，运行 `scripts/release-local.sh`（或发布 preflight）
  实际编译并打包五个目标；Windows/Linux 运行语义改动还需在对应环境实测。

---

### 3.1 跨平台测试夹具与 TOML 路径禁令

- 禁止把 `Path::display()`/`to_string_lossy()` 或 `join().display()` 直接拼进 TOML
  基本字符串（双引号）：Windows 反斜杠会被 TOML 解释为转义序列（如 `\U` 非法转义），
  导致 Windows 测试失败或路径值变化。必须使用
  `intrax_control::config_file::toml_path_value(&path)` /
  `toml_basic_string_escape(&str)`，或使用 TOML 单引号字面量 `'...'`（值中不能含单引号/换行）。
- 需要平台绝对路径的断言按平台生成（Unix `/tmp/...`，Windows `C:\...`）；Unix 文件
  权限/可执行位测试用 `#[cfg(unix)]` 标记。
- `crates/intrax-control/tests/toml_path_guard.rs` 在 `cargo test --workspace` 中扫描仓库
  并阻止危险插值；不得删除或放宽。新增 TOML/配置测试必须先在本地完整测试通过，并通过
  `scripts/release-local.sh` 验证 Windows/Linux/macOS 五目标可编译打包后再合并或发布。

## 4. Linux 平台与快路径专项验证

修改 `crates/intrax-io/src/linux/`、`tcp` 数据连接、限额器或 Linux 配置时，除常规
检查外还需完成：

1. 在 Linux x86_64 测试环境（现有环境为内网 PVE 测试机，具体地址不写入仓库）同步
   源码，执行：
   ```bash
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked --no-fail-fast
   ```
2. 运行 kTLS/splice 集成测试（内核需加载 `tls` 模块：`sudo modprobe tls`）：
   ```bash
   cargo test -p intrax-io \
     --test linux_ktls_m0 \
     --test linux_ktls_stream \
     --test linux_ktls_transport \
     --test linux_ktls_faults \
     --test linux_ktls_splice_fallback \
     --test linux_ktls_userspace_fallback \
     --test linux_ktls_rekey \
     --locked -- --test-threads=1
   cargo test -p intrax-control --test linux_ktls_splice_e2e --locked
   ```
3. 关注内核能力差异：
   - 启动探针 `probe()` 同时验证基础 kTLS 与 TX/RX 在线换钥；旧内核重复
     `setsockopt(TLS_TX/TLS_RX)` 返回 `EBUSY` 时会禁用 kTLS 并回退用户态。
   - 测试中 `probe_basic` 用于基础握手/splice 用例，`probe` 用于 KeyUpdate/
     `EKEYEXPIRED` 用例；能力缺失时必须打印明确 skip 原因，预期支持环境上不得 skip。
   - 新增内核特性需在 x86_64 与 ARM64（真实主机或 ARM runner）验证，并区分
     “内核不支持”与“测试失败”。
4. 用真实二进制做一次冒烟：两端 `[linux] ktls="auto" zero_copy="auto"` 启动，确认日志
   出现 `linux fastpath probe: ktls=true splice=true`，并通过公网端口收发一段大 payload。
5. 涉及发行附件时验证确定性归档与 systemd 单元：

```bash
TAR=tar sh scripts/package-config-examples.sh
tar -tzf target/distrib-extra/intrax-config-examples.tar.gz
tar -xOzf target/distrib-extra/intrax-config-examples.tar.gz intrax-config-examples/VERSION
systemd-analyze verify packaging/intrax-server.service packaging/intrax-client.service
```

---

## 5. 前端开发规范

- 前端位于 `web/`（React 19 + TypeScript + Vite+ / Tailwind v4 + shadcn/ui）。
- **必须使用 shadcn CLI 安装官方组件与 block 模板**（如 `dashboard-01`），使用官方
  neutral 主题 tokens；不要手写仿 shadcn 的组件、布局或自定义主题。
- 修改前端后运行 `npm run check`、`npm run test`、`npm run build`。
- 前端构建产物由 `crates/intrax-dashboard-web/build.rs` 在输入变化时自动重建；
  本地 Vite 开发代理默认将 `/api`、`/ws`、`/metrics` 转发到 `localhost:7500`。
- 客户端/服务端共用一个 SPA，按 `/api/v1/meta` 的角色渲染；修改接口时同步更新
  `web/src/lib/api.ts` 与相关测试。

---

## 6. 发布流程（cargo-dist 0.31.0）

### 6.1 版本与文档准备

1. 确认功能分支上所有变更与本地门禁通过，工作区干净。
2. 修改根 `Cargo.toml` 版本号（例如 `0.3.1`），更新 `Cargo.lock`。
3. 更新 `README.md` / `docs/usage.md` 中示例 tag、变更说明与已知限制；如为补丁版本，
   说明修复内容与兼容性影响。
4. 执行第 3、4 节全部门禁，将最终提交 fast-forward 合入 `main` 并推送，然后运行
   `scripts/release-preflight.sh vX.Y.Z`。该脚本在本地完成 Rust/前端/deny/dist/配置归档
   门禁，并调用 `scripts/release-local.sh` 实际构建、打包五个发行目标。

### 6.2 配置示例附件约定

- 由 `scripts/package-config-examples.sh` 生成：
  - `target/distrib-extra/intrax-config-examples.tar.gz`
  - `target/distrib-extra/intrax-config-examples.tar.gz.sha256`
- 归档包含 `VERSION`、server/client 配置示例、两个 systemd 单元与 `packaging/README.md`。
- **构建脚本写入 `target/distrib-extra/`，不要写 `target/distrib/`**：cargo-dist 会把
  外部产物复制到 `target/distrib/`，若源与目标同路径会把文件截断为 0 字节。
- 附件配置只放在 `server/Cargo.toml` 的 `[package.metadata.dist]` 中，确保发布资产里
  只出现一份；同时列出 `.tar.gz` 与 `.sha256` 两个产物。
- 脚本需要 POSIX sh + Python 3 + GNU tar + gzip；macOS 本地可用
  `brew install gnu-tar` 后 `TAR=gtar sh scripts/package-config-examples.sh`。
- 连续执行两次归档应得到相同 SHA-256。

### 6.3 发行工作流配置约束

- 仓库不使用 GitHub-hosted CI 或自动 Release 构建。`.github/workflows/ci.yml` 与
  `.github/workflows/release.yml` 已移除；GitHub Actions 仅保留可选的发布后说明/签名与
  基准辅助流程，测试和发行构建一律在本地完成。
- `dist-workspace.toml` 使用 `hosting = "github"` 生成安装脚本下载地址，不设置
  `ci = "github"`/`github-attestations`/`github-custom-runners`。
- 发布构建由 `scripts/release-local.sh` 驱动：
  - macOS x86_64/AArch64 使用本机 Rust 交叉/原生编译；
  - Linux x86_64/AArch64 使用 `cargo-zigbuild` + Zig；
  - Windows x86_64 MSVC 使用 `cargo-xwin` + `llvm-ar`（`rustup llvm-tools`）。
- 每个目标的 `cargo-dist` JSON manifest 必须先写入临时文件，成功后再移动到
  `target/distrib/<target>-dist-manifest.json`；直接把 stdout 重定向到
  `target/distrib/*-dist-manifest.json` 会让 `dist` 读到空文件并报 JSON EOF 错误。
- 本地产物输出到 `target/release-local/vX.Y.Z/`，由脚本校验 28 个资产及校验和后再上传。

### 6.4 合并、打 tag 与本地发布

不再等待 GitHub runner。顺序固定：

```bash
# 1) 在功能/fix 分支完成开发和本地门禁，fast-forward 合入 main
git checkout main
git pull --ff-only origin main
git merge --ff-only feat/vX.Y-<topic>
git push origin main

# 2) 本地全量门禁 + 五目标 release 构建打包；失败则禁止打 tag
scripts/release-preflight.sh vX.Y.Z

# 3) 创建并推送版本 tag（不会触发 GitHub 构建）
git tag vX.Y.Z
git push origin vX.Y.Z

# 4) 复用已校验的本地产物创建/更新 GitHub Release
scripts/release-local.sh vX.Y.Z --skip-build --publish
```

- `scripts/release-local.sh` 只写 `target/` 下的产物，不修改源码树；`--publish` 要求
  工作区干净、`HEAD` 恰为目标 tag 且 tag 已推送到 `origin`。
- 本地 macOS 构建环境依赖见 README 第 9 节（Zig、`cargo-zigbuild`、`cargo-xwin`、
  `cargo-dist 0.31.0`、`llvm-tools`、GNU tar）。
- 违反顺序导致坏 tag 时：不移动/删除已发布 tag，按 patch 前向修复，并同样完成本地
  preflight、五目标构建和本地发布。

### 6.5 发布后验收

1. `scripts/release-local.sh vX.Y.Z --publish` 成功并通过 28 个资产的校验和与归档内容检查。
2. `gh release view vX.Y.Z --json tagName,isDraft,isPrerelease,assets` 检查：
   - Linux x86_64/ARM64、macOS x86_64/ARM64、Windows 二进制及 `.sha256` 齐全；
   - installer、`source.tar.gz`、`sha256.sum`、`dist-manifest.json` 齐全；
   - `intrax-config-examples.tar.gz` 与 `.sha256` 各只有一份；
   - 下载归档确认 `VERSION` 与 tag 一致。
3. 记录发布结果、已知限制与回滚方式（见 `docs/experiments/` 或发布说明）。默认关闭的
   实验能力必须在文档中明确标注。

### 6.6 发布后发现问题的处理

- **不移动、不删除已发布 tag，不覆盖已发布二进制资产。**
- 在 `main` 上新建 `fix/<topic>` 分支修复并补回归测试；验证通过后升 patch 版本
  （如 `0.3.1`），按第 6 节流程发布新 tag，并在发布说明中写明与上一版本的差异和
  回滚建议。
- v0.3.0 → v0.3.1 即为此流程案例：ARM64 测试发现旧内核 kTLS 在线换钥返回 `EBUSY`，
  修复启动探针与测试能力分级后补发 v0.3.1。

---

## 7. 发布前检查清单（可直接复制）

- [ ] 功能分支已合并到 `main`，工作区干净
- [ ] 设计/实验/限制/文档已更新
- [ ] `cargo fmt --all --check`、`clippy -D warnings`、`cargo test --workspace --locked --no-fail-fast`
- [ ] `cargo deny check`
- [ ] `web`: `npm run check` / `npm run test` / `npm run build`
- [ ] Linux x86_64/ARM64 相关测试与真实二进制冒烟（如涉及相应模块）
- [ ] `cargo dist plan --tag=vX.Y.Z` 与 `cargo dist generate --check`
- [ ] 配置示例归档确定性、`VERSION`、`.sha256`、systemd verify
- [ ] 版本号、`Cargo.lock`、README/usage 示例 tag 一致
- [ ] `scripts/release-preflight.sh vX.Y.Z` 通过（含五目标本地 release 构建打包）
- [ ] tag 已推送，`scripts/release-local.sh vX.Y.Z --skip-build --publish` 上传成功
- [ ] GitHub Release 28 项资产与校验和验收通过，记录已知限制
