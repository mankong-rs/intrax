# Changelog

本项目主要版本变更记录；详细设计/验证见 `docs/superpowers/specs/` 与 `docs/experiments/`。

## v0.6.2（2026-12-18）

v0.6.1 的 CI 修复补丁（发布资产与功能与 v0.6.1 一致）：

- 修复 Windows 测试环境 TOML 路径反斜杠转义转义导致的 `reload_updates_...tls_configs` 失败；
- 修复 CI `compat` job：将上一版本 server/client 二进制合并到同一目录后执行跨版本 smoke。

## v0.6.1（2026-12-18）

v0.6 系列首个正式发布补丁（包含 v0.6.0 全部功能，并修复 v0.6.0 release 执行问题）：

- **发布修复**：私有组织仓库不支持 GitHub artifact attestations，移除 `github-attestations` 配置并重新生成 release workflow；
  CI 跨版本 compat job 改用带 `GITHUB_TOKEN` 的 `gh release download` 下载上一版本私有 Release 资产；
  修复 Windows 构建 `#[cfg(unix)]` 函数 dead_code 警告。
- **客户端身份绑定**：`[identity] bind = "off|warn|enforce"` + `client_id` ↔ 叶子证书 SHA-256 指纹；错误码 11；默认 off 兼容。
- **面板多角色**：`[[dashboard_tokens]]`（viewer/admin），legacy token 为 admin；`/api/v1/auth`；viewer 写操作 403；审计真实 actor；前端角色徽标与禁用。
- **证书/Token 热轮换**：服务端 reload/SIGHUP 热替换 TLS/HTTPS/CA/注册 token/identity/面板 tokens/alerts；客户端 SIGHUP 凭据重载并重连；QUIC 需重启。
- **主动告警**：Webhook JSON（HTTP/HTTPS）+ SMTP（STARTTLS/TLS/none），证书/重载/审计写入事件、冷却去重、重试、有界队列与 Prometheus 指标。
- **备份恢复与数据面**：`backup/restore` 目录包 + manifest/sha256/路径安全；配额下调与取消释放预留测试；benchmark matrix/shortconn 脚本。
- **发布工程与 E2E**：CHANGELOG Release Notes workflow、Playwright 浏览器 E2E、旧后端兼容回归、CI 跨版本矩阵。
- 已知限制：Linux §7.2 完整性能门禁未完成，`[linux] ktls/zero_copy` 默认保持 `off`。

## v0.6.0（2026-12-18）

安全边界、热轮换、主动告警与发布工程：

- **客户端身份绑定**：`[identity] bind = "off|warn|enforce"` + `client_id` ↔ 叶子证书 SHA-256 指纹；`warn` 审计/指标，`enforce` 拒绝（错误码 11）；`SessionInfo` 暴露 `client_cert_fingerprint`；默认 off 兼容。
- **面板多角色**：`[[dashboard_tokens]]`（name/role/token，`viewer|admin`），legacy `dashboard_token` 视为 admin；`/api/v1/auth`；viewer 只读，写操作 403；审计记录真实 actor；前端顶栏角色徽标与 viewer 写操作禁用。
- **证书/Token 热轮换**：服务端 reload/SIGHUP 热替换 TLS/HTTPS/CA 证书、控制面注册 token、identity、面板 tokens、alerts（新连接生效、旧连接保持，失败保留旧态，共享证书列表与 `/readyz` 同步）；客户端 SIGHUP 重载证书/token/面板 tokens 并重连；QUIC 证书热轮换需重启（文档说明）。
- **主动告警**：`[alerts]` 支持 Webhook JSON（HTTP/HTTPS）与 SMTP（STARTTLS/TLS/none、AUTH LOGIN，密码仅 env/file）；证书临期/过期/解析失败、配置重载失败、审计写入错误事件；有界队列、冷却去重、重试与 Prometheus 指标；支持热更新。
- **备份恢复 CLI**：`intrax-server backup/restore` 目录包（manifest + sha256 + ledger/audit，不含秘密），校验/路径安全/原子写入，拒绝非空目标（`--force` 覆盖）；恢复后服务可启动读取。
- **数据面与基准**：配额下调在途 chunk 边界与取消释放预留测试；`scripts/bench-linux-fastpath-matrix.py` 矩阵/重复/soak 编排（默认值仍 `off`，完整 §7.2 门禁未完成）。
- **发布工程与测试**：CHANGELOG Release Notes 自动更新 workflow、Playwright 浏览器 E2E（角色/System/审计导出/旧后端降级）、旧后端 Vitest 回归、CI 跨版本二进制矩阵、GitHub artifact attestations。

## v0.5.0（2026-12-18）

生产可靠性与运维加固：

- **客户端观测**：客户端 fastpath 真实 flows/fallbacks 计数、System API 与 `/metrics`（连接状态/重连/RTT/uptime/fastpath/build_info）补齐。
- **限额热更新**：策略版本 `watch` 唤醒正在等待的 `LimitedRead`/splice pacer，调整/取消限速立即生效。
- **审计治理**：`audit_max_bytes`（默认 64 MiB，0 关闭）与 `audit_max_files`（默认 5，1..=100）按大小轮转；启动回填备份环；新增 `/api/v1/audit/export`（CSV/JSONL）与 Audit 页导出按钮。
- **深度就绪**：server/client `/readyz` 检查 config/ledger/audit/certificates 或 config/endpoint/certificates，返回 200/503 JSON；`/healthz` 保持轻量 200。
- **协议兼容**：新增 v1.1（无 v1.2 元数据）握手与会话注册回归测试；真实 v0.4.0 ↔ v0.5.0 双向二进制混跑 smoke 通过。
- **证书到期**：解析叶子证书有效期并在 System/UI、启动 warning、Prometheus 指标与 `/readyz` 暴露；30 天内临期告警，过期/不可读使 readyz 503。
- **安全韧性**：Web 面板鉴权失败按来源 IP 60 秒内 10 次失败封禁 60 秒（429 + `Retry-After`）；控制端口握手 token 失败按对端 IP 同样限速（HelloResponse 错误码 10，指标 reason=`rate_limit`）。
- **存储与前端**：账本/审计存储占用 System/UI + Prometheus 指标；页面按路由懒加载拆包，主入口 JS 由 ~1,009 kB 降至 ~467 kB。
- **基准工具**：新增 `scripts/bench-linux-fastpath.py` 可复现 Linux 快路径基准脚本（短时 smoke 已验证各模式与指标采集；完整 §7.2 门禁未完成前 `[linux]` 默认仍为 `off`）。

## v0.4.0（2026-12-18）

可观测性与 Web 运维面板丰富化：BuildInfo/协议 v1.2 版本与平台 TLV、`/api/v1/system`、`/api/v1/tunnels`、Linux 探针能力细分、System 页面、版本徽标与增强面板。

## v0.3.1（2026-12-18）

修复 ARM64 旧内核在线换钥 `EBUSY` 导致的 kTLS 探针误判，拆分 `probe_basic`/`probe` 并在不支持内核上安全回退用户态。

## v0.3.0（2026-12-18）

Linux 数据面加速：kTLS TLS1.3 record driver、双向 `splice(2)` 零拷贝 relay、用户态 unbuffered 回退、运行期 splice→copy 降级、双作用域原子配额与热限速；配置默认 `off`。

## v0.2.0（2026-12-18）

可运营基础：稳定 `client_id`、配额/限速双作用域、账本报表、审计日志、Web 面板 `dashboard-01` 迁移与事项运维 API。
