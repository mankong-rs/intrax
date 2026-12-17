# Changelog

本项目主要版本变更记录；详细设计/验证见 `docs/superpowers/specs/` 与 `docs/experiments/`。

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
