# 发布流程复盘：Windows TOML 路径与先打 tag 问题（2026-12-19）

## 现象

- v0.11.0 推送 tag 后 Release 成功，但 CI `test (windows-latest)` 失败：
  `client/main.rs`、`server/main.rs` 的 `config validate` 单测把 Windows 路径的
  `Path::display()` 直接拼进 TOML 双引号字符串（`\U...` 被 TOML 当非法转义）。
- 按“不移动 tag”规则补发 v0.11.1，但同批测试中 `config_file` 的 DNS-01 测试仍硬编码
  Unix 绝对路径 `/usr/local/bin/hook`（Windows `Path::is_absolute()` 为 false），
  Windows CI 再次失败；随后又补发 v0.11.2。
- 连续两个不必要的补丁 tag 源于：本地 macOS 门禁通过后**先推 tag、才等 CI**，且未在
  首次补丁前系统扫查同类跨平台测试夹具。

## 根因

1. 缺少跨平台测试夹具规则与自动守卫：路径未转义写入 TOML 基本字符串、Unix 绝对路径
   假设被带入 Windows 测试。
2. 发布顺序错误：`git push origin main` 后立即 `git tag/push`，没有等待 main CI 的
   `test (windows-latest)` 结果；分支推送在当时也不触发 CI，问题直到 main/tag 后才暴露。
3. 补丁发布没有先做同类问题全量扫描，导致连续补丁。

## 已落地的改进

- 代码规范（`AGENTS.md`、`docs/development-workflow.md`、`CONTRIBUTING.md`）：强制使用
  `intrax_control::config_file::toml_path_value`/`toml_basic_string_escape`，或 TOML 单引号
  字面量；禁止把 `Path::display()`/`to_string_lossy()` 直接拼入 TOML 路径基本字符串；
  平台绝对路径按 `cfg!(windows)` 构造，Unix 专属断言加 `#[cfg(unix)]`。
- 自动守卫：`crates/intrax-control/tests/toml_path_guard.rs` 随 `cargo test --workspace`
  扫描仓库并拦截危险插值，附带正反例自测。
- CI：`.github/workflows/ci.yml` 对 `feat/**`、`fix/**` 分支推送也运行三平台 CI。
- 发布门禁：新增 `scripts/release-preflight.sh vX.Y.Z`，校验 tag 不存在、版本一致、
  当前 main CI（含 Windows）全部成功、本地 fmt/clippy/test/deny/前端/dist/配置归档
  确定性，并在文档中固定“分支 CI 全绿 → 合并 main → main CI 全绿 → preflight → tag”的顺序。

## 后续补充：v0.11.2 仍未通过（2026-12-19）

- v0.11.2 的 CI 与 Release、以及 main `0e5c47c` 的 CI 都在 Windows 的
  `v011_lb_e2e::tcp_group_round_robin_member_leave_and_active_health` 失败；TOML 路径类用例已全部通过。
- 这次不是夹具问题而是产品缺陷：客户端先打开数据流再拨号本地目标，TCP 主动探测把“打开后
  150ms 内无数据”判为健康。Linux/macOS 上连接被拒会立即返回 EOF 所以碰巧正确；Windows 上
  连接被拒约 2 秒才返回，探测恒判健康。后端“不可达/拨号挂起”在所有平台都会误判。
- 为什么前两个补丁没发现：`cargo test` 在第一个失败的测试二进制处停止，Windows 作业每次只
  暴露“下一个”失败；前两次补丁修的都是排在它前面的用例。
- 改进：
  - 修复根因（v0.11.3：客户端先拨号成功再开数据流），并新增在旧代码上会失败的回归测试；
  - CI 的 `cargo test` 改为 `--no-fail-fast`，一次运行暴露全部失败的测试二进制；
  - 补丁也先走 `fix/**` 分支的三平台 CI，全绿后才合并 main；打 tag 前停下等确认，不再连续补发。

> 2026-12-21 更新：上面的“分支 CI → main CI → preflight”是历史流程。该流程会让同一
> commit SHA 在分支 push 和 fast-forward 后的 `main` push 各跑一次完整 CI。当前已改为
> 最终 SHA 只触发一次完整 CI、fast-forward 保持 SHA、preflight 核验精确 SHA 的成功记录，
> 见 [单次 CI 发布流程](2026-12-21-single-run-ci-release-process.md)。
