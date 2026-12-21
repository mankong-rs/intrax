# 单次 CI 发布流程调整

## 问题

旧流程对同一个 commit SHA 重复消耗完整 CI：

1. 功能或修复分支每次 push 都触发 Ubuntu、macOS、Windows、ARM64、web、web e2e、io-uring、cross-version 与构建矩阵；
2. 分支 CI 全绿后 fast-forward 到 `main`，`main` push 又对完全相同的 SHA 再跑一遍；
3. 每个修正提交都会重复第 1 步，导致发版时间大量花在等待重复 CI。

## 新流程

`.github/workflows/ci.yml` 现在只在两种情况下运行：

- 对最终分支执行 `workflow_dispatch`；
- 指向 `main` 的 draft PR 转为 ready for review 时运行 `ready_for_review`。

普通分支 push 和 `main` push 均不触发 CI。工作流使用 concurrency group 和
`cancel-in-progress: true`，同一 PR 或分支上新的显式运行会取消旧运行。

固定发布顺序：

```bash
# 1. 在开发分支完成开发与本地门禁。普通 push 不跑 CI。
git push origin feat/vX.Y-<topic>

# 2. 冻结最终 commit SHA，只为它触发一次完整 CI（或把 draft PR 转为 ready）
gh workflow run ci.yml --ref feat/vX.Y-<topic>
gh run list --limit 5
gh run view <run-id> --json status,conclusion,jobs

# 3. CI 全绿后用 fast-forward 把同一 SHA 合入 main；禁止 squash/rebase/merge commit
git checkout main
git pull --ff-only origin main
git merge --ff-only feat/vX.Y-<topic>
git push origin main

# 4. main 上不再重复 CI。preflight 校验精确 HEAD SHA 已有成功 CI，并复跑本地门禁
scripts/release-preflight.sh vX.Y.Z

# 5. 创建并推送 tag，触发 Release
git tag vX.Y.Z
git push origin vX.Y.Z
```

## 安全边界

- 最终分支 SHA 与 `main` 上发布 SHA 必须完全相同，这是复用一次 CI 结果的前提；
- `scripts/release-preflight.sh` 通过 GitHub API 查询当前 `HEAD_SHA` 对应的 `ci.yml`
  记录，并要求至少存在一条 `status=completed, conclusion=success` 的运行。找不到时拒绝打 tag；
- 任何代码或文档提交都会改变 SHA，必须为新的最终 SHA 再触发一次 CI；
- squash、rebase 或 GitHub merge commit 会改变 SHA，CI 结果不能复用，preflight 会拦截；
- tag 仍只能在本流程完成后创建，已发布 tag 不移动、不删除。

## 验证

- `bash -n scripts/release-preflight.sh`；
- 工作流 YAML 解析通过；
- `scripts/release-preflight.sh v0.18.0` 在最终 `main` `6e004dc` 上通过，并确认该精确 SHA 已有
  `workflow_dispatch` 成功记录；
- 本次流程调整自身与 v0.18.0 发布共用同一个最终 SHA，只触发一次完整 CI（run `50909306924`，11/11 成功）；
- v0.18.0 tag 指向该 SHA，Release run `50912165258` 全绿、28 个资产且配置归档校验通过。
