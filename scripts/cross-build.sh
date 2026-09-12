#!/usr/bin/env bash
# 交叉编译 intrax 服务端/客户端到 Linux（x86_64 与 aarch64），无需目标机工具链。
# 依赖：zig、cargo-zigbuild（见 docs/superpowers/plans/2026-08-25-intrax-leftovers.md）。
set -euo pipefail

TARGETS=("x86_64-unknown-linux-gnu" "aarch64-unknown-linux-gnu")
# feature 定义在 intrax-io；用 `pkg/feature` 语法在选择二进制时启用。
FEATURES="${FEATURES:-intrax-io/io-uring}"   # 可关闭：FEATURES= scripts/cross-build.sh

for t in "${TARGETS[@]}"; do
  echo "==> zigbuild release for $t (features: ${FEATURES})"
  if [ -n "$FEATURES" ]; then
    cargo zigbuild --release --target "$t" \
      -p intrax-server -p intrax-client \
      --features "$FEATURES"
  else
    cargo zigbuild --release --target "$t" -p intrax-server -p intrax-client
  fi
done

echo "==> 产物："
for t in "${TARGETS[@]}"; do
  ls -lh "target/$t/release/intrax-server" "target/$t/release/intrax-client"
done
