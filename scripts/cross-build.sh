#!/usr/bin/env bash
# 交叉编译 intrax 服务端/客户端到 Linux（x86_64 与 aarch64），无需目标机工具链。
# 依赖：zig、cargo-zigbuild（见 docs/superpowers/plans/2026-08-25-intrax-leftovers.md）。
set -euo pipefail

TARGETS=("x86_64-unknown-linux-gnu" "aarch64-unknown-linux-gnu")
FEATURES="${FEATURES:-io-uring}"   # 可关闭：FEATURES= cargo zigbuild ...

for t in "${TARGETS[@]}"; do
  echo "==> zigbuild release for $t (features: ${FEATURES})"
  cargo zigbuild --release --target "$t" \
    -p intrax-server -p intrax-client \
    --features "$FEATURES"
done

echo "==> 产物："
for t in "${TARGETS[@]}"; do
  ls -lh "target/$t/release/intrax-server" "target/$t/release/intrax-client"
done
