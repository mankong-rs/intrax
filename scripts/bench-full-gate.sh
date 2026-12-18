#!/usr/bin/env sh
# 完整 §7.2 性能门禁编排（需在 Linux 测试机执行，需支持在线换钥的内核才能比较 kTLS/splice）。
# 默认参数：60s x 5 重复、1/32/128 并发、download/upload/bidirectional/latency/shortconn、
# userspace/ktls_copy/splice（矩阵脚本默认使用 Rust 负载端 bench-run.py），
# 并追加 128 并发 1800s download soak。只产出测量 JSON，不自动修改任何默认值。
set -eu

bin_dir="${1:-target/release}"
out="${2:-bench-full-gate.json}"
modes="${MODES:-userspace,ktls_copy,splice}"
mux="${MUX:-off}"
repeats="${REPEATS:-5}"
seconds="${SECONDS:-60}"
soak_seconds="${SOAK_SECONDS:-1800}"

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

python3 scripts/bench-linux-fastpath-matrix.py \
  --bin-dir "$bin_dir" \
  --modes "$modes" \
  --workloads download,upload,bidirectional,latency,shortconn \
  --connections 1,32,128 \
  --repeats "$repeats" \
  --seconds "$seconds" \
  --warmup 10 \
  --mux "$mux" \
  --soak \
  --soak-seconds "$soak_seconds" \
  --out "$out"

echo "full gate matrix written to $out"
echo "note: review inconclusive entries (mode/effective assertions) before drawing conclusions;"
echo "      [linux] ktls/zero_copy defaults remain off until the full gate is documented and accepted."
