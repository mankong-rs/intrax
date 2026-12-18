#!/usr/bin/env python3
"""比较两次基准矩阵结果，回归超阈值时退出非 0（不修改任何默认值）。

用法：
  python3 scripts/bench-compare.py --current bench-matrix.json --baseline baseline.json

默认门槛（可通过参数调整）：
- shortconn p50/p99 与 CPU/request：较基线回归不超过 10%/15%/10%
- shortconn max fd：不得高于基线（允许绝对增量 0）
- 其它 workload 吞吐：较基线下降不超过 5%，CPU 秒/GiB 回归不超过 10%
- inconclusive（请求模式未实际生效，如旧内核 kTLS 回退）条目不参与比较并给出 warning
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--current", required=True)
    p.add_argument("--baseline", required=True)
    p.add_argument("--max-p50-regression", type=float, default=0.10)
    p.add_argument("--max-p99-regression", type=float, default=0.15)
    p.add_argument("--max-cpu-regression", type=float, default=0.10)
    p.add_argument("--max-throughput-regression", type=float, default=0.05)
    p.add_argument("--max-fd-increase", type=int, default=0)
    p.add_argument("--out", default="")
    return p.parse_args()


def load_results(path: str):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return data.get("results", [])
    if isinstance(data, list):
        return data
    raise ValueError("unexpected benchmark JSON shape")


def entry_key(e: dict) -> tuple:
    return (e.get("mode"), e.get("workload"), int(e.get("connections", 0)), e.get("mux", "off"))


def ratio(cur, base):
    if cur is None or base is None:
        return None
    if base == 0:
        return 0.0 if cur == 0 else float("inf")
    return (cur - base) / base


def main() -> int:
    args = parse_args()
    if not Path(args.current).is_file() or not Path(args.baseline).is_file():
        print("current/baseline benchmark JSON not found", file=sys.stderr)
        return 2
    cur = load_results(args.current)
    base = load_results(args.baseline)
    by_key = {entry_key(e): e for e in base}
    violations = []
    warnings = []
    checked = 0
    skipped_inconclusive = 0
    for c in cur:
        key = entry_key(c)
        if c.get("inconclusive"):
            skipped_inconclusive += 1
            warnings.append(f"skip inconclusive {key}: {c.get('inconclusive_reason')}")
            continue
        b = by_key.get(key)
        if not b:
            warnings.append(f"no baseline entry for {key}")
            continue
        if b.get("inconclusive"):
            warnings.append(f"baseline entry inconclusive for {key}: {b.get('inconclusive_reason')}")
            continue
        checked += 1
        label = f"{key[0]}/{key[1]}/c={key[2]}/mux={key[3]}"
        checks = []
        if c.get("workload") == "shortconn":
            checks.extend(
                [
                    ("p50_ms", "latency_p50_ms", args.max_p50_regression),
                    ("p99_ms", "latency_p99_ms", args.max_p99_regression),
                    ("cpu_ms_per_request", "cpu_ms_per_request", args.max_cpu_regression),
                ]
            )
            cf, bf = c.get("max_fds"), b.get("max_fds")
            if cf is not None and bf is not None and cf > bf + args.max_fd_increase:
                violations.append(
                    f"{label}: max_fds regression current={cf} baseline={bf} (allowed +{args.max_fd_increase})"
                )
        cur_tp = (c.get("throughput_mib_s") or {}).get("median")
        base_tp = (b.get("throughput_mib_s") or {}).get("median")
        if cur_tp is not None and base_tp and base_tp > 0:
            drop = (base_tp - cur_tp) / base_tp
            if drop > args.max_throughput_regression:
                violations.append(
                    f"{label}: throughput regression {drop * 100:.1f}% "
                    f"(current={cur_tp}, baseline={base_tp}, allowed={args.max_throughput_regression * 100:.1f}%)"
                )
        cur_cpu = (c.get("cpu_sec_per_gib") or {}).get("median")
        base_cpu = (b.get("cpu_sec_per_gib") or {}).get("median")
        if cur_cpu is not None and base_cpu and base_cpu > 0:
            reg = ratio(cur_cpu, base_cpu)
            if reg is not None and reg > args.max_cpu_regression:
                violations.append(
                    f"{label}: cpu_sec_per_gib regression {reg * 100:.1f}% "
                    f"(current={cur_cpu}, baseline={base_cpu})"
                )
        for name, field, limit in checks:
            r = ratio(c.get(field), b.get(field))
            if r is not None and r > limit:
                violations.append(
                    f"{label}: {name} regression {r * 100:.1f}% "
                    f"(current={c.get(field)}, baseline={b.get(field)}, allowed={limit * 100:.1f}%)"
                )
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    summary = {
        "checked": checked,
        "skipped_inconclusive": skipped_inconclusive,
        "warnings": warnings,
        "violations": violations,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.out:
        Path(args.out).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    if violations:
        print(f"benchmark regression: {len(violations)} violation(s)", file=sys.stderr)
        return 1
    print(f"benchmark compare ok: checked={checked} skipped_inconclusive={skipped_inconclusive}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
