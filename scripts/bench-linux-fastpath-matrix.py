#!/usr/bin/env python3
"""Linux kTLS/splice 基准矩阵编排（调用 bench-linux-fastpath.py）。

示例（PVE/Linux，release 构建）：
  python3 scripts/bench-linux-fastpath-matrix.py --bin-dir target/release \
    --modes userspace,ktls_copy,splice --workloads download,latency \
    --connections 1,32,128 --repeats 5 --seconds 60 --warmup 10 \
    --out bench-matrix.json

说明：
- 每个 (mode, workload, connections) 组合重复调用基准脚本并聚合中位数/min/max；
- 30 分钟 128 并发 soak 可单独传入 --seconds 1800 （或使用 --soak 追加一个
  connections=128, workload=download, seconds=1800 的条目）；
- 只产出测量报告，不自动修改 `[linux]` 默认值；默认 auto 决策仍需完整 §7.2 门禁。
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import subprocess
import sys
from pathlib import Path


def parse_list(s: str) -> list[str]:
    return [x.strip() for x in s.split(",") if x.strip()]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin-dir", default="target/release")
    p.add_argument("--modes", default="userspace,ktls_copy,splice")
    p.add_argument("--workloads", default="download,upload,latency")
    p.add_argument("--connections", default="1,32,128")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--seconds", type=float, default=60.0)
    p.add_argument("--warmup", type=float, default=10.0)
    p.add_argument("--chunk", type=int, default=65536)
    p.add_argument("--mux", choices=["off", "auto"], default="off")
    p.add_argument("--mux-connections", type=int, default=4)
    p.add_argument("--mux-streams", type=int, default=512)
    p.add_argument("--port-base", type=int, default=8100)
    p.add_argument("--soak", action="store_true", help="追加 1800s/128 并发 download soak 条目")
    p.add_argument("--soak-seconds", type=float, default=1800.0)
    p.add_argument("--out", default="", help="聚合 JSON 输出路径")
    args = p.parse_args()
    if args.repeats < 1:
        print("--repeats must be >= 1", file=sys.stderr)
        return 2
    matrix_script = Path(__file__).with_name("bench-linux-fastpath.py")
    entries = []
    for mode in parse_list(args.modes):
        for workload in parse_list(args.workloads):
            for conn in parse_list(args.connections):
                entries.append((mode, workload, int(conn), args.seconds))
    if args.soak:
        for mode in parse_list(args.modes):
            entries.append((mode, "download", 128, args.soak_seconds))
    results = []
    port = args.port_base
    for mode, workload, conn, seconds in entries:
        runs = []
        for r in range(args.repeats):
            cmd = [
                sys.executable,
                str(matrix_script),
                "--bin-dir", args.bin_dir,
                "--fastpath", mode,
                "--workload", workload,
                "--connections", str(conn),
                "--seconds", str(seconds),
                "--warmup", str(args.warmup),
                "--chunk", str(args.chunk),
                "--mux", args.mux,
                "--mux-connections", str(args.mux_connections),
                "--mux-streams", str(args.mux_streams),
                "--port-base", str(port),
            ]
            port = args.port_base + ((port - args.port_base + 10) % 1000)
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode != 0:
                print(f"run failed mode={mode} workload={workload} conns={conn}: {proc.stderr}", file=sys.stderr)
                return 1
            try:
                data = json.loads(proc.stdout[proc.stdout.find("{") : proc.stdout.rfind("}") + 1])
            except Exception as e:
                print(f"failed to parse run output: {e}\n{proc.stdout}", file=sys.stderr)
                return 1
            runs.append(data)
        throughputs = [x["throughput_mib_s"] for x in runs]
        cpu_gib = [x["cpu"]["total_sec_per_gib"] for x in runs if x["cpu"].get("total_sec_per_gib") is not None]
        cpu_request_ms = [
            (x["cpu"]["total_sec"] / x["requests"] * 1000.0)
            for x in runs
            if x.get("requests")
        ]
        requests = [x.get("requests", 0) for x in runs]
        rate = [x.get("requests", 0) / max(1e-9, x["elapsed_sec"]) for x in runs]
        lat = [x.get("latency_ms") for x in runs if x.get("latency_ms")]
        fds = []
        rss = []
        for x in runs:
            samples = x.get("resources_timeline") or [
                {"server": x.get("resources", {}).get("server", {}), "client": x.get("resources", {}).get("client", {})}
            ]
            for item in samples:
                for side in ("server", "client"):
                    res = item.get(side) or {}
                    if res.get("fds") is not None:
                        fds.append(res["fds"])
                    if res.get("rss_kb") is not None:
                        rss.append(res["rss_kb"])
        reasons = []
        for x in runs:
            eff = x.get("effective") or {}
            for kind in ("fastpath", "mux"):
                info = eff.get(kind) or {}
                if info.get("ok") is False:
                    reasons.append(f"{kind}: {info.get('reason')}")
        inconclusive = bool(reasons)
        summary = {
            "mode": mode,
            "workload": workload,
            "connections": conn,
            "mux": args.mux,
            "seconds": seconds,
            "repeats": len(runs),
            "inconclusive": inconclusive,
            "inconclusive_reason": "; ".join(dict.fromkeys(reasons)) if reasons else None,
            "throughput_mib_s": {
                "median": round(statistics.median(throughputs), 3),
                "min": round(min(throughputs), 3),
                "max": round(max(throughputs), 3),
            },
            "cpu_sec_per_gib": (
                {
                    "median": round(statistics.median(cpu_gib), 4),
                    "min": round(min(cpu_gib), 4),
                    "max": round(max(cpu_gib), 4),
                }
                if cpu_gib
                else None
            ),
            "cpu_ms_per_request": (
                round(statistics.median(cpu_request_ms), 4) if cpu_request_ms else None
            ),
            "requests": {"median": round(statistics.median(requests), 1), "total_last": requests[-1]},
            "request_rate_per_s": round(statistics.median(rate), 2) if workload in ("shortconn", "latency") else None,
            "latency_p50_ms": (round(statistics.median([x["p50"] for x in lat]), 4) if lat else None),
            "latency_p99_ms": (round(statistics.median([x["p99"] for x in lat]), 4) if lat else None),
            "max_fds": max(fds) if fds else None,
            "peak_rss_kb": max(rss) if rss else None,
            "fastpath_last": runs[-1].get("fastpath"),
            "mux_last": runs[-1].get("mux"),
            "effective_last": runs[-1].get("effective"),
            "runs": [{k: x[k] for k in ("elapsed_sec", "bytes", "requests", "throughput_mib_s", "cpu", "resources", "effective")} for x in runs],
        }
        results.append(summary)
        print(f"{mode} {workload} conns={conn} mux={args.mux} secs={seconds}: "
              f"median={summary['throughput_mib_s']['median']} MiB/s, "
              f"cpu_s/GiB={summary['cpu_sec_per_gib']['median'] if summary['cpu_sec_per_gib'] else None}"
              + (" [INCONCLUSIVE: " + summary["inconclusive_reason"] + "]" if inconclusive else ""),
              file=sys.stderr)
    out = {
        "environment": {
            "kernel": platform.release(),
            "host": platform.node(),
            "machine": platform.machine(),
            "mux": args.mux,
        },
        "results": results,
    }
    text = json.dumps(out, ensure_ascii=False, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
