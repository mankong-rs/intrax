#!/usr/bin/env python3
"""Linux kTLS/splice 基准矩阵编排（调用 bench-linux-fastpath.py）。

示例（PVE/Linux，release 构建）：
  python3 scripts/bench-linux-fastpath-matrix.py --bin-dir target/release \
    --modes userspace,ktls_copy,splice --workloads download,latency \
    --connections 1,32,128 --repeats 5 --seconds 60 --warmup 10 \
    --out bench-matrix.json

说明：
- 每个 (mode, workload, connections) 组合重复调用基准脚本并聚合中位数/min/max；
- `--shuffle-seed N` 按固定种子打乱 (mode, workload, connections) 测量顺序（§4.3 协议）；
- 30 分钟 128 并发 soak 可单独传入 --seconds 1800 （或使用 --soak 追加一个
  connections=128, workload=download, seconds=1800 的条目）；
- 只产出测量报告，不自动修改 `[linux]` 默认值；默认 auto 决策仍需完整 §7.2 门禁；
- `--workloads` 也可选 HTTP 负载 http1/h2/h3/grpc-unary/grpc-bidi（经 HTTPS 终结入口，
  需要 --runner rust；fastpath 对其不适用，只有 mux 会计入 inconclusive）。
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import subprocess
import sys
from pathlib import Path

HTTP_WORKLOADS = ("http1", "h2", "h3", "grpc-unary", "grpc-bidi")
RATE_WORKLOADS = ("shortconn", "latency") + HTTP_WORKLOADS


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
    p.add_argument("--runner", choices=["rust", "python"], default="rust",
                   help="单次基准脚本：rust=bench-run.py（intrax-bench 负载端，默认），python=bench-linux-fastpath.py（旧 Python 负载端）")
    p.add_argument("--strict-fastpath", action="store_true",
                   help="请求的 fastpath/mux 未实际生效时单次运行返回非 0，矩阵失败（默认只在结果里标 inconclusive）")
    p.add_argument("--server-ssh", default="", help="双机链路：远端运行 intrax-server，如 root@192.0.2.10")
    p.add_argument("--server-bin-dir", default="", help="双机链路：远端 intrax-server 目录")
    p.add_argument("--server-ip", default="", help="双机链路：客户端连接的服务端地址（缺省取 --server-ssh 的 host）")
    p.add_argument("--streams-per-conn", type=int, default=1, help="HTTP 负载：每条 h2 连接的并发流数")
    p.add_argument("--body-size", type=int, default=16384, help="HTTP 负载：http1/h2 响应体字节数")
    p.add_argument("--message-size", type=int, default=1024, help="gRPC 负载：每条消息的字节数")
    p.add_argument("--shuffle-seed", type=int, default=None, help="按固定种子打乱 (mode, workload, connections) 测量顺序")
    args = p.parse_args()
    if args.repeats < 1:
        print("--repeats must be >= 1", file=sys.stderr)
        return 2
    workloads = parse_list(args.workloads)
    if args.runner != "rust" and any(w in HTTP_WORKLOADS for w in workloads):
        print("HTTP workloads (http1/h2/grpc-*) require --runner rust", file=sys.stderr)
        return 2
    matrix_script = Path(__file__).with_name("bench-linux-fastpath.py")
    runner = Path(__file__).with_name("bench-run.py" if args.runner == "rust" else "bench-linux-fastpath.py")
    # 仅 Rust 负载端支持双机链路与严格模式；旧脚本保持原参数。
    extra = []
    if args.runner == "rust":
        if args.strict_fastpath:
            extra.append("--strict-fastpath")
        if args.server_ssh:
            if not args.server_bin_dir:
                print("--server-bin-dir is required with --server-ssh", file=sys.stderr)
                return 2
            extra += ["--server-ssh", args.server_ssh, "--server-bin-dir", args.server_bin_dir]
        if args.server_ip:
            extra += ["--server-ip", args.server_ip]
    entries = []
    for mode in parse_list(args.modes):
        for workload in workloads:
            for conn in parse_list(args.connections):
                entries.append((mode, workload, int(conn), args.seconds))
    if args.soak:
        for mode in parse_list(args.modes):
            entries.append((mode, "download", 128, args.soak_seconds))
    if args.shuffle_seed is not None:
        random.Random(args.shuffle_seed).shuffle(entries)
    results = []
    port = args.port_base
    for mode, workload, conn, seconds in entries:
        runs = []
        for r in range(args.repeats):
            cmd = [
                sys.executable,
                str(runner),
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
            ] + extra
            if workload in HTTP_WORKLOADS:
                cmd += [
                    "--streams-per-conn", str(args.streams_per_conn),
                    "--body-size", str(args.body_size),
                    "--message-size", str(args.message_size),
                ]
            port = args.port_base + ((port - args.port_base + 10) % 1000)
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode != 0:
                print(f"run failed mode={mode} workload={workload} conns={conn}: {proc.stderr[-2000:]}", file=sys.stderr)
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
            if x.get("requests") and (x.get("cpu") or {}).get("total_sec") is not None
        ]
        loadgen_request_ms = [
            x["cpu"]["loadgen_sec_per_req_ms"]
            for x in runs
            if (x.get("cpu") or {}).get("loadgen_sec_per_req_ms") is not None
        ]
        verify_errors = sum(x.get("verify_errors") or 0 for x in runs)
        status_errors = sum(x.get("status_errors") or 0 for x in runs)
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
            "request_rate_per_s": round(statistics.median(rate), 2) if workload in RATE_WORKLOADS else None,
            "latency_p50_ms": (round(statistics.median([x["p50"] for x in lat]), 4) if lat else None),
            "latency_p99_ms": (round(statistics.median([x["p99"] for x in lat]), 4) if lat else None),
            "latency_p999_ms": (round(statistics.median([x.get("p999") or 0 for x in lat]), 4) if lat else None),
            "loadgen_cpu_ms_per_request": (round(statistics.median(loadgen_request_ms), 4) if loadgen_request_ms else None),
            "verify_errors": verify_errors,
            "status_errors": status_errors,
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
              + (f", req/s={summary['request_rate_per_s']}" if summary["request_rate_per_s"] is not None else "")
              + (" [INCONCLUSIVE: " + summary["inconclusive_reason"] + "]" if inconclusive else ""),
              file=sys.stderr)
    out = {
        "environment": {
            "kernel": platform.release(),
            "host": platform.node(),
            "machine": platform.machine(),
            "mux": args.mux,
            "runner": args.runner,
            "link": "remote" if args.server_ssh else "loopback",
            "server_host": args.server_ssh or None,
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
