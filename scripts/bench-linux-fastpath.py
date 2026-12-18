#!/usr/bin/env python3
"""Linux kTLS/splice 快路径可复现基准脚本（P0 门禁辅助工具）。

用法示例（在 Linux 测试机仓库根目录，使用 release 二进制）：
  python3 scripts/bench-linux-fastpath.py --bin-dir target/release \
    --fastpath splice --workload download --seconds 60 --warmup 10 \
    --connections 1 --out bench-splice-download.json

说明：
- 在 127.0.0.1 上启动 intrax-server + intrax-client + Python 目标回显/吞吐端点；
- fastpath 同时写入 server/client 配置（userspace | ktls_copy | splice）；
- 通过 /proc 读取 intrax 进程 usr+sys CPU、RSS、fd、上下文切换；不把 Python 负载端
  CPU 计入 intrax 指标；
- 输出吞吐、CPU 秒/GiB、延迟 p50/p99（latency workload）与两端 /api/v1/system
  实际 probe/flows/fallbacks，确认配置是否真正生效；
- 该脚本只提供可复现测量，不自动决定默认值；默认 auto 仍需完整 §7.2 门禁与稳定性测试。
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin-dir", default="target/release", help="含 intrax-server / intrax-client 的目录")
    p.add_argument("--fastpath", choices=["userspace", "ktls_copy", "splice"], default="userspace")
    p.add_argument("--workload", choices=["download", "upload", "latency", "shortconn"], default="download")
    p.add_argument("--seconds", type=float, default=10.0, help="测量时长（秒）")
    p.add_argument("--warmup", type=float, default=2.0, help="预热时长（秒）")
    p.add_argument("--connections", type=int, default=1, help="并发连接数")
    p.add_argument("--chunk", type=int, default=65536, help="传输块大小（字节）")
    p.add_argument("--port-base", type=int, default=8100, help="端口基址（占用 base..base+4）")
    p.add_argument("--mux", choices=["off", "auto"], default="off", help="TCP 数据面多路复用配置（双方同一值）")
    p.add_argument("--mux-connections", type=int, default=4, help="data_mux_connections（1..=16）")
    p.add_argument("--mux-streams", type=int, default=512, help="data_mux_streams（1..=4096）")
    p.add_argument("--sample-interval", type=float, default=0.0, help="资源时间线采样周期（秒；0=关闭，soak 建议 5）")
    p.add_argument("--strict-fastpath", action="store_true", help="请求的 fastpath/mux 未实际生效时返回非 0（JSON 仍输出）")
    p.add_argument("--out", default="", help="可选：JSON 结果输出路径")
    return p.parse_args()


def fastpath_linux_section(mode: str) -> str:
    if mode == "userspace":
        return '[linux]\nktls = "off"\nzero_copy = "off"\n'
    if mode == "ktls_copy":
        return '[linux]\nktls = "auto"\nzero_copy = "off"\n'
    return '[linux]\nktls = "auto"\nzero_copy = "auto"\n'


def proc_cpu_ticks(pid: int) -> int:
    stat = Path(f"/proc/{pid}/stat").read_text()
    # comm 可包含空格；取最后一个 ')' 之后的字段
    rest = stat[stat.rfind(")") + 2 :].split()
    return int(rest[11]) + int(rest[12])  # utime + stime


def proc_resources(pid: int) -> dict:
    out = {"rss_kb": None, "fds": None, "voluntary_ctxt_switches": None, "nonvoluntary_ctxt_switches": None}
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                out["rss_kb"] = int(line.split()[1])
            elif line.startswith("voluntary_ctxt_switches:"):
                out["voluntary_ctxt_switches"] = int(line.split()[1])
            elif line.startswith("nonvoluntary_ctxt_switches:"):
                out["nonvoluntary_ctxt_switches"] = int(line.split()[1])
    except OSError:
        pass
    try:
        out["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    return out


def http_json(url: str, timeout: float = 2.0):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode())


def http_status(url: str, timeout: float = 1.0) -> int:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status
    except Exception:
        return 0


class TargetServer:
    """Python 目标端点：download=持续发送；upload=持续接收丢弃；latency=回显。"""

    def __init__(self, workload: str, port: int, chunk: int):
        self.workload = workload
        self.chunk = chunk
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.received = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(128)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.workers: list[threading.Thread] = []

    def start(self):
        self.thread.start()

    def reset_received(self):
        with self.lock:
            self.received = 0

    def get_received(self) -> int:
        with self.lock:
            return self.received

    def _accept_loop(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            self.workers.append(t)
            t.start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(0.5)
            buf = b"x" * self.chunk
            if self.workload == "download":
                while not self.stop.is_set():
                    try:
                        conn.sendall(buf)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
            elif self.workload == "upload":
                while not self.stop.is_set():
                    try:
                        data = conn.recv(self.chunk)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    with self.lock:
                        self.received += len(data)
            elif self.workload == "shortconn":
                try:
                    data = conn.recv(self.chunk)
                    if data:
                        conn.sendall(data)
                except OSError:
                    pass
            else:  # latency echo
                while not self.stop.is_set():
                    try:
                        data = conn.recv(self.chunk)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    try:
                        conn.sendall(data)
                    except OSError:
                        break
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop_and_close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def free_port_ok(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def run_workers(workload: str, port: int, connections: int, seconds: float, chunk: int):
    barrier = threading.Barrier(connections + 1)
    results: list[dict] = []
    lock = threading.Lock()
    end_at = time.perf_counter() + seconds

    def worker(idx: int):
        entry = {"idx": idx, "bytes": 0, "requests": 0, "errors": 0, "latencies_ms": []}
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=10)
            s.settimeout(1.0)
            barrier.wait(timeout=15)
            if workload == "download":
                buf = bytearray(chunk)
                while time.perf_counter() < end_at:
                    try:
                        n = s.recv_into(buf)
                    except socket.timeout:
                        continue
                    if n == 0:
                        break
                    entry["bytes"] += n
            elif workload == "upload":
                payload = b"u" * chunk
                while time.perf_counter() < end_at:
                    try:
                        sent = s.send(payload)
                        if sent <= 0:
                            break
                        entry["bytes"] += sent
                    except socket.timeout:
                        continue
                    except OSError:
                        break
            elif workload == "shortconn":
                payload = b"s" * min(chunk, 64)
                while time.perf_counter() < end_at:
                    t0 = time.perf_counter()
                    try:
                        sc = socket.create_connection(("127.0.0.1", port), timeout=5)
                        sc.settimeout(1.0)
                        sc.sendall(payload)
                        got = 0
                        while got < len(payload):
                            part = sc.recv(len(payload) - got)
                            if not part:
                                raise ConnectionError("eof")
                            got += len(part)
                        sc.close()
                    except OSError:
                        entry["errors"] += 1
                        break
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    entry["requests"] += 1
                    entry["bytes"] += len(payload) * 2
                    entry["latencies_ms"].append(dt_ms)
            else:
                payload = b"l" * min(chunk, 64)
                while time.perf_counter() < end_at:
                    t0 = time.perf_counter()
                    try:
                        s.sendall(payload)
                        got = 0
                        while got < len(payload):
                            part = s.recv(len(payload) - got)
                            if not part:
                                raise ConnectionError("eof")
                            got += len(part)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    entry["requests"] += 1
                    entry["bytes"] += len(payload) * 2
                    entry["latencies_ms"].append(dt_ms)
            s.close()
        except Exception:
            entry["errors"] += 1
            try:
                barrier.abort()
            except Exception:
                pass
        with lock:
            results.append(entry)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(connections)]
    for t in threads:
        t.start()
    barrier.wait(timeout=20)
    start = time.perf_counter()
    for t in threads:
        t.join()
    elapsed = max(1e-9, time.perf_counter() - start)
    return results, elapsed


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[k]


def wait_for(cond, timeout: float, desc: str, fail_fast=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fail_fast and fail_fast():
            raise RuntimeError(desc + " (process exited)")
        if cond():
            return
        time.sleep(0.1)
    raise RuntimeError("timeout waiting for " + desc)


def verify_fastpath(requested: str, fastpath: dict, mux_requested: str) -> tuple[bool, str | None]:
    """核对配置模式是否真正生效（避免静默回退被当作同模式比较）。"""
    if mux_requested == "auto" and requested != "userspace":
        return False, "mux data connections use userspace TLS; kTLS/splice fastpath not applicable"
    try:
        server_flows = fastpath["server"]["flows"] or {}
        client_flows = fastpath["client"]["flows"] or {}
    except Exception:
        return False, "fastpath flows missing from /api/v1/system"
    if requested == "userspace":
        ok = (server_flows.get("userspace", 0) or 0) > 0 and (client_flows.get("userspace", 0) or 0) > 0
        if ok:
            return True, None
        return False, f"userspace flows not observed: server={server_flows} client={client_flows}"
    key = "ktls_copy" if requested == "ktls_copy" else "splice"
    ok = (server_flows.get(key, 0) or 0) > 0 and (client_flows.get(key, 0) or 0) > 0
    if ok:
        return True, None
    probe = (fastpath.get("server") or {}).get("probe") or {}
    reason = probe.get("disable_reason") or "requested mode fell back to userspace"
    return False, f"{reason} (server flows={server_flows}, client flows={client_flows})"


def verify_mux(requested: str, server_sys: dict, client_sys: dict) -> tuple[bool, str | None]:
    runtime = server_sys.get("runtime") or {}
    client_mux = client_sys.get("mux") or {}
    server_conns = runtime.get("mux_connections_total", 0) or 0
    server_streams = runtime.get("mux_streams_total", 0) or 0
    if requested == "off":
        if server_conns > 0 or client_mux.get("enabled"):
            return False, f"mux unexpectedly active (server_conns={server_conns}, client_enabled={client_mux.get('enabled')})"
        return True, None
    if server_conns >= 1 and server_streams >= 1 and client_mux.get("enabled") and (client_mux.get("streams_opened", 0) or 0) >= 1:
        return True, None
    return False, (
        f"mux auto not negotiated/used (server_conns={server_conns}, server_streams={server_streams}, "
        f"client_mux={client_mux})"
    )


def main() -> int:
    args = parse_args()
    if not sys.platform.startswith("linux") or not Path("/proc/self/stat").exists():
        print("this benchmark script requires Linux /proc", file=sys.stderr)
        return 2
    if args.connections < 1 or args.chunk < 1 or args.seconds <= 0 or args.warmup < 0:
        print("invalid benchmark arguments", file=sys.stderr)
        return 2
    bin_dir = Path(args.bin_dir).resolve()
    server_bin = bin_dir / "intrax-server"
    client_bin = bin_dir / "intrax-client"
    if not server_bin.is_file() or not client_bin.is_file():
        print(f"missing binaries in {bin_dir}", file=sys.stderr)
        return 2
    base = args.port_base
    control_port, server_dash, client_dash, target_port, public_port = [base + i for i in range(5)]
    for p in (base, base + 1, base + 2, base + 3, base + 4):
        if not free_port_ok(p):
            print(f"port {p} is in use; choose another --port-base", file=sys.stderr)
            return 2
    with tempfile.TemporaryDirectory(prefix="intrax-bench-") as td:
        root = Path(td)
        certs = root / "certs"
        r = subprocess.run([str(server_bin), "gencert", str(certs)], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"gencert failed: {r.stderr}", file=sys.stderr)
            return 1
        token = (certs / "token.txt").read_text().strip()
        linux_sec = fastpath_linux_section(args.fastpath)
        server_cfg = root / "server.toml"
        client_cfg = root / "client.toml"
        server_cfg.write_text(
            f'''bind = "127.0.0.1"
control_port = {control_port}
ca_cert_path = "certs/ca.crt"
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
token = "{token}"
dashboard_port = {server_dash}
dashboard_bind = "127.0.0.1"
data_mux = "{args.mux}"
data_mux_connections = {args.mux_connections}
data_mux_streams = {args.mux_streams}
{linux_sec}'''
        )
        client_cfg.write_text(
            f'''server_addr = "127.0.0.1"
server_port = {control_port}
token = "{token}"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
transport = "tcp"
client_id = "bench-client"
dashboard_port = {client_dash}
dashboard_bind = "127.0.0.1"
data_mux = "{args.mux}"
data_mux_connections = {args.mux_connections}
data_mux_streams = {args.mux_streams}
{linux_sec}
[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = {target_port}
public_port = {public_port}
'''
        )
        target = TargetServer(args.workload, target_port, args.chunk)
        target.start()
        server_log = open(root / "server.log", "w")
        client_log = open(root / "client.log", "w")
        server = client = None
        try:
            server = subprocess.Popen(
                [str(server_bin), str(server_cfg)], cwd=root, stdout=server_log, stderr=subprocess.STDOUT
            )
            wait_for(
                lambda: http_status(f"http://127.0.0.1:{server_dash}/readyz") == 200,
                20,
                "server dashboard ready",
                lambda: server.poll() is not None,
            )
            client = subprocess.Popen(
                [str(client_bin), str(client_cfg)], cwd=root, stdout=client_log, stderr=subprocess.STDOUT
            )
            wait_for(
                lambda: http_status(f"http://127.0.0.1:{client_dash}/readyz") == 200,
                20,
                "client dashboard ready",
                lambda: client.poll() is not None,
            )

            def session_ready():
                try:
                    return len(http_json(f"http://127.0.0.1:{server_dash}/api/v1/sessions")) > 0
                except Exception:
                    return False

            wait_for(session_ready, 20, "client session connected", lambda: client.poll() is not None)
            # 确保隧道已注册
            time.sleep(0.5)

            if args.warmup > 0:
                run_workers(args.workload, public_port, args.connections, args.warmup, args.chunk)
                time.sleep(0.3)
            target.reset_received()
            hz = os.sysconf("SC_CLK_TCK")
            cpu0 = {"server": proc_cpu_ticks(server.pid), "client": proc_cpu_ticks(client.pid)}
            timeline: list[dict] = []
            timeline_stop = threading.Event()
            if args.sample_interval > 0:
                t_start = time.perf_counter()

                def sampler():
                    while not timeline_stop.is_set():
                        timeline.append(
                            {
                                "t": round(time.perf_counter() - t_start, 2),
                                "server": proc_resources(server.pid),
                                "client": proc_resources(client.pid),
                            }
                        )
                        timeline_stop.wait(args.sample_interval)

                sampler_thread = threading.Thread(target=sampler, daemon=True)
                sampler_thread.start()
            else:
                sampler_thread = None
            results, elapsed = run_workers(
                args.workload, public_port, args.connections, args.seconds, args.chunk
            )
            if sampler_thread is not None:
                timeline_stop.set()
                sampler_thread.join(timeout=2)
            cpu1 = {"server": proc_cpu_ticks(server.pid), "client": proc_cpu_ticks(client.pid)}
            time.sleep(0.5)  # 等 upload 目标排空最后缓冲
            target_bytes = target.get_received()
            bytes_worker = sum(r["bytes"] for r in results)
            bytes_total = target_bytes if args.workload == "upload" else bytes_worker
            errors = sum(r["errors"] for r in results)
            requests = sum(r["requests"] for r in results)
            latencies = [ms for r in results for ms in r["latencies_ms"]]
            cpu_s = {
                "server_sec": round((cpu1["server"] - cpu0["server"]) / hz, 4),
                "client_sec": round((cpu1["client"] - cpu0["client"]) / hz, 4),
            }
            cpu_s["total_sec"] = round(cpu_s["server_sec"] + cpu_s["client_sec"], 4)
            gib = bytes_total / (1024**3) if bytes_total else 0.0
            cpu_s["total_sec_per_gib"] = round(cpu_s["total_sec"] / gib, 4) if gib > 0 else None
            fastpath = {}
            sysinfos = {}
            for name, port in (("server", server_dash), ("client", client_dash)):
                try:
                    sysinfo = http_json(f"http://127.0.0.1:{port}/api/v1/system")
                    sysinfos[name] = sysinfo
                    fp = sysinfo.get("fastpath", {})
                    fastpath[name] = {
                        "probe": fp.get("probe"),
                        "flows": fp.get("flows"),
                        "fallbacks": fp.get("fallbacks"),
                    }
                except Exception as e:
                    fastpath[name] = {"error": str(e)}
                    sysinfos[name] = {}
            fp_ok, fp_reason = verify_fastpath(args.fastpath, fastpath, args.mux)
            mux_ok, mux_reason = verify_mux(args.mux, sysinfos.get("server", {}), sysinfos.get("client", {}))
            server_runtime = sysinfos.get("server", {}).get("runtime") or {}
            mux_info = {
                "requested": args.mux,
                "server": {
                    "config": (sysinfos.get("server", {}).get("config") or {}).get("data_mux"),
                    "connections_active": server_runtime.get("mux_connections_active", 0),
                    "connections_total": server_runtime.get("mux_connections_total", 0),
                    "streams_total": server_runtime.get("mux_streams_total", 0),
                    "auth_failures_total": server_runtime.get("mux_auth_failures_total", 0),
                },
                "client": sysinfos.get("client", {}).get("mux"),
                "effective": mux_ok,
                "reason": mux_reason,
            }
            result = {
                "timestamp": int(time.time()),
                "kernel": platform.release(),
                "host": platform.node(),
                "config": {
                    "fastpath": args.fastpath,
                    "mux": args.mux,
                    "mux_connections": args.mux_connections,
                    "mux_streams": args.mux_streams,
                    "workload": args.workload,
                    "seconds": args.seconds,
                    "warmup": args.warmup,
                    "connections": args.connections,
                    "chunk": args.chunk,
                },
                "elapsed_sec": round(elapsed, 4),
                "bytes": bytes_total,
                "bytes_worker_reported": bytes_worker,
                "throughput_mib_s": round(bytes_total / elapsed / (1024**2), 3),
                "requests": requests,
                "errors": errors,
                "latency_ms": (
                    {
                        "p50": round(percentile(latencies, 50), 4),
                        "p99": round(percentile(latencies, 99), 4),
                    }
                    if args.workload in ("latency", "shortconn")
                    else None
                ),
                "cpu": cpu_s,
                "resources": {
                    "server": proc_resources(server.pid),
                    "client": proc_resources(client.pid),
                },
                "resources_timeline": timeline,
                "fastpath": fastpath,
                "mux": mux_info,
                "effective": {
                    "fastpath": {"requested": args.fastpath, "ok": fp_ok, "reason": fp_reason},
                    "mux": {"requested": args.mux, "ok": mux_ok, "reason": mux_reason},
                },
            }
            text = json.dumps(result, ensure_ascii=False, indent=2)
            print(text)
            if args.out:
                Path(args.out).write_text(text + "\n")
            if errors:
                print(f"warning: {errors} worker connection error(s)", file=sys.stderr)
            if not fp_ok:
                print(f"warning: fastpath requested={args.fastpath} not effective: {fp_reason}", file=sys.stderr)
            if not mux_ok:
                print(f"warning: mux requested={args.mux} not effective: {mux_reason}", file=sys.stderr)
            if args.strict_fastpath and (not fp_ok or not mux_ok):
                return 3
            return 0
        except Exception as e:
            print(f"benchmark failed: {e}", file=sys.stderr)
            for name, log in (("server", root / "server.log"), ("client", root / "client.log")):
                if log.exists():
                    tail = log.read_text(errors="replace")[-3000:]
                    if tail.strip():
                        print(f"--- {name} log ---\n{tail}", file=sys.stderr)
            return 1
        finally:
            target.stop_and_close()
            for proc in (client, server):
                if proc and proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
            for proc in (client, server):
                if proc:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
            server_log.close()
            client_log.close()


if __name__ == "__main__":
    raise SystemExit(main())
