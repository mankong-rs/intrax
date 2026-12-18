#!/usr/bin/env python3
"""v0.12 §4.5 场景 4：混合 HTTP soak（PVE/Linux loopback，release）。

2 成员隧道组（两个客户端注册同一 `https:bench.local`、group="soak"，各自本地目标）：
- 负载：`http1` / `h2` / `grpc-unary` / `grpc-bidi` 四个 intrax-bench load 并发，按
  `--batch-seconds` 分批续跑（摘除成员时在途连接会断，下一批自动重连）；
- 扰动：每 `--perturb-interval` 秒停/起一个成员后端（触发主动探测摘除与恢复）；
  每 `--reconnect-interval` 秒经服务端面板 `POST /api/v1/sessions/{owner}/disconnect`
  断开一个客户端会话（触发客户端重连）；
- 观测：每 5s 采样 server/clients 的 RSS/fd/线程、`/api/v1/tunnels` 成员健康、
  `/api/v1/system` 的 fastpath/mux 状态；结束收集 `/api/v1/ledger/report`、
  `/api/v1/inspector/events` 与四个负载汇总；
- 判定（§4.5）：无崩溃/panic、`verify_errors==0`、RSS 预热后增长 ≤10%、无回退风暴、
  账本字节与负载字节一致（差值为帧/头开销）、摘除/恢复与重连耗时在阈值内、
  SIGTERM 后 10s 内优雅退出。
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HTTP_WORKLOADS = ["http1", "h2", "grpc-unary", "grpc-bidi"]
BENCH_DOMAIN = "bench.local"
PORT_BLOCK = 7


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin-dir", default="target/release")
    p.add_argument("--seconds", type=float, default=1800.0, help="总运行时长（秒）")
    p.add_argument("--connections", type=int, default=4, help="每个 HTTP 负载的并发连接数")
    p.add_argument("--batch-seconds", type=float, default=20.0, help="每批负载的测量时长")
    p.add_argument("--body-size", type=int, default=16384)
    p.add_argument("--message-size", type=int, default=1024)
    p.add_argument("--perturb-interval", type=float, default=60.0)
    p.add_argument("--reconnect-interval", type=float, default=300.0)
    p.add_argument("--cooldown-secs", type=int, default=5)
    p.add_argument("--health-interval-secs", type=int, default=2)
    p.add_argument("--port-base", type=int, default=7600)
    p.add_argument("--out", default="")
    return p.parse_args()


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


def port_open(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for(pred, timeout: float, what: str, abort=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if pred():
                return True
        except Exception:
            pass
        if abort is not None and abort():
            raise RuntimeError(f"aborted while waiting for {what}")
        time.sleep(0.1)
    raise RuntimeError(f"timeout waiting for {what} ({timeout}s)")


def http_json(url: str, timeout: float = 3.0):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def http_status(url: str, timeout: float = 2.0) -> int:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


def http_post(url: str, timeout: float = 3.0) -> int:
    req = urllib.request.Request(url, data=b"", method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def proc_stats(pid: int) -> dict:
    try:
        status = Path(f"/proc/{pid}/status").read_text()
        rss_kb = threads = None
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
        fds = len(os.listdir(f"/proc/{pid}/fd"))
        return {"rss_kb": rss_kb, "fds": fds, "threads": threads}
    except OSError:
        return {}


def tunnel_view(server_base: str):
    try:
        tunnels = http_json(f"{server_base}/api/v1/tunnels")
    except Exception:
        return None
    for t in tunnels:
        if t.get("domain") == BENCH_DOMAIN and t.get("tunnel_type") == "https":
            return t
    return None


def members_state(server_base: str) -> dict:
    t = tunnel_view(server_base)
    if not t:
        return {"present": False, "member_count": 0, "healthy_members": 0, "members": {}}
    return {
        "present": True,
        "member_count": t.get("member_count", 0),
        "healthy_members": t.get("healthy_members", 0),
        "members": {
            (m.get("client_id") or m.get("owner")): m.get("health", {}).get("status")
            for m in t.get("members", [])
        },
    }


def stop_proc(p: subprocess.Popen, grace: float = 5.0) -> float:
    """SIGTERM 并等待退出（超时则 SIGKILL），返回耗时秒。"""
    t0 = time.time()
    if p.poll() is not None:
        return 0.0
    try:
        p.send_signal(signal.SIGTERM)
    except OSError:
        pass
    try:
        p.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return time.time() - t0


def main() -> int:
    args = parse_args()
    bin_dir = Path(args.bin_dir).resolve()
    bench = bin_dir / "intrax-bench"
    client_bin = bin_dir / "intrax-client"
    server_bin = bin_dir / "intrax-server"
    for b in (bench, client_bin, server_bin):
        if not b.is_file():
            print(f"missing binary: {b}", file=sys.stderr)
            return 2
    if args.connections < 1 or args.seconds < 30 or args.batch_seconds < 5:
        print("invalid soak arguments", file=sys.stderr)
        return 2

    base = None
    for cand in range(args.port_base, args.port_base + 600, 10):
        if cand + PORT_BLOCK > 65535:
            break
        if all(free_port_ok(cand + i) for i in range(PORT_BLOCK)):
            base = cand
            break
    if base is None:
        print(f"no free port block from {args.port_base}", file=sys.stderr)
        return 2
    control_port, server_dash, client_a_dash, client_b_dash, target_a_port, target_b_port, https_port = [
        base + i for i in range(PORT_BLOCK)
    ]
    server_base = f"http://127.0.0.1:{server_dash}"
    client_a_base = f"http://127.0.0.1:{client_a_dash}"
    client_b_base = f"http://127.0.0.1:{client_b_dash}"

    with tempfile.TemporaryDirectory(prefix="intrax-mixed-soak-") as td:
        root = Path(td)
        certs = root / "certs"
        r = subprocess.run(
            [str(bench), "gencert", str(certs), "--sans", f"localhost,127.0.0.1,{BENCH_DOMAIN}"],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            print(f"gencert failed: {r.stderr}", file=sys.stderr)
            return 1
        token = (certs / "token.txt").read_text().strip()

        server_cfg = root / "server.toml"
        server_cfg.write_text(
            f'''bind = "127.0.0.1"
control_port = {control_port}
ca_cert_path = "certs/ca.crt"
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
token = "{token}"
dashboard_port = {server_dash}
dashboard_bind = "127.0.0.1"
https_port = {https_port}
https_cert_path = "certs/server.crt"
https_key_path = "certs/server.key"
ledger_dir = "ledger"
ledger_flush_secs = 10

[lb]
strategy = "round_robin"
failure_threshold = 2
cooldown_secs = {args.cooldown_secs}
health_interval_secs = {args.health_interval_secs}
health_timeout_secs = 1

[lb.tunnels."https:{BENCH_DOMAIN}"]
health_path = "/healthz"

[access.tunnels."https:{BENCH_DOMAIN}"]
upstream_http2 = true

[inspector]
enabled = true
max_events = 500

[telemetry]
trace_context = "generate"
'''
        )
        client_cfgs = {}
        for cid, dash, tport in (
            ("soak-a", client_a_dash, target_a_port),
            ("soak-b", client_b_dash, target_b_port),
        ):
            cfg = root / f"client-{cid}.toml"
            cfg.write_text(
                f'''server_addr = "127.0.0.1"
server_port = {control_port}
token = "{token}"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
transport = "tcp"
client_id = "{cid}"
dashboard_port = {dash}
dashboard_bind = "127.0.0.1"

[[tunnels]]
type = "https"
domain = "{BENCH_DOMAIN}"
local_host = "127.0.0.1"
local_port = {tport}
tls_terminate = true
group = "soak"
'''
            )
            client_cfgs[cid] = cfg

        target_ports = {"soak-a": target_a_port, "soak-b": target_b_port}
        targets: dict[str, subprocess.Popen] = {}
        logs: dict[str, Path] = {}

        def start_target(cid: str):
            port = target_ports[cid]
            log = root / f"target-{cid}.log"
            logs[f"target-{cid}"] = log
            f = open(log, "a")
            p = subprocess.Popen(
                [str(bench), "target", "--port", str(port), "--proto", "http", "--body-size", str(args.body_size)],
                stdout=f, stderr=subprocess.STDOUT,
            )
            targets[cid] = p
            return p

        procs: dict[str, subprocess.Popen] = {}
        log_files = []
        started_targets = False
        result = {
            "timestamp": int(time.time()),
            "kernel": os.uname().release,
            "host": socket.gethostname(),
            "config": {
                "seconds": args.seconds,
                "connections": args.connections,
                "batch_seconds": args.batch_seconds,
                "body_size": args.body_size,
                "message_size": args.message_size,
                "perturb_interval": args.perturb_interval,
                "reconnect_interval": args.reconnect_interval,
                "cooldown_secs": args.cooldown_secs,
                "health_interval_secs": args.health_interval_secs,
                "port_base": base,
            },
        }
        timeline: list[dict] = []
        perturbations: list[dict] = []
        reconnects: list[dict] = []
        load_totals = {
            wl: {"requests": 0, "bytes_rx": 0, "bytes_tx": 0, "verify_errors": 0, "status_errors": 0,
                 "io_errors": 0, "connect_errors": 0, "batches": 0, "failed_batches": 0}
            for wl in HTTP_WORKLOADS
        }
        crashes: list[str] = []
        t0 = time.time()
        stop_event = threading.Event()
        try:
            targets["soak-a"] = None  # type: ignore[assignment]
            start_target("soak-a")
            start_target("soak-b")
            wait_for(lambda: port_open(target_a_port) and port_open(target_b_port), 10, "bench targets")
            for name, cmd, cwd in (
                ("server", [str(server_bin), str(server_cfg)], root),
                ("client-soak-a", [str(client_bin), str(client_cfgs["soak-a"])], root),
                ("client-soak-b", [str(client_bin), str(client_cfgs["soak-b"])], root),
            ):
                log = root / f"{name}.log"
                logs[name] = log
                f = open(log, "w")
                log_files.append(f)
                procs[name] = subprocess.Popen(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT)
            wait_for(lambda: http_status(f"{server_base}/readyz") == 200, 30, "server readyz",
                     lambda: procs["server"].poll() is not None)
            wait_for(lambda: http_status(f"{client_a_base}/readyz") == 200
                     and http_status(f"{client_b_base}/readyz") == 200, 30, "clients readyz",
                     lambda: any(procs[n].poll() is not None for n in ("client-soak-a", "client-soak-b")))
            wait_for(lambda: (members_state(server_base).get("member_count") == 2
                              and members_state(server_base).get("healthy_members") == 2), 30,
                     "2 healthy group members")
            wait_for(lambda: port_open(https_port), 10, "https port")
            time.sleep(1.0)

            # ---- 负载线程 ----
            deadline = t0 + args.seconds
            load_start = time.time()

            def load_worker(wl: str):
                totals = load_totals[wl]
                while not stop_event.is_set() and time.time() < deadline:
                    remaining = deadline - time.time()
                    if remaining < 3:
                        break
                    dur = min(args.batch_seconds, max(3.0, remaining))
                    cmd = [
                        str(bench), "load", "--workload", wl,
                        "--host", "127.0.0.1", "--port", str(https_port),
                        "--connections", str(args.connections),
                        "--warmup", "1", "--seconds", str(dur),
                        "--sni", BENCH_DOMAIN, "--ca", str(certs / "ca.crt"),
                        "--body-size", str(args.body_size),
                        "--message-size", str(args.message_size),
                        "--streams-per-conn", "1",
                    ]
                    try:
                        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=dur + 40)
                        out = proc.stdout.strip().splitlines()
                        if not out:
                            totals["failed_batches"] += 1
                            continue
                        d = json.loads(out[-1])
                        totals["requests"] += d.get("requests", 0)
                        totals["bytes_rx"] += d.get("bytes_rx", 0)
                        totals["bytes_tx"] += d.get("bytes_tx", 0)
                        totals["verify_errors"] += d.get("verify_errors", 0)
                        totals["status_errors"] += d.get("status_errors", 0)
                        totals["io_errors"] += d.get("io_errors", 0)
                        totals["connect_errors"] += d.get("connect_errors", 0)
                        totals["batches"] += 1
                    except Exception:
                        totals["failed_batches"] += 1

            load_threads = [threading.Thread(target=load_worker, args=(wl,), daemon=True) for wl in HTTP_WORKLOADS]
            for t in load_threads:
                t.start()

            # ---- 扰动线程 ----
            def perturb_loop():
                next_perturb = time.time() + args.perturb_interval
                next_reconnect = time.time() + args.reconnect_interval
                turn = 0
                while time.time() < deadline - 5 and not stop_event.is_set():
                    now = time.time()
                    if now >= next_perturb and now < deadline - 25:
                        next_perturb = now + args.perturb_interval
                        cid = "soak-a" if turn % 2 == 0 else "soak-b"
                        turn += 1
                        t_kill = time.time()
                        stop_proc(targets[cid], grace=2.0)
                        t_unhealthy = None
                        limit = t_kill + 25
                        while time.time() < limit and not stop_event.is_set():
                            st = members_state(server_base)
                            status = (st.get("members") or {}).get(cid)
                            if status != "healthy":
                                t_unhealthy = time.time()
                                break
                            time.sleep(0.25)
                        while time.time() < t_kill + max(12.0, args.cooldown_secs + 4) and not stop_event.is_set():
                            time.sleep(0.2)
                        t_restart = time.time()
                        start_target(cid)
                        wait_for(lambda: port_open(target_ports[cid]), 10, f"target {cid} restart")
                        t_healthy = None
                        limit = t_restart + 40
                        while time.time() < limit and not stop_event.is_set():
                            st = members_state(server_base)
                            if (st.get("members") or {}).get(cid) == "healthy" and st.get("healthy_members") == 2:
                                t_healthy = time.time()
                                break
                            time.sleep(0.25)
                        perturbations.append({
                            "member": cid,
                            "t_kill": round(t_kill - t0, 2),
                            "t_unhealthy": round(t_unhealthy - t0, 2) if t_unhealthy else None,
                            "removal_secs": round(t_unhealthy - t_kill, 3) if t_unhealthy else None,
                            "t_restart": round(t_restart - t0, 2),
                            "t_healthy": round(t_healthy - t0, 2) if t_healthy else None,
                            "recovery_secs": round(t_healthy - t_restart, 3) if t_healthy else None,
                        })
                    if now >= next_reconnect and now < deadline - 35:
                        next_reconnect = now + args.reconnect_interval
                        try:
                            sessions = http_json(f"{server_base}/api/v1/sessions")
                        except Exception:
                            sessions = []
                        target = next((s for s in sessions if s.get("client_id") == "soak-a"), None)
                        if target is not None:
                            owner = target["owner"]
                            sid = target.get("session_id")
                            t_post = time.time()
                            code = http_post(f"{server_base}/api/v1/sessions/{owner}/disconnect")
                            t_back = None
                            limit = t_post + 35
                            while time.time() < limit and not stop_event.is_set():
                                try:
                                    ss = http_json(f"{server_base}/api/v1/sessions")
                                except Exception:
                                    ss = []
                                cur = next((s for s in ss if s.get("client_id") == "soak-a"), None)
                                st = members_state(server_base)
                                if (cur is not None and cur.get("session_id") != sid
                                        and (st.get("members") or {}).get("soak-a") == "healthy"):
                                    t_back = time.time()
                                    break
                                time.sleep(0.25)
                            reconnects.append({
                                "t": round(t_post - t0, 2),
                                "owner": owner,
                                "session_id": sid,
                                "http_code": code,
                                "t_back": round(t_back - t0, 2) if t_back else None,
                                "reconnect_secs": round(t_back - t_post, 3) if t_back else None,
                            })
                    time.sleep(0.2)

            perturb_thread = threading.Thread(target=perturb_loop, daemon=True)
            perturb_thread.start()

            # ---- 采样（主线程） ----
            def sample():
                ms = members_state(server_base)
                item = {
                    "t": round(time.time() - t0, 1),
                    "server": proc_stats(procs["server"].pid),
                    "client-soak-a": proc_stats(procs["client-soak-a"].pid),
                    "client-soak-b": proc_stats(procs["client-soak-b"].pid),
                    "healthy_members": ms.get("healthy_members"),
                    "member_count": ms.get("member_count"),
                }
                timeline.append(item)

            next_sample = time.time()
            while time.time() < deadline:
                for name, p in procs.items():
                    if p.poll() is not None:
                        crashes.append(f"{name} exited early with code {p.returncode}")
                        stop_event.set()
                        break
                if time.time() >= next_sample:
                    sample()
                    next_sample = time.time() + 5.0
                if stop_event.is_set():
                    break
                time.sleep(0.2)
            sample()
            for t in load_threads:
                t.join(timeout=args.batch_seconds + 45)
            stop_event.set()
            perturb_thread.join(timeout=10)

            # ---- 收尾观测 ----
            try:
                result["ledger"] = http_json(f"{server_base}/api/v1/ledger/report")
            except Exception as e:
                result["ledger"] = {"error": str(e)}
            try:
                ie = http_json(f"{server_base}/api/v1/inspector/events")
                result["inspector"] = {
                    "enabled": ie.get("enabled"),
                    "stored_events": ie.get("stored_events"),
                    "evicted_total": ie.get("evicted_total"),
                    "sample_event_trace_ids": len({
                        (ev.get("trace_id") or "") for ev in (ie.get("events") or []) if ev.get("trace_id")
                    }),
                }
            except Exception as e:
                result["inspector"] = {"error": str(e)}
            for name, base_url in (("server", server_base), ("client-a", client_a_base), ("client-b", client_b_base)):
                try:
                    sysinfo = http_json(f"{base_url}/api/v1/system")
                    result.setdefault("system", {})[name] = {
                        "fastpath": sysinfo.get("fastpath"),
                        "mux": sysinfo.get("mux"),
                    }
                except Exception as e:
                    result.setdefault("system", {})[name] = {"error": str(e)}
        finally:
            stop_event.set()
            exit_times = {}
            for name in ("client-soak-a", "client-soak-b", "server"):
                if name in procs:
                    exit_times[name] = round(stop_proc(procs[name], grace=10.0), 3)
            for cid in ("soak-a", "soak-b"):
                if targets.get(cid) is not None:
                    stop_proc(targets[cid], grace=3.0)
            for f in log_files:
                try:
                    f.close()
                except Exception:
                    pass
            result["exit_times_secs"] = exit_times
            panic_logs = []
            for name, log in logs.items():
                try:
                    text = log.read_text(errors="replace")
                except OSError:
                    continue
                if "panicked at" in text or "thread '" in text and "panicked" in text:
                    panic_logs.append(name)
            crashed_now = []
            for name in ("client-soak-a", "client-soak-b", "server"):
                if name in procs and name not in exit_times:
                    crashed_now.append(name)

        # ---- 汇总与判定 ----
        result["timeline"] = timeline
        result["perturbations"] = perturbations
        result["reconnects"] = reconnects
        result["loads"] = load_totals
        result["crashes"] = crashes + [f"panic in log: {n}" for n in panic_logs]
        loads = load_totals
        verify_total = sum(v["verify_errors"] for v in loads.values())
        status_total = sum(v["status_errors"] for v in loads.values())
        io_total = sum(v["io_errors"] for v in loads.values())
        connect_total = sum(v["connect_errors"] for v in loads.values())
        request_total = sum(v["requests"] for v in loads.values())
        bytes_load = sum(v["bytes_rx"] + v["bytes_tx"] for v in loads.values())

        # RSS 增长：预热段（开始 30s）中位数 → 之后最大值
        warm_samples = [s for s in timeline if s["t"] <= 30.0]
        later_samples = [s for s in timeline if s["t"] > 30.0]

        def rss_series(key: str, samples):
            return [s[key]["rss_kb"] for s in samples if s.get(key, {}).get("rss_kb") is not None]

        rss_growth = {}
        for key in ("server", "client-soak-a", "client-soak-b"):
            w = sorted(rss_series(key, warm_samples))
            l = rss_series(key, later_samples)
            if w and l:
                base_rss = w[len(w) // 2]
                rss_growth[key] = {
                    "baseline_kb": base_rss,
                    "max_kb": max(l),
                    "growth_ratio": round(max(l) / base_rss - 1.0, 4) if base_rss else None,
                }

        # 账本字节：Report.tunnels 的 Acc{egress,ingress}（clients 是同一流量的镜像，不重复加）。
        ledger = result.get("ledger") or {}

        def acc_bytes(group: str) -> int:
            total = 0
            for acc in (ledger.get(group) or {}).values():
                total += int(acc.get("egress", 0)) + int(acc.get("ingress", 0))
            return total

        ledger_bytes = acc_bytes("tunnels")
        ledger_client_bytes = acc_bytes("clients")
        byte_delta_ratio = round(abs(ledger_bytes - bytes_load) / bytes_load, 5) if bytes_load else None

        rem_times = [p["removal_secs"] for p in perturbations if p.get("removal_secs") is not None]
        rec_times = [p["recovery_secs"] for p in perturbations if p.get("recovery_secs") is not None]
        rc_times = [r["reconnect_secs"] for r in reconnects if r.get("reconnect_secs") is not None]
        system = result.get("system") or {}
        # 回退风暴：客户端 mux fallback_total / fastpath fallbacks 计数
        mux_fallbacks = {}
        fastpath_fallbacks = {}
        for side, info in system.items():
            mux = (info or {}).get("mux") or {}
            if mux:
                mux_fallbacks[side] = mux.get("fallback_total")
            fp = (info or {}).get("fastpath") or {}
            if fp:
                fastpath_fallbacks[side] = fp.get("fallbacks")

        checks = {
            "no_crash_or_panic": len(result["crashes"]) == 0,
            "verify_errors_zero": verify_total == 0,
            "rss_growth_le_10pct": all(
                (g.get("growth_ratio") is not None and g["growth_ratio"] <= 0.10) for g in rss_growth.values()
            ) and bool(rss_growth),
            "ledger_matches_load_bytes_within_5pct": byte_delta_ratio is not None and byte_delta_ratio <= 0.05,
            "all_members_removed_and_recovered": len(perturbations) > 0 and len(rem_times) == len(perturbations)
            and len(rec_times) == len(perturbations),
            "removal_within_12s": all(t <= 12.0 for t in rem_times) if rem_times else False,
            "recovery_within_20s": all(t <= 20.0 for t in rec_times) if rec_times else False,
            "reconnects_completed_within_25s": len(reconnects) > 0 and len(rc_times) == len(reconnects)
            and all(t <= 25.0 for t in rc_times),
            "graceful_exit_within_10s": all(v <= 10.0 for v in exit_times.values()) and len(exit_times) == 3,
            "no_fallback_storm": all((v or 0) == 0 for v in mux_fallbacks.values())
            and all(not any((n or 0) > 0 for n in (f or {}).values()) for f in fastpath_fallbacks.values()),
        }
        result["summary"] = {
            "requests": request_total,
            "bytes_load": bytes_load,
            "verify_errors": verify_total,
            "status_errors": status_total,
            "io_errors": io_total,
            "connect_errors": connect_total,
            "ledger_bytes": ledger_bytes,
            "ledger_client_bytes": ledger_client_bytes,
            "byte_delta_ratio": byte_delta_ratio,
            "rss_growth": rss_growth,
            "mux_fallbacks": mux_fallbacks,
            "fastpath_fallbacks": fastpath_fallbacks,
        }
        result["checks"] = checks
        result["passed"] = all(checks.values())
        text = json.dumps(result, ensure_ascii=False, indent=2)
        print(text)
        if args.out:
            Path(args.out).write_text(text + "\n")
        return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
