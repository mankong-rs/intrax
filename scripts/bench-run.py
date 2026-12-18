#!/usr/bin/env python3
"""单次基准（Rust 负载端 intrax-bench）。

与 bench-linux-fastpath.py 的参数和输出 JSON 保持兼容，可直接被
bench-linux-fastpath-matrix.py 聚合、被 bench-compare.py 对比。相比旧脚本：

- 负载端为 intrax-bench（多线程 Rust，无 Python GIL 瓶颈），负载端 CPU 秒单列；
- 预热与测量在同一进程内完成，连接不在预热后重建；
- 收发字节按固定步长抽样校验，校验错误计入 errors；
- `--server-ssh user@host`：intrax-server 运行在远端 Linux（单端快路径），
  服务端面板经 SSH 本地转发读取，服务端 CPU/RSS/fd 经 SSH 采样；
- `http1`/`h2`/`grpc-unary`/`grpc-bidi` 负载经服务端 HTTPS 终结入口与 `https` 隧道测量
  （gRPC 负载以 h2c 转发到目标端，其余为 HTTP/1.1 上游）。

示例（loopback，release 构建）：
  python3 scripts/bench-run.py --bin-dir target/release --fastpath userspace \
    --workload shortconn --connections 32 --warmup 10 --seconds 60 --strict-fastpath

示例（双机：服务端在 PVE，客户端/负载在本机）：
  python3 scripts/bench-run.py --bin-dir target/release --server-ssh root@host \
    --server-bin-dir /root/intrax-src/target/release --fastpath ktls_copy \
    --workload download --connections 32 --warmup 10 --seconds 60 --strict-fastpath
"""

from __future__ import annotations

import argparse
import importlib.machinery
import importlib.util
import json
import os
import platform
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

TCP_WORKLOADS = ["download", "upload", "bidirectional", "latency", "shortconn"]
# 经 intrax HTTPS 终结入口的访客负载（HTTP 负载需要 TLS，因此走 https 隧道）。
HTTP_WORKLOADS = ["http1", "h2", "h3", "grpc-unary", "grpc-bidi"]
WORKLOADS = TCP_WORKLOADS + HTTP_WORKLOADS
LATENCY_WORKLOADS = ("latency", "shortconn") + tuple(HTTP_WORKLOADS)
REQ_BYTES = 64
# 本地端口块（相对端口基址的偏移）：0 控制，1 服务端面板，2 客户端面板，3 目标端，
# 4 TCP 公网端口，5 目标端 stats，6 HTTPS 入口，7 SSH 面板转发。
PORT_BLOCK = 8
PORT_STRIDE = 10
PORT_BLOCK_TRIES = 60
BENCH_DOMAIN = "bench.local"
HZ = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") and sys.platform.startswith("linux") else 100


def load_legacy():
    sys.dont_write_bytecode = True  # 不在 scripts/ 下留下 __pycache__
    path = Path(__file__).with_name("bench-linux-fastpath.py")
    loader = importlib.machinery.SourceFileLoader("intrax_legacy_bench", str(path))
    spec = importlib.util.spec_from_loader("intrax_legacy_bench", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bin-dir", default="target/release", help="本地 intrax-client / intrax-bench 所在目录")
    p.add_argument("--fastpath", choices=["userspace", "ktls_copy", "splice"], default="userspace")
    p.add_argument("--workload", choices=WORKLOADS, default="download")
    p.add_argument("--seconds", type=float, default=10.0, help="测量时长（秒）")
    p.add_argument("--warmup", type=float, default=2.0, help="预热时长（秒）")
    p.add_argument("--connections", type=int, default=1, help="并发连接数")
    p.add_argument("--chunk", type=int, default=65536, help="传输块大小（字节）")
    p.add_argument("--port-base", type=int, default=8100, help="端口基址（占用 base..base+7，被占用时整块顺延）")
    p.add_argument("--mux", choices=["off", "auto"], default="off", help="数据面多路复用配置（双方同一值）")
    p.add_argument("--mux-connections", type=int, default=4)
    p.add_argument("--mux-streams", type=int, default=512)
    p.add_argument("--sample-interval", type=float, default=0.0, help="资源时间线采样周期（秒；0=关闭，soak 建议 5）")
    p.add_argument("--strict-fastpath", action="store_true", help="请求的 fastpath/mux 未实际生效时返回非 0")
    p.add_argument("--server-ssh", default="", help="远端运行 intrax-server，如 root@192.0.2.10；缺省为 loopback")
    p.add_argument("--server-bin-dir", default="", help="远端 intrax-server 所在目录（--server-ssh 时必填）")
    p.add_argument("--server-ip", default="", help="客户端连接的服务端地址；缺省取 --server-ssh 的 host")
    p.add_argument("--sans", default="", help="证书 SAN，逗号分隔；缺省 localhost,127.0.0.1[,server-ip][,bench.local]")
    p.add_argument("--streams-per-conn", type=int, default=1, help="HTTP 负载：每条 h2 连接的并发流数（≤ 服务端 [http2] max_concurrent_streams）")
    p.add_argument("--body-size", type=int, default=16384, help="HTTP 负载：http1/h2 响应体字节数")
    p.add_argument("--message-size", type=int, default=1024, help="gRPC 负载：每条消息的字节数")
    p.add_argument("--out", default="", help="可选：JSON 结果输出路径")
    return p.parse_args()


class RemoteServer:
    """经 SSH 在远端启动 intrax-server，并提供 PID 与面板转发。"""

    def __init__(self, args: argparse.Namespace, workdir: Path, server_cfg_name: str, base: int, fwd_port: int):
        self.ssh_target = args.server_ssh
        self.bin_dir = args.server_bin_dir
        self.local_dir = workdir
        self.remote_dir = f"/tmp/intrax-bench-{os.getpid()}-{base}"
        self.cfg_name = server_cfg_name
        self.pid: int | None = None
        self.tunnel: subprocess.Popen | None = None
        self.fwd_port = fwd_port

    def ssh(self, remote_cmd: str, timeout: float = 30.0, check: bool = True) -> str:
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.ssh_target, remote_cmd]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if check and r.returncode != 0:
            raise RuntimeError(f"ssh {remote_cmd!r} failed: {r.stderr.strip()[:400]}")
        return r.stdout

    def start(self):
        self.ssh(f"mkdir -p {self.remote_dir}")
        tar = subprocess.Popen(
            ["tar", "-C", str(self.local_dir), "-cf", "-", "certs", self.cfg_name],
            stdout=subprocess.PIPE,
        )
        dest = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.ssh_target,
             f"tar -C {self.remote_dir} -xf -"],
            stdin=tar.stdout,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        tar.stdout.close()
        _, err = dest.communicate(timeout=60)
        if dest.returncode != 0:
            raise RuntimeError(f"copy configs to remote failed: {err.decode(errors='replace')[:400]}")
        out = self.ssh(
            f"cd {self.remote_dir} && nohup {self.bin_dir}/intrax-server {self.cfg_name}"
            ' > server.log 2>&1 < /dev/null & echo $! > server.pid; cat server.pid'
        )
        self.pid = int(out.strip().splitlines()[-1])
        # 面板只监听远端回环：用 SSH 本地转发访问，不暴露到网络。
        self.tunnel = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ExitOnForwardFailure=yes",
             "-N", "-L", f"127.0.0.1:{self.fwd_port}:127.0.0.1:{self._dash_port()}", self.ssh_target],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _dash_port(self) -> int:
        text = (self.local_dir / self.cfg_name).read_text()
        for line in text.splitlines():
            if line.startswith("dashboard_port"):
                return int(line.split("=")[1].strip())
        raise RuntimeError("dashboard_port missing in server config")

    def wait_tunnel(self, timeout: float = 20.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.fwd_port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("ssh tunnel for server dashboard did not come up")

    def alive(self) -> bool:
        if self.pid is None:
            return False
        try:
            self.ssh(f"kill -0 {self.pid}", timeout=10)
            return True
        except Exception:
            return False

    def cpu_ticks(self) -> int | None:
        try:
            stat = self.ssh(f"cat /proc/{self.pid}/stat", timeout=15)
            rest = stat[stat.rfind(")") + 2 :].split()
            return int(rest[11]) + int(rest[12])
        except Exception:
            return None

    def resources(self) -> dict:
        out = {"rss_kb": None, "fds": None, "voluntary_ctxt_switches": None, "nonvoluntary_ctxt_switches": None}
        try:
            text = self.ssh(
                f"grep -E '^(VmRSS|voluntary_ctxt_switches|nonvoluntary_ctxt_switches):' /proc/{self.pid}/status;"
                f" ls /proc/{self.pid}/fd | wc -l",
                timeout=15,
            )
            for line in text.splitlines():
                if line.startswith("VmRSS:"):
                    out["rss_kb"] = int(line.split()[1])
                elif line.startswith("voluntary_ctxt_switches:"):
                    out["voluntary_ctxt_switches"] = int(line.split()[1])
                elif line.startswith("nonvoluntary_ctxt_switches:"):
                    out["nonvoluntary_ctxt_switches"] = int(line.split()[1])
            out["fds"] = int(text.splitlines()[-1])
        except Exception:
            pass
        return out

    def stop(self):
        if self.tunnel and self.tunnel.poll() is None:
            self.tunnel.terminate()
            try:
                self.tunnel.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.tunnel.kill()
        try:
            if self.pid is not None:
                self.ssh(f"kill {self.pid} 2>/dev/null; sleep 0.3; rm -rf {self.remote_dir}", timeout=30, check=False)
        except Exception:
            pass


def verify_fastpath_end(requested: str, fastpath: dict, end: str) -> tuple[bool, str | None]:
    """只核对一端的实际 fastpath flows（双机链路：仅 Linux 服务端启用快路径）。"""
    try:
        flows = (fastpath.get(end) or {}).get("flows") or {}
    except Exception:
        flows = {}
    key = "userspace" if requested == "userspace" else ("ktls_copy" if requested == "ktls_copy" else "splice")
    if (flows.get(key, 0) or 0) > 0:
        return True, None
    probe = (fastpath.get(end) or {}).get("probe") or {}
    reason = probe.get("disable_reason") or "requested mode fell back to userspace"
    return False, f"{reason} ({end} flows={flows})"


def tcp_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def main() -> int:
    args = parse_args()
    legacy = load_legacy()
    remote = bool(args.server_ssh)
    if args.connections < 1 or args.chunk < 1 or args.seconds <= 0 or args.warmup < 0:
        print("invalid benchmark arguments", file=sys.stderr)
        return 2
    bin_dir = Path(args.bin_dir).resolve()
    bench_bin = bin_dir / "intrax-bench"
    client_bin = bin_dir / "intrax-client"
    if not bench_bin.is_file() or not client_bin.is_file():
        print(f"missing intrax-bench / intrax-client in {bin_dir}", file=sys.stderr)
        return 2
    server_bin = bin_dir / "intrax-server"
    if not remote and not server_bin.is_file():
        print(f"missing intrax-server in {bin_dir}", file=sys.stderr)
        return 2
    if remote and not args.server_bin_dir:
        print("--server-bin-dir is required with --server-ssh", file=sys.stderr)
        return 2
    server_ip = args.server_ip or (args.server_ssh.split("@")[-1] if remote else "127.0.0.1")
    http = args.workload in HTTP_WORKLOADS
    grpc = args.workload.startswith("grpc")
    sans = args.sans.split(",") if args.sans else ["localhost", "127.0.0.1", server_ip]
    if http and BENCH_DOMAIN not in sans:
        sans.append(BENCH_DOMAIN)
    if http and not 1 <= args.streams_per_conn <= 128:
        # 服务端 [http2] max_concurrent_streams 默认 128；超出会被拒绝流。
        print("--streams-per-conn must be in 1..=128", file=sys.stderr)
        return 2
    if http and (args.body_size < 0 or args.message_size < 1):
        print("invalid benchmark arguments", file=sys.stderr)
        return 2

    # 找一整块空闲端口：主机临时端口范围可能与基准端口重叠（如 Linux 10000-65535），
    # 任一端口被占用就整块顺延，避免运行中途撞端口。
    base = None
    for candidate in range(args.port_base, min(args.port_base + PORT_BLOCK_TRIES * PORT_STRIDE, 65536), PORT_STRIDE):
        if candidate + PORT_BLOCK > 65535:
            break
        if all(legacy.free_port_ok(candidate + i) for i in range(PORT_BLOCK)):
            base = candidate
            break
    if base is None:
        print(f"no free port block of {PORT_BLOCK} found from {args.port_base}", file=sys.stderr)
        return 2
    control_port, server_dash, client_dash, target_port, public_port, stats_port, https_port, _fwd = [
        base + i for i in range(PORT_BLOCK)
    ]
    entry_port = https_port if http else public_port

    with tempfile.TemporaryDirectory(prefix="intrax-bench-") as td:
        root = Path(td)
        certs = root / "certs"
        r = subprocess.run([str(bench_bin), "gencert", str(certs), "--sans", ",".join(sans)], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"gencert failed: {r.stderr}", file=sys.stderr)
            return 1
        token = (certs / "token.txt").read_text().strip()
        linux_sec = legacy.fastpath_linux_section(args.fastpath)
        server_cfg = root / "server.toml"
        client_cfg = root / "client.toml"
        # HTTP 负载走 HTTPS 终结入口：服务端开 https_port，gRPC 负载以 h2c 转发到目标端。
        # 根表的标量键必须排在 [linux] 之前，[access.tunnels.*] 表放在其后。
        server_https_sec = ""
        server_h3_sec = ""
        server_access_sec = ""
        if http:
            server_https_sec = (
                f"https_port = {https_port}\n"
                'https_cert_path = "certs/server.crt"\n'
                'https_key_path = "certs/server.key"\n'
            )
            if args.workload == "h3":
                server_h3_sec = (
                    f"\n[http3]\nenabled = true\nport = {https_port}\n"
                )
            server_access_sec = (
                f'\n[access.tunnels."https:{BENCH_DOMAIN}"]\n'
                f'upstream_http2 = {"true" if grpc else "false"}\n'
            )
        # TCP 负载：公网端口隧道；HTTP 负载：服务端终结 TLS 的 https 域名隧道。
        if http:
            tunnel_sec = (
                "[[tunnels]]\n"
                'type = "https"\n'
                f'domain = "{BENCH_DOMAIN}"\n'
                'local_host = "127.0.0.1"\n'
                f"local_port = {target_port}\n"
                "tls_terminate = true\n"
            )
        else:
            tunnel_sec = (
                "[[tunnels]]\n"
                'type = "tcp"\n'
                'local_host = "127.0.0.1"\n'
                f"local_port = {target_port}\n"
                f"public_port = {public_port}\n"
            )
        server_cfg.write_text(
            f'''bind = "{server_ip if remote else "127.0.0.1"}"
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
{server_https_sec}{linux_sec}{server_h3_sec}{server_access_sec}'''
        )
        client_cfg.write_text(
            f'''server_addr = "{server_ip}"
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
{tunnel_sec}'''
        )
        server_base = f"http://127.0.0.1:{_fwd}" if remote else f"http://127.0.0.1:{server_dash}"
        client_base = f"http://127.0.0.1:{client_dash}"
        proc_local_linux = sys.platform.startswith("linux") and Path("/proc/self/stat").exists()

        def cpu_ticks(pid, remote_srv):
            if remote_srv is not None:
                return remote_srv.cpu_ticks()
            return legacy.proc_cpu_ticks(pid) if proc_local_linux else None

        def res(pid, remote_srv):
            if remote_srv is not None:
                return remote_srv.resources()
            return legacy.proc_resources(pid) if proc_local_linux else {}

        target_cmd = [str(bench_bin), "target", "--port", str(target_port), "--stats-port", str(stats_port)]
        if http:
            target_cmd += ["--proto", "http", "--body-size", str(args.body_size)]
        target = subprocess.Popen(
            target_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        remote_srv = None
        server = client = None
        server_log = client_log = None
        try:
            legacy.wait_for(lambda: tcp_port_open("127.0.0.1", target_port), 10, "bench target")
            if remote:
                remote_srv = RemoteServer(args, root, "server.toml", base, _fwd)
                remote_srv.start()
                remote_srv.wait_tunnel()
                server_alive = remote_srv.alive
            else:
                server_log = open(root / "server.log", "w")
                server = subprocess.Popen(
                    [str(server_bin), str(server_cfg)], cwd=root, stdout=server_log, stderr=subprocess.STDOUT
                )
                server_alive = lambda: server.poll() is None
            legacy.wait_for(
                lambda: legacy.http_status(f"{server_base}/readyz") == 200,
                30,
                "server dashboard ready",
                lambda: not server_alive(),
            )
            client_log = open(root / "client.log", "w")
            client = subprocess.Popen(
                [str(client_bin), str(client_cfg)], cwd=root, stdout=client_log, stderr=subprocess.STDOUT
            )
            legacy.wait_for(
                lambda: legacy.http_status(f"{client_base}/readyz") == 200,
                30,
                "client dashboard ready",
                lambda: client.poll() is not None,
            )

            def session_ready():
                try:
                    return len(legacy.http_json(f"{server_base}/api/v1/sessions")) > 0
                except Exception:
                    return False

            legacy.wait_for(session_ready, 30, "client session connected", lambda: client.poll() is not None)
            if remote:
                legacy.wait_for(lambda: tcp_port_open(server_ip, entry_port), 20, "entry port on remote server")
            else:
                legacy.wait_for(lambda: tcp_port_open("127.0.0.1", entry_port), 10, "entry port")
            time.sleep(0.5)

            stats_before = legacy.http_json(f"http://127.0.0.1:{stats_port}/") or {}
            cpu0 = {"server": cpu_ticks(server.pid if server else None, remote_srv), "client": cpu_ticks(client.pid, None)}
            timeline: list[dict] = []
            timeline_stop = threading.Event()
            t_start = time.perf_counter()
            if args.sample_interval > 0:

                def sampler():
                    while not timeline_stop.is_set():
                        timeline.append(
                            {
                                "t": round(time.perf_counter() - t_start, 2),
                                "server": res(server.pid if server else None, remote_srv),
                                "client": res(client.pid, None),
                            }
                        )
                        timeline_stop.wait(args.sample_interval)

                sampler_thread = threading.Thread(target=sampler, daemon=True)
                sampler_thread.start()
            else:
                sampler_thread = None

            host_for_load = server_ip if remote else "127.0.0.1"
            load_cmd = [
                str(bench_bin), "load",
                "--workload", args.workload,
                "--host", host_for_load,
                "--port", str(entry_port),
                "--connections", str(args.connections),
                "--warmup", str(args.warmup),
                "--seconds", str(args.seconds),
                "--chunk", str(args.chunk),
            ]
            if http:
                load_cmd += [
                    "--sni", BENCH_DOMAIN,
                    "--ca", str(certs / "ca.crt"),
                    "--streams-per-conn", str(args.streams_per_conn),
                    "--body-size", str(args.body_size),
                    "--message-size", str(args.message_size),
                ]
            load = subprocess.run(load_cmd, capture_output=True, text=True)
            if sampler_thread is not None:
                timeline_stop.set()
                sampler_thread.join(timeout=max(10.0, args.sample_interval + 10))
            cpu1 = {"server": cpu_ticks(server.pid if server else None, remote_srv), "client": cpu_ticks(client.pid, None)}
            if load.returncode not in (0, 1) or not load.stdout.strip():
                print(f"load generator failed (exit {load.returncode}): {load.stderr[-2000:]}", file=sys.stderr)
                return 1
            load_res = json.loads(load.stdout.strip().splitlines()[-1])
            time.sleep(0.3)
            stats_after = legacy.http_json(f"http://127.0.0.1:{stats_port}/") or {}

            def delta(key):
                a, b = stats_before.get(key), stats_after.get(key)
                return (b - a) if isinstance(a, int) and isinstance(b, int) else None

            target_info = {
                "connections_delta": delta("connections"),
                "bytes_in_delta": delta("bytes_in"),
                "bytes_out_delta": delta("bytes_out"),
                "verify_errors": stats_after.get("verify_errors"),
            }
            # 与旧脚本口径一致：download=接收，upload=发送，bidirectional=收发合计，请求类=双向 2×64B。
            if args.workload == "download":
                bytes_total = load_res["bytes_rx"]
            elif args.workload == "upload":
                bytes_total = load_res["bytes_tx"]
            elif args.workload == "bidirectional":
                bytes_total = load_res["bytes_rx"] + load_res["bytes_tx"]
            elif http:
                # HTTP 负载：请求体 + 响应体字节。
                bytes_total = load_res["bytes_rx"] + load_res["bytes_tx"]
            else:
                bytes_total = 2 * REQ_BYTES * load_res["requests"]
            elapsed = max(1e-9, load_res["elapsed_sec"])
            errors = (
                load_res["connect_errors"]
                + load_res["io_errors"]
                + load_res["verify_errors"]
                + (load_res.get("status_errors") or 0)
            )
            cpu_s = {"server_sec": None, "client_sec": None}
            for name in ("server", "client"):
                if cpu0[name] is not None and cpu1[name] is not None:
                    cpu_s[f"{name}_sec"] = round((cpu1[name] - cpu0[name]) / HZ, 4)
            parts = [v for v in cpu_s.values() if v is not None]
            cpu_s["total_sec"] = round(sum(parts), 4) if parts else None
            cpu_s["loadgen_sec"] = load_res.get("loadgen_cpu_sec")
            gib = bytes_total / (1024**3) if bytes_total else 0.0
            cpu_s["total_sec_per_gib"] = round(cpu_s["total_sec"] / gib, 4) if cpu_s["total_sec"] is not None and gib > 0 else None
            reqs = load_res["requests"]
            cpu_s["total_sec_per_req_ms"] = (
                round(cpu_s["total_sec"] * 1000.0 / reqs, 4) if cpu_s["total_sec"] is not None and reqs else None
            )
            cpu_s["loadgen_sec_per_req_ms"] = (
                round(load_res["loadgen_cpu_sec"] * 1000.0 / reqs, 4)
                if load_res.get("loadgen_cpu_sec") is not None and reqs else None
            )

            fastpath, sysinfos = {}, {}
            for name, url in (("server", server_base), ("client", client_base)):
                try:
                    sysinfo = legacy.http_json(f"{url}/api/v1/system", timeout=5.0)
                    sysinfos[name] = sysinfo
                    fp = sysinfo.get("fastpath", {}) or {}
                    fastpath[name] = {"probe": fp.get("probe"), "flows": fp.get("flows"), "fallbacks": fp.get("fallbacks")}
                except Exception as e:
                    fastpath[name] = {"error": str(e)}
                    sysinfos[name] = {}
            if http:
                # HTTP 负载由服务端 HTTPS 终结后经隧道转发，不经过 TCP 中继快路径：不适用。
                fp_ok, fp_reason = None, "n/a: HTTPS termination path"
            elif remote:
                fp_ok, fp_reason = verify_fastpath_end(args.fastpath, fastpath, "server")
            else:
                fp_ok, fp_reason = legacy.verify_fastpath(args.fastpath, fastpath, args.mux)
            fp_failed = fp_ok is False
            mux_ok, mux_reason = legacy.verify_mux(args.mux, sysinfos.get("server", {}), sysinfos.get("client", {}))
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
                "link": "remote" if remote else "loopback",
                "server_host": args.server_ssh if remote else None,
                "port_base": base,
                "entry_port": entry_port,
                "loadgen": "intrax-bench",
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
                    "streams_per_conn": args.streams_per_conn if http else None,
                    "body_size": args.body_size if http and not grpc else None,
                    "message_size": args.message_size if grpc else None,
                },
                "elapsed_sec": round(elapsed, 4),
                "bytes": bytes_total,
                "bytes_worker_reported": load_res["bytes"],
                "throughput_mib_s": round(bytes_total / elapsed / (1024**2), 3),
                "requests": reqs,
                "requests_per_sec": round(reqs / elapsed, 3),
                "errors": errors,
                "verify_errors": (load_res.get("verify_errors") or 0) + (target_info["verify_errors"] or 0),
                "status_errors": load_res.get("status_errors") or 0,
                "latency_ms": load_res.get("latency") if args.workload in LATENCY_WORKLOADS else None,
                "connect_latency_ms": load_res.get("connect_latency"),
                "cpu": cpu_s,
                "resources": {
                    "server": res(server.pid if server else None, remote_srv),
                    "client": res(client.pid, None),
                },
                "resources_timeline": timeline,
                "target": target_info,
                "fastpath": fastpath,
                "mux": mux_info,
                "effective": {
                    "fastpath": {"requested": args.fastpath, "ok": fp_ok, "applicable": not http, "reason": fp_reason},
                    "mux": {"requested": args.mux, "ok": mux_ok, "reason": mux_reason},
                },
                "inconclusive": not ((not fp_failed) and mux_ok),
                "inconclusive_reason": None if (not fp_failed and mux_ok) else (fp_reason if fp_failed else mux_reason),
            }
            text = json.dumps(result, ensure_ascii=False, indent=2)
            print(text)
            if args.out:
                Path(args.out).write_text(text + "\n")
            if errors:
                print(f"warning: {errors} load error(s) (connect/io/verify)", file=sys.stderr)
            if fp_failed:
                print(f"warning: fastpath requested={args.fastpath} not effective: {fp_reason}", file=sys.stderr)
            if not mux_ok:
                print(f"warning: mux requested={args.mux} not effective: {mux_reason}", file=sys.stderr)
            if errors:
                return 4
            if args.strict_fastpath and (fp_failed or not mux_ok):
                return 3
            return 0
        except Exception as e:
            print(f"benchmark failed: {e}", file=sys.stderr)
            for name, proc, log in (("server", server, root / "server.log"), ("client", client, root / "client.log")):
                if log.exists():
                    tail = log.read_text(errors="replace")[-3000:]
                    if tail.strip():
                        print(f"--- {name} log ---\n{tail}", file=sys.stderr)
            if remote and remote_srv is not None:
                try:
                    print("--- remote server log ---", file=sys.stderr)
                    print(remote_srv.ssh(f"tail -c 3000 {remote_srv.remote_dir}/server.log", check=False), file=sys.stderr)
                except Exception:
                    pass
            return 1
        finally:
            timeline_stop.set() if "timeline_stop" in locals() else None
            for proc in (client, server):
                if proc and proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
            for proc in (client, server):
                if proc:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
            if remote_srv is not None:
                remote_srv.stop()
            if target.poll() is None:
                target.send_signal(signal.SIGTERM)
                try:
                    target.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    target.kill()
            for log in (server_log, client_log):
                if log:
                    log.close()


if __name__ == "__main__":
    sys.exit(main())
