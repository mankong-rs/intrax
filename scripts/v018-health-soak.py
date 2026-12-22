#!/usr/bin/env python3
"""v0.18 健康检查长时与性能验收脚本。

在隔离的临时目录启动真实 server/client 二进制与本地 HTTP 上游，覆盖：
- baseline：关闭健康检查时的 5 分钟业务负载基线；
- success：128 个快速成功健康检查运行 30 分钟，并与基线比较 P99；
- timeout：128 个健康检查持续 3 秒超时，运行 30 分钟观察资源与退出行为。

脚本只输出聚合结果，不保留临时配置、证书或 token。
"""

import argparse
import hashlib
import http.server
import json
import math
import os
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request

SERVICES = 128
HOST = "127.0.0.1"
TOKEN = ""
LAST_STOP = {"performed": False}


def free_port():
    s = socket.socket()
    s.bind((HOST, 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Backend(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, _request, _client_address):
        pass


def start_backend(mode):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def handle_request(self):
            if mode == "timeout":
                time.sleep(4.5)
                body = b"late"
            elif self.path.startswith("/ok"):
                body = b"ok"
            else:
                body = b"health-soak-payload-" * 6
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = handle_request
        do_HEAD = handle_request

        def log_message(self, *_args):
            pass

    server = Backend((HOST, 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def service_entries(backend_port, health):
    services = []
    for i in range(SERVICES):
        svc = {
            "id": f"health-{i:03d}",
            "name": f"health-{i:03d}",
            "client_id": "health-soak",
            "tunnel_type": "http",
            "local_host": HOST,
            "local_port": backend_port,
            "domain": f"s{i:03d}.health.test",
            "allow_cidrs": [],
            "deny_cidrs": [],
        }
        if health:
            svc["health"] = {"path": "/ok", "interval_secs": 30, "timeout_secs": 3}
        services.append(svc)
    return {"version": 1, "revision": 1, "services": services}


def toml_quote(value):
    return json.dumps(value, ensure_ascii=True)


def write_configs(root, server_port, http_port, dashboard_port, health):
    certs = os.path.join(root, "certs")
    os.makedirs(certs)
    subprocess.run(
        [ARGS.server_bin, "gencert", certs],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(os.path.join(certs, "token.txt"), encoding="utf-8") as f:
        token = f.read().strip()
    with open(os.path.join(root, "services.json"), "w", encoding="utf-8") as f:
        json.dump(service_entries(BACKEND_PORT, health), f)
    ca = toml_quote(os.path.join(certs, "ca.crt"))
    server_cert = toml_quote(os.path.join(certs, "server.crt"))
    server_key = toml_quote(os.path.join(certs, "server.key"))
    client_cert = toml_quote(os.path.join(certs, "client.crt"))
    client_key = toml_quote(os.path.join(certs, "client.key"))
    token_toml = toml_quote(token)
    dashboard_token_toml = toml_quote(TOKEN)
    with open(os.path.join(root, "server.toml"), "w", encoding="utf-8") as f:
        f.write(
            f'''bind = "{HOST}"
control_port = {server_port}
http_port = {http_port}
tunnel_bind = "{HOST}"
ca_cert_path = {ca}
tls_cert_path = {server_cert}
tls_key_path = {server_key}
token = {token_toml}
dashboard_port = {dashboard_port}
dashboard_bind = "{HOST}"
dashboard_token = {dashboard_token_toml}
'''
        )
    with open(os.path.join(root, "client.toml"), "w", encoding="utf-8") as f:
        f.write(
            f'''client_id = "health-soak"
server_addr = "{HOST}"
server_port = {server_port}
token = {token_toml}
ca_cert_path = {ca}
client_cert_path = {client_cert}
client_key_path = {client_key}
transport = "tcp"
data_mux = "off"
'''
        )
    for name in ("server.toml", "client.toml"):
        os.chmod(os.path.join(root, name), 0o600)


def wait_http(url, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            req = urllib.request.Request(
                url, headers={"Authorization": f"Bearer {TOKEN}"}
            )
            with urllib.request.urlopen(req, timeout=2) as r:
                return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError(f"timeout waiting for {url}")


def api(port, path, timeout=10):
    req = urllib.request.Request(
        f"http://{HOST}:{port}{path}",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def start_pair(root, root_log, server_port, dashboard_port):
    server_log = open(os.path.join(root, f"server-{root_log}.log"), "w")
    client_log = open(os.path.join(root, f"client-{root_log}.log"), "w")
    server = subprocess.Popen(
        [ARGS.server_bin, os.path.join(root, "server.toml")],
        stdout=server_log,
        stderr=subprocess.STDOUT,
    )
    wait_http(f"http://{HOST}:{dashboard_port}/api/v1/meta")
    client = subprocess.Popen(
        [ARGS.client_bin, os.path.join(root, "client.toml")],
        stdout=client_log,
        stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 90
    while time.time() < deadline:
        view = api(dashboard_port, "/api/v1/services")
        services = view.get("services", [])
        if (
            len(services) == SERVICES
            and all(s.get("status") == "applied" and s.get("client_online") for s in services)
        ):
            return server, client, server_log, client_log
        time.sleep(0.5)
    raise RuntimeError("128 remote services did not become applied")


def stop_pair(server, client, server_log, client_log):
    started = time.time()
    forced = False
    for proc in (client, server):
        if proc and proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
    deadline = time.time() + 8
    for proc in (client, server):
        if not proc:
            continue
        try:
            proc.wait(timeout=max(0.1, deadline - time.time()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            forced = True
    if server_log:
        server_log.close()
    if client_log:
        client_log.close()
    LAST_STOP.update(
        {
            "performed": True,
            "seconds": round(time.time() - started, 3),
            "forced_kill": forced,
        }
    )


class Load:
    def __init__(self, http_port, rps, workers=4):
        self.http_port = http_port
        self.rps = rps
        self.workers = workers
        self.stop = threading.Event()
        self.latencies = []
        self.errors = 0
        self.error_types = {}
        self.lock = threading.Lock()
        self.threads = []

    def worker(self, wid):
        idx = wid
        interval = self.workers / self.rps
        next_at = time.perf_counter()
        while not self.stop.is_set():
            host = f"s{idx % SERVICES:03d}.health.test"
            idx += self.workers
            start = time.perf_counter_ns()
            try:
                with socket.create_connection((HOST, self.http_port), timeout=2) as sock:
                    sock.settimeout(2)
                    sock.sendall(
                        f"GET /data HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                    )
                    chunks = []
                    while True:
                        data = sock.recv(8192)
                        if not data:
                            break
                        chunks.append(data)
                    response = b"".join(chunks)
                    if not response.startswith(b"HTTP/1.0 200") and not response.startswith(
                        b"HTTP/1.1 200"
                    ):
                        raise RuntimeError("non-200")
                elapsed = (time.perf_counter_ns() - start) / 1_000_000
                with self.lock:
                    self.latencies.append(elapsed)
            except Exception as exc:
                if isinstance(exc, (TimeoutError, socket.timeout)):
                    kind = "timeout"
                elif isinstance(exc, ConnectionResetError):
                    kind = "connection_reset"
                elif isinstance(exc, ConnectionRefusedError):
                    kind = "connection_refused"
                elif isinstance(exc, RuntimeError) and str(exc) == "non-200":
                    kind = "non_200"
                else:
                    kind = type(exc).__name__
                with self.lock:
                    self.errors += 1
                    self.error_types[kind] = self.error_types.get(kind, 0) + 1
            next_at += interval
            wait = next_at - time.perf_counter()
            if wait > 0:
                self.stop.wait(wait)
            elif wait < -0.5:
                next_at = time.perf_counter()

    def begin(self):
        self.stop.clear()
        for i in range(self.workers):
            t = threading.Thread(target=self.worker, args=(i,), daemon=True)
            t.start()
            self.threads.append(t)

    def end(self):
        self.stop.set()
        for t in self.threads:
            t.join(timeout=5)
        vals = sorted(self.latencies)
        def pct(p):
            return vals[min(len(vals) - 1, math.ceil(len(vals) * p) - 1)] if vals else 0
        return {
            "requests": len(vals) + self.errors,
            "errors": self.errors,
            "error_types": dict(sorted(self.error_types.items())),
            "p50_ms": round(pct(0.50), 3),
            "p95_ms": round(pct(0.95), 3),
            "p99_ms": round(pct(0.99), 3),
            "max_ms": round(vals[-1], 3) if vals else 0,
        }


def check_state(dashboard_port):
    services = api(dashboard_port, "/api/v1/services")["services"]
    statuses = [s.get("health_status") or {} for s in services]
    states = {}
    reasons = {}
    for st in statuses:
        state = st.get("state", "missing")
        states[state] = states.get(state, 0) + 1
        reason = st.get("reason") or "none"
        reasons[reason] = reasons.get(reason, 0) + 1
    return {
        "services": len(services),
        "states": states,
        "reasons": reasons,
        "checking": sum(1 for st in statuses if st.get("checking")),
        "checked": sum(1 for st in statuses if st.get("checked_at")),
        "min_checked_at": min((st.get("checked_at", 0) or 0 for st in statuses), default=0),
        "max_checked_at": max((st.get("checked_at", 0) or 0 for st in statuses), default=0),
    }


def wait_healthy(dashboard_port, timeout=90):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = check_state(dashboard_port)
        if last["services"] == SERVICES and last["states"].get("healthy") == SERVICES:
            return last
        time.sleep(1)
    raise RuntimeError(f"services did not become healthy: {last}")


def wait_timeout_outcomes(dashboard_port, timeout=120):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = check_state(dashboard_port)
        if (
            last["services"] == SERVICES
            and last["checked"] == SERVICES
            and last["reasons"].get("timeout") == SERVICES
            and last["states"].get("healthy", 0) == 0
            and last["states"].get("unknown", 0) == 0
            and last["states"].get("unhealthy", 0) + last["states"].get("stale", 0)
            == SERVICES
        ):
            return last
        time.sleep(2)
    raise RuntimeError(f"services did not record timeout outcomes: {last}")


def wait_idle(dashboard_port, timeout=30):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = check_state(dashboard_port)
        if last["checking"] == 0:
            return last
        time.sleep(0.5)
    raise RuntimeError(f"health probes did not become idle: {last}")


def run_baseline():
    root = tempfile.mkdtemp(prefix="ix-v018-baseline-", dir=ARGS.tmp_dir)
    os.chmod(root, 0o700)
    server_port, http_port, dash_port = free_port(), free_port(), free_port()
    server = client = slog = clog = load = None
    try:
        write_configs(root, server_port, http_port, dash_port, False)
        server, client, slog, clog = start_pair(root, "baseline", server_port, dash_port)
        # Warm tunnel paths before measuring.
        load = Load(http_port, ARGS.rps)
        load.begin()
        time.sleep(8)
        load.end()
        load = Load(http_port, ARGS.rps)
        load.begin()
        time.sleep(ARGS.baseline_seconds)
        result = load.end()
        result["state"] = check_state(dash_port)
        return result
    finally:
        if load:
            load.end()
        if server or client:
            stop_pair(server, client, slog, clog)
        shutil.rmtree(root, ignore_errors=True)


def run_soak(kind):
    root = tempfile.mkdtemp(prefix=f"ix-v018-{kind}-", dir=ARGS.tmp_dir)
    os.chmod(root, 0o700)
    server_port, http_port, dash_port = free_port(), free_port(), free_port()
    server = client = slog = clog = load = None
    result = None
    try:
        write_configs(root, server_port, http_port, dash_port, True)
        server, client, slog, clog = start_pair(root, kind, server_port, dash_port)
        if kind == "success":
            wait_healthy(dash_port)
            if ARGS.rps > 0:
                load = Load(http_port, ARGS.rps)
                load.begin()
        start = time.time()
        end = start + ARGS.duration
        snapshots = []
        next_snap = start
        while time.time() < end:
            if time.time() >= next_snap:
                snapshots.append(check_state(dash_port))
                next_snap += 30
            time.sleep(1)
        load_result = load.end() if load else None
        idle = wait_idle(dash_port, 45) if kind == "success" else None
        if kind == "success":
            final = wait_healthy(dash_port, 45)
            if final["checking"] != 0:
                final = wait_idle(dash_port, 20)
            metrics = api(dash_port, "/api/v1/system")
        else:
            final = wait_timeout_outcomes(dash_port, 120)
            metrics = api(dash_port, "/api/v1/system")
        tunnels = api(dash_port, "/api/v1/tunnels")
        tunnel_errors = sum(int(t.get("errors", 0)) for t in tunnels)
        result = {
            "kind": kind,
            "duration_seconds": round(time.time() - start, 3),
            "load": load_result,
            "final_health": final,
            "idle_before_stop": idle,
            "snapshots": len(snapshots),
            "min_healthy": min(
                (s["states"].get("healthy", 0) for s in snapshots), default=0
            ),
            "max_checking": max((s["checking"] for s in snapshots), default=0),
            "max_stale": max((s["states"].get("stale", 0) for s in snapshots), default=0),
            "server_pid": server.pid,
            "client_pid": client.pid,
            "tunnel_errors": tunnel_errors,
            "runtime": metrics.get("runtime", {}),
        }
    finally:
        if load:
            load.end()
        if server or client:
            stop_pair(server, client, slog, clog)
        if result is not None:
            def log_count(name, marker):
                try:
                    with open(os.path.join(root, name), "rb") as f:
                        return sum(1 for line in f if marker in line)
                except OSError:
                    return 0

            client_log = f"client-{kind}.log"
            server_log = f"server-{kind}.log"
            result["logs"] = {
                "client_warn": log_count(client_log, b" WARN"),
                "client_error": log_count(client_log, b" ERROR"),
                "client_panic": log_count(client_log, b"panicked at"),
                "server_warn": log_count(server_log, b" WARN"),
                "server_error": log_count(server_log, b" ERROR"),
                "server_panic": log_count(server_log, b"panicked at"),
            }
        shutil.rmtree(root, ignore_errors=True)
    return result


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    global ARGS, BACKEND_PORT, TOKEN
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["baseline", "success", "timeout"], required=True)
    p.add_argument("--duration", type=int, default=1800)
    p.add_argument("--baseline-seconds", type=int, default=300)
    p.add_argument("--rps", type=int, default=50)
    p.add_argument("--server-bin", default="target/release/intrax-server")
    p.add_argument("--client-bin", default="target/release/intrax-client")
    p.add_argument("--tmp-dir", default=tempfile.gettempdir())
    p.add_argument("--output", required=True)
    ARGS = p.parse_args()
    if ARGS.rps < 0:
        p.error("--rps must be >= 0")
    if not os.path.isfile(ARGS.server_bin) or not os.access(ARGS.server_bin, os.X_OK):
        p.error(f"server binary is not executable: {ARGS.server_bin}")
    if not os.path.isfile(ARGS.client_bin) or not os.access(ARGS.client_bin, os.X_OK):
        p.error(f"client binary is not executable: {ARGS.client_bin}")
    TOKEN = secrets.token_hex(24)
    started = time.time()
    backend, BACKEND_PORT = start_backend(ARGS.mode)
    try:
        if ARGS.mode == "baseline":
            result = run_baseline()
        else:
            result = run_soak(ARGS.mode)
        result["mode"] = ARGS.mode
        result["elapsed_seconds"] = round(time.time() - started, 3)
        result["stop"] = LAST_STOP
        result["environment"] = {
            "machine": platform.machine(),
            "system": platform.system(),
            "release": platform.release(),
            "server_sha256": sha256_file(ARGS.server_bin),
            "client_sha256": sha256_file(ARGS.client_bin),
        }
        with open(ARGS.output, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, sort_keys=True)
        print(json.dumps(result, sort_keys=True), flush=True)
    finally:
        backend.shutdown()


if __name__ == "__main__":
    main()
