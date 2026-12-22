#!/usr/bin/env python3
"""v0.19 媒体隔离混合负载验收。

在隔离的临时目录启动真实 server/client 二进制与本地 Range 上游，覆盖：
- 基线：无媒体流量时每 200ms 请求一次小 API；
- 混合负载：1/8/32 个可配置的慢速 Range 客户端持续读取，同时 API 继续请求；
- 正确性：Range 必须返回 206、Content-Range 与长度正确、整段 SHA-256 一致；
- 可观测性：检查 mux 连接、打开超时、回退、队列深度、流控等待和服务吞吐指标；
- 稳定性：记录 RSS/fd/线程变化，结束时检查 mux 队列清空和 SIGTERM 优雅退出。

默认参数用于正式验收（30 分钟、32 个 0.5 MiB/s Range 客户端）。启用
``--slow-clients 1``、``8`` 可分别覆盖较小并发。脚本只输出聚合结果，不保留临时
配置、证书或 token。
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import json
import math
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

HOST = "127.0.0.1"
PORT_BLOCK = 5
API_BODY = b'{"ok":true,"version":"0.19.0"}\n'
API_HOST = "api.test"
MEDIA_HOST = "media.test"
DEFAULT_RANGE_BYTES = 4 * 1024 * 1024
MEDIA_CHUNK_BYTES = 64 * 1024


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--bin-dir", default="target/release")
    parser.add_argument("--seconds", type=float, default=1800.0)
    parser.add_argument("--baseline-seconds", type=float, default=30.0)
    parser.add_argument("--slow-clients", type=int, default=32)
    parser.add_argument(
        "--slow-rate-mib-s",
        default="0.5",
        help="每客户端读速（MiB/s）；多个值用逗号分隔，按客户端轮换",
    )
    parser.add_argument(
        "--slow-schedule",
        default="",
        help="可选分段，格式 COUNT:SECONDS,...，总时长须等于 --seconds",
    )
    parser.add_argument("--api-interval-ms", type=int, default=200)
    parser.add_argument("--api-timeout-secs", type=float, default=10.0)
    parser.add_argument(
        "--range-bytes", type=int, default=DEFAULT_RANGE_BYTES
    )
    parser.add_argument("--capacity-bps", type=int, default=12_500_000)
    parser.add_argument(
        "--media-egress-limit-bps",
        type=int,
        default=0,
        help="可选：为 http:media.test 设置服务端 egress_bps，并采样实测吞吐",
    )
    parser.add_argument("--port-base", type=int, default=19000)
    parser.add_argument("--out", default="")
    return parser.parse_args()


def free_port_block(start: int) -> int | None:
    for base in range(start, start + 1000, 10):
        if base + PORT_BLOCK > 65535:
            break
        sockets: list[socket.socket] = []
        try:
            for port in range(base, base + PORT_BLOCK):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((HOST, port))
                sockets.append(sock)
            return base
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    return None


def deterministic_media(size: int) -> bytes:
    pattern = bytes((i * 131 + 17) % 251 for i in range(251))
    repeats = (size + len(pattern) - 1) // len(pattern)
    return (pattern * repeats)[:size]


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, _request, _client_address) -> None:
        pass


def start_target(port: int, media: bytes, media_sha256: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if self.path == "/api":
                body = API_BODY
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True
                return

            if self.path not in ("/media", "/media4.bin", "/media64.bin"):
                self.send_error(404)
                return

            size = len(media)
            start, end = 0, size - 1
            status = 200
            header = self.headers.get("Range")
            if header:
                if not header.startswith("bytes=") or "," in header:
                    self.send_error(416)
                    return
                first, sep, last = header[6:].partition("-")
                if not sep:
                    self.send_error(416)
                    return
                try:
                    if first:
                        start = int(first)
                        end = int(last) if last else size - 1
                    else:
                        suffix = int(last)
                        start = max(0, size - suffix)
                        end = size - 1
                except ValueError:
                    self.send_error(416)
                    return
                if start < 0 or end < start or start >= size:
                    self.send_error(416)
                    return
                end = min(end, size - 1)
                status = 206

            length = end - start + 1
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("X-Media-SHA256", media_sha256)
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.send_header("Connection", "close")
            self.end_headers()

            offset = start
            left = length
            try:
                while left:
                    chunk = media[offset : offset + min(MEDIA_CHUNK_BYTES, left)]
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    offset += len(chunk)
                    left -= len(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            self.close_connection = True

        def log_message(self, *_args) -> None:
            pass

    server = QuietHTTPServer((HOST, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def toml_path(path: Path) -> str:
    return json.dumps(str(path), ensure_ascii=True)


def write_configs(
    root: Path,
    bin_dir: Path,
    control_port: int,
    http_port: int,
    target_port: int,
    server_dash: int,
    client_dash: int,
    capacity_bps: int,
    media_egress_limit_bps: int,
) -> tuple[Path, Path, str]:
    certs = root / "certs"
    certs.mkdir()
    result = subprocess.run(
        [str(bin_dir / "intrax-server"), "gencert", str(certs)],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"gencert failed: {result.stderr.strip()}")

    token = secrets.token_hex(24)
    dashboard_token = secrets.token_hex(24)
    limit_section = (
        f'\n[limits.tunnels."http:{MEDIA_HOST}"]\n'
        f"egress_bps = {media_egress_limit_bps}\n"
        if media_egress_limit_bps > 0
        else ""
    )
    (root / "server.toml").write_text(
        f'''bind = "{HOST}"
control_port = {control_port}
tls_cert_path = {toml_path(certs / "server.crt")}
tls_key_path = {toml_path(certs / "server.key")}
ca_cert_path = {toml_path(certs / "ca.crt")}
token = "{token}"
http_port = {http_port}
tunnel_bind = "{HOST}"
dashboard_port = {server_dash}
dashboard_bind = "{HOST}"
dashboard_token = "{dashboard_token}"
data_mux = "auto"
data_mux_connections = 4
data_mux_streams = 64

[capacity]
public_egress_bps = {capacity_bps}
{limit_section}''',
        encoding="utf-8",
    )
    (root / "client.toml").write_text(
        f'''server_addr = "{HOST}"
server_port = {control_port}
token = "{token}"
client_cert_path = {toml_path(certs / "client.crt")}
client_key_path = {toml_path(certs / "client.key")}
ca_cert_path = {toml_path(certs / "ca.crt")}
transport = "tcp"
data_mux = "auto"
data_mux_connections = 2
data_mux_streams = 64
dashboard_port = {client_dash}
dashboard_bind = "{HOST}"
dashboard_token = "{dashboard_token}"

[[tunnels]]
type = "http"
local_host = "{HOST}"
local_port = {target_port}
domain = "{MEDIA_HOST}"
data_transport = "auto"
traffic_class = "bulk"

[[tunnels]]
type = "http"
local_host = "{HOST}"
local_port = {target_port}
domain = "{API_HOST}"
data_transport = "auto"
traffic_class = "standard"
''',
        encoding="utf-8",
    )
    for name in ("server.toml", "client.toml"):
        os.chmod(root / name, 0o600)
    return root / "server.toml", root / "client.toml", dashboard_token


def urllib_get(url: str, token: str, timeout: float = 3.0) -> bytes:
    request = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {token}"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def json_get(port: int, path: str, token: str) -> dict:
    return json.loads(urllib_get(f"http://{HOST}:{port}{path}", token))


def text_get(port: int, path: str, token: str) -> str:
    return urllib_get(f"http://{HOST}:{port}{path}", token).decode("utf-8")


def wait_until(predicate, timeout: float, what: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"timeout waiting for {what}")


def api_request(http_port: int, timeout: float) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(HOST, http_port, timeout=timeout)
    try:
        conn.request(
            "GET",
            "/api",
            headers={
                "Host": API_HOST,
                "Connection": "close",
            },
        )
        response = conn.getresponse()
        body = response.read()
        return response.status, body
    finally:
        conn.close()


def wait_ready(
    server_dash: int,
    client_dash: int,
    http_port: int,
    dashboard_token: str,
) -> None:
    wait_until(
        lambda: urllib.request.urlopen(
            f"http://{HOST}:{server_dash}/healthz", timeout=1
        ).status
        == 200,
        30,
        "server health",
    )
    wait_until(lambda: api_request(http_port, 2)[0] == 200, 90, "API tunnel")
    wait_until(
        lambda: json_get(client_dash, "/api/v1/system", dashboard_token)
        .get("mux", {})
        .get("enabled")
        is True,
        30,
        "client mux",
    )


def stop_process(proc: subprocess.Popen | None, grace: float = 10.0) -> dict:
    if proc is None or proc.poll() is not None:
        return {"signaled": False, "forced_kill": False, "seconds": 0.0}
    started = time.monotonic()
    forced = False
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        forced = True
        proc.kill()
        proc.wait(timeout=5)
    return {
        "signaled": True,
        "forced_kill": forced,
        "seconds": round(time.monotonic() - started, 3),
    }


def percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = math.ceil((percent / 100.0) * len(ordered)) - 1
    return ordered[max(0, min(index, len(ordered) - 1))]


class ApiLoad:
    def __init__(
        self,
        http_port: int,
        interval_secs: float,
        timeout_secs: float,
    ) -> None:
        self.http_port = http_port
        self.interval_secs = interval_secs
        self.timeout_secs = timeout_secs
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.latencies_ms: list[float] = []
        self.statuses: Counter[int | str] = Counter()
        self.errors: Counter[str] = Counter()
        self.ten_second_timeouts = 0
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def finish(self, join_timeout: float = 15.0) -> None:
        self.stop.set()
        self.thread.join(timeout=join_timeout)

    def _run(self) -> None:
        next_at = time.monotonic()
        while not self.stop.is_set():
            started = time.monotonic()
            try:
                status, body = api_request(self.http_port, self.timeout_secs)
                elapsed_ms = (time.monotonic() - started) * 1000.0
                with self.lock:
                    self.latencies_ms.append(elapsed_ms)
                    self.statuses[status] += 1
                    if body != API_BODY:
                        self.errors["body_mismatch"] += 1
                    if elapsed_ms >= 10_000:
                        self.ten_second_timeouts += 1
            except Exception as exc:
                with self.lock:
                    self.errors[type(exc).__name__] += 1
                    if "timed out" in str(exc).lower():
                        self.errors["timeout"] += 1
                    if (time.monotonic() - started) >= 10.0:
                        self.ten_second_timeouts += 1
            next_at += self.interval_secs
            delay = next_at - time.monotonic()
            if delay > 0:
                self.stop.wait(delay)
            else:
                next_at = time.monotonic()

    def summary(self) -> dict:
        with self.lock:
            latencies = list(self.latencies_ms)
            statuses = dict(self.statuses)
            errors = dict(self.errors)
            ten_second = self.ten_second_timeouts
        return {
            "requests": len(latencies),
            "status_counts": {str(k): v for k, v in statuses.items()},
            "errors": errors,
            "ten_second_timeouts": ten_second,
            "latency_ms": {
                "p50": round(percentile(latencies, 50), 3),
                "p95": round(percentile(latencies, 95), 3),
                "p99": round(percentile(latencies, 99), 3),
                "max": round(max(latencies, default=0.0), 3),
            },
        }


class SlowRangeLoad:
    def __init__(
        self,
        http_port: int,
        clients: int,
        rates_mib_s: list[float],
        range_bytes: int,
        expected_sha256: str,
    ) -> None:
        self.http_port = http_port
        self.clients = clients
        self.rates_mib_s = rates_mib_s
        self.range_bytes = range_bytes
        self.expected_sha256 = expected_sha256
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.completed = 0
        self.cancelled = 0
        self.bytes_read = 0
        self.statuses: Counter[int | str] = Counter()
        self.errors: Counter[str] = Counter()
        self.content_range_mismatches = 0
        self.hash_mismatches = 0
        self.threads = [
            threading.Thread(target=self._worker, args=(index,), daemon=True)
            for index in range(clients)
        ]

    def start(self) -> None:
        for thread in self.threads:
            thread.start()

    def finish(self, join_timeout: float = 20.0) -> None:
        self.stop.set()
        deadline = time.monotonic() + join_timeout
        for thread in self.threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))

    def _worker(self, index: int) -> None:
        rate_bytes_s = (
            self.rates_mib_s[index % len(self.rates_mib_s)] * 1024 * 1024
        )
        while not self.stop.is_set():
            conn: http.client.HTTPConnection | None = None
            try:
                conn = http.client.HTTPConnection(HOST, self.http_port, timeout=15)
                started = time.monotonic()
                conn.request(
                    "GET",
                    "/media4.bin",
                    headers={
                        "Host": MEDIA_HOST,
                        "Range": f"bytes=0-{self.range_bytes - 1}",
                        "Connection": "close",
                    },
                )
                response = conn.getresponse()
                status = response.status
                with self.lock:
                    self.statuses[status] += 1
                if status != 206:
                    response.read()
                    continue

                expected_range = (
                    f"bytes 0-{self.range_bytes - 1}/{self.range_bytes}"
                )
                if response.getheader("Content-Range") != expected_range:
                    with self.lock:
                        self.content_range_mismatches += 1

                digest = hashlib.sha256()
                read = 0
                while read < self.range_bytes and not self.stop.is_set():
                    chunk = response.read(
                        min(16 * 1024, self.range_bytes - read)
                    )
                    if not chunk:
                        break
                    digest.update(chunk)
                    read += len(chunk)
                    with self.lock:
                        self.bytes_read += len(chunk)
                    target_time = started + read / rate_bytes_s
                    delay = target_time - time.monotonic()
                    if delay > 0:
                        self.stop.wait(delay)

                if read != self.range_bytes:
                    with self.lock:
                        if self.stop.is_set():
                            self.cancelled += 1
                        else:
                            self.errors["short_body"] += 1
                    continue
                if digest.hexdigest() != self.expected_sha256:
                    with self.lock:
                        self.hash_mismatches += 1
                else:
                    with self.lock:
                        self.completed += 1
            except Exception as exc:
                with self.lock:
                    self.errors[type(exc).__name__] += 1
            finally:
                if conn is not None:
                    conn.close()

    def summary(self) -> dict:
        with self.lock:
            return {
                "clients": self.clients,
                "rates_mib_s": self.rates_mib_s,
                "range_bytes": self.range_bytes,
                "completed_ranges": self.completed,
                "cancelled_on_stop": self.cancelled,
                "bytes_read": self.bytes_read,
                "status_counts": {str(k): v for k, v in self.statuses.items()},
                "errors": dict(self.errors),
                "content_range_mismatches": self.content_range_mismatches,
                "hash_mismatches": self.hash_mismatches,
            }


def proc_stats(pid: int) -> dict:
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        rss_kb = None
        threads = None
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
        fds = len(os.listdir(f"/proc/{pid}/fd"))
        return {"rss_kb": rss_kb, "fds": fds, "threads": threads}
    except OSError:
        return {"rss_kb": None, "fds": None, "threads": None}


def prometheus_value(metrics: str, key: str) -> float | None:
    for line in metrics.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, value = line.partition(" ")
        if name == key:
            try:
                return float(value)
            except ValueError:
                return None
    return None


def mux_metrics(metrics: str) -> dict:
    keys = {
        "streams_total": "intrax_mux_streams_total",
        "fallbacks_total": "intrax_mux_fallbacks_total",
        "open_timeout_total": "intrax_mux_open_timeout_total",
        "flow_control_stalls_total": "intrax_mux_flow_control_stalls_total",
        "control_frames_total": "intrax_mux_control_frames_total",
        "queued_frames": 'intrax_mux_queue_depth{mode="frames"}',
        "queued_bytes": 'intrax_mux_queue_depth{mode="bytes"}',
    }
    return {name: prometheus_value(metrics, key) for name, key in keys.items()}


def counter_delta(before: dict, after: dict) -> dict:
    out = {}
    for name in before:
        if name.startswith("queued_"):
            out[name] = after.get(name)
        elif before.get(name) is not None and after.get(name) is not None:
            out[name] = after[name] - before[name]
        else:
            out[name] = None
    return out


def error_count(log_text: str, needle: str) -> int:
    return sum(1 for line in log_text.splitlines() if needle in line)


def parse_rates(raw: str) -> list[float]:
    rates = [float(part) for part in raw.split(",") if part.strip()]
    if not rates or any(rate <= 0 for rate in rates):
        raise ValueError("slow-rate-mib-s values must be positive")
    return rates


def parse_schedule(raw: str, expected_seconds: float) -> list[tuple[int, float]]:
    if not raw:
        return []
    stages: list[tuple[int, float]] = []
    for item in raw.split(","):
        count_raw, sep, seconds_raw = item.partition(":")
        if not sep:
            raise ValueError("slow-schedule items must use COUNT:SECONDS")
        count = int(count_raw)
        seconds = float(seconds_raw)
        if count < 1 or seconds <= 0:
            raise ValueError("slow-schedule values must be positive")
        stages.append((count, seconds))
    total = sum(seconds for _, seconds in stages)
    if abs(total - expected_seconds) > 1.0:
        raise ValueError(
            f"slow-schedule duration {total:g}s must equal --seconds "
            f"{expected_seconds:g}s"
        )
    return stages


def merge_counter_dicts(dicts: list[dict]) -> dict:
    out: Counter[str] = Counter()
    for item in dicts:
        out.update(item)
    return dict(out)


def main() -> int:
    args = parse_args()
    if args.seconds <= 0 or args.baseline_seconds <= 0:
        print("seconds and baseline-seconds must be positive", file=sys.stderr)
        return 2
    if args.slow_clients < 1:
        print("invalid slow Range settings", file=sys.stderr)
        return 2
    if args.range_bytes < 1 or args.range_bytes > 64 * 1024 * 1024:
        print("range-bytes must be between 1 and 64 MiB", file=sys.stderr)
        return 2
    try:
        rates = parse_rates(args.slow_rate_mib_s)
        schedule = parse_schedule(args.slow_schedule, args.seconds)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    stages = schedule or [(args.slow_clients, args.seconds)]

    bin_dir = Path(args.bin_dir).resolve()
    server_bin = bin_dir / "intrax-server"
    client_bin = bin_dir / "intrax-client"
    for binary in (server_bin, client_bin):
        if not binary.is_file():
            print(f"missing binary: {binary}", file=sys.stderr)
            return 2

    base = free_port_block(args.port_base)
    if base is None:
        print(
            f"no free port block near {args.port_base}", file=sys.stderr
        )
        return 2
    (
        control_port,
        http_port,
        target_port,
        server_dash,
        client_dash,
    ) = range(base, base + PORT_BLOCK)

    media = deterministic_media(args.range_bytes)
    media_sha256 = hashlib.sha256(media).hexdigest()
    target = start_target(target_port, media, media_sha256)
    server_log_file = None
    client_log_file = None
    server = None
    client = None
    failure: str | None = None
    summary: dict = {}

    try:
        with tempfile.TemporaryDirectory(prefix="intrax-v019-media-") as td:
            root = Path(td)
            server_cfg, client_cfg, dashboard_token = write_configs(
                root,
                bin_dir,
                control_port,
                http_port,
                target_port,
                server_dash,
                client_dash,
                args.capacity_bps,
                args.media_egress_limit_bps,
            )
            server_log_path = root / "server.log"
            client_log_path = root / "client.log"
            server_log_file = server_log_path.open("w", encoding="utf-8")
            client_log_file = client_log_path.open("w", encoding="utf-8")
            server = subprocess.Popen(
                [str(server_bin), str(server_cfg)],
                stdout=server_log_file,
                stderr=subprocess.STDOUT,
            )
            wait_until(
                lambda: urllib.request.urlopen(
                    f"http://{HOST}:{server_dash}/healthz", timeout=1
                ).status
                == 200,
                30,
                "server health",
            )
            client = subprocess.Popen(
                [str(client_bin), str(client_cfg)],
                stdout=client_log_file,
                stderr=subprocess.STDOUT,
            )
            wait_ready(server_dash, client_dash, http_port, dashboard_token)

            baseline_api = ApiLoad(
                http_port,
                args.api_interval_ms / 1000.0,
                args.api_timeout_secs,
            )
            baseline_api.start()
            time.sleep(args.baseline_seconds)
            baseline_api.finish()
            baseline = baseline_api.summary()

            before_system = json_get(
                client_dash, "/api/v1/system", dashboard_token
            )
            before_metrics = text_get(
                client_dash, "/metrics", dashboard_token
            )
            before_mux = mux_metrics(before_metrics)
            before_proc = {
                "server": proc_stats(server.pid),
                "client": proc_stats(client.pid),
            }

            stage_results = []
            capacity_sample = None
            for stage_index, (stage_clients, stage_seconds) in enumerate(stages):
                api_load = ApiLoad(
                    http_port,
                    args.api_interval_ms / 1000.0,
                    args.api_timeout_secs,
                )
                media_load = SlowRangeLoad(
                    http_port,
                    stage_clients,
                    rates,
                    args.range_bytes,
                    media_sha256,
                )
                api_load.start()
                media_load.start()
                if (
                    args.media_egress_limit_bps > 0
                    and stage_index == len(stages) - 1
                ):
                    sample_window = min(1.2, stage_seconds)
                    time.sleep(max(0.0, stage_seconds - sample_window))
                    json_get(server_dash, "/api/v1/system", dashboard_token)
                    time.sleep(sample_window)
                    capacity_sample = json_get(
                        server_dash, "/api/v1/system", dashboard_token
                    )
                else:
                    time.sleep(stage_seconds)
                media_load.finish()
                api_load.finish()
                stage_results.append(
                    {
                        "slow_clients": stage_clients,
                        "duration_seconds": stage_seconds,
                        "rates_mib_s": rates,
                        "api": api_load.summary(),
                        "media": media_load.summary(),
                    }
                )
                time.sleep(1.0)
            time.sleep(1.0)

            api_result = {
                "requests": sum(
                    stage["api"]["requests"] for stage in stage_results
                ),
                "status_counts": merge_counter_dicts(
                    [stage["api"]["status_counts"] for stage in stage_results]
                ),
                "errors": merge_counter_dicts(
                    [stage["api"]["errors"] for stage in stage_results]
                ),
                "ten_second_timeouts": sum(
                    stage["api"]["ten_second_timeouts"]
                    for stage in stage_results
                ),
            }
            media_result = {
                "clients_max": max(
                    stage["media"]["clients"] for stage in stage_results
                ),
                "rates_mib_s": rates,
                "range_bytes": args.range_bytes,
                "completed_ranges": sum(
                    stage["media"]["completed_ranges"]
                    for stage in stage_results
                ),
                "cancelled_on_stop": sum(
                    stage["media"]["cancelled_on_stop"]
                    for stage in stage_results
                ),
                "bytes_read": sum(
                    stage["media"]["bytes_read"] for stage in stage_results
                ),
                "status_counts": merge_counter_dicts(
                    [
                        stage["media"]["status_counts"]
                        for stage in stage_results
                    ]
                ),
                "errors": merge_counter_dicts(
                    [stage["media"]["errors"] for stage in stage_results]
                ),
                "content_range_mismatches": sum(
                    stage["media"]["content_range_mismatches"]
                    for stage in stage_results
                ),
                "hash_mismatches": sum(
                    stage["media"]["hash_mismatches"]
                    for stage in stage_results
                ),
            }
            after_metrics = text_get(client_dash, "/metrics", dashboard_token)
            after_mux = mux_metrics(after_metrics)
            mux_delta = counter_delta(before_mux, after_mux)
            after_system = json_get(
                client_dash, "/api/v1/system", dashboard_token
            )
            server_system = json_get(
                server_dash, "/api/v1/system", dashboard_token
            )
            server_metrics = text_get(server_dash, "/metrics", dashboard_token)
            after_proc = {
                "server": proc_stats(server.pid),
                "client": proc_stats(client.pid),
            }

            client_stop = stop_process(client)
            server_stop = stop_process(server)
            client_log_file.flush()
            server_log_file.flush()
            client_log = client_log_path.read_text(encoding="utf-8")
            server_log = server_log_path.read_text(encoding="utf-8")

            base_p95 = baseline["latency_ms"]["p95"]
            p95_threshold = max(base_p95 * 1.5, base_p95 + 100.0)
            full_run = args.seconds >= 1800 and args.baseline_seconds >= 10
            stage_p95_ok = all(
                stage["api"]["latency_ms"]["p95"] <= p95_threshold
                for stage in stage_results
            )

            rss_growth = {}
            rss_failures = []
            for name in ("server", "client"):
                start_kb = before_proc[name]["rss_kb"]
                end_kb = after_proc[name]["rss_kb"]
                if start_kb and end_kb:
                    growth = end_kb - start_kb
                    limit = max(32 * 1024, int(start_kb * 0.25))
                    rss_growth[name] = {
                        "start_kb": start_kb,
                        "end_kb": end_kb,
                        "growth_kb": growth,
                        "limit_kb": limit,
                    }
                    if growth > limit:
                        rss_failures.append(name)
                else:
                    rss_growth[name] = None

            checks = {
                "api_all_200": api_result["requests"] > 0
                and set(api_result["status_counts"]) == {"200"}
                and not api_result["errors"],
                "api_zero_ten_second_timeouts": api_result[
                    "ten_second_timeouts"
                ]
                == 0,
                "api_p95": (not full_run) or stage_p95_ok,
                "media_completed": media_result["completed_ranges"] > 0,
                "media_status_206": set(media_result["status_counts"])
                == {"206"},
                "media_errors_zero": not media_result["errors"],
                "media_content_range": media_result[
                    "content_range_mismatches"
                ]
                == 0,
                "media_sha256": media_result["hash_mismatches"] == 0,
                "mux_open_timeouts_zero": mux_delta.get(
                    "open_timeout_total"
                )
                == 0,
                "mux_fallbacks_zero": mux_delta.get("fallbacks_total") == 0,
                "mux_queue_drained": after_mux.get("queued_frames") == 0
                and after_mux.get("queued_bytes") == 0,
                "mux_enabled": before_system.get("mux", {}).get("enabled")
                is True,
                "capacity_reference": server_system.get("public_egress_bps")
                == args.capacity_bps,
                "server_metrics_present": "intrax_http_response_bytes_total"
                in server_metrics
                and "intrax_mux_queue_depth" in server_metrics,
                "client_metrics_present": "intrax_mux_queue_depth"
                in after_metrics
                and "intrax_mux_control_frames_total" in after_metrics,
                "rss_stable": not rss_failures,
                "graceful_shutdown": not client_stop["forced_kill"]
                and not server_stop["forced_kill"],
                "no_panic": error_count(client_log, "panicked at") == 0
                and error_count(server_log, "panicked at") == 0,
            }
            if args.media_egress_limit_bps > 0:
                observed = (
                    capacity_sample.get("observed_egress_bps")
                    if capacity_sample
                    else None
                )
                checks["capacity_observed"] = (
                    isinstance(observed, (int, float))
                    and args.media_egress_limit_bps * 0.7
                    <= observed
                    <= args.media_egress_limit_bps * 1.25
                )
            summary = {
                "ok": all(checks.values()),
                "mode": "full" if full_run else "short",
                "duration_seconds": args.seconds,
                "baseline_seconds": args.baseline_seconds,
                "api_interval_ms": args.api_interval_ms,
                "baseline_api": baseline,
                "api": api_result,
                "stages": stage_results,
                "api_p95_threshold_ms": round(p95_threshold, 3),
                "media": media_result,
                "mux_before": before_mux,
                "mux_after": after_mux,
                "mux_delta": mux_delta,
                "capacity_reference_bps": args.capacity_bps,
                "media_egress_limit_bps": args.media_egress_limit_bps,
                "capacity_sample": capacity_sample,
                "client_mux": after_system.get("mux"),
                "process_before": before_proc,
                "process_after": after_proc,
                "rss_growth": rss_growth,
                "shutdown": {
                    "client": client_stop,
                    "server": server_stop,
                },
                "logs": {
                    "client_error_lines": error_count(client_log, "ERROR"),
                    "server_error_lines": error_count(server_log, "ERROR"),
                    "client_warn_lines": error_count(client_log, "WARN"),
                    "server_warn_lines": error_count(server_log, "WARN"),
                },
                "checks": checks,
            }
            if not summary["ok"]:
                summary["failure"] = next(
                    name for name, passed in checks.items() if not passed
                )
                summary["log_tail"] = {
                    "client": client_log.splitlines()[-40:],
                    "server": server_log.splitlines()[-40:],
                }
                failure = summary["failure"]
    except Exception as exc:
        failure = f"{type(exc).__name__}: {exc}"
        summary = {"ok": False, "failure": failure}
    finally:
        if client is not None and client.poll() is None:
            stop_process(client, grace=5)
        if server is not None and server.poll() is None:
            stop_process(server, grace=5)
        target.shutdown()
        target.server_close()
        if client_log_file is not None:
            client_log_file.close()
        if server_log_file is not None:
            server_log_file.close()

    rendered = json.dumps(summary, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
