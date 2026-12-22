#!/usr/bin/env python3
"""v0.19 大文件 Range 正确性与路径验证。

依次覆盖三种配置：
- mux-off：关闭 mux，逐流 DataOpen；
- mux-on+direct：Range/bulk 显式直连；
- mux-on+bulk：显式 bulk 走独立 mux 池。

每种配置分别对 4 MiB 和 64 MiB 文件执行 100 次 Range 请求，并校验 206、
Content-Range、响应长度、SHA-256、mux 流计数、队列清空与优雅退出。脚本使用临时
目录、临时证书和高位回环端口，不保留临时配置、证书或 token。
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HOST = "127.0.0.1"
PORT_BLOCK = 5
MEDIA_HOST = "media.test"
SIZES = (4 * 1024 * 1024, 64 * 1024 * 1024)
REQUESTS_PER_SIZE = 100


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--bin-dir", default="target/release")
    parser.add_argument("--requests", type=int, default=REQUESTS_PER_SIZE)
    parser.add_argument("--port-base", type=int, default=21000)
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


def deterministic_media(size: int, pattern: bytes) -> bytes:
    repeats = (size + len(pattern) - 1) // len(pattern)
    return (pattern * repeats)[:size]


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, _request, _client_address) -> None:
        pass


def start_target(port: int, files: dict[int, bytes]):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            size = None
            if self.path == "/media4.bin":
                size = SIZES[0]
            elif self.path == "/media64.bin":
                size = SIZES[1]
            if size is None:
                self.send_error(404)
                return
            data = files[size]
            start, end = 0, size - 1
            status = 200
            raw_range = self.headers.get("Range")
            if raw_range:
                if not raw_range.startswith("bytes=") or "," in raw_range:
                    self.send_error(416)
                    return
                first, sep, last = raw_range[6:].partition("-")
                if not sep:
                    self.send_error(416)
                    return
                try:
                    start = int(first) if first else 0
                    end = int(last) if last else size - 1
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
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(length))
            if status == 206:
                self.send_header(
                    "Content-Range", f"bytes {start}-{end}/{size}"
                )
            self.send_header("Connection", "close")
            self.end_headers()
            offset = start
            left = length
            try:
                while left:
                    chunk = data[
                        offset : offset + min(256 * 1024, left)
                    ]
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
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def toml_path(path: Path) -> str:
    return json.dumps(str(path), ensure_ascii=True)


def write_configs(
    root: Path,
    server_bin: Path,
    control_port: int,
    http_port: int,
    target_port: int,
    server_dash: int,
    client_dash: int,
    mode: str,
) -> tuple[Path, Path, str]:
    certs = root / "certs"
    certs.mkdir()
    result = subprocess.run(
        [str(server_bin), "gencert", str(certs)],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"gencert failed: {result.stderr.strip()}")

    token = secrets.token_hex(24)
    dashboard_token = secrets.token_hex(24)
    mux_mode = "off" if mode == "mux-off" else "auto"
    if mode == "mux-off":
        data_transport = "auto"
        traffic_class = "standard"
    elif mode == "mux-on+direct":
        data_transport = "direct"
        traffic_class = "bulk"
    else:
        data_transport = "mux"
        traffic_class = "bulk"

    server_cfg = root / "server.toml"
    server_cfg.write_text(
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
data_mux = "{mux_mode}"
data_mux_connections = 4
data_mux_streams = 64
''',
        encoding="utf-8",
    )
    client_cfg = root / "client.toml"
    client_cfg.write_text(
        f'''server_addr = "{HOST}"
server_port = {control_port}
token = "{token}"
client_cert_path = {toml_path(certs / "client.crt")}
client_key_path = {toml_path(certs / "client.key")}
ca_cert_path = {toml_path(certs / "ca.crt")}
transport = "tcp"
data_mux = "{mux_mode}"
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
data_transport = "{data_transport}"
traffic_class = "{traffic_class}"
''',
        encoding="utf-8",
    )
    for path in (server_cfg, client_cfg):
        os.chmod(path, 0o600)
    return server_cfg, client_cfg, dashboard_token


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


def stop_process(proc: subprocess.Popen | None, grace: float = 10.0) -> dict:
    if proc is None or proc.poll() is not None:
        return {"forced_kill": False, "seconds": 0.0}
    started = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    forced = False
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        forced = True
        proc.kill()
        proc.wait(timeout=5)
    return {
        "forced_kill": forced,
        "seconds": round(time.monotonic() - started, 3),
    }


def dashboard_get(port: int, path: str, token: str) -> str:
    request = urllib.request.Request(
        f"http://{HOST}:{port}{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        return response.read().decode("utf-8")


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


def range_request(
    http_port: int, path: str, expected_size: int
) -> tuple[int, str | None, bytes]:
    conn = http.client.HTTPConnection(HOST, http_port, timeout=30)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Host": MEDIA_HOST,
                "Range": f"bytes=0-{expected_size - 1}",
                "Connection": "close",
            },
        )
        response = conn.getresponse()
        content_range = response.getheader("Content-Range")
        body = response.read()
        return response.status, content_range, body
    finally:
        conn.close()


def run_mode(
    mode: str,
    bin_dir: Path,
    files: dict[int, bytes],
    hashes: dict[int, str],
    port_base: int,
    requests_per_size: int,
) -> dict:
    base = free_port_block(port_base)
    if base is None:
        raise RuntimeError(f"no free port block near {port_base}")
    control_port, http_port, target_port, server_dash, client_dash = range(
        base, base + PORT_BLOCK
    )
    target = start_target(target_port, files)
    server = None
    client = None
    try:
        with tempfile.TemporaryDirectory(prefix=f"intrax-v019-{mode}-") as td:
            root = Path(td)
            server_cfg, client_cfg, dashboard_token = write_configs(
                root,
                bin_dir / "intrax-server",
                control_port,
                http_port,
                target_port,
                server_dash,
                client_dash,
                mode,
            )
            server_log_path = root / "server.log"
            client_log_path = root / "client.log"
            with (
                server_log_path.open("w", encoding="utf-8") as server_log,
                client_log_path.open("w", encoding="utf-8") as client_log,
            ):
                server = subprocess.Popen(
                    [str(bin_dir / "intrax-server"), str(server_cfg)],
                    stdout=server_log,
                    stderr=subprocess.STDOUT,
                )
                wait_until(
                    lambda: urllib.request.urlopen(
                        f"http://{HOST}:{server_dash}/healthz", timeout=1
                    ).status
                    == 200,
                    30,
                    f"{mode} server health",
                )
                client = subprocess.Popen(
                    [str(bin_dir / "intrax-client"), str(client_cfg)],
                    stdout=client_log,
                    stderr=subprocess.STDOUT,
                )
                wait_until(
                    lambda: range_request(
                        http_port, "/media4.bin", SIZES[0]
                    )[0]
                    == 206,
                    90,
                    f"{mode} media tunnel",
                )

                before = dashboard_get(
                    client_dash, "/metrics", dashboard_token
                )
                before_streams = prometheus_value(
                    before, "intrax_mux_streams_total"
                )
                sizes_result = {}
                for size in SIZES:
                    expected_range = (
                        f"bytes 0-{size - 1}/{size}"
                    )
                    statuses: dict[str, int] = {}
                    range_mismatches = 0
                    length_mismatches = 0
                    sha_mismatches = 0
                    bytes_read = 0
                    started = time.monotonic()
                    for _ in range(requests_per_size):
                        status, content_range, body = range_request(
                            http_port,
                            "/media4.bin"
                            if size == SIZES[0]
                            else "/media64.bin",
                            size,
                        )
                        statuses[str(status)] = statuses.get(str(status), 0) + 1
                        bytes_read += len(body)
                        if content_range != expected_range:
                            range_mismatches += 1
                        if len(body) != size:
                            length_mismatches += 1
                        if hashlib.sha256(body).hexdigest() != hashes[size]:
                            sha_mismatches += 1
                    sizes_result[str(size)] = {
                        "requests": requests_per_size,
                        "status_counts": statuses,
                        "content_range_mismatches": range_mismatches,
                        "length_mismatches": length_mismatches,
                        "sha256_mismatches": sha_mismatches,
                        "bytes_read": bytes_read,
                        "seconds": round(time.monotonic() - started, 3),
                    }

                time.sleep(1.0)
                after = dashboard_get(
                    client_dash, "/metrics", dashboard_token
                )
                after_streams = prometheus_value(
                    after, "intrax_mux_streams_total"
                )
                queued_frames = prometheus_value(
                    after, 'intrax_mux_queue_depth{mode="frames"}'
                )
                queued_bytes = prometheus_value(
                    after, 'intrax_mux_queue_depth{mode="bytes"}'
                )
                open_timeouts = prometheus_value(
                    after, "intrax_mux_open_timeout_total"
                )
                fallbacks = prometheus_value(
                    after, "intrax_mux_fallbacks_total"
                )
                streams_delta = (
                    (after_streams or 0.0) - (before_streams or 0.0)
                )

                checks = {
                    "all_status_206": all(
                        item["status_counts"] == {"206": requests_per_size}
                        for item in sizes_result.values()
                    ),
                    "content_range": all(
                        item["content_range_mismatches"] == 0
                        for item in sizes_result.values()
                    ),
                    "length": all(
                        item["length_mismatches"] == 0
                        for item in sizes_result.values()
                    ),
                    "sha256": all(
                        item["sha256_mismatches"] == 0
                        for item in sizes_result.values()
                    ),
                    "mux_queue_drained": queued_frames == 0
                    and queued_bytes == 0,
                    "mux_open_timeouts_zero": open_timeouts == 0,
                    "mux_fallbacks_zero": fallbacks == 0,
                    "mux_path_expected": (
                        mode != "mux-on+bulk"
                        or streams_delta >= requests_per_size * len(SIZES)
                    )
                    and (
                        mode == "mux-on+bulk"
                        or streams_delta == 0
                    ),
                }
                client_stop = stop_process(client)
                server_stop = stop_process(server)
                client_log.flush()
                server_log.flush()
                client_text = client_log_path.read_text(encoding="utf-8")
                server_text = server_log_path.read_text(encoding="utf-8")
                checks["graceful_shutdown"] = (
                    not client_stop["forced_kill"]
                    and not server_stop["forced_kill"]
                )
                checks["no_panic"] = (
                    "panicked at" not in client_text
                    and "panicked at" not in server_text
                )
                return {
                    "mode": mode,
                    "ok": all(checks.values()),
                    "checks": checks,
                    "sizes": sizes_result,
                    "mux_streams_delta": streams_delta,
                    "queued_frames": queued_frames,
                    "queued_bytes": queued_bytes,
                    "open_timeouts_total": open_timeouts,
                    "fallbacks_total": fallbacks,
                    "shutdown": {
                        "client": client_stop,
                        "server": server_stop,
                    },
                }
    finally:
        if client is not None and client.poll() is None:
            stop_process(client, grace=5)
        if server is not None and server.poll() is None:
            stop_process(server, grace=5)
        target.shutdown()
        target.server_close()


def main() -> int:
    args = parse_args()
    bin_dir = Path(args.bin_dir).resolve()
    for name in ("intrax-server", "intrax-client"):
        if not (bin_dir / name).is_file():
            print(f"missing binary: {bin_dir / name}", file=sys.stderr)
            return 2
    if args.requests < 1:
        print("requests must be positive", file=sys.stderr)
        return 2

    pattern = bytes((i * 131 + 17) % 251 for i in range(251))
    files = {
        size: deterministic_media(size, pattern) for size in SIZES
    }
    hashes = {
        size: hashlib.sha256(data).hexdigest() for size, data in files.items()
    }
    results = []
    for index, mode in enumerate(
        ("mux-off", "mux-on+direct", "mux-on+bulk")
    ):
        try:
            result = run_mode(
                mode,
                bin_dir,
                files,
                hashes,
                args.port_base + index * 100,
                args.requests,
            )
        except Exception as exc:
            result = {
                "mode": mode,
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
        results.append(result)
        state = "ok" if result["ok"] else "FAILED"
        print(f"{mode}: {state}", file=sys.stderr)

    summary = {
        "ok": all(item["ok"] for item in results),
        "requests_per_size": args.requests,
        "modes": results,
    }
    rendered = json.dumps(summary, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
