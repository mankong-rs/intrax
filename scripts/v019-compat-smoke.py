#!/usr/bin/env python3
"""v0.19 与 v0.18.0 的三组合兼容烟雾测试。

依次启动：
- v0.18.0 服务端 + v0.19.0 客户端；
- v0.19.0 服务端 + v0.18.0 客户端；
- v0.19.0 服务端 + v0.19.0 客户端。

每组都通过本地隔离目标验证 TCP、HTTP、Range、模拟 K8s API 与 UDP。脚本使用临时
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
PORT_BLOCK = 9
API_HOST = "api.test"
K8S_HOST = "k8s.test"
MEDIA_HOST = "media.test"
RANGE_BYTES = 1024 * 1024
MEDIA_BYTES = 4 * 1024 * 1024


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--old-bin-dir", required=True)
    parser.add_argument("--new-bin-dir", required=True)
    parser.add_argument("--port-base", type=int, default=20000)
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


def start_http_target(port: int, media: bytes):
    api_body = b'{"ok":true,"client":"v018-v019-compat"}\n'
    k8s_body = b'{"kind":"API","version":"v1"}\n'

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if self.path == "/api":
                self._send(200, api_body, "application/json")
                return
            if self.path == "/api/v1/meta":
                self._send(200, k8s_body, "application/json")
                return
            if self.path != "/media4.bin":
                self.send_error(404)
                return

            raw_range = self.headers.get("Range")
            if not raw_range or not raw_range.startswith("bytes=0-"):
                self._send(200, media, "application/octet-stream")
                return
            try:
                end = min(int(raw_range[8:]), len(media) - 1)
            except ValueError:
                self.send_error(416)
                return
            length = end + 1
            self.send_response(206)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes 0-{end}/{len(media)}")
            self.send_header("Content-Length", str(length))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(media[:length])
            except (BrokenPipeError, ConnectionResetError):
                pass
            self.close_connection = True

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def log_message(self, *_args) -> None:
            pass

    server = QuietHTTPServer((HOST, port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_tcp_echo(port: int):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, port))
    listener.listen(32)
    stop = threading.Event()

    def handle(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(3)
            chunks = []
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                conn.sendall(b"".join(chunks))
            except OSError:
                pass

    def run() -> None:
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()

    def close() -> None:
        stop.set()
        listener.close()

    return close


def start_udp_echo(port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, port))
    sock.settimeout(0.2)
    stop = threading.Event()

    def run() -> None:
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                sock.sendto(data, addr)
            except OSError:
                pass

    threading.Thread(target=run, daemon=True).start()

    def close() -> None:
        stop.set()
        sock.close()

    return close


def toml_path(path: Path) -> str:
    return json.dumps(str(path), ensure_ascii=True)


def write_configs(
    root: Path,
    server_bin: Path,
    new_server: bool,
    new_client: bool,
    ports: dict[str, int],
) -> tuple[Path, Path, str, str]:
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
    capacity = (
        f"\n[capacity]\npublic_egress_bps = {12_500_000}\n"
        if new_server
        else ""
    )
    server_cfg = root / "server.toml"
    server_cfg.write_text(
        f'''bind = "{HOST}"
control_port = {ports['control']}
tls_cert_path = {toml_path(certs / "server.crt")}
tls_key_path = {toml_path(certs / "server.key")}
ca_cert_path = {toml_path(certs / "ca.crt")}
token = "{token}"
http_port = {ports['http']}
tunnel_bind = "{HOST}"
dashboard_port = {ports['server_dash']}
dashboard_bind = "{HOST}"
dashboard_token = "{dashboard_token}"
data_mux = "auto"
data_mux_connections = 2
data_mux_streams = 64
{capacity}''',
        encoding="utf-8",
    )

    media_routing = (
        'data_transport = "auto"\ntraffic_class = "bulk"\n'
        if new_client
        else ""
    )
    api_routing = (
        'data_transport = "auto"\ntraffic_class = "standard"\n'
        if new_client
        else ""
    )
    client_cfg = root / "client.toml"
    client_cfg.write_text(
        f'''server_addr = "{HOST}"
server_port = {ports['control']}
token = "{token}"
client_cert_path = {toml_path(certs / "client.crt")}
client_key_path = {toml_path(certs / "client.key")}
ca_cert_path = {toml_path(certs / "ca.crt")}
transport = "tcp"
data_mux = "auto"
data_mux_connections = 2
data_mux_streams = 64
dashboard_port = {ports['client_dash']}
dashboard_bind = "{HOST}"
dashboard_token = "{dashboard_token}"

[[tunnels]]
type = "http"
local_host = "{HOST}"
local_port = {ports['http_target']}
domain = "{MEDIA_HOST}"
{media_routing}
[[tunnels]]
type = "http"
local_host = "{HOST}"
local_port = {ports['http_target']}
domain = "{API_HOST}"
{api_routing}
[[tunnels]]
type = "http"
local_host = "{HOST}"
local_port = {ports['http_target']}
domain = "{K8S_HOST}"
{api_routing}
[[tunnels]]
type = "tcp"
local_host = "{HOST}"
local_port = {ports['tcp_target']}
public_port = {ports['tcp_public']}

[[tunnels]]
type = "udp"
local_host = "{HOST}"
local_port = {ports['udp_target']}
public_port = {ports['udp_public']}
''',
        encoding="utf-8",
    )
    for path in (server_cfg, client_cfg):
        os.chmod(path, 0o600)
    return server_cfg, client_cfg, token, dashboard_token


def http_get(
    port: int, path: str, host: str, headers: dict[str, str] | None = None
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(HOST, port, timeout=8)
    request_headers = {"Host": host, "Connection": "close"}
    if headers:
        request_headers.update(headers)
    try:
        conn.request("GET", path, headers=request_headers)
        response = conn.getresponse()
        body = response.read()
        response_headers = {k.lower(): v for k, v in response.getheaders()}
        return response.status, response_headers, body
    finally:
        conn.close()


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


def api_json(port: int, path: str, token: str) -> dict:
    request = urllib.request.Request(
        f"http://{HOST}:{port}{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        return json.loads(response.read())


def stop_process(proc: subprocess.Popen | None, grace: float = 8.0) -> dict:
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


def tcp_echo_test(port: int) -> dict:
    payload = b"intrax-v019-tcp-" + secrets.token_bytes(32)
    with socket.create_connection((HOST, port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    got = b"".join(chunks)
    return {"ok": got == payload, "bytes": len(got)}


def udp_echo_test(port: int) -> dict:
    payload = b"intrax-v019-udp-" + secrets.token_bytes(24)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        for attempt in range(3):
            sock.sendto(payload, (HOST, port))
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            return {"ok": data == payload, "attempts": attempt + 1}
    return {"ok": False, "attempts": 3}


def run_combo(
    name: str,
    server_bin: Path,
    client_bin: Path,
    new_server: bool,
    new_client: bool,
    port_base: int,
    media: bytes,
    media_sha256: str,
) -> dict:
    base = free_port_block(port_base)
    if base is None:
        raise RuntimeError(f"no free port block near {port_base}")
    keys = [
        "control",
        "http",
        "server_dash",
        "client_dash",
        "http_target",
        "tcp_target",
        "tcp_public",
        "udp_target",
        "udp_public",
    ]
    ports = {key: base + index for index, key in enumerate(keys)}

    http_target = start_http_target(ports["http_target"], media)
    close_tcp = start_tcp_echo(ports["tcp_target"])
    close_udp = start_udp_echo(ports["udp_target"])
    server = None
    client = None
    try:
        with tempfile.TemporaryDirectory(prefix=f"intrax-v019-{name}-") as td:
            root = Path(td)
            server_cfg, client_cfg, _token, dashboard_token = write_configs(
                root,
                server_bin,
                new_server,
                new_client,
                ports,
            )
            server_log_path = root / "server.log"
            client_log_path = root / "client.log"
            with (
                server_log_path.open("w", encoding="utf-8") as server_log,
                client_log_path.open("w", encoding="utf-8") as client_log,
            ):
                server = subprocess.Popen(
                    [str(server_bin), str(server_cfg)],
                    stdout=server_log,
                    stderr=subprocess.STDOUT,
                )
                wait_until(
                    lambda: urllib.request.urlopen(
                        f"http://{HOST}:{ports['server_dash']}/healthz",
                        timeout=1,
                    ).status
                    == 200,
                    30,
                    f"{name} server health",
                )
                client = subprocess.Popen(
                    [str(client_bin), str(client_cfg)],
                    stdout=client_log,
                    stderr=subprocess.STDOUT,
                )
                wait_until(
                    lambda: http_get(ports["http"], "/api", API_HOST)[0]
                    == 200,
                    90,
                    f"{name} API tunnel",
                )

                http_status, _, http_body = http_get(
                    ports["http"], "/api", API_HOST
                )
                k8s_status, _, k8s_body = http_get(
                    ports["http"], "/api/v1/meta", K8S_HOST
                )
                range_status, range_headers, range_body = http_get(
                    ports["http"],
                    "/media4.bin",
                    MEDIA_HOST,
                    {"Range": f"bytes=0-{RANGE_BYTES - 1}"},
                )
                tcp_result = tcp_echo_test(ports["tcp_public"])
                udp_result = udp_echo_test(ports["udp_public"])
                mux = api_json(
                    ports["client_dash"], "/api/v1/system", dashboard_token
                ).get("mux")

                checks = {
                    "http": http_status == 200 and b'"ok":true' in http_body,
                    "k8s_api": k8s_status == 200
                    and json.loads(k8s_body).get("kind") == "API",
                    "range_status": range_status == 206,
                    "range_content_range": range_headers.get(
                        "content-range"
                    )
                    == f"bytes 0-{RANGE_BYTES - 1}/{len(media)}",
                    "range_length": len(range_body) == RANGE_BYTES,
                    "range_sha256": hashlib.sha256(range_body).hexdigest()
                    == media_sha256,
                    "tcp": tcp_result["ok"],
                    "udp": udp_result["ok"],
                    "mux_enabled": (mux or {}).get("enabled") is True,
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
                    "combo": name,
                    "ok": all(checks.values()),
                    "checks": checks,
                    "http": {
                        "status": http_status,
                        "bytes": len(http_body),
                    },
                    "k8s_api": {
                        "status": k8s_status,
                        "bytes": len(k8s_body),
                    },
                    "range": {
                        "status": range_status,
                        "bytes": len(range_body),
                        "content_range": range_headers.get(
                            "content-range"
                        ),
                        "sha256": hashlib.sha256(range_body).hexdigest(),
                    },
                    "tcp": tcp_result,
                    "udp": udp_result,
                    "mux": mux,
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
        close_udp()
        close_tcp()
        http_target.shutdown()
        http_target.server_close()


def main() -> int:
    args = parse_args()
    old_dir = Path(args.old_bin_dir).resolve()
    new_dir = Path(args.new_bin_dir).resolve()
    combos = [
        (
            "v0.18-server+v0.19-client",
            old_dir / "intrax-server",
            new_dir / "intrax-client",
            False,
            True,
        ),
        (
            "v0.19-server+v0.18-client",
            new_dir / "intrax-server",
            old_dir / "intrax-client",
            True,
            False,
        ),
        (
            "v0.19-server+v0.19-client",
            new_dir / "intrax-server",
            new_dir / "intrax-client",
            True,
            True,
        ),
    ]
    for _, server, client, _, _ in combos:
        for binary in (server, client):
            if not binary.is_file():
                print(f"missing binary: {binary}", file=sys.stderr)
                return 2

    media = deterministic_media(MEDIA_BYTES)
    media_sha256 = hashlib.sha256(media[:RANGE_BYTES]).hexdigest()
    results = []
    for index, (name, server, client, new_server, new_client) in enumerate(
        combos
    ):
        try:
            result = run_combo(
                name,
                server,
                client,
                new_server,
                new_client,
                args.port_base + index * 100,
                media,
                media_sha256,
            )
        except Exception as exc:
            result = {
                "combo": name,
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
        results.append(result)
        state = "ok" if result["ok"] else "FAILED"
        print(f"{name}: {state}", file=sys.stderr)

    summary = {
        "ok": all(item["ok"] for item in results),
        "combinations": results,
    }
    rendered = json.dumps(summary, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
