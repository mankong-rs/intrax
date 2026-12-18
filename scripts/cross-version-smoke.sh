#!/bin/sh
# 跨版本二进制混跑 smoke：旧版 server + 新版 client，以及新版 server + 旧版 client。
# 用法：scripts/cross-version-smoke.sh <old-bin-dir> <new-bin-dir> [port-base]
set -eu
OLD_DIR="${1:?old bin dir}"
NEW_DIR="${2:?new bin dir}"
BASE="${3:-42000}"
# 后续用例会在临时目录内 cd，必须先将相对路径规范为绝对路径
OLD_DIR="$(cd "$OLD_DIR" && pwd)"
NEW_DIR="$(cd "$NEW_DIR" && pwd)"
[ -x "$OLD_DIR/intrax-server" ] && [ -x "$OLD_DIR/intrax-client" ] || { echo "missing old binaries in $OLD_DIR" >&2; exit 2; }
[ -x "$NEW_DIR/intrax-server" ] && [ -x "$NEW_DIR/intrax-client" ] || { echo "missing new binaries in $NEW_DIR" >&2; exit 2; }
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/intrax-cross-XXXXXX")"
PIDS=""
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$ROOT"
}
trap cleanup EXIT INT TERM
run_case() {
  name="$1"; srv="$2"; cli="$3"; base="$4"; pub="$5"; wwwport="$6"
  dir="$ROOT/$name"; mkdir -p "$dir/www"; echo "hello-$name" > "$dir/www/index.html"
  cd "$dir"
  "$NEW_DIR/intrax-server" gencert ./certs >/dev/null
  token=$(cat certs/token.txt)
  srv_dash=$((base + 1)); cli_dash=$((base + 2))
  cat > server.toml <<EOF
bind = "127.0.0.1"
control_port = $base
ca_cert_path = "certs/ca.crt"
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
token = "$token"
dashboard_port = $srv_dash
dashboard_bind = "127.0.0.1"
EOF
  cat > client.toml <<EOF
server_addr = "127.0.0.1"
server_port = $base
token = "$token"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
transport = "tcp"
client_id = "compat"
dashboard_port = $cli_dash
dashboard_bind = "127.0.0.1"
[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = $wwwport
public_port = $pub
EOF
  python3 -m http.server "$wwwport" --bind 127.0.0.1 --directory "$dir/www" >/dev/null 2>&1 & p1=$!
  "$srv" server.toml >server.log 2>&1 & p2=$!
  sleep 1
  "$cli" client.toml >client.log 2>&1 & p3=$!
  PIDS="$PIDS $p1 $p2 $p3"
  i=0
  while [ $i -lt 60 ]; do
    if curl -sf "http://127.0.0.1:$srv_dash/readyz" >/dev/null 2>&1 && curl -sf "http://127.0.0.1:$cli_dash/readyz" >/dev/null 2>&1; then break; fi
    sleep 0.2; i=$((i + 1))
  done
  out=""; i=0
  while [ $i -lt 40 ]; do
    if out=$(curl -sf "http://127.0.0.1:$pub/" 2>/dev/null); then break; fi
    sleep 0.2; i=$((i + 1))
  done
  if [ "$out" != "hello-$name" ]; then
    echo "FAIL $name: tunnel response '$out'" >&2
    cat server.log client.log >&2
    return 1
  fi
  echo "PASS $name: tunnel OK ($out)"
  kill $p1 $p2 $p3 2>/dev/null || true; wait 2>/dev/null || true; PIDS=""
}
run_case "oldserver-newclient" "$OLD_DIR/intrax-server" "$NEW_DIR/intrax-client" "$BASE" "$((BASE + 222))" "$((BASE + 100))"
run_case "newserver-oldclient" "$NEW_DIR/intrax-server" "$OLD_DIR/intrax-client" "$((BASE + 100))" "$((BASE + 223))" "$((BASE + 201))"
