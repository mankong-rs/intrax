#!/usr/bin/env sh
# 生成平台无关的配置示例发布附件：target/distrib-extra/intrax-config-examples.tar.gz
# 注意：不要直接写到 target/distrib（cargo-dist 会从构建输出复制到该目录，同路径会截断文件）。
# 要求：POSIX sh + python3 + GNU tar + gzip（macOS 可 brew install gnu-tar 后设置 TAR=gtar）。
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

tar_bin="${TAR:-tar}"
if ! "$tar_bin" --version 2>/dev/null | grep -q "GNU tar"; then
  echo "error: GNU tar is required to build deterministic config examples archive" >&2
  echo "hint: install gnu-tar and run TAR=gtar scripts/package-config-examples.sh" >&2
  exit 1
fi

version="$(
  cargo metadata --no-deps --format-version 1 |
    python3 -c 'import json, sys
m = json.load(sys.stdin)
pkgs = {p["name"]: p["version"] for p in m["packages"]}
server = pkgs["intrax-server"]
client = pkgs["intrax-client"]
if server != client:
    raise SystemExit(f"version mismatch: server={server} client={client}")
print(server)'
)"

stage="$(mktemp -d "${TMPDIR:-/tmp}/intrax-config-examples.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/intrax-config-examples"

cp packaging/server.toml.example "$stage/intrax-config-examples/server.toml.example"
cp packaging/client.toml.example "$stage/intrax-config-examples/client.toml.example"
cp packaging/intrax-server.service "$stage/intrax-config-examples/intrax-server.service"
cp packaging/intrax-client.service "$stage/intrax-config-examples/intrax-client.service"
cp packaging/README.md "$stage/intrax-config-examples/README.md"
printf '%s\n' "$version" > "$stage/intrax-config-examples/VERSION"

mkdir -p target/distrib-extra
out="target/distrib-extra/intrax-config-examples.tar.gz"
"$tar_bin" --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
  -cf - -C "$stage" intrax-config-examples | gzip -n > "$out"
python3 - "$out" <<'SHA'
import hashlib, sys
path = sys.argv[1]
digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
with open(path + ".sha256", "w", encoding="utf-8") as f:
    f.write(f"{digest}  intrax-config-examples.tar.gz\n")
SHA

echo "wrote $out (version $version)"
