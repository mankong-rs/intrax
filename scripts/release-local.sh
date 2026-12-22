#!/usr/bin/env bash
# 在本地 macOS 主机上构建并打包全部五个发行目标，可选上传 GitHub Release。
# 不依赖 GitHub-hosted runner。依赖：
#   - Rust 五目标：aarch64/x86_64-apple-darwin、aarch64/x86_64-unknown-linux-gnu、
#     x86_64-pc-windows-msvc
#   - cargo-dist 0.31.0、zig、cargo-zigbuild、cargo-xwin、llvm-ar（rustup llvm-tools）
#   - GNU tar（macOS: brew install gnu-tar）
# 用法：
#   scripts/release-local.sh vX.Y.Z [--publish] [--skip-build] [--allow-dirty]
set -euo pipefail

usage() {
  cat <<'EOF'
usage: scripts/release-local.sh vX.Y.Z [--publish] [--skip-build] [--allow-dirty]

  --publish     构建完成后上传/更新 GitHub Release（要求干净树、tag 已指向 HEAD 并已推送）
  --skip-build  跳过编译，复用并重新校验 target/release-local/<tag> 中的现有产物
  --allow-dirty 仅用于本地验证，允许脏工作树构建（不能与 --publish 同用）
EOF
}

die() {
  echo "release-local failed: $*" >&2
  exit 1
}

TAG=""
PUBLISH=0
SKIP_BUILD=0
ALLOW_DIRTY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --publish)
      PUBLISH=1
      ;;
    --skip-build)
      SKIP_BUILD=1
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      ;;
    -*)
      die "unknown option: $1"
      ;;
    *)
      [[ -z "$TAG" ]] || die "unexpected extra argument: $1"
      TAG="$1"
      ;;
  esac
  shift
done

[[ -n "$TAG" ]] || {
  usage >&2
  exit 1
}
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "tag must match vMAJOR.MINOR.PATCH: $TAG"
[[ "$PUBLISH" -eq 0 || "$ALLOW_DIRTY" -eq 0 ]] || die "--publish cannot be combined with --allow-dirty"

VERSION="${TAG#v}"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

[[ "$(uname -s)" == "Darwin" ]] || die "must run on macOS (got $(uname -s))"

if [[ "$ALLOW_DIRTY" -eq 0 ]]; then
  [[ -z "$(git status --porcelain)" ]] || die "working tree is not clean; commit first or pass --allow-dirty"
fi

CARGO_VERSION="$(python3 - "$ROOT/Cargo.toml" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', text)
print(m.group(1) if m else "")
PY
)"
[[ "$CARGO_VERSION" == "$VERSION" ]] || die "Cargo.toml version ($CARGO_VERSION) != $VERSION"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  command -v dist >/dev/null 2>&1 || die "cargo-dist 0.31.0 not found (install `dist`)"
  command -v zig >/dev/null 2>&1 || die "zig not found (brew install zig)"
  command -v cargo-zigbuild >/dev/null 2>&1 || die "cargo-zigbuild not found (cargo install cargo-zigbuild)"
  command -v cargo-xwin >/dev/null 2>&1 || die "cargo-xwin not found (cargo install cargo-xwin --locked)"
  command -v python3 >/dev/null 2>&1 || die "python3 not found"

  DIST_VERSION="$(dist --version 2>/dev/null || true)"
  [[ "$DIST_VERSION" == "cargo-dist 0.31.0" ]] || die "expected cargo-dist 0.31.0, got: ${DIST_VERSION:-missing}"

  for target in \
    aarch64-apple-darwin \
    x86_64-apple-darwin \
    aarch64-unknown-linux-gnu \
    x86_64-unknown-linux-gnu \
    x86_64-pc-windows-msvc; do
    if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
      die "Rust target $target is not installed; run: rustup target add $target"
    fi
  done

  REAL_CARGO="$(command -v cargo)"
  CARGO_ZIGBUILD="$(command -v cargo-zigbuild)"
  CARGO_XWIN="$(command -v cargo-xwin)"
  LLVM_AR=""
  if command -v llvm-ar >/dev/null 2>&1; then
    LLVM_AR="$(command -v llvm-ar)"
  fi
  if [[ -z "$LLVM_AR" ]]; then
    HOST_TRIPLE="$(rustc -vV | awk '/^host:/ {print $2}')"
    CANDIDATE="$(rustc --print sysroot)/lib/rustlib/${HOST_TRIPLE}/bin/llvm-ar"
    [[ -x "$CANDIDATE" ]] && LLVM_AR="$CANDIDATE"
  fi
  [[ -n "$LLVM_AR" ]] || die "llvm-ar not found; run: rustup component add llvm-tools"
  LLVM_BIN="$(dirname "$LLVM_AR")"

  if command -v gtar >/dev/null 2>&1; then
    TAR_BIN=gtar
  elif tar --version 2>/dev/null | grep -q 'GNU tar'; then
    TAR_BIN=tar
  else
    die "GNU tar required for deterministic config archive (brew install gnu-tar)"
  fi

  DIST_DIR="$ROOT/target/distrib"
  PYTHON_BIN="$(command -v python3)"

  mkdir -p "$ROOT/target" "$ROOT/target/local-release-tools"
  python3 - "$ROOT/target" <<'PY'
import pathlib, shutil, sys
root = pathlib.Path(sys.argv[1])
for name in ("distrib", "distrib-extra"):
    path = root / name
    if path.exists():
        shutil.rmtree(path)
PY
  mkdir -p "$DIST_DIR"

  DISPATCHER="$ROOT/target/local-release-tools/cargo"
  cat > "$DISPATCHER" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
args=("$@")
if [[ "${args[0]:-}" == "build" ]]; then
  target=""
  for ((i=1; i<${#args[@]}; i++)); do
    case "${args[i]}" in
      --target) target="${args[i+1]:-}" ;;
      --target=*) target="${args[i]#--target=}" ;;
    esac
  done
  case "$target" in
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu)
      exec "$INTRAX_CARGO_ZIGBUILD" zigbuild "${args[@]:1}"
      ;;
    x86_64-pc-windows-msvc)
      PATH="$INTRAX_LLVM_BIN:$PATH" exec "$INTRAX_CARGO_XWIN" xwin "${args[@]}"
      ;;
  esac
fi
exec "$INTRAX_REAL_CARGO" "${args[@]}"
EOF
  chmod +x "$DISPATCHER"

  export INTRAX_REAL_CARGO="$REAL_CARGO"
  export INTRAX_CARGO_ZIGBUILD="$CARGO_ZIGBUILD"
  export INTRAX_CARGO_XWIN="$CARGO_XWIN"
  export INTRAX_LLVM_BIN="$LLVM_BIN"
  export CARGO="$DISPATCHER"
  export TAR="$TAR_BIN"

  DIST_FLAGS=(--tag="$TAG" --force-tag)
  [[ "$ALLOW_DIRTY" -eq 1 ]] && DIST_FLAGS+=(--allow-dirty)

  TARGETS=(
    aarch64-apple-darwin
    x86_64-apple-darwin
    aarch64-unknown-linux-gnu
    x86_64-unknown-linux-gnu
    x86_64-pc-windows-msvc
  )
  for target in "${TARGETS[@]}"; do
    echo "==> build + package $target"
    temp_manifest="$ROOT/target/local-release-tools/${target}-dist-manifest.json"
    dist build --artifacts=local --target="$target" "${DIST_FLAGS[@]}" --output-format=json \
      > "$temp_manifest"
    mv "$temp_manifest" "$DIST_DIR/${target}-dist-manifest.json"
  done

  echo "==> build global artifacts and final manifest"
  temp_manifest="$ROOT/target/local-release-tools/dist-manifest.json"
  dist build --artifacts=global "${DIST_FLAGS[@]}" --output-format=json --no-local-paths \
    > "$temp_manifest"
  python3 - "$temp_manifest" <<'PY'
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    manifest = json.load(f)
for artifact in manifest.get("artifacts", {}).values():
    if isinstance(artifact, dict):
        artifact.pop("path", None)
with open(path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY
  mv "$temp_manifest" "$DIST_DIR/dist-manifest.json"
fi

OUT_DIR="$ROOT/target/release-local/$TAG"
if [[ "$SKIP_BUILD" -eq 0 ]]; then
  python3 - "$DIST_DIR" "$OUT_DIR" <<'PY'
import pathlib, shutil, sys
src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
if dst.exists():
    shutil.rmtree(dst)
dst.mkdir(parents=True)
for path in sorted(src.iterdir()):
    if not path.is_file():
        continue
    if path.name.endswith("-dist-manifest.json") and path.name != "dist-manifest.json":
        continue
    shutil.copy2(path, dst / path.name)
PY
fi

python3 - "$OUT_DIR" "$TAG" <<'PY'
import hashlib, json, pathlib, sys, tarfile, zipfile

out = pathlib.Path(sys.argv[1])
tag = sys.argv[2]
version = tag.removeprefix("v")
targets = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
]
expected = [
    "intrax-client-installer.sh",
    "intrax-server-installer.sh",
    "intrax-config-examples.tar.gz",
    "intrax-config-examples.tar.gz.sha256",
    "source.tar.gz",
    "source.tar.gz.sha256",
    "sha256.sum",
    "dist-manifest.json",
]
for app in ("intrax-client", "intrax-server"):
    for target in targets:
        ext = "zip" if target.endswith("windows-msvc") else "tar.xz"
        archive = f"{app}-{target}.{ext}"
        expected.extend((archive, archive + ".sha256"))

expected_set = set(expected)
missing = sorted(expected_set - {p.name for p in out.iterdir() if p.is_file()})
extra = sorted({p.name for p in out.iterdir() if p.is_file()} - expected_set)
if missing or extra:
    raise SystemExit(f"release asset set mismatch: missing={missing}, extra={extra}")

def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_checksum_line(line: str):
    line = line.strip()
    if not line:
        return None
    digest, name = line.split(None, 1)
    return digest, name.lstrip("*").strip()

for sidecar in sorted(out.glob("*.sha256")):
    lines = [x for x in (parse_checksum_line(line) for line in sidecar.read_text().splitlines()) if x]
    if len(lines) != 1:
        raise SystemExit(f"{sidecar.name}: expected one checksum line")
    digest, name = lines[0]
    if pathlib.Path(name).name != name or name not in expected_set:
        raise SystemExit(f"{sidecar.name}: unexpected target {name!r}")
    actual = sha256(out / name)
    if actual != digest:
        raise SystemExit(f"{sidecar.name}: checksum mismatch for {name}")

for line in (out / "sha256.sum").read_text().splitlines():
    parsed = parse_checksum_line(line)
    if parsed is None:
        continue
    digest, name = parsed
    path = out / name
    if not path.is_file():
        raise SystemExit(f"sha256.sum references missing file: {name}")
    if sha256(path) != digest:
        raise SystemExit(f"sha256.sum checksum mismatch for {name}")

for target in targets:
    is_windows = target.endswith("windows-msvc")
    for app in ("intrax-client", "intrax-server"):
        archive = out / f"{app}-{target}.{'zip' if is_windows else 'tar.xz'}"
        bin_name = app + (".exe" if is_windows else "")
        if is_windows:
            with zipfile.ZipFile(archive) as zf:
                names = zf.namelist()
        else:
            with tarfile.open(archive, "r:xz") as tf:
                names = tf.getnames()
        if not any(pathlib.PurePosixPath(n).name == bin_name for n in names):
            raise SystemExit(f"{archive.name}: missing {bin_name}")

with tarfile.open(out / "intrax-config-examples.tar.gz", "r:gz") as tf:
    member = next((m for m in tf.getmembers() if m.name.endswith("/VERSION")), None)
    if member is None:
        raise SystemExit("config examples archive missing VERSION")
    actual_version = tf.extractfile(member).read().decode().strip()
    if actual_version != version:
        raise SystemExit(f"config examples VERSION={actual_version!r}, expected {version!r}")

manifest = json.loads((out / "dist-manifest.json").read_text())
if manifest.get("announcement_tag") != tag:
    raise SystemExit("dist-manifest.json announcement_tag mismatch")
if "/Volumes/" in (out / "dist-manifest.json").read_text() or "/Users/" in (out / "dist-manifest.json").read_text():
    raise SystemExit("dist-manifest.json contains local absolute paths")

print(f"verified {len(expected)} release assets in {out}")
PY

echo "release assets ready: $OUT_DIR"

if [[ "$PUBLISH" -eq 0 ]]; then
  exit 0
fi

command -v gh >/dev/null 2>&1 || die "gh CLI required for --publish"

HEAD_SHA="$(git rev-parse HEAD)"
TAG_SHA="$(git rev-parse -q --verify "refs/tags/${TAG}^{commit}" || true)"
[[ "$TAG_SHA" == "$HEAD_SHA" ]] || die "--publish requires HEAD to be exactly tag $TAG"
REMOTE_TAG_SHA="$(git ls-remote --tags origin "refs/tags/$TAG" | awk 'NR==1 {print $1}')"
[[ "$REMOTE_TAG_SHA" == "$HEAD_SHA" ]] || die "tag $TAG is not pushed to origin or does not match HEAD"

NOTES="$ROOT/target/release-local/${TAG}.notes.md"
if ! sh "$ROOT/scripts/render-release-notes.sh" "$TAG" > "$NOTES" 2>/dev/null || [[ ! -s "$NOTES" ]]; then
  python3 - "$OUT_DIR/dist-manifest.json" > "$NOTES" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1], encoding="utf-8"))
body = manifest.get("announcement_github_body") or manifest.get("announcement_changelog") or ""
print(body)
PY
fi
[[ -s "$NOTES" ]] || die "release notes are empty"

TITLE="$(python3 - "$OUT_DIR/dist-manifest.json" "$TAG" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1], encoding="utf-8"))
print(manifest.get("announcement_title") or sys.argv[2])
PY
)"
PRERELEASE="$(python3 - "$OUT_DIR/dist-manifest.json" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1], encoding="utf-8"))
print("true" if manifest.get("announcement_is_prerelease") else "false")
PY
)"

if gh release view "$TAG" >/dev/null 2>&1; then
  gh release upload "$TAG" "$OUT_DIR"/* --clobber
  gh release edit "$TAG" --title "$TITLE" --notes-file "$NOTES"
else
  CREATE_ARGS=(release create "$TAG" "$OUT_DIR"/* --verify-tag --title "$TITLE" --notes-file "$NOTES")
  [[ "$PRERELEASE" == "true" ]] && CREATE_ARGS+=(--prerelease)
  gh "${CREATE_ARGS[@]}"
fi

gh release view "$TAG" --json tagName,isDraft,isPrerelease,assets \
  --jq '{tagName,isDraft,isPrerelease,assetCount:(.assets|length)}'
