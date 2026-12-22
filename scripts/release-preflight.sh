#!/usr/bin/env bash
# 发布前强制门禁：版本/tag 检查、本地全量门禁、五目标本地发布构建与配置归档确定性。
# 用法: scripts/release-preflight.sh vX.Y.Z
set -euo pipefail

TAG="${1:-}"
if [[ -z "$TAG" || "$TAG" == "-h" || "$TAG" == "--help" ]]; then
  echo "usage: scripts/release-preflight.sh vX.Y.Z" >&2
  exit 1
fi
if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: tag must match vMAJOR.MINOR.PATCH: $TAG" >&2
  exit 1
fi
VERSION="${TAG#v}"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

die() { echo "release preflight failed: $*" >&2; exit 1; }

[[ -z "$(git status --porcelain)" ]] || die "working tree is not clean"
BRANCH="$(git branch --show-current)"
[[ "$BRANCH" == "main" ]] || die "must run on main (current: $BRANCH)"
git fetch origin main --quiet
HEAD_SHA="$(git rev-parse HEAD)"
ORIGIN_MAIN="$(git rev-parse origin/main)"
[[ "$HEAD_SHA" == "$ORIGIN_MAIN" ]] || die "main is not pushed (HEAD=$HEAD_SHA origin/main=$ORIGIN_MAIN)"
[[ "$(git rev-parse --abbrev-ref --symbolic-full-name @{u} 2>/dev/null || true)" == "origin/main" ]] || die "main upstream is not origin/main"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  die "tag $TAG already exists locally (published tags must not be moved/reused)"
fi
if [[ -n "$(git ls-remote --tags origin "refs/tags/$TAG")" ]]; then
  die "tag $TAG already exists on origin (published tags must not be moved/reused)"
fi

CARGO_VERSION="$(python3 - "$ROOT/Cargo.toml" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"(?ms)^\[workspace\.package\].*?^version\s*=\s*\"([^\"]+)\"", text)
print(m.group(1) if m else "")
PY
)"
[[ "$CARGO_VERSION" == "$VERSION" ]] || die "Cargo.toml version ($CARGO_VERSION) != $VERSION"

# 前端门禁先跑：`vp build` 会清空 web/dist（连同 .intrax-inputs 指纹）。随后 Rust 门禁编译
# intrax-dashboard-web 时 build.rs 发现指纹缺失，会重新构建前端并写回指纹，最后的检查才有意义。
echo "== frontend gates =="
(cd web && npm run check && npm run test && npm run build)
[[ -f web/dist/index.html ]] || { echo "release preflight failed: web/dist/index.html missing after frontend build" >&2; exit 1; }

echo "== local Rust gates =="
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# 发布门禁使用本机已缓存的 RustSec advisory DB，避免 GitHub 不可达时中断本地发布；
# 需要刷新数据库时单独执行 `cargo deny fetch`。
cargo deny --offline --locked check

echo "== dist plan / workflow check =="
cargo dist plan --tag="$TAG"
cargo dist generate --check

echo "== local five-target release build =="
scripts/release-local.sh "$TAG"

echo "== config examples archive determinism =="
TAR_BIN="${TAR:-}"
if [[ -z "$TAR_BIN" ]]; then
  if command -v gtar >/dev/null 2>&1; then TAR_BIN=gtar; else TAR_BIN=tar; fi
fi
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}
TAR="$TAR_BIN" sh scripts/package-config-examples.sh >/dev/null
ARCHIVE="target/distrib-extra/intrax-config-examples.tar.gz"
FIRST_HASH="$(sha256_file "$ARCHIVE")"
TAR="$TAR_BIN" sh scripts/package-config-examples.sh >/dev/null
SECOND_HASH="$(sha256_file "$ARCHIVE")"
[[ "$FIRST_HASH" == "$SECOND_HASH" ]] || die "config archive is not deterministic ($FIRST_HASH vs $SECOND_HASH)"
RELEASE_ARCHIVE="target/release-local/$TAG/intrax-config-examples.tar.gz"
[[ -f "$RELEASE_ARCHIVE" ]] || die "release config archive missing: $RELEASE_ARCHIVE"
RELEASE_HASH="$(sha256_file "$RELEASE_ARCHIVE")"
[[ "$RELEASE_HASH" == "$FIRST_HASH" ]] || die "release config archive hash differs ($RELEASE_HASH vs $FIRST_HASH)"
ARCHIVE_VERSION="$(tar -xOzf "$ARCHIVE" intrax-config-examples/VERSION | tr -d '\r\n')"
[[ "$ARCHIVE_VERSION" == "$VERSION" ]] || die "archive VERSION ($ARCHIVE_VERSION) != $VERSION"
[[ -f web/dist/.intrax-inputs ]] || die "web/dist/.intrax-inputs missing after frontend build"
[[ -z "$(git status --porcelain)" ]] || die "working tree became dirty during preflight"

echo "release preflight OK for $TAG (local gates passed, five-target build ready, archive $FIRST_HASH)"
echo "next: git tag $TAG && git push origin $TAG"
echo "then:  scripts/release-local.sh $TAG --skip-build --publish"
