#!/bin/sh
# 从 CHANGELOG.md 提取指定版本章节（如 v0.5.0 或 0.5.0）；缺失时退出 1。
set -eu
TAG="${1:-}"
if [ -z "$TAG" ]; then
  echo "usage: $0 <version-tag>" >&2
  exit 2
fi
VERSION="${TAG#v}"
FILE="${CHANGELOG_FILE:-CHANGELOG.md}"
[ -f "$FILE" ] || exit 1
awk -v ver="$VERSION" '
  function is_heading(s) { return substr(s, 1, 3) == "## " }
  !found && is_heading($0) {
    line = $0
    sub(/^## +v?/, "", line)
    # 匹配版本号后紧跟空白、括号或行尾
    if (index(line, ver) == 1) {
      rest = substr(line, length(ver) + 1, 1)
      if (rest == "" || rest == " " || rest == "\t" || rest == "（" || rest == "(") {
        found = 1
        next
      }
    }
  }
  found && is_heading($0) { exit }
  found { print }
' "$FILE" | sed -e '/./,$!d' | awk '{ lines[NR]=$0 } END { last=NR; while (last>0 && lines[last] ~ /^[[:space:]]*$/) last--; for (i=1;i<=last;i++) print lines[i] }' > "$FILE.notes.$$"
if [ ! -s "$FILE.notes.$$" ]; then
  rm -f "$FILE.notes.$$"
  exit 1
fi
cat "$FILE.notes.$$"
rm -f "$FILE.notes.$$"
