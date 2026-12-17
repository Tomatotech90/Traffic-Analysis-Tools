#!/usr/bin/env bash
# Builds release copies of tat and tat-ai and checks that nothing private
# goes out with them. Run from the repo root (nothing is committed or pushed):
#
#   tools/release.sh
#
# Output in dist/: binaries for macOS and Linux (arm64 and amd64), a source
# archive (the files git tracks or would track, never ignored ones, no git
# history), and SHA256SUMS.
#
# What is kept out:
#   - your home folder, user name and repo path (Go embeds build paths
#     unless -trimpath is used)
#   - git details (commit, dirty flag) that -buildvcs would embed
#   - debug symbols (-s -w)
#   - captures, reports, carved files and other local output: the script
#     stops if any of them would go into the source archive
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
DIST=dist
EXTRA_TAGS="${TAT_RELEASE_TAGS:-}"   # for testing only
TARGETS="darwin/arm64 darwin/amd64 linux/amd64 linux/arm64"

fail() { echo "release: $*" >&2; exit 1; }

# 1. Nothing private goes into the source: tracked files plus new files that
#    .gitignore does not exclude.
files=$(mktemp)
git ls-files --cached --others --exclude-standard | grep -v -E '^dist/' > "$files" || true
bad=$(grep -E \
  -e '(^|/)\.DS_Store$' \
  -e '\.(pcap|pcapng|cap)$' \
  -e '\.html$' \
  -e '(^|/)tat-files-' \
  -e 'minilm-f32\.tatm$' \
  -e '(^|/)\.env' \
  -e '\.(key|pem|p12)$' \
  -e '^(tat|tat-ai)$' \
  "$files" \
  | grep -v -E '^samples/[a-z]+\.(pcap|pcapng)$' \
  | grep -v -E '^internal/report/assets/page\.html$' || true)
if [ -n "$bad" ]; then
  echo "These files would be shipped but should not be:" >&2
  echo "$bad" | sed 's/^/  /' >&2
  fail "move them out of the repo, or add them to .gitignore (and git rm --cached FILE if git tracks them)"
fi

# 2. Build.
rm -rf "$DIST"
mkdir -p "$DIST"
build() { # name tags goos goarch
  local out="$DIST/$1-$3-$4"
  echo "  building $out"
  CGO_ENABLED=0 GOOS=$3 GOARCH=$4 go build -trimpath -buildvcs=false \
    -tags "$2 $EXTRA_TAGS" -ldflags "-s -w" -o "$out" ./cmd/tat
}
have_model=0
[ -s internal/ai/model/minilm.tatm ] && [ -s internal/ai/model/vocab.txt ] && have_model=1
for t in $TARGETS; do
  build tat "" "${t%/*}" "${t#*/}"
  if [ $have_model = 1 ]; then
    build tat-ai ai "${t%/*}" "${t#*/}"
  fi
done
[ $have_model = 1 ] || echo "  note: no model in internal/ai/model (run go run ./tools/getmodel): tat-ai not built"

# 3. Source archive: the listed files only, no git history.
while read -r f; do [ -f "$f" ] && echo "$f"; done < "$files" > "$files.ok"
tar -czf "$DIST/tat-source.tar.gz" -T "$files.ok"
rm -f "$files" "$files.ok"

# 4. Check the binaries for private strings.
# Paths end in "/" so names like crypto/x509/root.go do not match a home of /root.
user=$(whoami)
[ ${#user} -ge 5 ] || user=""   # too short to search for without false matches
needles=("$HOME/" "$user" "$PWD/" "$(go env GOPATH)/" "$(go env GOMODCACHE)/")
for f in "$DIST"/tat-*-*; do
  for n in "${needles[@]}"; do
    [ -n "$n" ] || continue
    if LC_ALL=C grep -a -q -F -- "$n" "$f"; then
      fail "$f contains \"$n\""
    fi
  done
done
src_all=$(mktemp)
tar -xzOf "$DIST/tat-source.tar.gz" > "$src_all"   # all files joined (no pipe: grep -q would cut it short)
for n in "${needles[@]}"; do
  [ -n "$n" ] || continue
  if LC_ALL=C grep -a -q -F -- "$n" "$src_all"; then
    rm -f "$src_all"
    fail "the source archive contains \"$n\""
  fi
done
rm -f "$src_all"

# 5. Checksums.
cd "$DIST"
if command -v shasum >/dev/null; then shasum -a 256 tat* > SHA256SUMS; else sha256sum tat* > SHA256SUMS; fi
cd ..
echo
ls -lh "$DIST"
echo
echo "checked: no home folder, user name, repo path or Go cache path in any file"
