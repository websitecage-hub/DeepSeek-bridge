#!/bin/sh
# assemble.sh — stage a single Docker build context from BOTH repos.
#
#   sh deploy/assemble.sh && cd deploy/context && DOCKER_BUILDKIT=0 \
#     docker build -t unified-relay .
#
# Why this exists: Render builds one service from one repository, but the
# unified stack needs both checkouts (the bridge owns the DeepSeek lane and the
# Go sidecar source; re_lab owns the ChatGPT lane and the unified relay). Rather
# than duplicating the client into one repo and letting the two copies drift,
# this stages exactly what the image needs into a scratch context.
#
# The staging is explicit and auditable on purpose - a build context is also a
# thing that can leak, so nothing is copied by a broad wildcard.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
DS_ROOT="${DS_ROOT:-$(cd "$HERE/../.." && pwd)}"
BRIDGE="$DS_ROOT/bridge"
RE_LAB="$DS_ROOT/re_lab"
OUT="$HERE/context"

[ -f "$BRIDGE/start.js" ] || { echo "assemble.sh: no bridge at $BRIDGE"; exit 2; }
[ -f "$RE_LAB/unified/relay.js" ] || { echo "assemble.sh: no unified relay at $RE_LAB"; exit 2; }

rm -rf "$OUT"
mkdir -p "$OUT/bridge" "$OUT/re_lab"

# Excluded, with reasons:
#   .git*, node_modules  not inputs to the image
#   upstream/            fetched g4f reference sources, gitignored, large
#   *.log                runtime noise
#   ds-sidecar*          the Dockerfile rebuilds this from source, statically;
#                        shipping the glibc dev binary would break on musl
#   deploy/              the packaging scripts themselves. The image needs the
#                        source, not the thing that copies it - and this file
#                        contains credential-shaped patterns (the guard below),
#                        so copying it would trip the very guard it implements.
#   .live-creds*         REAL CREDENTIALS. gitignored, so no review would ever
#                        notice them, and this script copies the WORKING TREE,
#                        not the git index. Staged seven files the first time it
#                        ran: the live DeepSeek token and the full ChatGPT
#                        session cookie, 4.7 KB of it. A build context is a thing
#                        that gets pushed to a registry.
#   data/                RUNTIME STATE, and it is the same trap wearing a
#                        different hat. `bridge/data/state.json` is gitignored,
#                        so no review sees it, but the registry persists the
#                        live account into it at runtime - token, device id and
#                        the 89-char shumei id. Caught by the third guard below
#                        holding a real shumei id after a live run. The image
#                        recreates this file on boot; it must not ship.
#   docs/ harness/ *.md  not inputs to the image (nothing at runtime reads them),
#                        and the dossiers name the live account's UUIDs and hold
#                        egress captures with browser-fingerprint cookies. The
#                        deploy branch is public, so the smallest honest surface
#                        is the one that ships.
copy_tree() {
  src="$1"; dst="$2"
  tar -C "$src" -cf - \
    --exclude='./.git' --exclude='./.git/*' \
    --exclude='./node_modules' --exclude='./node_modules/*' \
    --exclude='./upstream' --exclude='./upstream/*' \
    --exclude='./.gocache' --exclude='./.gopath' \
    --exclude='*.log' \
    --exclude='./docs' --exclude='./docs/*' \
    --exclude='./harness' --exclude='./harness/*' \
    --exclude='./HANDOFF.md' --exclude='./CHATGPT_PROTOCOL.md' \
    --exclude='./sidecar/ds-sidecar' --exclude='./sidecar/ds-sidecar-static' \
    --exclude='./deploy' --exclude='./deploy/*' \
    --exclude='./.live-creds' --exclude='./.live-creds/*' \
    --exclude='.live-creds' --exclude='.live-creds/*' \
    --exclude='./data' --exclude='./data/*' \
    . | tar -C "$dst" -xf -
}

copy_tree "$BRIDGE" "$OUT/bridge"
copy_tree "$RE_LAB" "$OUT/re_lab"

# Prove the two things the image cannot boot without are actually present.
[ -f "$OUT/bridge/start.js" ]      || { echo "assemble.sh: start.js missing from context"; exit 3; }
[ -f "$OUT/bridge/sidecar/go.mod" ]|| { echo "assemble.sh: sidecar source missing (image cannot build it)"; exit 3; }
[ -f "$OUT/re_lab/unified/start.sh" ] || { echo "assemble.sh: unified/start.sh missing"; exit 3; }

# A credential must never ride along in a build context.
# Two checks, because they catch different failures: the first is the credential
# FILES (a real token lives in one of those), the second is credential-shaped
# STRINGS anywhere at all (a token pasted into a doc or a comment).
if find "$OUT" -name '.live-creds*' -o -name 'cookie.txt' -o -name '*-session.txt' | head -5 | grep .; then
  echo "assemble.sh: REFUSING - a credential file is in the context"; exit 4
fi
if grep -rlE 'thk_live_|adm_[0-9a-f]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0' "$OUT" 2>/dev/null | head -5 | grep .; then
  echo "assemble.sh: REFUSING - a credential-looking string is in the context"; exit 4
fi
# The third guard exists because the first two both passed while a REAL shumei
# device id sat in bridge/data/state.json: it is not a credential FILE name and
# it matches none of the token patterns above. It is the identity that keeps the
# account alive, which makes it the one value in here worth stealing.
if grep -rlE '"shumeiId"[[:space:]]*:[[:space:]]*"B[A-Za-z0-9+/]{86}=="|(^|[^A-Za-z0-9+/])B[A-Za-z0-9+/]{86}==' "$OUT" 2>/dev/null | head -5 | grep .; then
  echo "assemble.sh: REFUSING - a shumei device id is in the context"; exit 4
fi
# And prove the runtime-state file specifically did not ride along.
[ -f "$OUT/bridge/data/state.json" ] && { echo "assemble.sh: REFUSING - bridge/data/state.json is in the context"; exit 4; }
[ -d "$OUT/bridge/data" ] && { echo "assemble.sh: REFUSING - bridge/data/ is in the context"; exit 4; }

printf 'context staged at %s\n' "$OUT"
du -sh "$OUT" 2>/dev/null || true
