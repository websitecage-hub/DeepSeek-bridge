#!/bin/sh
# run.sh — measure the REAL deployable stack under Render's free tier.
#
#   sh harness/unified-sim/run.sh
#
# What runs where, and why:
#
#   host      mockopenai + mockds        the "remote" upstreams. They stay outside
#                                        the cgroup on purpose: running them in the
#                                        container would inflate the very memory
#                                        figure this exists to measure.
#   container Go uTLS sidecar            the three processes we actually deploy
#             DeepSeek bridge
#             unified relay
#
# --network=host lets the container reach the host mocks at 127.0.0.1, which is
# faithful: on Render the real upstreams are remote too. --cpus/--memory are
# kernel-enforced, not simulated.
#
# node:24-alpine is safe here ONLY because the sidecar is built with
# CGO_ENABLED=0 (static) exactly as bridge/Dockerfile does it. The checked-in
# dev binary is glibc-linked and would not start on musl; the suite asserts the
# static one is present so a missing build fails loudly instead of silently
# skipping the DeepSeek lane.
set -eu

DS_ROOT="${DS_ROOT:-/home/codespace/Dshtest}"
RE_LAB="$DS_ROOT/re_lab"
BRIDGE="$DS_ROOT/bridge"

[ -f "$BRIDGE/start.js" ] || { echo "run.sh: no bridge at $BRIDGE"; exit 2; }
[ -f "$BRIDGE/sidecar/ds-sidecar-static" ] || {
  echo "run.sh: static sidecar missing. Build it the way the Dockerfile does:"
  echo "  cd $BRIDGE/sidecar && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o ds-sidecar-static ."
  exit 2
}

MOCK_CGPT=9602
MOCK_DS=9611
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM

echo "[run.sh] starting upstream mocks on the host"
node "$RE_LAB/mockopenai.js" "$MOCK_CGPT" >/tmp/usim-mockcgpt.log 2>&1 & pids="$pids $!"
node "$BRIDGE/lib/mockds.js" "$MOCK_DS" >/tmp/usim-mockds.log 2>&1 & pids="$pids $!"
sleep 2

echo "[run.sh] running the 0.1 CPU / 512 MB container"
docker run --rm \
  --network=host \
  --cpus="${CPU:-0.1}" \
  --memory="${MEM:-512m}" \
  --memory-swap="${MEM:-512m}" \
  --pids-limit=256 \
  -e BRIDGE_DIR=/app/bridge \
  -e MOCK_CGPT_PORT="$MOCK_CGPT" \
  -e MOCK_DS_PORT="$MOCK_DS" \
  -e MAX_COLD_MS="${MAX_COLD_MS:-15000}" \
  -v "$RE_LAB":/app/re_lab \
  -v "$BRIDGE":/app/bridge \
  -w /app/re_lab \
  "${IMAGE:-node:24-alpine}" \
  node harness/unified-sim/suite.js
