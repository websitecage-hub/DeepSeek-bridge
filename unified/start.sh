#!/bin/sh
# start.sh — bring up the whole unified stack in ONE container.
#
#   CGPT_SESSION_COOKIE='...' DEEPSEEK_TOKEN='...' DEEPSEEK_DEVICE_ID='...' \
#     sh unified/start.sh
#
# Two processes, one image, because that is what the split genuinely requires:
# the DeepSeek side needs the Go uTLS sidecar and its own lane machinery, and the
# ChatGPT side is a plain in-process client. Only the unified port is exposed.
#
# Exposed:  PORT (default 8090)  -> the unified relay. Everything talks to this.
# Internal: 8080                 -> the DeepSeek bridge, bound to loopback only.
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BRIDGE_DIR="${BRIDGE_DIR:-$REPO_ROOT/../bridge}"
[ -f "$BRIDGE_DIR/api_server.js" ] || { echo "start.sh: no bridge at $BRIDGE_DIR (set BRIDGE_DIR)"; exit 2; }

DS_PORT="${DS_PORT:-8080}"
PORT="${PORT:-8090}"
export PORT

echo "[start] bridge  -> 127.0.0.1:$DS_PORT"
DS_BASE_URL="http://127.0.0.1:$DS_PORT" \
PORT="$DS_PORT" \
node "$BRIDGE_DIR/api_server.js" &
BRIDGE_PID=$!

# Wait for the bridge to answer before pointing the relay at it. The relay
# tolerates an absent bridge (it reports the lane down), but starting in the
# right order means /health is truthful from the first request.
i=0
while [ $i -lt 60 ]; do
  if node -e "
    fetch('http://127.0.0.1:$DS_PORT/healthz').then(r=>process.exit(r.status?0:1)).catch(()=>process.exit(1))
  " 2>/dev/null; then break; fi
  i=$((i+1)); sleep 0.5
done
[ $i -lt 60 ] || echo "[start] warning: bridge did not answer in 30s; starting relay anyway"

cleanup() {
  kill "$RELAY_PID" 2>/dev/null || true
  kill "$BRIDGE_PID" 2>/dev/null || true
  wait "$RELAY_PID" 2>/dev/null || true
  wait "$BRIDGE_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[start] unified -> 0.0.0.0:$PORT"
# The relay is BACKGROUNDED and waited on, which looks like extra ceremony for a
# one-shot script but is not. A shell defers a signal trap until its *foreground*
# child exits. Run the relay in the foreground and a SIGTERM at the supervisor
# arrives, the trap waits for node, node keeps running, and the bridge is
# orphaned inside the container — verified by unified/start-test.sh, which failed
# exactly that way before this line changed. `wait` is interruptible, so the trap
# fires promptly and both processes actually die.
DS_BASE_URL="http://127.0.0.1:$DS_PORT" node "$REPO_ROOT/unified/relay.js" &
RELAY_PID=$!
wait "$RELAY_PID"
