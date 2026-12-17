#!/bin/sh
# start-test.sh — exercise unified/start.sh exactly as the container would, with
# the two mocks standing in for the real accounts. No credentials needed.
set -eu
R=/home/codespace/Dshtest/re_lab
B=/home/codespace/Dshtest/bridge

node "$R/mockopenai.js" 9602 & M=$!
node "$B/lib/mockds.js" 9611 & D=$!
sleep 2

# NO sidecar is started here on purpose. start.sh must bring up the whole stack
# itself, sidecar included. An earlier version of this test started one manually,
# which masked a real bug: start.sh was launching api_server.js instead of
# start.js, so nothing spawned the sidecar and the DeepSeek lane would have been
# dead in the container. The test passed anyway because its own sidecar happened
# to be sitting on the port the bridge dials. Do not reintroduce that.

# start.sh launches the bridge itself; everything DS_* below is inherited by it.
BRIDGE_DIR="$B" \
  DS_BASE=http://127.0.0.1:9611/api/v0 \
  DEEPSEEK_TOKEN=P1_live \
  DEEPSEEK_DEVICE_ID=3d8632e8-b835-4582-b605-00612ef747e1 \
  SIDECAR_BIN="$B/sidecar/ds-sidecar-static" \
  SIDECAR_PORT=9795 \
  DS_NO_PROXY=1 PROXY_FARM=0 \
  TOKENSTORE_FILE=/tmp/startup-state.json \
  CGPT_BASE=http://127.0.0.1:9602 \
  CGPT_SESSION_COOKIE='__Secure-next-auth.session-token=sess-live-1' \
  PORT=9630 DS_PORT=9631 \
  sh "$R/unified/start.sh" > /tmp/start-sh.log 2>&1 &
U=$!

fail=0
i=0; while [ $i -lt 80 ]; do
  curl -sf http://127.0.0.1:9630/health >/dev/null 2>&1 && break
  i=$((i+1)); sleep 0.5
done

echo "=== start.sh log ==="; cat /tmp/start-sh.log
echo "=== /health ==="
curl -s http://127.0.0.1:9630/health | head -c 500; echo

echo "=== gpt-5 (chatgpt lane) ==="
G=$(curl -s -X POST http://127.0.0.1:9630/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}')
echo "$G" | head -c 300; echo

echo "=== deepseek-chat (deepseek lane) ==="
DD=$(curl -s -X POST http://127.0.0.1:9630/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}')
echo "$DD" | head -c 300; echo

echo "$G"  | grep -q '"_lane":"chatgpt"'  || { echo "FAIL: gpt-5 did not route to chatgpt"; fail=1; }
echo "$DD" | grep -q '"_lane":"deepseek"' || { echo "FAIL: deepseek-chat did not route to deepseek"; fail=1; }

echo "=== teardown: does start.sh reap the bridge? ==="
kill -TERM "$U" 2>/dev/null || true
sleep 2
if curl -sf --max-time 2 http://127.0.0.1:9631/healthz >/dev/null 2>&1; then
  echo "FAIL: bridge still listening after start.sh exited (orphan)"; fail=1
else
  echo "ok: bridge was reaped with the supervisor"
fi

kill $M $D 2>/dev/null || true
[ $fail -eq 0 ] && echo "START.SH: ALL GREEN" || echo "START.SH: FAILED"
exit $fail
