#!/bin/sh
# verify-image.sh — run the BUILT image the way Render will, and prove both lanes.
#
#   sh deploy/verify-image.sh
#
# This is the last mile of "does the deployable thing actually work": not
# start.sh on the host, not the suite's process tree, but the image, booted under
# Render's real 0.1 CPU / 512 MB limits, answering on the one published port.
#
# The upstream mocks run on the HOST and are reached over the network, which is
# faithful (on Render the real upstreams are remote too).
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
DS_ROOT="${DS_ROOT:-$(cd "$HERE/../.." && pwd)}"
IMAGE="${IMAGE:-unified-relay:test}"
MOCK_CGPT=9602
MOCK_DS=9611
PUB_PORT=9640

pids=""
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  docker rm -f usim-run >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

echo "[verify] starting host mocks"
node "$DS_ROOT/re_lab/mockopenai.js" "$MOCK_CGPT" >/tmp/vimg-cgpt.log 2>&1 & pids="$pids $!"
node "$DS_ROOT/bridge/lib/mockds.js" "$MOCK_DS" >/tmp/vimg-ds.log 2>&1 & pids="$pids $!"
sleep 2

echo "[verify] booting $IMAGE at 0.1 CPU / 512 MB on :$PUB_PORT"
docker rm -f usim-run >/dev/null 2>&1 || true
docker run -d --name usim-run \
  --network=host \
  --cpus=0.1 --memory=512m --memory-swap=512m \
  -e PORT="$PUB_PORT" \
  -e CGPT_BASE="http://127.0.0.1:$MOCK_CGPT" \
  -e CGPT_SESSION_COOKIE='__Secure-next-auth.session-token=sess-live-1' \
  -e DS_BASE="http://127.0.0.1:$MOCK_DS/api/v0" \
  -e DEEPSEEK_TOKEN=P1_live \
  -e DEEPSEEK_DEVICE_ID=3d8632e8-b835-4582-b605-00612ef747e1 \
  -e DS_NO_PROXY=1 -e PROXY_FARM=0 \
  -e TOKENSTORE_FILE=/tmp/vimg-state.json \
  "$IMAGE" >/dev/null

fail=0
i=0
while [ $i -lt 120 ]; do
  curl -sf "http://127.0.0.1:$PUB_PORT/health" >/dev/null 2>&1 && break
  i=$((i+1)); sleep 0.5
done

echo "[verify] boot log:"; docker logs usim-run 2>&1 | sed 's/^/    /' | head -20

echo "[verify] /health"
H=$(curl -s "http://127.0.0.1:$PUB_PORT/health")
echo "$H" | head -c 320; echo

echo "[verify] gpt-5 -> chatgpt lane"
G=$(curl -s -X POST "http://127.0.0.1:$PUB_PORT/v1/chat/completions" \
  -H 'content-type: application/json' \
  -d '{"model":"gpt-5","messages":[{"role":"user","content":"hello from the image"}]}')
echo "$G" | head -c 260; echo

echo "[verify] deepseek-chat -> deepseek lane"
D=$(curl -s -X POST "http://127.0.0.1:$PUB_PORT/v1/chat/completions" \
  -H 'content-type: application/json' \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"hello from the image"}]}')
echo "$D" | head -c 260; echo

echo "[verify] streaming"
S=$(curl -s -N -X POST "http://127.0.0.1:$PUB_PORT/v1/chat/completions" \
  -H 'content-type: application/json' \
  -d '{"model":"deepseek-chat","stream":true,"messages":[{"role":"user","content":"stream"}]}')
echo "$S" | head -c 200; echo

echo "[verify] assertions"
echo "$H" | grep -q '"chatgpt":{"lane":"chatgpt","usable":true'  || { echo "  FAIL chatgpt lane not usable"; fail=1; }
echo "$H" | grep -q '"deepseek":{"lane":"deepseek","usable":true' || { echo "  FAIL deepseek lane not usable"; fail=1; }
echo "$G" | grep -q '"_lane":"chatgpt"'  || { echo "  FAIL gpt-5 did not route to chatgpt"; fail=1; }
echo "$G" | grep -q '"content":"echo:'  || { echo "  FAIL gpt-5 answer empty"; fail=1; }
echo "$D" | grep -q '"_lane":"deepseek"' || { echo "  FAIL deepseek-chat did not route to deepseek"; fail=1; }
echo "$D" | grep -q 'Hello, you said'   || { echo "  FAIL deepseek answer empty"; fail=1; }
echo "$S" | grep -q '\[DONE\]' || { echo "  FAIL stream did not terminate"; fail=1; }
echo "$S" | grep -q '"error"' && { echo "  FAIL stream carried an error frame"; fail=1; }

if docker logs usim-run 2>&1 | grep -q 'ECONNREFUSED 127.0.0.1:8787'; then
  echo "  FAIL bridge is dialling a sidecar nobody serves (SIDECAR vs SIDECAR_LISTEN)"; fail=1
fi

MEM=$(docker stats --no-stream --format '{{.MemUsage}}' usim-run 2>/dev/null || echo '?')
echo "[verify] container memory: $MEM"

[ $fail -eq 0 ] && echo "IMAGE VERIFY: ALL GREEN" || echo "IMAGE VERIFY: FAILED"
exit $fail
