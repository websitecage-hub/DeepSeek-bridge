# unified — one endpoint, both accounts

The thing the whole project exists for: **one place where you inject a ChatGPT
session cookie and a DeepSeek userToken, and then talk to either through a single
OpenAI-compatible endpoint**, with no third-party provider anywhere in the path.

```bash
# credentials in, one surface out
CGPT_SESSION_COOKIE='__Secure-next-auth.session-token=...' \
DEEPSEEK_TOKEN='...' DEEPSEEK_DEVICE_ID='...' \
  node unified/relay.js
```

## Surface

| route | what it does |
|---|---|
| `POST /v1/chat/completions` | streams and non-streams; routes by model name |
| `GET  /v1/models` | the union of both lanes, each tagged with `lane` |
| `GET  /health` | per-lane status — so a dead lane is visible, not silent |

```
gpt / o3 / o4 families   -> chatgpt lane
deepseek / ds- families  -> deepseek lane
anything else            -> the first lane that reports itself usable
```

Every completion response carries `_lane`, naming the account that actually
answered. That is deliberate: a unified relay that silently answered a DeepSeek
request using the ChatGPT account would look exactly like a working one at the
HTTP level. `_lane` makes a mis-route visible instead of invisible.

## Configuration

| var | default | meaning |
|---|---|---|
| `PORT` | `8090` | listen port |
| `RELAY_API_KEY` | *(unset)* | optional bearer for this surface; unset = keyless |
| `CGPT_BASE` | `https://chatgpt.com` | ChatGPT origin (mocks point here) |
| `CGPT_SESSION_COOKIE` | *(unset)* | the `__Secure-next-auth.session-token`; the ONLY long-lived ChatGPT secret needed |
| `CGPT_UA` | browser default | user agent |
| `DS_BASE_URL` | `http://127.0.0.1:8080` | the DeepSeek bridge's `/v1` surface |
| `DS_API_KEY` | *(unset)* | bearer for the bridge, if it sets one |

## Why one lane is in-process and the other is HTTP

The ChatGPT client (`lib/cgpt_*` in this repo) is small, dependency-free and
plain request/response, so it mounts directly — one import, no hop.

The DeepSeek client is a session-oriented async generator with its own retry,
pacing, account registry and lane failover, and the bridge
(`bridge/api_server.js`) already exposes a **verified** OpenAI-compatible surface
over it. Forwarding over loopback reuses that verified code. Re-deriving the
streaming adapter here would have produced two half-working relays instead of
one working one, and the bridge's lane machinery is exactly what makes DeepSeek
survive a dead token.

If `DS_BASE_URL` is unreachable the DeepSeek lane reports `usable: false` and the
ChatGPT lane keeps serving. Neither lane can take the other down.

## Offline proof

```bash
node unified/test-relay-both.js      # 17/17, no real credentials, no network
```

Stands up `mockopenai` (ChatGPT), `mockds` + the bridge (DeepSeek) and this
relay, then asserts: the model union is lane-tagged, both lanes report healthy,
`gpt-5` is answered by the ChatGPT account and `deepseek-chat` by the DeepSeek
account, both stream to `[DONE]` with text, and the lanes hold independent
credential state.

`BRIDGE_DIR` overrides where the bridge checkout is found (default `../bridge`).

## Running both in one container

`unified/start.sh` brings up the whole stack in one process tree, because the
split genuinely requires two processes: the DeepSeek side needs the Go uTLS
sidecar and its lane machinery, the ChatGPT side is a plain in-process client.

```bash
CGPT_SESSION_COOKIE='...' \
DEEPSEEK_TOKEN='...' DEEPSEEK_DEVICE_ID='...' \
  sh unified/start.sh
```

| port | who | exposed |
|---|---|---|
| `PORT` (8090) | the unified relay | yes — everything talks to this |
| `DS_PORT` (8080) | the DeepSeek bridge | loopback only |
| `SIDECAR_PORT` (8787) | the Go uTLS sidecar | loopback only |

`start.sh` starts the bridge **through `start.js`** (which spawns the sidecar),
waits for `/healthz`, starts the relay, and reaps both on `SIGTERM`/`SIGINT`/exit.

> **`start.js`, not `api_server.js`.** Running `api_server.js` directly boots a
> bridge whose every DeepSeek call dials a sidecar port nobody is serving — the
> lane is dead while `/healthz` still reports an account and looks healthy.
> Equally, `SIDECAR` (the address the bridge **dials**) and `SIDECAR_LISTEN`
> (where `start.js` **binds**) are two different variables and both are required.

### The image

```bash
sh deploy/assemble.sh                       # stage one context from BOTH repos
cd deploy/context
DOCKER_BUILDKIT=0 docker build -f ../Dockerfile -t unified-relay .
sh ../verify-image.sh                       # boot it at 0.1 CPU / 512 MB and assert both lanes
```

`assemble.sh` exists because Render builds one service from one repo, and this
stack needs both checkouts — the bridge owns the DeepSeek lane and the sidecar
source, `re_lab` owns the ChatGPT lane and this relay. Staging is explicit rather
than a broad wildcard, and it refuses to produce a context containing anything
credential-shaped.

`DOCKER_BUILDKIT=0` is needed only where buildx's activity directory is not
writable; the Dockerfile is ordinary multi-stage and builds either way.

Verified end to end through the built image at Render's real limits:

```
IMAGE VERIFY: ALL GREEN
both lanes usable, gpt-5 -> chatgpt, deepseek-chat -> deepseek,
stream terminates with [DONE] and carries no error frame,
container memory 42.94 MiB / 512 MiB
```

## Honest limits

- **A dead DeepSeek token is not self-healing here.** ChatGPT re-mints from a
  ~90-day cookie with no human; DeepSeek may need a human whenever the token
  dies, because `POST /users/login` answers `202` with an empty body (risk
  verification) and cannot be completed headlessly. That asymmetry is upstream,
  and this relay surfaces it rather than hiding it: `/health` will say the
  DeepSeek lane is down while ChatGPT keeps answering.
- **No cross-lane fallback, by design.** If you ask for `deepseek-chat` and the
  DeepSeek account is dead, you get an error naming that lane. Answering with a
  different model without saying so would be worse.
- **Egress is direct.** See `harness/egress/EGRESS.md`: both targets confine
  their bot challenge to document navigation, so the JSON API lanes work from a
  datacenter IP, and direct measured 100%/100% where the best free residential
  exit managed 85%.
