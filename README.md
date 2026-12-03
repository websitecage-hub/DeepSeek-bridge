# ds_bridge_v2 — Render-only DeepSeek bridge, with a Chrome fingerprint

An OpenAI- (and Anthropic-) compatible endpoint that serves DeepSeek's web tier
from **Render free**, with the transport fingerprint of a **real Chrome-on-Android
device**, the identity of a real account, and residential egress. Everything below
has been built and tested in this workspace.

---

## What is proven working (tests run here)

| Layer | Test | Result |
|---|---|---|
| PoW `DeepSeekHashV1` | Node built-in WASM vs Python-wasmtime on the captured challenge | identical `answer`, ~60 ms |
| PoW correctness | `H(${salt}_${expire_at}_${answer}) === challenge` on your live capture | ✅ exact match |
| DS protocol | mock server: session → PoW → JSON-Patch SSE → deltas | ✅ direct **and** sidecar |
| Chrome TLS/H2 | JA4 through sidecar = `t13d1517h2_...`, HTTP/2, Chrome SETTINGS | ✅ measured |
| OpenAI surface | `/v1/chat/completions` streaming + non-streaming, `reasoning_content` | ✅ |
| Proxy pool | CONNECT+TLS health-check + datacenter/residential classify | ✅ |
| ProxyScrape pool | ISP pre-filter + per-country slice + auto-refresh | ✅ 290 tested → 44 residential (2 India) |
| Pool-driven egress | account → sticky, country-matched residential proxy; rotate+retry on failure | ✅ `/healthz` shows `Reliance Jio` |
| Persistence | tokenstore round-trip (survives Render's ephemeral FS) | ✅ |

---

## Architecture

```
OpenAI/Anthropic client
        │ HTTPS
        ▼
┌──────────────────────────────── Render free (0.1 CPU / 512 MB) ───────────────┐
│  api_server.js            /v1/* , auth, routing, sessions, fallback           │
│    └─ lib/dsclient.js     DS protocol (headers, PoW, JSON-Patch SSE)           │
│         └─ lib/dshttp.js  transport ──► sidecar (localhost)                    │
│  start.js                 boots the Go sidecar + the Node server               │
│  sidecar/ds-sidecar       Go uTLS: Chrome TLS + HTTP/2 + ordered headers       │
│              └────────────► residential proxy ──► chat.deepseek.com            │
│  lib/proxypool.js         residential/datacenter classifier, sticky per account│
│  lib/tokenstore.js        durable identity (Gist/local)                        │
└───────────────────────────────────────────────────────────────────────────────┘
```

**Why the split:** Node cannot emit Chrome's TLS/H2 fingerprint, and Render's IP is
datacenter. The Go sidecar fixes both in one place (uTLS + residential proxy), so
DeepSeek sees a coherent Chrome-device identity **and** Node stays tiny.

---

## Files

| File | Role |
|---|---|
| `api_server.js` | OpenAI + Anthropic surface |
| `start.js` | boot sidecar + server |
| `lib/pow.js` | `DeepSeekHashV1` (site's wasm, zero deps) + `hashV1` / `verify` |
| `lib/dsclient.js` | DeepSeek web client (sessions, completion, SSE) |
| `lib/dshttp.js` | transport: direct or via sidecar, streaming, de-chunk/decompress |
| `lib/stealth.js` | browser profile: headers, order, UA, sec-ch-ua, pacer |
| `lib/proxypool.js` | proxy scrape + health + classify + sticky pick |
| `lib/proxygateway.js` | local sticky proxy gateway (alternative egress) |
| `lib/tokenstore.js` | persistence (local / GitHub Gist) |
| `lib/registry.js` | multi-lane registry: health-aware lane pick, `mute_until` circuit breakers, `Retry-After`, lane CRUD, persistence |
| `lib/dsauth.js` | requests-only auth: password login, MFA, `trusted_device/register`, `check_device`, token refresh — no browser |
| `lib/hif.js` | captures/refreshes `x-hif-leim` / `x-hif-dliq` (~600 s TTL) from real responses |
| `lib/mockds.js` | fake DeepSeek for offline tests (mints real PoW, mirrors the auth surface) |
| `lane-cli.js` | multi-lane identity CLI: `status/add/remove/mute/unmute/login/verify/check/refresh` |
| `test-auth.js` | offline certification of auth + hif + multi-lane failover + admin surface |
| `sidecar/main.go` | Go uTLS forward proxy |
| `wasm/sha3_wasm_bg.wasm` | DeepSeek's own hash wasm (26,612 B) |
| `STEALTH.md` | the detection model and countermeasures |
| `CAPTURE_GUIDE.md` | how to grab token/device_id off a phone |

---

## Run locally

```bash
# 1. build the sidecar
cd sidecar && go build -o ds-sidecar . && cd ..

# 2. offline end-to-end (mock DeepSeek) — proves the whole chain
node lib/mockds.js 9001 &
./sidecar/ds-sidecar &
node e2e-test.js both          # -> RESULT: PASS

# 3. the OpenAI surface against the mock
DS_BASE=http://127.0.0.1:9001/api/v0 DEEPSEEK_TOKEN=P1_test node api_server.js
curl -s localhost:8080/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}'
```

## Deploy to Render

`render.yaml` + `Dockerfile` are ready (multi-stage: Go sidecar, then Node).

```bash
# push this folder to a repo, then in Render: New > Blueprint > pick render.yaml
# or: New > Web Service > Docker, context = ds_bridge_v2
```
Set env: `DEEPSEEK_TOKEN`, `DEEPSEEK_DEVICE_ID`, `DEEPSEEK_TZ_OFFSET=19800`,
optional `API_KEY`. Egress is automatic: `DS_PROXY_COUNTRY=in` makes the service
pick a sticky residential Indian proxy from the pool (`start.js` refreshes the
pool on boot and every 20 min). Set `DS_PROXY=host:port` only to override the
pool with a hand-picked proxy.

Multi-lane / autonomy (optional): `DSAUTH_AUTO=1` enables credential-based
auto re-login, and `GIST_ID` + `GITHUB_TOKEN` (+ `GIST_FILE`) persist the lane
registry across Render restarts.

### Free proxy pool (no paid service, no device)

`lib/proxypool.js` pulls from two classes of source:

- **ProxyScrape v4 mirror** (`ProxyScrape/free-proxy-list`, raw GitHub, refreshed
  ~5 min). JSON with `country / anonymity / uptime / ASN / **ISP**`, and
  per-country slices (`proxies/countries/in/http/data.json`). The ISP field is
  what lets us drop `Microsoft`/`Oracle`/`AWS` **before** a health-check, and
  prefer `Bharti Airtel` / `Reliance Jio` / `Meghbela` — real Indian carriers.
- **Bare community lists** as a broad fallback net.

Then: CONNECT+TLS health-check → ip-api classify (hosting vs residential) →
score (mobile > residential, uptime, latency, anonymity) → persist to
`data/proxies.json`. `pick(account)` is sticky and country-aware.

```bash
node lib/proxypool.js refresh --country in --residential-only   # target India
node lib/proxypool.js stats                                     # pool summary
node lib/proxypool.js pick --account default --country in       # what egress we'd use
```

---

## Multi-lane identity & autonomy

The registry holds N identity lanes. Each lane carries a `token`, `device_id`,
optional stored `credentials`, its own `hif` values, and health state. Traffic is
dispatched by weighted round-robin across *healthy* lanes; a conversation is
pinned to the lane that opened it. A lane is parked (`muted`) or retired (`dead`)
by the response classifier:

| Signal | Meaning | Action |
|---|---|---|
| `40003` | token dead | lane → dead; auto re-login if credentials stored |
| `40002` | re-auth / bad creds | lane → muted, re-login |
| `403` | risk mute | lane → muted (honours `Retry-After`) |
| `429` | rate limited | lane → muted for `Retry-After` |
| transport | proxy/TLS flake | rotate egress, retry, then back off |

Health is exposed on **every** surface (`/v1/chat/completions`, `/v1/messages`,
`/v1/files`), so a dead lane parks no matter which endpoint hit it.

### Admin surface (bearer-protected with `API_KEY`)

```
GET    /admin/lanes                 list lanes (never leaks tokens) + status
POST   /admin/lanes                 {id, token|credentials, deviceId, weight, ...}
DELETE /admin/lanes/:id             remove a lane
POST   /admin/lanes/:id/mute        {ms?}  park a lane
POST   /admin/lanes/:id/unmute      clear the breaker
POST   /admin/lanes/:id/refresh     GET /users/current → rotate token, capture hif
POST   /admin/lanes/:id/login       {email,password} → real login, stores token+creds
```

### Autonomous re-login

With `DSAUTH_AUTO=1`, when a lane returns a dead token the bridge calls
`DeepSeekAuth.loginAndDecide()` with the lane's stored credentials and the same
`device_id`, then retries the request on the refreshed token — no human in the loop.
Whether this works forever is exactly the trusted-device experiment below.

```bash
# from this box, against the real DeepSeek endpoints:
node lane-cli.js login  --id a1 --email you@x --password '...' --device-id <uuid> --save-password
node lane-cli.js check  --id a1          # is the device trusted?
node lane-cli.js refresh --id a1         # rotate token + capture hif
node lane-cli.js status
```

---

## The one experiment that decides full autonomy

Token lifetimes are short (your history: dead in ~1 day, `40003`). The way out is
the **trusted device**:

1. On a phone browser, log in, complete MFA, then register the trusted device
   (`/api/v0/users/mfa/trusted_device/register`).
2. From **another** machine, `POST /api/v0/users/login` with the password + the
   same `device_id`.
   - returns a token → re-login is password-only forever → Render re-logins
     autonomously (no OTP, no captcha).
   - returns `biz_code=14` → trust is hardware-bound → fall back to IMAP OTP
     (port 993 is allowed on Render) — still Render-only, less clean.

---

## Honest limits

- Free residential proxies are flaky; sticky + multi-lane + a provider fallback
  pool give *"stays up"*, not *"immortal"*.
- "Free + unlimited + never expires" literally is impossible; this is the closest
  honest build.
- Every fingerprint in `STEALTH.md` is measured, not assumed. See that file for the
  before/after and the residual tells.
