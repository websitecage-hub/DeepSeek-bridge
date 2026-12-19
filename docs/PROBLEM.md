# THE PROBLEM — complete statement (updated 2026-12-19)

Everything below is measured, not assumed. Where something is a hypothesis it says so.

---

## 0. Status right now (2026-12-19, after a 2-day cooldown)

| lane | state | evidence |
|---|---|---|
| **DeepSeek via Render** | **WORKS** ✅ | `"reply with exactly: RENDER-OK"` → `"RENDER-OK"` **HTTP 200 in 1.485 s**, then `"2+2?"` → `"4"`. Both through `https://unified-relay.onrender.com` |
| **ChatGPT via Render** | **BLOCKED** ❌ | `401 {"code":"token_revoked"}` → relay answers `access token rejected (401)` |

**The big one — DeepSeek `40303` from Render — was NOT a permanent IP block.** It was an
**account-wide risk gate** that we tripped, and it **decayed on its own after ~2 days**.
The same code, same account, same device now answers from Render in **1.49 s**. That
means the deployment on Render is correct and the earlier "datacenter egress is
blacklisted" reading was **wrong**.

What remains is one credential (ChatGPT) and one **latent risk** (how to avoid tripping
the gate again — see §5).

---

## 1. The goal

A single OpenAI-compatible endpoint (`POST /v1/chat/completions`) that routes by model
name to either a **DeepSeek account** or a **ChatGPT account**, hosted for **$0/month**,
that an autonomous AI agent can call with **fast, concurrent request/response**.

Hard constraints, stated by the project owner:

- **$0. No paid services, no paid proxies, no paid captcha solvers, no paid hosting.**
- Must run unattended (UptimeRobot pings Render to keep it warm).
- Both lanes behind one URL.
- Speed matters: the consumer is an agent making rapid requests.

---

## 2. Environment — exact

### 2.1 The machine where the accounts were captured

| fact | value |
|---|---|
| host | GitHub Codespace dev container, `/home/codespace/Dshtest` |
| egress IP | `20.192.21.55` |
| ASN / org | **AS8075 Microsoft Corporation** |
| location | **Pune, Maharashtra, IN** (18.5196, 73.8554) |
| `ipinfo` `hosting` | `true` (it IS a datacenter) |
| node | v24.22.2 |

### 2.2 The cloud host

| fact | value |
|---|---|
| platform | **Render**, free plan |
| region | **singapore** (Oregon was tested during the incident; service deleted) |
| service | `unified-relay` / `srv-dci0ugi9lscs73b0hp40` / `https://unified-relay.onrender.com` |
| limits | **0.1 CPU**, 512 MB RAM, spins down after ~15 min idle (cold start ~5–90 s) |
| quota | **750 instance-hours/month**, kept warm by UptimeRobot |
| runtime | Docker multi-stage: `node:24-alpine` + a static Go uTLS sidecar |
| measured | 42.84 MiB / 512 MiB used, both lanes streaming, at 0.1 CPU |

### 2.3 The accounts

| | DeepSeek | ChatGPT |
|---|---|---|
| account id | `f8f95934-9453-406c-828d-9507ce4fe33d` | `6fa49d73-1a4f-4b4c-b679-b54ce89a0ab9` |
| plan | free | free (`persona: chatgpt-freeaccount`) |
| credential | `userToken`, **opaque 64 chars, NOT a JWT** | `__Secure-next-auth.session-token` (chunked `.0` + `.1`) |
| health now | **alive** (`/users/current` → `code:0`) | **DEAD — `token_revoked`** |

---

## 3. Architecture — what exists and works

```
agent ──► Render :443
            │
            ├─ /v1/chat/completions ─┬─ "gpt-*"      ──► ChatGPT lane (in-process, Node)
            │                        └─ "deepseek-*" ──► DeepSeek bridge (loopback :8080)
            │                                              └─ Go uTLS sidecar :8787
            └─ /health  /v1/models  /diag/hif
```

The DeepSeek lane is a full from-scratch reimplementation, not a wrapper:

- **PoW**: `DeepSeekHashV1` — Keccak-f[1600], rate 136, pad `0x06…0x80`, **only rounds
  1..23** (round 0 skipped). Not SHA3-256. Answer = smallest `n < difficulty` whose
  32-byte digest exactly equals `challenge`. Two lanes (chat and guest) with different
  envelopes; the guest PoW is single-use.
- **TLS fingerprint**: a custom **Go uTLS sidecar** impersonating `chrome_android`,
  built static (CGO_ENABLED=0) so it runs on alpine/musl. That is what makes a
  datacenter IP acceptable in the first place.
- **Device identity**: `shumei_device_id` = **89 chars (`"B"` + 88 base64)** sent in the
  **request body**, minted by `fp-it-acc.portal101.cn/deviceprofile/v4`. Plus a full
  cookie jar (`smidV2`, `aws-waf-token`, `ds_session_id`, `.thumbcache_…`), a verbatim
  `accept-language`, `x-client-version: 2.10.2`.
- **Anti-abuse headers**: `x-hif-leim` / `x-hif-dliq`, polled from
  `hif-leim.deepseek.com/query` at turn time, TTL ~600 s. **Required** — see §4.

Suites: **~256 assertions** in the DeepSeek repo and **~266** in the ChatGPT repo, plus a
206/206 Turnstile-VM differential and a 24-check concurrency/memory sim. All green.

---

## 4. The DeepSeek incident — what actually happened

### 4.1 The failure

On 2026-12-17, `POST /api/v0/chat/completion` from Render returned:

```http
HTTP 200
{"code":40303,"msg":"CHALLENGE_REQUIRED",
 "data":{"provider":"hcaptcha","challenge_id":"…","extras":{"rqdata":"v2:…"}}}
```

Everything else on that host was fine: `GET /users/current` → `code:0` (token accepted),
and our `/diag/hif` probe showed `hif-leim.deepseek.com` **reachable from Render**
(`200` in `146 ms`, valid value) so `x-hif-leim` **was** being sent.

### 4.2 What we proved

- **`hif` is necessary**: Codespace with `DS_NO_HIF=1` → `40303`; Codespace with hif →
  `"HIF-OK"`. So a missing/blocked poller reproduces the exact gate.
- **`hif` is not sufficient**: Render has hif and was still challenged.
- **It was not the region**: Oregon and Singapore both failed.
- **It was not the code**: the same build, device, token and headers answered `"PONG"`
  from the Codespace (`20.192.21.55`) at 16:31 and failed from Render at 16:37.

### 4.3 What actually caused it — and the correction

The bridge's **exit-rotation loop** retried the challenge **5 times from Render and 5
times from Oregon** with no solver configured. There was nothing to rotate *to* (the
proxy farm is off), so it replayed the same request and **raised the account's risk
score**. That is what gated the account **account-wide** — it then failed from the
Codespace too, for ~2 days.

**The gate decayed on its own.** As of 2026-12-19 the lane answers from Render in
**1.49 s**. So "Render's IP is blacklisted" was a wrong conclusion drawn from a
temporary account-level gate.

### 4.4 Mitigation already in place

`LANE_CHALLENGE_ATTEMPTS=1` on the service: on a challenge the lane **fails fast and
never rotates**, so it cannot re-raise the score. Configured egress is **direct**
(`DS_EGRESS=direct`, `PROXY_FARM=0`, `DS_NO_PROXY=1`) — no proxy pool.

### 4.5 The latent risk (the thing still worth researching)

A **new egress for an existing device** (or a burst of `40303` responses) can trip the
gate again, and it takes **~2 days** to decay. That is the unattended-failure mode.

Things already ruled out:

| attempt | result |
|---|---|
| Different Render region (oregon) | same `40303` while gated |
| Free residential proxy pool (`DS_EGRESS=hybrid`, `PROXY_FARM=1`) | pool works (29 live exits) but a turn took **28 s → request timeout** on Render and **40 s → `lane_busy`** locally. Too slow for an agent. |
| hCaptcha solver (`CAPTCHA_SOLVER_URL` / `CAPTCHA_TOKEN`) | bridge supports both; free solvers for **enterprise hCaptcha with `rqdata`** appear not to exist; paid violates the $0 rule. **Not attempted.** |
| Cloudflare quick tunnel from the Codespace | tunnel registered (`bom06`) but the `trycloudflare.com` hostname was **NXDOMAIN**. |
| Codespaces port forwarding (`*.app.github.dev`) | hostname resolves; port returns **404** (not public). |
| Fresh `shumei_device_id` minted from Render's IP | **not tried** — earlier inconsistent identity changes got two accounts revoked in ~3 min, so this is dangerous. |
| New DeepSeek account registered from Render's IP | **not tried** — registration is behind hCaptcha + email code. |

---

## 5. The remaining blocker — ChatGPT credential revoked (only the owner can fix)

```
GET https://chatgpt.com/backend-api/me
401 {"error":{"message":"Encountered invalidated oauth token for user, failing request",
              "code":"token_revoked"}}
```

Relay via Render: `{"error":{"message":"access token rejected (401)","lane":"chatgpt"}}`
(HTTP 502, 0.38 s).

**The trap**: the session cookie *still mints a structurally valid JWT*
(`GET /api/auth/session` returns a 2098-char RS256 token, exp ~10 days) because NextAuth
does not validate the grant — so `/health` reports `usable:true` while every turn 401s.
A dead session answers **HTTP 200** with `{"error":"RefreshAccessTokenError"}`, never 401.

**Fix**: log in again at chatgpt.com → copy `__Secure-next-auth.session-token.0` and
`.1` from DevTools → Application → Cookies → join with **no separator** → set
`CGPT_SESSION_COOKIE` on Render → redeploy. **No egress problem** — the ChatGPT lane is
proven to work from datacenter IPs (full sentinel + Turnstile VM + SHA3-512 proof +
60 s conduit token + gzipped SSE; token remint measured at 182 ms).

---

## 6. Research questions still worth asking

1. **What exactly binds a DeepSeek device to an egress?** Is the gate scored from the
   `shumei_device_id`, the `hif` token, or a server-side (device, IP) pair? **Does
   solving one hCaptcha successfully rebind the device** to a new egress faster than the
   ~2-day decay?
2. How do we **avoid tripping the gate** in the first place — what rate/burst pattern
   keeps a (device, egress) pair trusted? (We now fail-fast on the first `40303`.)
3. Does a **fresh `shumei_device_id` minted from the target egress** get accepted for an
   existing account without a "device changed" revocation? What is the safe procedure?
4. Is `40303` tied to **ASN reputation** at all, and which free hosts sit on ASNs that
   pass (Oracle Cloud, Fly.io, Koyeb, Railway, Deno Deploy, Vercel, Cloudflare Workers)?
5. **Free enterprise-hCaptcha (`rqdata`) solving** — does a legitimate self-hostable
   option exist?
6. Public prior art on DeepSeek web-account automation surviving the November 2025
   hardening — repos surveyed all paste a `userToken` and stop there
   (`AmanCode22/deeperseeker`, 228★, archived after the hardening).

---

## 7. Repos and code

- `https://github.com/websitecage-hub/DeepSeek-bridge`
  - branch **`main`** — DeepSeek lane
  - branch **`chatgpt-lane`** — ChatGPT lane + unified relay + deploy
  - branch **`render`** — the assembled unified build context Render deploys
- Key files: `bridge/lib/{dspow,pow,dsauth,dsclient,stealth,hif,captcha,proxypool}.js`,
  `bridge/sidecar/main.go` (uTLS), `re_lab/lib/{cgpt_auth,cgpt_client,turnstile_vm}.js`,
  `re_lab/unified/relay.js`, `re_lab/deploy/`.
- `GET /diag/hif` on the deployed service reports poller reachability — useful for
  verifying any new egress.
- Local helpers: `serve-local.sh` (runs the unified stack on the Codespace),
  `real-hif-test.sh` (one live DeepSeek turn), `gate-poll.sh` (cooldown poller).
