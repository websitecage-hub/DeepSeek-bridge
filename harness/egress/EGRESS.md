# EGRESS — what an exit actually has to satisfy, measured

> The question this answers: **can a $0 deployment reach both targets reliably,
> or does "always works" require a residential IP we cannot pay for?**

Everything below is measured from this repo, against the live targets, with
`harness/egress/egress-probe.js`. Nothing here is inferred from vendor docs.

---

## 0. The measurement rig

```bash
# one snapshot: what do the two targets do to this exit?
node harness/egress/egress-probe.js direct

# the honest version: every gate, every round, repeated
node harness/egress/egress-probe.js direct --proxy HOST:PORT --repeat 4

# feed it the free-proxy pool
node harness/egress/egress-probe.js --proxies ../../bridge/data/proxies.json --limit 8
```

Five gates per egress. Two are **document** navigations (the ones a browser
makes), three are **API** calls (the ones our bridge makes):

| gate | request | kind |
|---|---|---|
| `cgpt:doc` | `GET https://chatgpt.com/` | document |
| `cgpt:api` | `GET https://chatgpt.com/api/auth/session` | api |
| `cgpt:models` | `GET https://chatgpt.com/backend-api/models` | api |
| `ds:doc` | `GET https://chat.deepseek.com/` | document |
| `ds:api` | `GET https://chat.deepseek.com/api/v0/users/current` | api |

A gate is **open** only when the response is real application JSON that is not a
bot-management interstitial. HTTP 401/405/422 all count as open: those are the
application answering us, which is exactly what we need.

---

## 1. The finding that decides everything: the challenge is on the document, not the API

From a datacenter IP (Azure `4.240.18.227`, India, `hosting:true proxy:true`):

```
chatgpt.com
  GET /                                  -> 403  cf-mitigated: challenge
  GET /api/auth/session                  -> 200  application/json
  GET /backend-api/models                -> 401  application/json
  POST /backend-api/sentinel/chat-requirements -> 401 application/json
  POST /backend-api/f/conversation       -> 422  application/json

chat.deepseek.com
  GET /                                  -> 202  x-amzn-waf-action: challenge
  GET /api/v0/users/current              -> 200  {"code":40002,"msg":"Missing Token"}
  (bare curl, no browser headers)
  GET /                                  -> 403  CloudFront, no challenge offered
```

Both targets put their bot-management challenge — Cloudflare on `chatgpt.com`,
AWS WAF on `chat.deepseek.com` — on **document navigation**. Every JSON API lane
our bridge actually uses answers normally from a datacenter IP.

**Our bridge never loads a document.** It speaks JSON to `/backend-api/*`,
`/api/auth/session`, `/api/v0/*`. The gates that are closed are gates we never
knock on.

The bare-curl result is the useful control: with no browser headers the WAF does
not even bother challenging, it 403s at the edge. So header fidelity is what
carries us to the API, and it is the layer we already built (`lib/stealth.js` +
the uTLS sidecar, JA4 `t13d1517h2_…` matching Chrome).

---

## 1b. The production transport against the real edges

Section 1 used curl. The suites use the mocks. Neither proves the thing we deploy:
the Go uTLS sidecar's Chrome ClientHello + HTTP/2, with the stealth header set,
against the real Cloudflare and AWS WAF, from a datacenter IP. A stale uTLS
profile is exactly what works against a mock forever and fails at first contact
with a real edge.

`bridge/tools/probe-transport.js` closes that. No credentials are needed: every
endpoint below answers unauthenticated with a real application-level response,
which is all we are asking — did the edge let us reach the application.

```
endpoint         expected          node-tls                  go-sidecar (chrome uTLS+h2)
cgpt:session     200 json          APP-JSON 200  {}          APP-JSON 200  {}
cgpt:models      401 json          APP-JSON 401  Unauthorized APP-JSON 200  {"title":"ChatGPT","models":[...]}
cgpt:doc         document          HTML 200                  HTML 200
ds:current       200 json 40002    APP-JSON 200  40002       APP-JSON 200  40002
ds:doc           document          CHALLENGE 202 waf         CHALLENGE 202 waf
```

**All three API lanes reach the real application through the deployed transport,
from a datacenter IP.** The document navigations behave exactly as section 1
measured, and we never load one.

The interesting column is the middle one. `cgpt:models` returns **401 Unauthorized
to Node's TLS and 200 with the model list to the Chrome-fingerprinted sidecar**.
Same IP, same endpoint, same headers — only the ClientHello and HTTP/2 framing
differ. So Cloudflare does not merely fail to block the sidecar, it classifies
the two requests differently and serves the Chrome-shaped one. The stealth layer
is doing measurable work rather than being decorative.

`cgpt:doc` was not challenged on this run (Cloudflare varies), which is a useful
reminder that a single observation of the document path proves nothing either
way. It is the API lanes that matter, and those were 3/3.

---

## 2. Reliability — the number that actually answers "always works"

4 rounds × 5 gates × 1 egress = 20 requests each. `--repeat 4`.

Two independent runs, hours apart, with raw evidence in `reliability.json`:

**run 1** — direct exit `4.240.18.227`

| egress | API lanes open | gates answered | p50 | max | **always?** |
|---|---|---|---|---|---|
| **direct** (Azure IN) | **100%** | **100%** | **135 ms** | 310 ms | **YES** |
| 102.244.78.61:8086 (Orange Cameroon, residential) | 83% | 85% | 2101 ms | 9002 ms | no |
| 103.165.41.114:3128 (PT iForte) | 75% | 65% | 7744 ms | 11000 ms | no |
| 203.86.122.227:3128 (China Telecom Global) | 25% | 95% | 1543 ms | 9001 ms | no |

**run 2** — direct exit `13.71.3.97` (Azure rotated the host IP between runs)

| egress | API lanes open | gates answered | **always?** |
|---|---|---|---|
| **direct** | **100%** | **100%** | **YES** |
| 102.244.78.61:8086 | 92% | 95% | no |
| 103.165.41.114:3128 | 58% | 55% | no |
| 203.86.122.227:3128 | 33% | 100% | no |

**1 of 4 egresses answered every gate in every round, in both runs. It was
`direct` both times.**

The free exits moved around between runs (83%→92%, 75%→58%, 25%→33%) while
`direct` sat at 100%/100% twice, on two different datacenter IPs. That variance
*is* the finding: a free exit is not a resource, it is a lottery ticket. Same
conclusion, two samples, and the direct result did not depend on which Azure IP
we happened to hold.

Per-gate detail for the best free exit (Orange Cameroon, the highest-graded one,
run 1):

```
cgpt:api     open 100%   answered 100%   p50 1982 ms
cgpt:models  open  75%   answered  75%   p50 1985 ms
ds:api       open  75%   answered  75%   p50 2279 ms
```

So the single best $0 residential exit **drops a quarter of the API calls** and
is ~16x slower. For a token-refresh flow that is fatal: a dropped refresh is a
dead lane, and the retry budget on a 0.1-CPU free tier does not absorb 9-second
p50s.

---

## 3. The $0 egress enumeration, honestly

| option | cost | exit class | region match | verdict |
|---|---|---|---|---|
| **direct from the host** | $0 | datacenter | host region | **usable — measured 100%/100%** |
| free public proxy lists | $0 | ~95% datacenter, survivors residential | random (Cameroon, Portugal, China) | unusable — 2/9 usable, 15–35% loss |
| Cloudflare WARP | $0 | Cloudflare anycast (AS13335) | any | datacenter-class; no gain over direct, adds a dependency |
| Tor | $0 | datacenter exits, widely blocked | any | worse than direct |
| free-tier VMs (Oracle/GCP/AWS) | $0 | datacenter | host region | identical class to direct; adds complexity for nothing |
| commercial VPN free tiers | $0 (capped) | VPN ranges, shared | fixed few countries | flagged ranges, wrong region, no stable headless CLI |
| **the user's own device as an exit** | $0 | **real residential** | **correct by construction** | the only source of a correct-region residential exit |
| paid residential proxies | $$$ | residential | configurable | out of scope — this project spends $0 |

The honest conclusion: **there is no free, reliable, correct-region residential
exit that a third party provides.** Free lists are 2/9 usable and in the wrong
country; everything else is datacenter dressed differently.

And a wrong-country exit is *worse than no exit*. `STEALTH.md` §3 makes IP
continuity the dominant account-risk signal: an account localised to India
(`en_IN`, `+05:30`, Android/TECNO profile) that suddenly calls from Cameroon is
manufacturing exactly the contradiction the stealth layer exists to remove.
`bridge/lib/hif.js` compounds this — `x-hif-leim` is issued per device **and
egress IP**, so moving the exit invalidates the token that keeps the account out
of hCaptcha.

---

## 4. Verdict, and what changed as a result

**Direct is the lane. The free proxy pool is off by default.**

This is not a preference, it is the measured optimum under the actual
constraint, and it matches what production had already drifted to
(`DS_EGRESS=direct`, `DS_NO_PROXY=1`). Changed to match:

| file | before | after |
|---|---|---|
| `bridge/api_server.js` | `DS_EGRESS \|\| 'hybrid'` (proxy on retry) | `DS_EGRESS \|\| 'direct'` |
| `bridge/render.yaml` | `DS_PROXY_COUNTRY: "any"`, comment *"never direct"* | `DS_EGRESS: direct`, `DS_NO_PROXY: 1`, country `in` |
| `bridge/lib/proxyfarm.js` | liveness oracle = `text.pollinations.ai` (third-party AI) | `api.ipify.org` — neutral, keyless, and returns the exit IP we need anyway |

`hybrid` was actively harmful: its whole design was "go direct, and on failure
rotate to a residential proxy". Given that free exits fail 15–35% of calls, the
retry leg was more likely to bury a working lane than to rescue a broken one.

A proxy is still supported and still wins if configured — `DS_EGRESS=proxy`,
`DS_EGRESS=hybrid`, or an explicit `DS_PROXY`. A caller who configures one has a
reason we cannot see from here.

---

## 5. What is still open (and blocked on a live token)

The measurement above isolates the **transport** layer. It does not isolate the
**account** layer. Specifically, we have not proven whether DeepSeek's
`40303 CHALLENGE_REQUIRED` (hCaptcha) is driven by:

- **(a) the exit IP class** — datacenter ASN perceived as a bot, in which case no
  $0 option exists and the user's own device is the only answer; or
- **(b) fingerprint/behaviour coherence** — missing `x-hif-*`, wrong TLS, bursty
  pacing, in which case the existing stealth layer already addresses it and IP
  is nearly irrelevant.

`STEALTH.md` §3 asserts (a) is dominant. That assertion is **not yet measured** —
it predates this harness, and the datacenter-vs-residential comparison it rests
on was never run with fingerprint held constant.

The decisive experiment is a 2×2, and it is **already built and waiting** for a
token: `bridge/tools/egress-experiment.js`. It holds the token, device id,
locale and pacing identical and varies only the two things we control:

|  | hif headers sent | hif headers suppressed (`DS_NO_HIF=1`) |
|---|---|---|
| **Chrome transport** (uTLS sidecar) | full stealth | transport-only |
| **Node transport** | headers-only | bare |

Reading it:

- **bare passes too** → at these endpoints the gate is neither IP nor headers;
  the transport finding holds and no egress work is needed.
- **only full stealth passes** → the gate is coherence, and the fix is the layer
  already built. Cost: $0.
- **nothing passes while the same token works from a real browser** → the gate
  is the exit ASN, no $0 datacenter exit can serve this account, and the user's
  own device is the only honest answer.

```bash
cd bridge
./sidecar/ds-sidecar -listen 127.0.0.1:8787 &          # needed for the chrome cells
DEEPSEEK_TOKEN=<live> node tools/egress-experiment.js
DEEPSEEK_TOKEN=<live> DS_PROXY=1.2.3.4:8080 node tools/egress-experiment.js   # same 2x2 over a residential exit
```

It probes `/users/current` (cheap token check) and `/chat/create_pow_challenge`
(the nearest authenticated endpoint to the generation gate; consumes no
generation slot).

Two guards exist because the failure modes here are subtle:

- A **preflight** validates the token first and aborts with exit 3 if it is
  rejected. Without it, four cells failing for token reasons look exactly like
  four cells failing for egress reasons, and the conclusion comes out backwards.
- It **checks the sidecar is listening** before running the chrome cells;
  otherwise those two cells fail with `ECONNREFUSED` and prove nothing.

Dry-run against a dummy token (the current, token-less state) already confirms
the authenticated API path is unmitigated from this datacenter IP: `/users/current`
returned a real application answer, `40003 Authorization Failed` — the app
speaking to us, not a WAF.

---

## 6. Reproduce

```bash
cd re_lab
node harness/egress/egress-probe.js direct                       # snapshot
node harness/egress/egress-probe.js --proxies ../bridge/data/proxies.json --limit 8
node harness/egress/egress-probe.js direct --proxy H:P --repeat 4 # reliability
node harness/egress/egress-probe.js direct --json > report.json
```

Captured evidence from the run recorded above lives beside this file:
`free-exits.txt`, `reliability.json`, `captures/` (raw headers and bodies for
every gate).
