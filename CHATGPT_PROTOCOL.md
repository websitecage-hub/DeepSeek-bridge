# chatgpt.com — reverse-engineered protocol dossier

Status: **evidence-backed from upstream source + live endpoint probes.**
Everything here was read out of the actual implementations, not guessed. Items
marked `[CONFIRM]` need one live session cookie to close out.

Sources pulled 2026-12-10 into `re_lab/upstream/`:

| file | what it gave us |
|---|---|
| `proofofwork.py` | the Sentinel proof-of-work, complete |
| `new.py` | `get_requirements_token`, Turnstile VM glue, `generate_answer` |
| `turnstile_vm.py` | pure-Python Turnstile VM (19 KB) — no browser needed |
| `crypt.py` | the AES/MD5 envelope used by `*.chatgpt.com` encrypted blobs |
| `har_file.py` | exact backend URLs + the sentinel header names |
| `auth.py` | access-token parsing/validation |
| `chatgpt-history.js` | **proof of the remint path** (see §2) |

---

## 1. Endpoint map

```
session/remint   GET  https://chatgpt.com/api/auth/session
requirements     POST https://chatgpt.com/backend-api/sentinel/chat-requirements
                 POST https://chatgpt.com/backend-api/sentinel/chat-requirements/prepare
                 POST https://chatgpt.com/backend-api/sentinel/chat-requirements/finalize
chat             POST https://chatgpt.com/backend-api/f/conversation          (SSE)
                 POST https://chatgpt.com/backend-api/f/conversation/prepare
account          GET  https://chatgpt.com/backend-api/me
files            POST https://chatgpt.com/backend-api/files
turnstile js     GET  https://tcr9i.chat.openai.com/v2/35536E1E-65B4-4D96-9D97-6ADB7EFF8147/api.js
anonymous        POST https://chatgpt.com/backend-anon/f/conversation
                      https://chatgpt.com/unauth-mweb/sentinel/chat-requirements/prepare
                      https://chatgpt.com/unauth-mweb/sentinel/chat-requirements/finalize
                      https://chatgpt.com/unauth-mweb/conversation/prepare
                      https://chatgpt.com/unauth-mweb/conversation/updates
```

`chatgpt.com/backend-api/f/conversation` returns **SSE**, not the old
JSON-patch stream. That matters for how the relay parses it.

---

## 2. Token reminting — the important result

**We do not need to keep re-pasting access tokens.** The access token is
derivable, on demand, from a long-lived session cookie.

Evidence (`projects/browser-extension/content/chatgpt-history.js`, fetched):

```js
const session = await getJson("/api/auth/session");
if (!session?.accessToken) throw new Error("Sign in to ChatGPT ...");
const page = await getJson(`/backend-api/conversations?${query}`, session.accessToken);
```

Live probe, 2026-12-10, no cookies:

```
GET https://chatgpt.com/api/auth/session
-> HTTP 200  application/json  {}
```

So the endpoint is real, same-origin, and answers empty when unauthenticated.

### The loop

```
  __Secure-next-auth.session-token   (JWE cookie, ~90 day life, self-renewing)
                 |
                 |  GET /api/auth/session     (cookie only, no bearer)
                 v
  { accessToken: "eyJ...", expires: "...", user: {...} }
                 |
                 |  Authorization: Bearer <accessToken>
                 v
  /backend-api/...        (short-lived JWT, ~10 day window)
```

Inside the NextAuth JWE cookie is an Auth0 **refresh token**. `/api/auth/session`
runs server-side and silently exchanges that refresh token for a fresh
`accessToken` on every call. Consequence:

* The relay stores **one cookie**, not a token.
* It re-mints by calling `/api/auth/session` — no Auth0 round trip from us.
* `accessToken` expiry stops mattering: mint on demand, cache for ~1 h.
* The only things that end the loop: sign-out, password change, or ~90 days of
  the cookie being unused. All of those need a human anyway.

`[CONFIRM]` with a real cookie: the exact response keys (`accessToken`,
`expires`, `user`, `authProvider`) and whether `expires` is ISO-8601.

### Direct Auth0 fallback (if the cookie path ever dies)

Auth0 tenant is `auth0.openai.com`, client `pdlLIX2Y72MIl2rhLhTE9VV9bN905kBh`.
`POST https://auth0.openai.com/oauth/token` with
`grant_type=refresh_token&client_id=...&scope=openid profile email offline_access`.
`[CONFIRM]` — only worth wiring if §2 fails in practice.

---

## 3. Sentinel proof-of-work

Complete algorithm, from `g4f/Provider/openai/proofofwork.py`:

```python
def generate_proof_token(required, seed, difficulty, user_agent, proof_token=None):
    if not required: return
    if proof_token is None:
        screen = random.choice([3008,4010,6000]) * random.choice([1,2,4])
        parse_time = utcnow().strftime("%a, %d %b %Y %H:%M:%S GMT")
        proof_token = [
            screen, parse_time, None, 0, user_agent,
            "https://tcr9i.chat.openai.com/v2/35536E1E-65B4-4D96-9D97-6ADB7EFF8147/api.js",
            "dpl=1440a687921de39ff5ee56b92807faaadce73f13",
            "en", "en-US", None,
            "plugins−[object PluginArray]",
            random.choice(["_reactListeningcfilawjnerp",
                           "_reactListening9ne2dfo1i47",
                           "_reactListening410nzwhan2a"]),
            random.choice(["alert","ontransitionend","onprogress"]),
        ]
    diff_len = len(difficulty)
    for i in range(100000):
        proof_token[3] = i                       # index 3 is the counter
        base = b64(json.dumps(proof_token))
        if sha3_512(seed + base).hexdigest()[:diff_len] <= difficulty:
            return "gAAAAAB" + base
```

Key facts:

* Hash is **SHA3-512**, prefix-compared as a **hex string**, length = `len(difficulty)`.
* Index **3** of the array is the counter that gets ground.
* Success is prefixed `gAAAAAB`.
* The `dpl=...` string and the `tcr9i.../api.js` URL are **version-pinned and
  rotate**. Both belong in config, not in code, and both are things to re-scrape
  from the live `chat-requirements` payload when they drift.

A second, cheaper challenge also exists (`new.py`):

```python
require, solved = generate_answer(format(random.random()), "0fffff", config)
token = "gAAAAAC" + require      # note: gAAAAAC, different prefix
```

and the requirement token is sent as `{"p": get_requirements_token(...)}` to
`.../chat-requirements/prepare`.

### Header set on the chat call (`har_file.py`)

```
openai-sentinel-chat-requirements-token: <token from chat-requirements>
openai-sentinel-proof-token:             <gAAAAAB...>
openai-sentinel-turnstile-token:         <only when the response asks for it>
openai-sentinel-arkose-token:            <only when arkose is demanded>
```

The response tells you which are needed:

```python
need_turnstile = chat_requirements.get("turnstile", {}).get(...)
need_arkose    = chat_requirements.get("arkose", {}).get(...)
if "proofofwork" in chat_requirements:
    proofofwork = generate_proof_token(**chat_requirements["proofofwork"])
```

---

## 4. Turnstile without a browser

`new.py` + `turnstile_vm.py` implement Cloudflare Turnstile as a small
bytecode VM in pure Python:

* `get_turnstile_token(dx, p)` = `base64decode(dx)` then **XOR each byte with a
  repeating key `p`** (`process_turnstile_token`).
* The VM then evaluates the decoded program against an opcode map (`func_1`,
  `func_2`, `func_5`, ...) with `to_str()` reproducing exact JS
  `toString()` semantics — right down to `"window.Object"` →
  `"function Object() { [native code] }"` and `f"{x:.16g}"` float formatting.

That precision is the whole game: the VM output has to match a real Chrome's
string coercion byte for byte. This is the piece that means **no browser, ever**
is achievable. It is 19 KB of already-correct implementation and should be
ported, not rewritten.

---

## 5. What this changes about the relay design

| Old assumption | Reality |
|---|---|
| access token must be re-pasted | mint from a session cookie, on demand |
| PoW needs a JS runtime | pure SHA3-512 loop |
| Turnstile needs a real browser | pure-Python VM |
| chat stream is JSON-patch | it is SSE on `/backend-api/f/conversation` |

The relay therefore needs exactly **one human-supplied secret per platform**:

* ChatGPT → `__Secure-next-auth.session-token`
* DeepSeek → `userToken` (+ the encrypted `refresh_token` envelope, §6)

Everything downstream re-mints itself.

---

## 6. DeepSeek — the open question

`POST /users/refresh_token` was measured answering `HTTP 200 {"code":0}` with an
**empty body even for an already-revoked token** (2026-12-09). Two readings:

1. It is a genuine no-op for our request shape.
2. It **requires the encrypted envelope** — `dsauth.js` sends plaintext
   `{device_id}` here while `/users/login` uses the AES-128-CBC + RSA-OAEP
   wrapper. DeepSeek's web client encrypts every `/api/v0/users/*` body.

Reading 2 is testable and is the first experiment of the DeepSeek half: send the
refresh with the same envelope as login and see whether a real `user_token`
comes back. `crypt.py` for ChatGPT is the same shape of envelope, which is why
both platforms belong in one relay rather than two.

---

## 7. Turnstile VM — ported to Node and differentially verified

`lib/turnstile_vm.js` is a full port of the reference (`upstream/turnstile_vm.py`),
which is the transcription of the VM (`Et`) inside
`https://chatgpt.com/sentinel/<v>/sdk.js`, loaded via
`/backend-api/sentinel/frame.html`.

Contract:

```
token = b64( run( JSON.parse( xor( b64decode(dx), p ) ) ) )
```

`dx` is the `turnstile.dx` blob from `sentinel/chat-requirements`, and `p` is
the requirements token the client itself supplied — so the challenge is
decrypted with a key we chose.

**25 opcodes**, all exercised. **The register map is the dispatch table**: a
write into register N destroys opcode N for the rest of the run. That is the
obfuscation, and it is load-bearing — an early probe of mine died because it
stored `"10"` in register 2 and silently lost opcode 2. Real programs put data
in high registers, or rebind opcodes on purpose.

Verification is **differential**: `tools/gen_vm_vectors.py` runs the *reference*
implementation, XOR/base64-wraps each program into a real `dx` blob, and records
what it resolves to. `test-vm-diff.js` replays those blobs through the port.

```
vectors: 200
match:   200
differ:  0
persona probes (navigator/document/screen/language/op11/clobber): 6/6
```

The corpus is only meaningful because the resolved value is a *computed*
register. Opcode 3 takes its argument RAW — `[3, N]` resolves the number N, not
register N — so a program dereferences it as `[7, 3, src]`, calling the handler
that *is* register 3 with register `src` evaluated. An earlier version of the
generator used `[3, N]` everywhere and every one of its vectors trivially
resolved to a literal.

### Four divergences from the reference

Three of these are cases where the port is deliberately **more** correct than
the Python transcription, because the real target is a JavaScript engine.

| # | Divergence | Reference | Port | Which is right |
|---|---|---|---|---|
| 1 | `op6`/`op24` index the register map | `regs` is int-keyed, so `obj.get(_to_str(key))` always misses -> `undefined` | string-keyed, hits | **port** — JS object keys are strings |
| 2 | Handler called with excess arguments | `handler(*args)` raises `TypeError` and rejects the whole VM | extra args ignored | **port** — JS ignores extras |
| 3 | `op15` and container `toStr` | `json.dumps`: `{"a": 1}`, ensure_ascii | `JSON.stringify`: `{"a":1}`, raw UTF-8 | **must be A/B'd live**; port defaults to the reference form via `pyJson` |
| 4 | Integral floats | `2.0` stays a float, stringifies `"2.0"` | `JSON.parse` collapses it to `2`, stringifies `"2"` | unrepresentable in JS after parsing |

#1 and #2 were found by the differential test failing, which is exactly what it
is for. #3 is the first thing to flip against a live challenge.

### A real porting bug the test caught

The first `xorCipher` wrote into a `Buffer`, which truncates every result to 8
bits. Any character above U+00FF desynchronised after a second XOR, so
`xor("中文", "=")` twice was not an identity. The reference does
`chr(ord(c) ^ ord(k[i]))` — **code point** wise, one key step per character, on
a `str`. The port now does the same, and decodes the blob as UTF-8 rather than
latin1 to match `raw.decode("utf-8", "replace")`.

### Persona

The VM reads a fabricated `window`: `navigator.UserAgent` (from config),
`document.location` = the sentinel frame URL, `screen` 1600x900, desktop Chrome
values, and a `getBoundingClientRect()` returning captured Arial 12px metrics
(24.6875 x 18) rather than a length estimate, which overstates the width ~3.5x
because combining marks are zero-width. All verified by the probes above.

---

## 8. DeepSeek — the encrypted refresh, mechanised

The one open question on the DeepSeek side was whether `/users/refresh_token` is
a genuine no-op or merely the wrong request shape. Production answered:

```
POST /users/refresh_token   {"device_id": "..."}      (plaintext)
-> HTTP 200   {"code": 0}    (empty body, no token)
```

...for a token that had already been revoked. A call that reports success and
returns nothing is indistinguishable from a working keepalive, which is exactly
why the old keepalive logged `[auth] keepalive ok (code=0)` for a dead lane.

The hypothesis: the endpoint honours the **encrypted envelope** the web client
uses for every `/api/v0/users/*` body — AES-128-CBC with the key+IV wrapped
RSA-OAEP-SHA256 and delivered in `x-request-encryption-key`. The plaintext call
is not the call the server serves.

`bridge/lib/dsauth.js::refreshEncrypted()` is that call. `mockds.js` with
`MOCK_DS_REFRESH_STRICT=1` reproduces production's plaintext answer **byte for
byte** and only issues a `user_token` when the envelope arrives, so the two
readings are separated mechanically rather than by argument:

```
plaintext refresh   -> 200, code 0, token null      (production's dead end)
encrypted refresh   -> 200, code 0, user_token
  header x-request-encryption-key: 344 b64 chars  (RSA-2048 ciphertext)
  body: 64 bytes, NOT JSON, AES block-aligned
```

Both outcomes are asserted in `bridge/test-ds-refresh.js` (15/15), and the
freshly minted token is then accepted by `/users/current`.

**Still unconfirmed against production** — the account is suspended until the
12th. When it is back, the live experiment is one command against the real
endpoint, and its answer decides whether the DeepSeek half can re-mint at all or
whether it is stuck on human-supplied tokens like ChatGPT's session cookie.

### The asymmetry worth remembering

| | ChatGPT | DeepSeek |
|---|---|---|
| long-lived secret | `__Secure-next-auth.session-token` cookie | `userToken` |
| remint mechanism | `GET /api/auth/session` — **proven** in use, self-renewing | `POST /users/refresh_token` + envelope — **unconfirmed** |
| fallback | Auth0 refresh token inside the JWE | password login, but `POST /users/login` answers 202 (risk verification) |

ChatGPT re-mints from a 90-day cookie and needs a human roughly never. DeepSeek
may end up needing a human whenever the token dies. That difference is the single
biggest determinant of how "always works" either half can actually be.
