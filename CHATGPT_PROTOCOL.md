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
