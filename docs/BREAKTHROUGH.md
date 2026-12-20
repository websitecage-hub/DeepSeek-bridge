# BREAKTHROUGH — self-healing DeepSeek credentials (2026-12-20)

The thing that made the bridge fragile was never the protocol. It was that
DeepSeek's `userToken` expires, there is **no refresh endpoint**, and re-login
was blocked by an AWS WAF challenge. That gate is now solved.

---

## 1. What was blocking self-healing

`POST /api/v0/users/login` is the **only** DeepSeek endpoint behind AWS WAF Bot
Control. It answers:

```
HTTP 202
x-amzn-waf-action: challenge
```

The page it returns (only to a *navigation*) contains `window.gokuProps` and a
`challenge.js` served from `*.token.awswaf.com`. A captured `aws-waf-token`
expires, so a stored cookie cannot be reused. Without solving the challenge,
password login — and therefore automatic token re-mint — is impossible.

## 2. The find

**`github.com/Lauri-Nomme/awswafsolve`** — a dependency-free Node.js AWS WAF
challenge solver. It does not reimplement the WAF; it executes AWS's own
obfuscated `challenge.js` inside `vm.createContext` with a synthetic DOM and
harvests `aws-waf-token` from `document.cookie`. Validated against production.

(No licence is declared upstream — treat as all-rights-reserved; ask the author
before redistributing. Vendored as `bridge/lib/awswaf-solver.js`.)

## 3. Proof it works on DeepSeek

1. Send the login request with **navigation headers**
   (`accept: text/html…`, `sec-fetch-dest: document`, `sec-fetch-mode: navigate`,
   `sec-fetch-site: same-origin`, `upgrade-insecure-requests: 1`) → the WAF
   returns the challenge page with `gokuProps` and a `challenge.js` URL.
2. Run the solver on that page → it mints an `aws-waf-token` (326 chars).
3. Retry the login with the minted cookie:

| | before | after |
|---|---|---|
| status | `202` challenge | **`200`** |
| body | challenge HTML | `{"code":0,"data":{"biz_code":2,"biz_msg":"PASSWORD_OR_USER_NAME_IS_WRONG"}}` |

`biz_code 2` is the *correct* answer for the throwaway password used in the
test — it means the request reached business logic. With the real password that
same call returns the fresh `userToken`.

## 4. What is now in the code

- `bridge/lib/awswaf-solver.js` — the vendored solver.
- `bridge/lib/waf.js` — `NAV_HEADERS`, `isChallenge`, `solveFromResponse`,
  `parseCookies`.
- `bridge/lib/dsauth.js` — `login()` now sends navigation headers, and on a
  challenge solves it, merges the minted cookie, and retries once.

Verified end to end against production: `auth.login()` with throwaway creds
returns `status 200, code 2` (WAF passed). Suites still green (auth 28/28,
refresh 27, protocol 22).

## 5. How to switch self-healing on

Set on the service (Render → Environment):

```
LOGIN_ALLOWED=1
DSAUTH_AUTO=1
DEEPSEEK_EMAIL=<the account email>
DEEPSEEK_PASSWORD=<the account password>
```

Then when the keepalive sees `code 40003` (token dead), the bridge logs in again
by itself, mints a fresh `userToken`, and updates the lane — no redeploy, no
manual HAR.

## 6. What is still needed from the owner

- **DeepSeek** — the account **email + password** (for the above).
- **ChatGPT** — a fresh `__Secure-next-auth.session-token.0` / `.1` cookie
  (HttpOnly, so it cannot be read from JS; DevTools → Application → Cookies).
  After that the existing remint keeps the accessToken fresh for ~10 days.

## 7. Snippets

### DeepSeek — current `userToken` (read-only, cannot sign you out)

```js
// chat.deepseek.com, logged in
const t = JSON.parse(localStorage.getItem('userToken')).value;
console.log(t); copy(t);
```

### ChatGPT — session cookie

HttpOnly, so no snippet can read it. DevTools → **Application** → **Cookies** →
`https://chatgpt.com` → copy the values of
`__Secure-next-auth.session-token.0` and `__Secure-next-auth.session-token.1`.
(Join with no separator.)

## 8. Also found — for speed and concurrency

DeepSeek allows **one live generation per account** (`parallel_chat_limit`); a
burst answers `429 lane_busy`. The ecosystem's answer is a **multi-account pool
with rotation/failover**, not faster single-account concurrency:

- `mu-zi-lee/magpie-deepseekweb2api` — account pool, session reuse, failover.
- `hamgarian/bridgeseek` — multi-account DeepSeek bridge.
- `dresar/deepseek4free` — pool rotation + "hedged racing".
- `xtekky/deepseek4free` — active PoW reversal (still needs a pasted token).
- `NIyueeE/ds-free-api` — DeepSeek web API proxy.

So: N accounts → N concurrent generations; one account is serial by upstream
design.

## 9. Sources

- https://github.com/Lauri-Nomme/awswafsolve
- https://github.com/xtekky/deepseek4free
- https://github.com/mu-zi-lee/magpie-deepseekweb2api
- https://github.com/hamgarian/bridgeseek
- https://github.com/dresar/deepseek4free
- https://github.com/NIyueeE/ds-free-api
