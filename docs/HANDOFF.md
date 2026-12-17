# HANDOFF — the complete context

Read this first. It is written to be the only thing you need after a context
compaction: what the project is, everything we learned, what is proven, what is
broken, what is left, and the traps already paid for.

Last updated 2026-12-17.

---

## 0. The one-paragraph summary

We built a **fully reverse-engineered, account-only stealth relay for chatgpt.com
and chat.deepseek.com**. No third-party API providers anywhere in the path. Both
lanes drive **real accounts** live through a single OpenAI-compatible
`/v1/chat/completions`, verified on 2026-12-17: DeepSeek answered "64" to "8 times
8", ChatGPT answered "81" to "9 times 9", at the same moment, on the same host.
The DeepSeek account has now survived **3 days** where the previous two died in
**3 minutes**; the difference was device identity, not the datacenter IP.

---

## 1. Where everything is

| repo | GitHub | branch | commits |
|---|---|---|---|
| `bridge` — DeepSeek lane | https://github.com/websitecage-hub/DeepSeek-bridge | **`main`** | 82 |
| `re_lab` — ChatGPT lane + unified relay + deploy | https://github.com/websitecage-hub/DeepSeek-bridge | **`chatgpt-lane`** | 16 |

**One repo, two branches**, because the fine-grained PAT cannot create new repos
(`Resource not accessible by personal access token`). If you want them separate,
create an empty repo and `git push origin chatgpt-lane:main` from `re_lab`.

Push works via the askpass helper at `/home/codespace/Dshtest/.ga`:
`GIT_ASKPASS=/home/codespace/Dshtest/.ga git push origin main`

Local layout:

```
/home/codespace/Dshtest/
  bridge/          DeepSeek lane: dsauth, dsclient, stealth, mockds, api_server, Go sidecar
  re_lab/          ChatGPT lane: cgpt_auth, cgpt_client, sentinel, turnstile_vm, unified/, deploy/
  research/
    har/           the raw HAR captures (NOT in any repo)
    deepseek/      third-party RE writeups
    snippets/      browser console snippets
```

---

## 2. Credentials — where and what shape

All in `.live-creds/` (gitignored, mode 0600). **Never in git. Verified not in
the Docker build context either.**

```
bridge/.live-creds/deepseek.json          <- what the bridge tools read
bridge/.live-creds/deepseek-browser.json  <- raw HAR profile
re_lab/.live-creds/cookie.txt             <- ChatGPT cookie jar (session token joined from chunks)
re_lab/.live-creds/chatgpt.json           <- accessToken, accountId, deviceId
```

`bridge/.live-creds/deepseek.json` holds:
`userToken` (opaque, 64 chars), `device_id` (UUID), `shumei_device_id` (89 chars),
`smidV2`, `locale`, `timezoneOffset`, `acceptLanguage`, `clientVersion`,
`userAgent`, `cookies` (jar), `hif` (`leim`/`dliq`).

### How to capture them (this is the procedure that works)

**DeepSeek** — passive HAR only. Do **not** run code on the page:
1. F12 → Network → tick *Preserve log* + *Disable cache* → F5.
2. Send **one** message, let the reply finish.
3. ⤓ → *Export HAR (with sensitive data)*. (Greyed out? F1 → Preferences →
   Network → tick *Allow to generate HAR with sensitive data*.)
4. Then:

```bash
cd bridge
node tools/extract-har-profile.js <file.har> --with-token --out .live-creds/deepseek-browser.json
# merge into .live-creds/deepseek.json (userToken, device_id, shumei_device_id,
# locale, timezoneOffset, acceptLanguage, clientVersion, userAgent, cookies, hif)
```

`shumei_device_id` **only exists in the request body**, never in localStorage —
which is why a HAR is the capture method and a console snippet is not.

**ChatGPT** — either the console snippet (gives `accessToken`) or a HAR. The
session cookie is **HttpOnly** and **chunked** as
`__Secure-next-auth.session-token.0` + `.1`; join them with **no separator**
(`lib/cgpt_auth.joinChunkedCookies` does it).

---

## 3. DeepSeek protocol — everything we know

Base: `https://chat.deepseek.com/api/v0`

### Token
- `userToken` is **opaque, 64 chars**, NOT a JWT. (Public repos assume a JWT with
  `exp`; that is outdated for the web client.)
- **Liveness probe: `GET /users/current`.** It **always returns HTTP 200** and
  puts the verdict in the top-level `code`:
  `0` ok · `40002` Missing Token · `40003` Authorization Failed.
  **It never returns 401.** Anything that trusts `res.ok` certifies a revoked
  token as healthy. `/chat/completion` behaves the same (`INVALID_TOKEN`).
- **There is no refresh endpoint.** `/users/refresh_token` is not an API at all —
  it serves the SPA HTML. `GET /users/current` echoes back the token it was given,
  unchanged, with no `Set-Cookie`. Re-mint = re-login.

### Proof of work — `DeepSeekHashV1`
- Keccak-f[1600] sponge, **rate 136**, pad `0x06 … 0x80`, and **only rounds 1..23**
  of the 24-round permutation (round 0 skipped, `RC[1]` applied first). **Not**
  standard SHA3-256.
- Message: `` `${salt}_${expire_at}_${nonce}` `` — **identical prefix for both
  lanes**.
- `difficulty` is an **iteration cap**, not a leading-zero count. The answer is the
  smallest `n < difficulty` whose 32-byte digest **exactly equals** `challenge`.
- Implemented in `lib/dspow.js` (from-scratch BigInt port) + `lib/pow.js`
  (the site's own `sha3_wasm_bg.wasm`). The suite asserts they agree byte-for-byte.
- Locked vectors: public one (`answer 86022`), a captured chat one, a live guest
  one — all in `VECTORS` and `test-ds-pow.js` (43 assertions).

### The two PoW lanes
| lane | challenge endpoint | response header | payload |
|---|---|---|---|
| chat | `POST /chat/create_pow_challenge {target_path}` | `X-DS-PoW-Response` | `b64({algorithm,challenge,salt,answer,signature,target_path})` |
| guest | `POST /users/create_guest_challenge {target_path}` | `X-DS-Guest-PoW-Response` | `b64({salt,answer})` — **two keys only** |

Envelopes differ: **chat nests at `data.biz_data.challenge`, guest at
`data.biz_data.guest_challenge`.**

**The guest PoW is SINGLE USE.** Replaying a header → `40301 Invalid PoW Response`,
which reads like "wrong PoW" but means "already spent".

Server-side accepted `target_path` values (measured; difficulty varies):
`/v0/users/register` (160000) · `register_by_mobile` (160000) ·
`login_by_mobile_sms` (80000) · `oauth/apple/login` (20) ·
`create_sms_verification_code` (20) · `create_email_verification_code` (20).
`login`, `check_*_code`, `*_reset_password` → `biz_code 1 INVALID_TARGET_PATH`.

### A chat turn, in order
```
POST /chat_session/create {}                      -> data.biz_data.chat_session.id
POST /chat/create_pow_challenge {target_path}     -> challenge (difficulty 144000)
   solve locally
POST /chat/completion                             -> SSE
```
Body:
```json
{"chat_session_id":"<uuid>","parent_message_id":null,"model_type":null,
 "prompt":"…","ref_file_ids":[],"thinking_enabled":false,"search_enabled":false,
 "action":null,"preempt":false,
 "shumei_device_id":"B<86 base64>=="}
```
`chat_session_id` **must be a UUID** or 422.

SSE is a **JSON-patch protocol**, not OpenAI deltas:
first frame carries `v.response.fragments[0].content`; then
`{"p":"response/fragments/-1/content","o":"APPEND","v":"…"}` and continuation
frames with **no `p`**; then `{"p":"response/status","o":"SET","v":"FINISHED"}`.
Implemented in `lib/dsclient.js`.

### Identity — THIS is what was killing accounts
- **`shumei_device_id` = `"B"` + 88 base64 = 89 chars, in the BODY.**
  Produced by `POST https://fp-it-acc.portal101.cn/deviceprofile/v4`
  `{appId:"default", organization:"P9usCUBauxft8eAmUXaZ", ep, data}` →
  `{"code":1100,"detail":{"deviceId":"…"}}`.
  The 63-char `smidV2` **cookie** is a *different* Shumei product — putting it in
  the body slot says "this device changed" and gets the account revoked.
- Full cookie jar on every API call: `smidV2`, `aws-waf-token`, `ds_session_id`,
  `.thumbcache_…`.
- Headers a real browser sends: `x-client-version: 2.10.2`,
  `x-client-bundle-id: com.deepseek.chat`, `x-client-platform: web`,
  `x-client-locale`, `x-client-timezone-offset`, `x-device-id` (UUID),
  `x-device-model` (present, empty), `x-hif-leim`, `x-hif-dliq`,
  `accept-language` **verbatim** (`en-IN,en-US;q=0.9,en;q=0.8` — a generated
  `en-IN,en-GB;q=0.9,…` is a fingerprint tell).
- `lib/stealth.isValidShumeiDeviceId()` enforces `/^B[A-Za-z0-9+/]{86}==$/`;
  `lib/dsclient.js` **omits** rather than sends a malformed one.

### The auth ladder (for login/registration, if ever needed)
`scenario` is an enum — only **`register`** and **`reset_password`** are accepted,
`normal`/`login`/`signup` all 422. `register` reaches business logic; only
`reset_password` is stopped by the captcha.
`shumei_verification` is a required **object** `{rid: string, region: string}`.
Register body (walked out of the FastAPI validator, outer then inner):
```json
{"region":"US","locale":"en_US","device_id":"<uuid>","os":"web",
 "payload":{"email":"…","email_verification_code":"…","password":"…"}}
```
`biz_code` 13 = signature required, 14 = MFA required.

### WAF — one endpoint wide
Only **`/api/v0/users/login`** is challenged: `202` + `x-amzn-waf-action: challenge`
(AWS WAF, CloudFront). Everything else — including the whole chat lane — is open
from a datacenter IP with no cookies. Six exits (one datacenter, five residential
including two Indonesian consumer ISPs) all got the identical 202, so the login
gate is not the IP.
Body envelope (12-endpoint whitelist): `key=16B, iv=16B`,
`x-request-encryption-key = base64(RSA-OAEP-SHA256(key‖iv))`, body =
AES-128-CBC. Confirmed against the client source.

---

## 4. ChatGPT protocol — everything we know

### Remint
`__Secure-next-auth.session-token` (HttpOnly, **chunked** `.0`+`.1`) →
`GET /api/auth/session` → fresh `accessToken` (**2098-char RS256 JWT**,
`iss: auth.openai.com`, ~10 days). Measured **182 ms**. NextAuth rotates the
cookie via `Set-Cookie`; `absorbSetCookie` handles it.
A dead session answers **HTTP 200** with `{"error":"RefreshAccessTokenError"}` —
never 401. Same trap as DeepSeek, different platform.

### A turn, in order
```
buildConfig -> POST /backend-api/sentinel/chat-requirements {p}
   -> {persona, prepare_token, turnstile:{required,dx}, proofofwork:{required,seed,difficulty}, so}
   solve turnstile VM (25 opcodes) -> openai-sentinel-turnstile-token
   solve proof: SHA3-512 grind over seed+b64(payload), hex-prefix of len(difficulty)
POST /backend-api/f/conversation/prepare -> {status, conduit_token}
POST /backend-api/f/conversation (SSE)
```
- Headers: `openai-sentinel-chat-requirements-token`,
  `openai-sentinel-proof-token`, `openai-sentinel-turnstile-token`,
  `chatgpt-account-id`, `oai-device-id`, `oai-did`, `oai-language`,
  `oai-client-session`, **`x-conduit-token`**.
- `conduit_token` is an **ES256 JWT with a 60-second life** (`conduit_uuid`,
  `conduit_location` = an internal IP:port, `cluster`). It is a routing hint,
  refreshed by `prepare` before every turn. Sent as a **header** *and* in the body.
- `proofofwork.difficulty` is a **hex string** (`07a120`), not an int.
- SSE is **gzip-compressed** (`x-openai-web-sse-compression: gzip`).
- `persona` for the test account was `chatgpt-freeaccount`.

---

## 5. The egress finding — and the red herring we killed

This box egresses from **Pune, India, Azure `centralindia`, `hosting: true`**.

For weeks the theory was "the datacenter IP gets the accounts revoked". **Wrong.**
The egress was India and the identity was `en_IN` on *every* attempt, including
the two accounts that died in 3 minutes. The risk engine was objecting to a
client whose **body device id disagreed with its own cookies**. Once the 89-char
`shumei_device_id` and the matching cookie jar went in, the account survived
3 days from the same datacenter IP.

**ChatGPT does not care about datacenter egress either** — it answers fine from
here.

(An older dossier in `re_lab/harness/egress/EGRESS.md` reaches
"datacenter is the only always option" for ChatGPT via a different route —
100%/100% reliability on two Azure IPs vs 25–92% for free residential exits with
~16× the latency. That conclusion stands; it just isn't about account survival.)

---

## 6. What is PROVEN live (2026-12-17)

```
GET /health
  chatgpt   usable=true  hasCredential=true
  deepseek  usable=true  token={valid:true, code:0}

POST /v1/chat/completions {"model":"deepseek-chat"} "8 times 8" -> "64"  _lane=deepseek
POST /v1/chat/completions {"model":"gpt-4o"}        "9 times 9" -> "81"  _lane=chatgpt
```

DeepSeek account: captured 2026-12-14T10:27Z, **still alive 2026-12-17**, still
answers `"STILL-ALIVE"`. The two accounts before it died in **~3 minutes**.

ChatGPT: full chain against production, including the Turnstile VM and the
remint, streaming byte-exact.

**Suites: `bridge` 258 assertions · `re_lab` 290** (incl. `test-vm-diff` 206/206
and `unified-sim` 24/24).

---

## 7. What still needs work — in priority order

1. **Deploy.** The image assembles (`re_lab/deploy/assemble.sh` stages both repos
   into one context, the Dockerfile builds the Go sidecar statically). It was
   green before today's changes and needs one re-run of `verify-image.sh`, then a
   Render service pointed at the assembled repo. **This is the last deliverable.**
2. **DeepSeek token expiry — the real gap for "always works".** There is no
   refresh endpoint. When the token dies, someone must re-capture a HAR and
   restart. Options: (a) automate the guest-PoW + email-code login (the ladder is
   fully mapped in §3, not built), or (b) accept manual refresh. With 3-day
   survival this is likely a "weeks" problem, but it is the unattended-failure mode.
3. **Sustained load.** 3 days of polling and a handful of chats. Untested under
   volume.
4. **ChatGPT free-tier answer quality** is weak/echoey. Protocol is fine; the
   `model` / `conversation_mode` mapping is unverified.

---

## 8. Traps already paid for — do not re-learn these

1. **A mock that cannot produce the real failure is testing nothing.** Three
   times: a mock that accepted encrypted bodies anywhere (hid the `40007` policy
   rule), one that could not read an encrypted login (hid the `B` prefix), one
   that answered 401 for a dead token (hid that DeepSeek always answers HTTP 200
   with `code 40003`).
2. **A test that passes with the fix reverted is decoration.** The stateless-relay
   assertion was written twice; the first version passed with the bug restored.
   Revert the fix and confirm the test fails before believing it.
3. **Never retype a token.** One wrong base64 character made a dead token look
   like a protocol bug.
4. **Do not source an env file containing a cookie.** Values contain spaces, the
   shell splits them into "commands", and you get a truncated credential. Use
   `"$(cat file)"`.
5. **Do not hook `fetch`/`XHR` on a live account.** Cloning a streaming request
   body can lock it; the app's auth handler reads the failure as "signed out".
   This actually signed out an account. Passive HAR capture has none of that risk.
6. **`gitignore` does not protect a build context.** `deploy/assemble.sh` copies
   the *working tree*, not the git index, and it staged seven live credential
   files (the DeepSeek token, a 4.7 KB ChatGPT session cookie). Fixed with two
   guards; verified clean. `deploy/context/` is also gitignored.
7. **`/tmp` is not persistent here.** Use paths under `/home/codespace/Dshtest`.
8. **`&`-backgrounded jobs die with the shell.** Use `run_in_background`.
9. **`DOCKER_BUILDKIT=0`** is required — the default buildx fails on a read-only
   filesystem here.

---

## 9. Resume commands

```bash
# DeepSeek sanity, then the lane, then the survival question
cd bridge
node test-ds-pow.js && node test-ds-identity.js
node tools/probe-ds-token.js                       # code 0 == alive
node tools/probe-ds-chat.js --prompt "say PONG"    # the whole lane, live
node tools/probe-token-survival.js --interval 60 --max 3600

# ChatGPT, one real turn
cd ../re_lab
node tools/probe-cgpt-live.js                      # read-only by default
node tools/live-turn.js --prompt "say PONG"

# Both lanes through one OpenAI surface
cd ../bridge
ADMIN_KEY=k PORT=8099 DS_EGRESS=direct DS_NO_PROXY=1 \
  DEEPSEEK_TOKEN=$(node -e 'console.log(require("./.live-creds/deepseek.json").userToken)') \
  DEEPSEEK_SHUMEI_ID=$(node -e 'console.log(require("./.live-creds/deepseek.json").shumei_device_id)') \
  DEEPSEEK_DEVICE_ID=$(node -e 'console.log(require("./.live-creds/deepseek.json").device_id)') \
  DEEPSEEK_ACCEPT_LANGUAGE="en-IN,en-US;q=0.9,en;q=0.8" \
  node start.js &
cd ../re_lab
CGPT_SESSION_COOKIE="$(cat .live-creds/cookie.txt)" \
  CGPT_ACCOUNT_ID=6fa49d73-1a4f-4b4c-b679-b54ce89a0ab9 \
  CGPT_DEVICE_ID=9cbb2120-19ae-44ff-938d-a30c819a8a91 \
  PORT=8090 node unified/relay.js &
curl -s localhost:8090/v1/chat/completions -H 'content-type: application/json' \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}'
```

---

## 10. File map — where to look for what

**DeepSeek (`bridge/lib/`)**
`dspow.js` PoW + vectors + BigInt port · `pow.js` wasm solver · `dsauth.js`
whitelists, token contract, envelope, auth ladder · `dsclient.js` chat lane,
JSON-patch SSE · `stealth.js` header builder, Shumei validator ·
`mockds.js` faithful auth-surface mock · `hif.js` the two hif tokens ·
`proxypool.js` egress pool (+ `PROXY_LIST` for operator-supplied exits) ·
`api_server.js` OpenAI surface, admin, lane registry.

**DeepSeek tools** — `tools/probe-ds-token.js` · `probe-ds-chat.js` ·
`probe-token-survival.js` · `probe-ds-guestpow.js` (incl. `--matrix`, `--flow`) ·
`analyse-har.js` · `extract-har-profile.js` · `sanitise-har.js`.

**DeepSeek docs** — `docs/HANDOFF.md` (this file) · `DEEPSEEK_AUTH_FLOW.md` (the
gate ladder as a table) · `DEEPSEEK_RESEARCH.md` · `DEEPSEEK_PUBLIC_ART.md` (what
11 public repos do and where they stop) · `LIVE_VERIFICATION.md`.

**ChatGPT (`re_lab/lib/`)** — `cgpt_auth.js` remint + chunked cookies ·
`cgpt_client.js` the turn · `sentinel.js` proof/config · `turnstile_vm.js` the
25-opcode VM · `unified/relay.js` one surface, both lanes · `mockopenai.js`
faithful mock · `harness/` the virtual-Render harness · `deploy/` packaging.

**ChatGPT tools** — `tools/live-turn.js` · `tools/probe-cgpt-live.js`.

### Test totals
`bridge`: auth 28/28 · refresh 27 · protocol 22 · pow 43 · token 21 · guestpow 30 ·
identity 22 · proxypool 22 · token-swap 9 · registry 13/13 · sanitise-har 19/19.
`re_lab`: cgpt 19/19 · cgpt-full 19/19 · vm-diff 206/206 · relay 22/22 ·
unified-sim 24/24.
