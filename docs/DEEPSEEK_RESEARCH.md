# DeepSeek re-mint: what the research changed

Sources in this directory are third-party reverse-engineering work. I independently
confirmed the production behaviour (40007, the code=0 lie, 202-empty on login) but the
whitelists, biz_code semantics and the "B" prefix rule are their findings.

## The four corrections

1. **`40007 REQUEST_DECRYPT_NOT_ALLOWED` is about the ENDPOINT, not our crypto and not
   the IP.** The server decrypts bodies for exactly 12 paths. `/users/refresh_token` is
   not one of them, so our `refreshEncrypted()` could only ever 40007. It is now a
   client-side `EncryptNotAllowed` that names the path.
   - `40006 REQUEST_DECRYPT_FAILED` = whitelisted, crypto wrong (a different bug)
   - `40007` = not whitelisted, never looked at

2. **`device_id` must be `"B" + <88-char Shumei id>`** = 89 chars. Without the prefix:
   `biz_code 11 RISK_DEVICE_DETECTED`. Our client was sending the bare shumei id.

3. **`biz_code 13` = signature required (the headless path); `14` = MFA required.**
   We had collapsed 14 into "hardware bound", which turned the headless path into an
   apparent dead end and mislabelled ordinary MFA.

4. **The headless loophole is the trusted-device ES256 signature.** Register a device
   once (one human MFA), then sign `challenge\n(sessionId|registerTicket)\ncredentialId\naction`
   with ECDSA P-256 and POST raw `r||s` (64 bytes, base64) to
   `/users/mfa/verify_signature` to get a token with no human step.

## What is still blocked, and it is not the crypto

From a datacenter exit, `POST /users/login` answers **202 with an empty body**. Their
read — "held for risk verification before the body is inspected" — was right about the
effect and wrong about the cause. See the correction below: it is the AWS WAF, and it is
one endpoint wide.

So: the API lanes are open from a datacenter IP (measured), the **login** endpoint is
not. To verify the envelope, re-run `bridge/tools/probe-ds-envelope.js` through a
residential exit. Expect `biz_code 2` (bad credentials) — that is the pass, because it
means the server decrypted our body and judged the credential.

## CORRECTION — 2026-12-12: the 202 is the AWS WAF, and it is ONE endpoint

Probing `/users/login` for a sixth time, the response headers were finally printed
instead of just the status:

```
HTTP/2 202
server: CloudFront
content-length: 0
x-amzn-waf-action: challenge        <-- the entire answer
access-control-expose-headers: x-amzn-waf-action
x-cache: Error from cloudfront
```

That is not DeepSeek's risk engine. That is AWS WAF refusing to let the request reach
the origin, and it is why no application-level code (40006, 40007, 40300, `biz_code`)
can ever appear: the body is never read, by design. Six exits — one datacenter and five
residential, including two consumer ISPs in Indonesia — produced the same 202. **The
gate is not the IP.**

It is also **path-specific.** Same host, same moment, no credentials, no cookies:

| path | result |
|---|---|
| `/api/v0/users/login` | **202 `x-amzn-waf-action: challenge`** |
| `/api/v0/users/register` | 200 |
| `/api/v0/users/refresh_token` | 200 — but serves the **SPA HTML**; no such API |
| `/api/v0/users/create_guest_challenge` | 422 (app-level validation) |
| `/api/v0/chat/create_pow_challenge` | 200 |

**One endpoint is WAF-gated, and it is not one we need.** The chat PoW lane, the guest
lane, and every chat session call are reachable from a datacenter box with no cookies.
For the WAF-gated login there is a documented escape used by the public projects: keep
one captured `aws-waf-token` cookie and share it across accounts, because the token is
fingerprint-independent while the Shumei id is per-account. The client even carries an
`AwsWafIntegration.getToken()` silent-refresh path, so the token is mintable without a
visual captcha.

This also retires a wrong conclusion of ours: `/users/refresh_token` is not "a path
missing from the encrypt whitelist". It is not a path at all. `tools/probe-ds-envelope.js`
was measuring a 404 served as HTML and calling it a policy refusal.

## Whitelists

Encrypt (12): users/login, register, register_by_mobile, login_by_mobile_sms,
check_sms_code, check_email_code, mobile_reset_password, email_reset_password,
create_sms_verification_code, create_email_verification_code, rebind_mobile/finish,
oauth/wechat/mobile_verification.

GuestPoW — the 15-endpoint client list, read out of the bundle (`eN.chat`, built from
`eR` with the `/api/v0/users/` prefix). `lib/dsauth.js` now carries this verbatim:

```
create_sms_verification_code   create_email_verification_code   login_by_mobile_sms
login                          register_by_mobile               register
check_sms_code                 check_email_code                 mobile_reset_password
email_reset_password           rebind_mobile/finish
rebind_mobile/verify_disabled_old_mobile
oauth/wechat/mobile_verification   oauth/apple/mobile_verification
miniprogram/mobile_verification            (+ mfa/create_verification_code)
```

The **server's** `target_path` whitelist is narrower than the client's. Measured
(`probe-ds-guestpow.js --matrix`), 6 of 12 mint a challenge; the rest answer
`biz_code 1 INVALID_TARGET_PATH` — including `login`, `check_email_code`,
`check_sms_code` and both reset_password paths. And the difficulty is **per target**:

| target_path | difficulty |
|---|---|
| `register`, `register_by_mobile` | 160000 |
| `login_by_mobile_sms` | 80000 |
| `oauth/apple/login`, `create_sms_verification_code`, `create_email_verification_code` | **20** |

`difficulty` is an iteration **cap**, not a leading-zero count: the answer is the
smallest n < difficulty with `hash(...) === challenge`, a full 32-byte match. A
difficulty of 20 is a formality — those endpoints are effectively unprotected against
someone who can compute 20 hashes.

MFA exception: `mfa/create_verification_code` and `mfa/check_verification_code` are not
on the encrypt whitelist and must be plaintext JSON.

GuestPoW is Keccak-f[1600], rate 136, pad 0x06..0x80, **23 rounds starting at RC[1]** —
not standard SHA3-256. (`bridge/lib/pow.js` already matches this.)

## The guest PoW, settled — 2026-12-12

The guest lane used the same hash all along; what was unknown was the message. It is
**`${salt}_${expire_at}_${nonce}` — byte-identical to the chat prefix.** Determined by
taking a live challenge, scanning four candidate templates across the full 160 000 nonce
space, and finding that exactly one produced an answer.

Then posted back to prove it, as a differential (a bare 200 means nothing here):

```
WITHOUT the header  ->  {"code":40300,"msg":"Missing Header"}
WITH    the header  ->  422  body.region, body.payload, body.locale
```

The request moved *past* the PoW gate onto body validation. The header is honoured.

The two lanes differ only in envelope, and the bundle is explicit about both
(module `84212`):

```js
l = (e,t) => ['X-DS-Guest-PoW-Response', t(JSON.stringify({salt: e.salt, answer: e.answer}))]
d = (e,t,n) => ['X-DS-PoW-Response', n(JSON.stringify({algorithm,challenge,salt,answer,signature,target_path}))]
```

Guest is **two keys**. Chat is six. `lib/dspow.js` implements both, with the live
vectors locked in `test-ds-pow.js` (42 assertions, incl. a from-scratch BigInt port of
the permutation that must agree with the wasm byte-for-byte).

## The request envelope, confirmed from the source — 2026-12-12

Our reconstruction of `x-request-encryption-key` was exact. The client's own function
(`main.7fa3602dac.js`) is:

```js
key = random(16); iv = random(16)
body = AES-CBC(key, iv, plaintext)
c = new Uint8Array(32); c.set(key); c.set(iv, 16)
encryptionKey = btoa(RSA-OAEP(spkiKey, SHA-256, c))
// -> header x-request-encryption-key: encryptionKey
```

16-byte key, 16-byte iv, concatenated, RSA-OAEP-SHA256 over the 32 bytes, base64. Which
is what `lib/dsauth.js` already does. The consumer we can see in the bundle is
`/api/v0/telemetry`, which also sets `x-ds-compression: gzip`.


## biz_code

0 ok · 2 bad credentials/captcha · 4 email domain unsupported · 10 banned ·
**11 device risk (bad device_id)** · 12 mobile restricted · **13 signature required** ·
**14 MFA required**

Global: 40002 MISSING_TOKEN · 40003 INVALID_TOKEN · **40006 REQUEST_DECRYPT_FAILED** ·
**40007 REQUEST_DECRYPT_NOT_ALLOWED** · 40012 USER_IS_BANNED · 40029 rate/network · 50006 muted

`40029` is bound to `device_id` — repeated logins on one fingerprint get throttled.

## Other useful facts

- `okhttp/*` UA gets 429 from the Huawei Cloud WAF. Browser UA mandatory.
- `os:"web"` requires `credential_id` (empty string ok). Login plaintext is 207 bytes, field order fixed.
- `403` on an API call = web verification required.
- Their headless renewal uses a **browser replaying Playwright `storage_state`** so the
  frontend renews the token itself, auto-triggered under 600 s. Not pure protocol, but it works.

## Repos

ttwyce/deepseek-reverse-notes (the definitive one) · mieburungdara/DeepseekReverseApi ·
moyuer233/deepseek-chat-demo-android · RuriMeiko/whalegate · tangsong404/whale2api ·
xtekky/deepseek4free · AmanCode22/deeperseeker · DataBase-Cooper/LX06_WebAdmin_Release

## The token contract, and the trap in it — 2026-12-12

DeepSeek has **no refresh endpoint**. The client bundle contains no call that
renews `userToken`; the public wrappers that claim to "refresh" simply call
`_login()` again with the stored email and password. `userToken` is a JWT with an
`exp` claim, and when it dies you log in again. That is the whole lifecycle.

The liveness probe is `GET /api/v0/users/current`, and it must be read carefully:

```
no Authorization header -> HTTP 200 {"code":40002,"msg":"Missing Token"}
Bearer <anything bad>   -> HTTP 200 {"code":40003,"msg":"Authorization Failed"}
a live token            -> HTTP 200 {"code":0, data.biz_data = {...user}}
```

**It never returns 401.** `/api/v0/chat/completion` behaves the same way, with
`{"code":40003,"msg":"INVALID_TOKEN"}` and status 200. Any client that decides
liveness from `res.ok` or from a 401 check will call a revoked token healthy and
hand the caller a 200 assembled out of nothing. This is ChatGPT's
`RefreshAccessTokenError`-served-as-200 all over again, on a second platform.

`lib/dsauth.js` now exposes `TOKEN_CODE`, `classifyToken()` and
`DeepSeekAuth.checkToken()`; `tools/probe-ds-token.js` demonstrates the contract
against production; `test-ds-token.js` locks it (21 assertions).

### The lesson that keeps repeating: our mock was teaching us the wrong thing

`lib/mockds.js` answered **401** for a dead token. That is not what production
does, and the consequence was not cosmetic — it made a client that trusts HTTP
status look correct in the suite and be wrong in the field, and it made
`test-auth.js` assert 502 for a dead lane when the bridge's own documented
contract says 401. Two files were asserting against a fiction.

Third instance of the same bug in this codebase, after the mock that accepted
encrypted bodies anywhere (which hid the 40007 policy rule) and the mock that
could not read an encrypted login at all (which hid the `B` prefix). The rule now:
**if a mock cannot produce the failure the real server produces, the mock is
testing nothing.** It answers 40002/40003 in the body with HTTP 200, it validates
that a JWT has a future `exp`, and it rejects tokens that are neither a fixture
nor a JWT.
