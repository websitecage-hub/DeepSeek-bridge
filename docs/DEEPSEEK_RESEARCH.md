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

From a datacenter exit, `POST /users/login` answers **202 with an empty body** — the
request is held for risk verification *before the body is inspected*. Neither 40006 nor
40007 appears, so this says nothing about our envelope. It is the same 202 already
documented for this endpoint from datacenter egress.

So: the API lanes are open from a datacenter IP (measured), the **login** endpoint is
not. To verify the envelope, re-run `bridge/tools/probe-ds-envelope.js` through a
residential exit. Expect `biz_code 2` (bad credentials) — that is the pass, because it
means the server decrypted our body and judged the credential.

## Whitelists

Encrypt (12): users/login, register, register_by_mobile, login_by_mobile_sms,
check_sms_code, check_email_code, mobile_reset_password, email_reset_password,
create_sms_verification_code, create_email_verification_code, rebind_mobile/finish,
oauth/wechat/mobile_verification.

GuestPoW (7, `X-DS-Guest-PoW-Response`, challenge from `users/create_guest_challenge`):
users/register, users/register_by_mobile, users/login_by_mobile_sms,
users/oauth/google/login, users/create_sms_verification_code,
users/create_email_verification_code, users/mfa/create_verification_code.
**login is NOT in this list.**

MFA exception: `mfa/create_verification_code` and `mfa/check_verification_code` are not
on the encrypt whitelist and must be plaintext JSON.

GuestPoW is Keccak-f[1600], rate 136, pad 0x06..0x80, **23 rounds starting at RC[1]** —
not standard SHA3-256. (`bridge/lib/pow.js` already matches this.)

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
