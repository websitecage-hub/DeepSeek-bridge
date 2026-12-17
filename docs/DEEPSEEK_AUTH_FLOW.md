# DeepSeek auth: every gate, in order, as measured

All of this was measured against `chat.deepseek.com/api/v0` on 2026-12-12 from a
datacenter IP with no credentials and no cookies. Nothing here is inferred from
a blog post. Where a claim comes from the client bundle it says so and names the
file; the bundle is on disk at `../research/dswww/main.7fa3602dac.js`.

The point of writing it down as a table is that the failures are individually
misleading. `40300 Missing Header` reads like a broken request. `biz_code 11
RISK_DEVICE_DETECTED` reads like a ban. `202` with an empty body reads like a
broken server. Each one is a specific gate, and they are in a specific order.

## The gate ladder

| # | gate | how it fails | what clears it |
|---|---|---|---|
| 1 | AWS WAF, `login` only | `202` + `x-amzn-waf-action: challenge`, empty body | a captured `aws-waf-token` cookie |
| 2 | guest PoW | `{"code":40300,"msg":"Missing Header"}` | `X-DS-Guest-PoW-Response: b64({salt,answer})` |
| 3 | Shumei verification | `biz_code 2 RECAPTCHA_VERIFY_FAILED` | `shumei_verification: {rid, region}` from the Shumei SDK |
| 4 | account risk | `biz_code 11 RISK_DEVICE_DETECTED` | a per-account-unique `smidV2` / `device_id` |
| 5 | MFA / trusted device | `biz_code 14`, then `13` | `login_by_mobile_sms` + `login` |

Gate 1 is the only one that cannot be cleared from a datacenter box without a
human, and it guards exactly one endpoint.

## `scenario` is an enum, and `normal` is not in it

`POST /api/v0/users/create_email_verification_code` takes a `scenario` string.
FastAPI reports a bad enum member the same way it reports a missing field, so the
only way to learn the values is to try them:

| scenario | result |
|---|---|
| `register` | accepted — reaches business logic (`biz_code 3 INVALID_EMAIL_FORMAT`) |
| `reset_password` | accepted — reaches business logic (`biz_code 2 RECAPTCHA_VERIFY_FAILED`) |
| `normal`, `signup`, `login`, `bind_email`, `oauth`, `verification`, `disabled_old_mobile`, `unbind_for_rebind` | 422 `{"loc":"body.scenario"}` |

Two values. And note what the two failures say: `register` got as far as
*complaining about the email address*, which means it had already passed the
Shumei/captcha check; `reset_password` was stopped by the captcha. The captcha
applies to password reset, not to registration.

## `shumei_verification` is an object, and it is required

Empty string, `null` and `[]` all fail. The shape, found by probing:

```json
"shumei_verification": { "rid": "<string>", "region": "<string>" }
```

Both members must be strings (`rid: 1` → 422 on `shumei_verification.rid`), and
unknown extra members are ignored rather than rejected. This is the Shumei SDK's
verification response — `rid` is its request id.

## The request bodies, verbatim from the bundle

`create_email_verification_code`:

```json
{ "email": "...", "turnstile_token": "...", "locale": "...",
  "shumei_verification": { "rid": "...", "region": "..." },
  "hcaptcha_token": "...", "device_id": "...", "scenario": "register" }
```

`create_sms_verification_code`:

```json
{ "locale": "...", "turnstile_token": "...", "shumei_verification": {...},
  "hcaptcha_token": "...", "device_id": "...", "scenario": "...",
  "mobile_number": "...", "ticket": "..." }
```

Three captcha mechanisms are wired in parallel — `turnstile_token`,
`hcaptcha_token`, `shumei_verification` — plus the AWS WAF token. Which one is
enforced depends on the endpoint and the risk score.

`register`, discovered by walking the validator until it stopped complaining:

```json
{ "region": "<cc>", "locale": "<locale>",
  "payload": { "email": "...", "email_verification_code": "...", "password": "..." } }
```

Note `payload` is **nested**, not flattened. The validator reports the outer
shape (`body.region, body.payload, body.locale`) until the outer shape is right,
and only then reports the inner one (`body.payload.email, ...`).

## What a login needs, and why re-mint is not a refresh

| flow | WAF | guest PoW | captcha | headless? |
|---|---|---|---|---|
| `POST /users/login` (password) | **yes** | no | — | no, without a captured WAF token |
| `POST /users/login_by_mobile_sms` | no | yes (difficulty 80000) | no | needs an SMS code |
| `POST /users/create_email_verification_code` → `check_email_code` | no | yes (difficulty 20) | `register` no, `reset_password` yes | needs the mailbox |

There is **no refresh endpoint**. The client bundle contains no call that renews
`userToken`; the public wrappers that claim to refresh simply call `_login()`
again with the stored password. `userToken` is a JWT with an `exp` claim. So
"re-mint" for DeepSeek means "authenticate again", and the only headless
authentication lanes are the ones above — none of which is a token refresh.

## `ds_session_id` is a red herring — do not implement a cookie jar for it

Every HTML response mints one:

```
set-cookie: ds_session_id=<32 hex>; Path=/; HttpOnly; Secure; SameSite=Strict
```

It is tempting to conclude that failing to resend it makes every request look
like a new session, and that this is why tokens die. It is not:

* only the **SPA catch-all** handler sets it — every JSON API response sets
  **no cookie at all** (measured: `/users/current`, `/users/create_guest_challenge`,
  `/chat/create_pow_challenge` → zero `set-cookie` headers);
* resending one does not preserve it — the next HTML response mints a fresh id
  anyway.

So it is a browser-tab identifier, not a credential, and the bridge does not need
it. Recorded here because it is a plausible fix that costs a day and does nothing.

## The transport is solved. Survival is not. — measured 2026-12-12

Everything above is protocol, and with a real account token the whole lane was
driven end to end from a datacenter IP:

```
1.  token        HTTP 200  code=0  ALIVE
    account      id=99a2b60e-… email=wa****94@gmail.com
1b. session      9295e45c-b102-40a2-ad03-8c9735708ac5
2.  challenge    difficulty=144000  target=/api/v0/chat/completion
3.  solved       answer=101444 in 71ms  self-verified=true
4.  chat         HTTP 200  assistant text: "PONG"   (1316ms end to end)
```

No login, no captcha, no AWS WAF token, no cookies. `tools/probe-ds-chat.js`
reproduces exactly that. The DeepSeek lane works.

Three minutes later the same token answered `{"code":40003,"msg":"Authorization
Failed"}` — three checks in a row, from a plain `GET /users/current`.

```
token captured   2026-12-12T03:44:56Z
live chat        ~2026-12-12T08:07Z     <- real assistant text
dead             2026-12-12T08:10Z     <- code 40003
```

So it lived ~4.5 h, and died within ~3 minutes of the chat. This is the same
shape as the earlier record (installed 21:28Z, revoked 21:32Z: ~4 minutes) and
the same shape as what the public projects complain about. **The request chain is
not the problem; the risk engine's opinion of who is asking is.**

### The region-mismatch theory is WRONG, and that matters

I assumed this host egresses from the US and that an Indian identity over a US
datacenter was the trigger. Measured, it is not:

```
$ curl -s http://ip-api.com/json/?fields=country,regionName,isp,hosting
{"country":"India","regionName":"Maharashtra","city":"Pune",
 "isp":"Microsoft Corporation","org":"Microsoft Azure Cloud (centralindia)",
 "hosting":true,"query":"13.71.3.106"}
```

So the token died with an **Indian identity over an Indian IP**, in the account's
own region. The identity and the geography already matched. Whatever the risk
engine objected to, it was not regional inconsistency.

That leaves the hypothesis that actually has evidence behind it:

**Egress class.** `hosting: true`, Azure, `centralindia`. Same ASN and same flag a
bot detector sees on any cloud VM. The earlier "US datacenter" note in this repo
described a *different* deployment (a Render box), not this one — and it also died
in ~4 minutes, so both observations point at the same thing: it is the datacenter
class, not the country.

### What is still unknown, and the two experiments that settle it

Now that survival is measurable, the question splits cleanly:

1. **Is it the chat, or just time?** Feed a fresh token to
   `probe-token-survival.js` with no activity and let it poll. If it dies on its
   own, the token has a lifetime and our requests are irrelevant. If it survives
   idle but dies within minutes of `probe-token-survival.js --exercise`, a real
   chat is what trips it — which points at the *device/identity* being new to a
   session the phone still holds, not at the IP.
2. **Does a residential Indian exit change the lifetime?** Same fresh-token test
   with `PROXY_LIST=<in>host:port:user:pass`. This is the only way to know whether
   paying for a residential exit would buy anything, and it costs nothing to test
   with a free trial or the free scraped pool.

`probe-token-survival.js` reports a duration for each, so the answer stops being
an anecdote.

## What the real browser sends — decoded from a live HAR (2026-12-14)

A 12 MB HAR with 373 entries, 84 of them API calls and 16 real completions. It
settles the question I could not answer from the bundle: which identity fields a
working session actually carries.

### The bug this found

`/api/v0/chat/completion` has a body field I did not know about:

```json
{"chat_session_id":"4957b035-…","parent_message_id":2,"model_type":null,
 "prompt":"what you doing","ref_file_ids":[],"thinking_enabled":false,
 "search_enabled":true,"action":null,"preempt":false,
 "shumei_device_id":"B<86 chars of base64>=="}   // 89 chars; value redacted
```

`shumei_device_id` is **89 characters — `"B"` + 88 chars of base64 ending `==`**,
and it is a **body field, not a header**. Constant across all 16 completions.

I had been putting the `smidV2` cookie value in that slot: 63 characters, a
*different Shumei product*. My client does send `shumei_device_id` when
configured — it was configured with the wrong string. A device id that does not
match the session is worse than none, because it says the device changed, which
is precisely the signal a risk engine revokes on. The account died 3 minutes
after the first completion. That is now the leading explanation, and it is
testable next time with a disposable account.

### Where the value comes from

The HAR contains the Shumei SDK call that produces it:

```
POST https://fp-it-acc.portal101.cn/deviceprofile/v4
{"appId":"default","organization":"P9usCUBauxft8eAmUXaZ","ep":"…","data":"…"}

-> {"code":1100,"detail":{"c":0,"deviceId":"JK2+HcGo5lhqlh+x8rViEpnY/…","t":0}}
```

So `shumei_device_id === "B" + detail.deviceId`. The organization id is
DeepSeek's (`P9usCUBauxft8eAmUXaZ`). `ep` and `data` are the SDK's own encrypted
payloads; the endpoint also rate-limits (the first call in the HAR answered
`code 1901 QPS Rate Limit`, the retry succeeded).

`lib/stealth.js` now validates the shape (`/^B[A-Za-z0-9+/]{86}==$/`) and
`lib/dsclient.js` **omits** the field rather than send a malformed one, with a
warning that names the real source.

### The rest of the diff, header by header

| header | browser | my client before | now |
|---|---|---|---|
| `x-client-version` | `2.10.2` | `2.10.0` | `2.10.2` |
| `accept-language` | `en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7` | `en-IN,en;q=0.9` | byte-exact |
| `x-device-id` | UUID, always | yes | yes |
| `x-device-model` | present, empty | yes | yes |
| `x-client-bundle-id` | `com.deepseek.chat` | yes | yes |
| `x-hif-leim` / `x-hif-dliq` | `<b64>=.<suffix>` | yes | yes |
| `shumei_device_id` (body) | 89 chars | 63-char cookie value | validated, else omitted |

Everything else already matched. `tools/analyse-har.js` and
`tools/extract-har-profile.js` make this a repeatable read; the profile it writes
(`.live-creds/deepseek-browser.json`, 0600) deliberately holds **no token** — a
profile file that also stores the credential is a loaded gun.

### Two more facts worth having

* **Cookies** on every API call: `smidV2`, `aws-waf-token`, `ds_session_id`,
  `.thumbcache_…`. So the WAF token really is carried around per session, and
  `ds_session_id` is sent back even though the JSON API never sets it.
* **`GET /users/current` echoes the token it was given** as `biz_data.token`
  (identical, not rotated) and answers with no `Set-Cookie`. Confirms there is no
  refresh handshake: the token is a stable server-side artefact for the session.
* The turn sequence is exactly: `chat_session/create` → `chat/create_pow_challenge`
  → `chat/completion` (SSE) → optional `chat/status`. `create_pow_challenge` was
  called 18 times for 16 completions, so the client also mints speculatively.

## RESULT — 2026-12-17: it was the identity

The account captured on 2026-12-14 is **still alive three days later** and still
answers (`"STILL-ALIVE"`), from the same Pune/Azure egress that killed the two
previous accounts inside ~3 minutes.

What changed between the accounts was nothing but identity:

| | dead accounts | surviving account |
|---|---|---|
| `shumei_device_id` (body) | 63-char `smidV2` cookie value | `"B"` + 88 base64, 89 chars |
| cookie jar | `smidV2` only | all four (`smidV2`, `aws-waf-token`, `ds_session_id`, `.thumbcache_…`) |
| `accept-language` | generated (`en-IN,en-GB;q=0.9,…`) | verbatim (`en-IN,en-US;q=0.9,en;q=0.8`) |
| `x-client-version` | `2.10.0` | `2.10.2` |

So the risk engine was never objecting to the datacenter IP, the PoW, or the WAF.
It was objecting to a client whose body device id disagreed with its own cookies —
"this device changed". Geography was a red herring: the egress was India and the
identity was `en_IN` on every attempt, including the ones that died.

Match the device, not the geography.
