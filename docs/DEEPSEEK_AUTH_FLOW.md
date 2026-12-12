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

## The one thing that is actually load-bearing and unmeasured

Everything above is protocol. The remaining risk is **account-level**: from a US
datacenter IP carrying an Indian Android identity, a working `userToken` was
revoked in **~4 minutes** (recorded 2026-12-08, before the WAF finding). Nothing
in the request chain was wrong; the token simply stopped working, and
`GET /users/current` is the only call that says so honestly (`code 40003`, served
with HTTP 200).

That is a risk-engine decision about *who appears to be asking*, not about our
crypto, and it is the last open question in the whole DeepSeek lane. It needs a
live account to measure, which is the next step.
