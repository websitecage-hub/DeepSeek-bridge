# LESSONS — the whole journey, and what made it work

Written 2026-12-21, after the self-healing loop went live. For the next session:
read this before touching anything.

---

## What we actually built

A single OpenAI-compatible endpoint over **two real accounts** (chat.deepseek.com
and chatgpt.com), hosted for $0 on Render, with **self-healing credentials**:

- DeepSeek: login → AWS WAF challenge solved in a Node `vm` → encrypted login body
  → email MFA (hCaptcha accessibility challenge + Gemini answers + Gmail IMAP code)
  → **trusted device** registered with our own P-256 key → every later login is
  `biz_code 13` → ES256 signature → fresh `userToken`, **no captcha, no email**.
- ChatGPT: session cookie → `GET /api/auth/session` → 2098-char RS256 access token
  (~10 days), remint in ~180 ms, chunked `.0`/`.1` cookies joined with no separator.
- `/app` — a minimal chat UI plus a live health panel (this file's sibling).

---

## The lessons that mattered

### 1. Read the error's *type*, not its message
DeepSeek never returns HTTP 401. `GET /users/current` answers **HTTP 200** with the
verdict in `code`: `0` ok, `40002` missing token, `40003` authorization failed.
`/chat/completion` answers `40303 CHALLENGE_REQUIRED` (captcha) — a *different*
door from `40003`. ChatGPT does the same trick: a dead session answers HTTP 200
with `{"error":"RefreshAccessTokenError"}`. **Never trust `res.ok`.** Every probe
in this repo checks the body code.

### 2. Verify which captcha you are actually fighting — look at the page
We spent hours solving **Shumei** `spatial_select` (pure-HTTP, CV, DES, PASS in
3–6 s) and every submit returned `biz_code 2 RECAPTCHA_VERIFY_FAILED`. The real
gate was **hCaptcha** (`newassets.hcaptcha.com`, sitekey `352e5376-…`), which
only showed up when we drove the real page with Playwright and watched the
network. **Open the actual page and look at the iframes before you build a solver.**

### 3. hCaptcha has an accessibility back door
hCaptcha's own **Accessibility Challenge** (⋮ menu → Accessibility Challenge)
turns the image task into **3 plain-text questions** ("What do you use to wash
your hair?" → shampoo). Those are trivially answerable by a text LLM. Flow:
`Playwright → menu → Accessibility Challenge → read the question → Gemini →
fill input.input-field → click Next/Verify`. This was the breakthrough.
Constraints: it must be fast (the challenge has a time window), and after the
third answer **do not click Verify again** — the click is already the submit;
just poll for the token.

### 4. A trusted device is the real prize, not the token
`POST /users/login` with `credential_id` returns `biz_code 13` + `mfa_challenge`.
Sign `challenge\nsessionId\ncredentialId\nverify` with **ES256 P-256, raw r‖s,
base64** (`dsaEncoding:'ieee-p1363'` in Node — the default DER is wrong), post
`/mfa/verify_signature {mfa_session_id, mfa_signature}` → fresh `userToken`.
Registering the device: `mfa_ticket` from `check_verification_code` →
`mfa/trusted_device/register` (SPKI DER base64, algorithm ES256) → sign
`challenge\nregisterTicket\ncredentialId\nregister` → `trusted_device/verify`.
**The ticket is consumed by the browser's own auto-registration** — abort
`**/mfa/trusted_device/**` with Playwright route interception so you can use it
yourself.

### 5. Device identity is three separate things — don't mix them
- `body.device_id` on login = `"B"` + 88-char Shumei id (89 chars). Wrong prefix
  → `biz_code 11 RISK_DEVICE_DETECTED`.
- `header x-device-id` = the browser's UUID (what the trusted device is bound to).
- `shumei_device_id` in the chat body = the 89-char value.
The old 63-char `smidV2` cookie is a *different* Shumei product — putting it in
the body got two accounts revoked in ~3 minutes. **Match the whole set.**

### 6. Don't hammer a risk gate
The 5× exit-rotation loop with no solver replayed the same flagged IP and raised
the account's risk score — it then failed from every IP for ~2 days. We now set
`LANE_CHALLENGE_ATTEMPTS=1` (fail fast). **A retry loop with nothing to rotate to
is not a retry — it is a risk signal.**

### 7. The browser is the ground truth for request shapes
The DeepSeek web bundle (`research/dswww/main.*.js`) gave exact endpoints and
bodies; the HAR confirmed real traffic. `credential_id` had to be added to the
login body for the signature branch — we learned that from the bundle. Use
Playwright's `route`/`request`/`response` events to capture what the page sends.

### 8. Secrets never touch the build context
`assemble.sh` copies the working tree, not the git index — it staged
`.live-creds/` and `data/state.json` (which holds the live token, device id and
Shumei id after a real run). Fixed with exclusions + guards (credential files,
credential-shaped strings, Shumei-shaped values, state.json). **A guard that
cannot fail is decoration** — prove it by injecting a leak into a scratch copy.

### 9. Operational traps
- `/tmp` is not persistent here; background jobs die with their shell.
- `DOCKER_BUILDKIT=0` is required on this box.
- Render free tier sleeps after ~15 min; one service × 24/7 ≈ 730 h fits the
  750 h/month quota exactly. Keep-alive: UptimeRobot ping `/health` every 5 min.
- Render logs: `?resource=<id>` (not `resourceId`).
- Render env changes do not auto-deploy; trigger a deploy.
- The `render` branch is the assembled build context — **push the assembled tree
  there**; the Dockerfile builds the Go sidecar statically.
- `x-device-id` on Render had to be the trusted device's UUID; the old
  `DEEPSEEK_DEVICE_ID` made `reloginLane` fail with `signature code=13`.
- Never retype a token — one wrong base64 char looks like a protocol bug.
- Don't source an env file containing a cookie; use `"$(cat file)"`.

### 10. Verify with a negative test
The stateless-relay bug test passed with the fix reverted (decoration). The rule:
**revert the fix and confirm the test fails** before believing it. Same for
mocks: a mock that answers 401 for a dead token hides that the real server
answers 200 + code.

### 11. The "usable:true" lie
The ChatGPT lane's `status()` only checks that a cookie exists — it said
`usable:true` while every turn 401'd (revoked OAuth grant). A dead session still
mints a structurally valid JWT. **Health must exercise the real credential**, or
at least say what it checks.

### 12. Small probes beat big theories
Every breakthrough came from a one-line probe: `GET /users/current`, the
`/diag/hif` reachability probe, the Playwright iframe dump, the IMAP debug
listing. Write the probe, look at the raw response, then reason.

### 13. Parallelize the research
The DeepSeek/hCaptcha/Shumei/account-creator repos were found by GitHub API
searches. Use code search + repo trees; the exact flow is often in one file.

---

## Runbook — when something breaks

| symptom | cause | fix |
|---|---|---|
| DeepSeek 40003 on `/users/current` | token expired | keepalive → `reloginLane` → signature; if the trusted device is gone, redo the one-time browser bootstrap |
| DeepSeek 40303 on completion | risk gate | fail fast (`LANE_CHALLENGE_ATTEMPTS=1`), wait ~2 days |
| `signature code=13` failed | wrong `x-device-id` or `credential_id` | use the trusted device's UUID (`DEEPSEEK_DEVICE_ID`) and its credential id |
| ChatGPT `token_revoked` | OAuth grant revoked | fresh browser login → new cookie jar (all cookies, incl. `oai-did`) |
| Render 502 | cold start (free tier) | ping `/health` every 5 min |
| `/app` 404 | `app.html` not in the image | re-assemble + push the `render` branch |
| Gmail IMAP auth fails | no app password / 2FA | Google App Password (16 chars); 2FA must be on |

## Where things live

- `bridge/` — DeepSeek lane (PoW, WAF solver, Shumei solver, `dsauth`, `dsclient`, `api_server`).
- `re_lab/` — ChatGPT lane, unified relay (`unified/relay.js`), `unified/app.html`, deploy.
- `render` branch — the assembled build context Render builds.
- `.trusted_device.json` — our P-256 key + credential id (also in Render env).
- `bridge/docs/SELF_HEALING.md`, `bridge/docs/MFA_HCAPTCHA.md`, `PROBLEM.md`, `BREAKTHROUGH.md`.
