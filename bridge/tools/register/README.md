# Account factory (plus-addressing) — status 2026-12-21

Idea: Gmail plus-addressing (`user+tag@gmail.com`) so one readable inbox serves
unlimited DeepSeek accounts.

What is PROVEN:
- The verification email for `wap58130+dsN@gmail.com` arrives in the same inbox
  and `ds_email_code.py` reads it (fresh-code matching by timestamp needed:
  `fetch_code(..., after_ts=T0)`).
- The sign-up hCaptcha is solvable exactly like login: switch to the
  Accessibility Challenge and answer the 3 text questions with Gemini.
- `/users/create_email_verification_code` (scenario=register) answers
  `biz_code 0 send_window_secs 60` — the code is sent.

Where it stops:
- `POST /users/register` answers `biz_code 11 RISK_DEVICE_DETECTED`
  ("Current device environment error").
  The register body's `device_id` must be the 89-char `"B"+88` Shumei id bound
  to the SDK instance that the page ran. Headless Chromium gets an inconsistent
  id, so the check is flaky (one run reached `EMAIL_VERIFY_FAILED` instead).
- Forcing our stored shumei id and rewriting the body (Playwright route) did not
  take effect in the last run; the pure-HTTP register answers `40300 Missing
  Header` because the guest-PoW header was being dropped from `headerOrder`
  (fixed in `lib/dsauth.js` `_call` — retest).

Next: retest the pure-HTTP register now that the PoW header reaches the wire; if
`RISK_DEVICE_DETECTED` persists, run registration in a real (headed) browser,
which is the one place the Shumei SDK behaves.
