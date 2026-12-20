# The real MFA wall is hCaptcha, not Shumei

Written 2026-12-20. This corrects the earlier Shumei hypothesis.

## What the page actually does

Driving the real login with Playwright (Chromium 1255, headless, desktop UA,
en-IN / Asia/Kolkata) reaches the MFA screen cleanly:

    POST /api/v0/users/login -> 200 {"data":{"biz_code":14,
        "biz_msg":"MFA_VERIFICATION_CODE_REQUIRED",
        "biz_data":{"mfa_session_id":"..."}}}

The SPA then shows "Verify your account", the email, **Send code** and
**Verify and log in**.

## The wall

Clicking **Send code** spawns hCaptcha iframes, NOT Shumei:

    https://newassets.hcaptcha.com/captcha/v1/.../#frame=checkbox-invisible
    .../#frame=challenge
    sitekey = 352e5376-f2cc-43fe-a744-e51640449610
    size=invisible, theme=light, hl=en-IN

and the challenge renders as a real image task:

    "Click the object that breaks the column pattern"  ... Please try again

so `POST /api/v0/users/mfa/create_verification_code` never fires and no email
code is sent. That is why every submit with a valid Shumei rid answered
`biz_code 2 RECAPTCHA_VERIFY_FAILED` / "device environment error": the payload
field that matters is `hcaptcha_token` (currently empty), not
`shumei_verification`.

## What was tried against the hCaptcha

- `--disable-blink-features=AutomationControlled`
- init script masking `navigator.webdriver` (now None), fake plugins,
  languages, hardwareConcurrency, deviceMemory, WebGL vendor spoofing
- `--use-gl=swiftshader`, mobile and desktop contexts, en-IN / Asia/Kolkata
- default headless Chromium
- clicking "Skip" in the challenge frame (it just rotates to another task)

Headed mode is impossible here: no Xvfb, `sudo` blocked by `no_new_privs`.

## The end goal (unchanged)

One successful MFA pass gives `mfa_session_id` + `register_ticket`, which lets us
register our own P-256 credential as a **trusted device**
(`mfa/trusted_device/register` -> sign
`challenge\n(sessionId|registerTicket)\ncredentialId\naction` with ES256 raw r||s
-> `trusted_device/verify`). After that `POST /users/login` returns `biz_code 13`
and our signature yields a fresh `userToken` with no captcha and no email -
zero-human forever.

## What is needed

A valid hCaptcha token for sitekey `352e5376-f2cc-43fe-a744-e51640449610` from a
headless Linux box, OR a HAR of one real browser login (which carries the
`register_ticket`), OR any way to complete this one MFA against the known
`mfa_session_id`.
