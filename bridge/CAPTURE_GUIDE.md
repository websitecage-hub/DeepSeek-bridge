# CAPTURE_GUIDE — get device_id + userToken off a phone (fastest path)

## Why not a "MITM link"
A web page cannot read another origin's HTTPS traffic — the browser checks
DeepSeek's TLS certificate. To capture at the network layer you must install a proxy
CA on the device and route traffic through a proxy (PCAPdroid / Reqable / mitmproxy).
On a 2 GB phone with no PC that's slower and heavier than using the browser's own
DevTools. We don't need a full MITM — we need `device_id` + `userToken` + a couple of
request shapes, which the page already holds.

## Use email + password (recommended)
Log in with **email + password**, not Google. A password lets the bridge re-login
automatically later; Google-OAuth accounts often can't be refreshed headlessly.

---

## Fast path A — Android with DevTools (Kiwi Browser), ~3 min

1. Install **Kiwi Browser** (the on-device Chromium that has real DevTools). If it's
   gone from your store, any Chromium with on-device DevTools works, or use path B.
2. Open `https://chat.deepseek.com`, log in fully (email + password; grab the 6-digit
   email code from Gmail on the same phone).
3. Stay on the chat page. Open DevTools: menu (⋮) → **Developer tools** (or
   "Dev tools"). A console/network panel opens.
4. **Console** tab → paste this one line → Enter:
   ```js
   copy(JSON.stringify({token:localStorage.getItem('userToken'),keys:Object.keys(localStorage),dev:(()=>{try{return SMSdk.getDeviceId()}catch(e){return null}})()}))
   ```
   (If `copy` is missing: run the same without `copy(...)`, long-press the output, Copy.)
   Paste the result here.
5. **Network** tab → send one chat message ("hi") → find the request `users/login`
   (if present) or `auth_token/check_device` → tap it → **Payload** → copy the
   `device_id` value. This is the authoritative device_id.

## Fast path B — any browser, bookmarklet (~1 min)

Works in Chrome/Safari/whatever; no install.
1. Log in at `https://chat.deepseek.com`.
2. Create a bookmark of any page, then **edit its URL** to this (some browsers let you
   paste it; if the browser strips `javascript:`, type `java` first then paste the rest):
   ```
   javascript:(()=>{const o={token:localStorage.getItem('userToken'),keys:Object.keys(localStorage),dev:(()=>{try{return SMSdk.getDeviceId()}catch(e){return null}})()};const t=document.createElement('textarea');t.value=JSON.stringify(o,null,2);t.style.cssText='position:fixed;inset:0;width:100%;height:88%;z-index:2147483647;font:12px monospace';document.body.appendChild(t);t.select();const b=document.createElement('button');b.textContent='COPY';b.style.cssText='position:fixed;bottom:0;left:0;right:0;height:12%;z-index:2147483647;font:20px sans-serif';b.onclick=()=>{t.select();document.execCommand('copy');b.textContent='COPIED'};document.body.appendChild(b)})()
   ```
3. On the logged-in DeepSeek tab, open that bookmark → a box shows the JSON → tap COPY
   → paste here.

---

## What to send me
- `device_id` (the base64 blob) — required.
- `userToken` — required (paste in chat; it's a live session token).
- Optional but great: a HAR for full request shapes.

### Full HAR (optional, "capture everything")
DevTools → Network → reproduce login + one chat → menu → **Export HAR**.

Keep it local. Do **not** upload a HAR to a public paste/upload host: a HAR
contains your **password** and a **live token**, and uploading it hands both to
a third party (and to anyone who guesses the link). Earlier revisions of this
guide suggested exactly that — it was wrong.

Instead, sanitise it and hand it over locally:

```bash
node tools/sanitise-har.js deepseek.har          # -> deepseek.sanitised.har
```

The tool redacts header values (`Cookie`, `Authorization`, `x-hif-*`, ...) and
secrets embedded in request/response bodies (`password`, `userToken`,
`hcaptcha_token`, ...). It then **verifies by value** that nothing it redacted
survives anywhere in the output and refuses to write the file if anything does.

This matters more than it looks: the obvious "just delete the `password` field"
scrub does not work on a HAR. Header credentials live under a sibling `value`
field (`{name:"Cookie", value:"..."}`) and bodies are opaque strings, so a
key-based scrub misses both. An earlier draft of this guide recommended exactly
that and leaked the password, the session cookie and an `x-hif-leim` token. The
tool exists because the naive version was tested and failed.

Then move `deepseek.sanitised.har` into the repo/workspace by whatever private
channel you already use. If you would rather not share a HAR at all, skip it —
paths A/B above already carry everything the implementation needs.

If you ever *did* upload a HAR anywhere, rotate the DeepSeek password and
invalidate the session immediately.

---

## Then (what happens next)
With `device_id` + `userToken` + these shapes I wire `lib/dsauth.js` (requests-only
login / MFA / trusted-device / refresh) and, in parallel, run the decisive test:
call `/users/login` from another machine with the same `device_id` → if it returns a
token (not `biz_code=14`), Render can re-login with password forever, no OTP, no
captcha, no browser.