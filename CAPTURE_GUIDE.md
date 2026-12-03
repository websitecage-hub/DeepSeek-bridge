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
DevTools → Network → reproduce login + one chat → menu → **Export HAR** → upload:
```
curl -F "file=@deepseek.har" https://x0.at
```
paste the returned link. ⚠️ A HAR contains your **password** and **live token**. Before
uploading to a public host, delete the `password` field (and ideally the token), and
change your DeepSeek password afterward. Or skip the HAR — paths A/B already give me
what I need.

---

## Then (what happens next)
With `device_id` + `userToken` + these shapes I wire `lib/dsauth.js` (requests-only
login / MFA / trusted-device / refresh) and, in parallel, run the decisive test:
call `/users/login` from another machine with the same `device_id` → if it returns a
token (not `biz_code=14`), Render can re-login with password forever, no OTP, no
captcha, no browser.