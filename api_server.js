#!/usr/bin/env node
/**
 * api_server.js — the public OpenAI-compatible surface (Render, Plane A).
 *
 * It never invents identity: it takes a token from the account registry and
 * speaks to DeepSeek through lib/dsclient.js (which egresses via the Go sidecar
 * with a residential proxy). If the DS lane is unhealthy it answers from the
 * fallback provider pool so the endpoint stays up.
 *
 * Endpoints: GET /healthz, GET /v1/models, POST /v1/chat/completions,
 *            POST /v1/messages (Anthropic-shaped).
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Readable } = require('stream');
const { DeepSeekClient } = require('./lib/dsclient');
const { Pacer, sleep } = require('./lib/stealth');
const proxypool = require('./lib/proxypool');
const { request: httpRequest, stream: httpStream } = require('./lib/dshttp');
const farm = require('./lib/proxyfarm');
const registry = require('./lib/registry');
const { HifManager } = require('./lib/hif');
const captchaSolver = require('./lib/captcha');
const { DeepSeekAuth } = require('./lib/dsauth');

// The chat frontend served at GET /app. Read once; a missing file must not
// take the API down, so it degrades to the JSON status body.
const APP_HTML = (() => {
  try { return fs.readFileSync(path.join(__dirname, 'public', 'app.html')); } catch { return null; }
})();

const PORT = Number(process.env.PORT || 8080);
const DS_BASE = process.env.DS_BASE || 'https://chat.deepseek.com/api/v0';
// Match the account's own locale/region (coherent fingerprint); overridable.
const DS_LOCALE = process.env.DEEPSEEK_LOCALE || 'en_IN';
const SIDECAR = process.env.SIDECAR
  ? parseEndpoint(process.env.SIDECAR)
  : { host: '127.0.0.1', port: 8787, profile: process.env.SIDECAR_PROFILE || 'chrome_android' };
const API_KEY = process.env.API_KEY || '';
// Admin control rides a SEPARATE secret. The public chat surface is meant to be
// keyless, but that also left /admin/* keyless: with no API_KEY set, authed()
// returned true for everything, so any stranger could list lanes, install one,
// or drive the login route. ADMIN_KEY locks the control plane without putting a
// key in front of the public endpoint.
const ADMIN_KEY = process.env.ADMIN_KEY || '';
// Pool-driven egress: each account gets a sticky residential proxy whose country
// matches the account (default India, matching the captured device's +5:30).
const PROXY_COUNTRY = process.env.DS_PROXY_COUNTRY === 'any' ? null : (process.env.DS_PROXY_COUNTRY || 'in');
const PROXY_TTL_MS = Number(process.env.DS_PROXY_TTL_MS || 10 * 60 * 1000);
const ROUTES = new Map(); // accountId -> { upstream, ts, attempt }
const pacer = new Pacer();
// How long a request may queue behind the account's single generation slot
// before it is served by the fallback provider instead.
const PACER_MAX_WAIT_MS = Number(process.env.PACER_MAX_WAIT_MS || 12000);
// Hard wall for one API call on the DeepSeek path. Past it the caller gets an
// answer from the fallback provider instead of an open socket.
const DS_TOTAL_BUDGET_MS = Number(process.env.DS_TOTAL_BUDGET_MS || 40000);
// When DeepSeek demands a captcha the whole account is gated, so retrying per
// request only adds latency. Park the lane for a while and answer from the
// fallback; one request probes again when the window ends.
const DS_CHALLENGE_COOLDOWN_MS = Number(process.env.DS_CHALLENGE_COOLDOWN_MS || 600000);
// A revoked token (40003) fails identically on every exit and cannot be fixed
// without a fresh login. Re-probing it every 15 minutes only taxes one caller,
// so park the lane for a while and let the fallback serve. The park is keyed to
// the token that caused it (see dsGatedFor), so installing a new token lifts it
// at once instead of leaving the bridge answering "revoked" for hours.
const DS_INVALID_COOLDOWN_MS = Number(process.env.DS_INVALID_COOLDOWN_MS || 30 * 60 * 1000);
// Password login is OFF by default. LOGIN_ALLOWED gates every login path (the
// admin endpoint included); DSAUTH_AUTO additionally allows automatic re-login
// after a 40003. Both are opt-in because each attempt pings the account
// owner's phone with a sign-in notification.
const LOGIN_ALLOWED = process.env.LOGIN_ALLOWED === '1';
const AUTO_LOGIN = LOGIN_ALLOWED && process.env.DSAUTH_AUTO === '1';
let DS_GATE_UNTIL = 0;
let DS_FAILS = 0;
let DS_GATE_TOKEN = null;   // the token whose death produced the current park
const dsGated = () => Date.now() < DS_GATE_UNTIL;
const DS_FAIL_THRESHOLD = Number(process.env.DS_FAIL_THRESHOLD || 3);

function clearDsGate(why) {
  if (!DS_GATE_UNTIL && !DS_FAILS && !DS_GATE_TOKEN) return;
  DS_GATE_UNTIL = 0; DS_FAILS = 0; DS_GATE_TOKEN = null;
  console.log('[gate] cleared' + (why ? ' (' + why + ')' : ''));
}

/** Park the whole lane for a revoked token, remembering which token it was. */
function noteInvalidToken(acct) {
  DS_GATE_TOKEN = (acct && acct.token) || null;
  DS_GATE_UNTIL = Date.now() + DS_INVALID_COOLDOWN_MS;
}

/**
 * The park is a verdict about one token, not about the deployment. The moment a
 * different token is installed -- a redeploy with a new DEEPSEEK_TOKEN, or
 * POST /admin/token -- the verdict is stale and must not keep answering
 * "revoked" for the rest of the cooldown.
 */
function dsGatedFor(acct) {
  if (!dsGated()) return false;
  const tok = acct && acct.token;
  if (tok && DS_GATE_TOKEN && tok !== DS_GATE_TOKEN) {
    clearDsGate('token replaced');
    return false;
  }
  return true;
}

/** Consecutive lane failures park DeepSeek so requests are not taxed by it. */
function noteDsFailure() {
  DS_FAILS++;
  if (DS_FAILS >= DS_FAIL_THRESHOLD) DS_GATE_UNTIL = Date.now() + DS_CHALLENGE_COOLDOWN_MS;
}
function noteDsSuccess() {
  DS_FAILS = 0;
  DS_GATE_UNTIL = 0;
  DS_GATE_TOKEN = null;
}

/** Race a promise against a deadline; the loser keeps running but is ignored. */
function withDeadline(promise, ms, label) {
  if (!ms) return promise;
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error(label + ' deadline exceeded'), { code: 'deadline' })), ms);
    timer.unref?.();
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}
const HIF = new Map();    // laneId -> HifManager


function hifFor(acct) {
  let m = HIF.get(acct.id);
  if (!m) { m = new HifManager({ initial: acct.hif || {} }); HIF.set(acct.id, m); }
  return m;
}
function persistHif(acct) {
  const m = HIF.get(acct.id);
  if (!m) return;
  const snap = m.snapshot();
  if (Object.keys(snap.values).length) {
    try { registry.updateLane(acct.id, { hif: snap.values }); } catch {}
  }
}

const reloginInFlight = new Map();
/** Re-login a dead lane from stored credentials (the autonomy loop). */
async function reloginLane(acct) {
  const creds = acct && acct.credentials;
  if (!creds || !creds.email || !creds.password) return null;
  if (reloginInFlight.has(acct.id)) return reloginInFlight.get(acct.id);
  const p = (async () => {
    try {
      const auth = new DeepSeekAuth({
        base: DS_BASE, sidecar: SIDECAR, upstream: upstreamFor(acct),
        // The trusted device is bound to the UUID that registered it, which is
        // not necessarily the UUID the chat lane uses. Keep them separate:
        // changing the chat lane's x-device-id is itself a device change and
        // raises the account's risk score.
        deviceId: process.env.DS_TRUSTED_DEVICE_ID || acct.deviceId,
        shumeiId: acct.shumeiId || process.env.DEEPSEEK_SHUMEI_ID || '',
        timezoneOffset: acct.timezoneOffset, cookies: acct.cookies,
        locale: acct.locale || DS_LOCALE,
      });
      const trustedCred = process.env.DS_TRUSTED_CREDENTIAL_ID || '';
      const r = await auth.loginAndDecide({
        email: creds.email, password: creds.password, deviceId: acct.deviceId,
        hif: hifFor(acct).headers(),
        ...(trustedCred ? { extra: { credential_id: trustedCred } } : {}),
      });
      // Trusted-device path: biz_code 13 means the account wants a signature,
      // not an emailed code. Sign the challenge with our P-256 key and get a
      // token back with no captcha and no email. This is what makes re-login
      // headless forever after one bootstrap.
      if (!r.token && r.signatureRequired && trustedCred && process.env.DS_TRUSTED_KEY_B64) {
        try {
          const bd = (r.raw && r.raw.data && r.raw.data.biz_data) || {};
          const sid = bd.mfa_session_id;
          const challenge = bd.mfa_challenge;
          if (sid && challenge) {
            const msg = `${challenge}\n${sid}\n${trustedCred}\nverify`;
            const key = crypto.createPrivateKey(Buffer.from(process.env.DS_TRUSTED_KEY_B64, 'base64'));
            const sig = crypto.sign('sha256', Buffer.from(msg, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }).toString('base64');
            const res = await auth._post('/users/mfa/verify_signature', { mfa_session_id: sid, mfa_signature: sig }, {});
            const tok = res.json && res.json.data && res.json.data.biz_data && res.json.data.biz_data.user && res.json.data.biz_data.user.token;
            if (tok) { r.token = tok; r.mode = 'signature'; }
          }
        } catch (e) {
          console.error('[auth] trusted-device sign failed: ' + String((e && e.message) || e).slice(0, 120));
        }
      }
      if (r.token) {
        acct.token = r.token;
        if (r.cookies && Object.keys(r.cookies).length) acct.cookies = { ...acct.cookies, ...r.cookies };
        registry.updateLane(acct.id, { token: r.token, cookies: acct.cookies });
        registry.reportSuccess(acct);
        console.log(`[auth] lane ${acct.id} re-logged in (${r.mode})`);
      } else {
        console.error(`[auth] lane ${acct.id} re-login failed: ${r.mode} code=${r.code} ${r.msg}`);
      }
      return r;
    } catch (e) {
      console.error(`[auth] lane ${acct.id} re-login error: ${e.message}`);
      return null;
    } finally {
      reloginInFlight.delete(acct.id);
    }
  })();
  reloginInFlight.set(acct.id, p);
  return p;
}

/**
 * Token keepalive. DeepSeek expires web sessions on its own schedule; the
 * refresh endpoint slides the expiry, and stored credentials can mint a new
 * token outright. This loop is what makes the deployment maintenance-free.
 */
const KEEPALIVE_HOURS = Number(process.env.TOKEN_KEEPALIVE_HOURS || 6);
async function keepaliveLanes() {
  try {
    await ensureRegistry();
    for (const pub of registry.listLanes()) {
      const acct = registry.getLane(pub.id);
      if (!acct || !acct.token) continue;
      try {
        const auth = new DeepSeekAuth({
          base: DS_BASE, sidecar: SIDECAR, upstream: upstreamFor(acct),
          deviceId: acct.deviceId,
          shumeiId: acct.shumeiId || process.env.DEEPSEEK_SHUMEI_ID || '',
          timezoneOffset: acct.timezoneOffset,
          cookies: acct.cookies, locale: acct.locale || DS_LOCALE,
        });
        // A keepalive has to be a *read*. Measured behaviour of the endpoint
        // this used to call: POST /users/refresh_token answers HTTP 200
        // {code:0} with an EMPTY body even for a token DeepSeek has already
        // revoked. So "keepalive ok (code=0)" was proof of nothing -- it
        // reported a dead lane as healthy right up until a visitor hit it.
        // GET /users/current is the only call that actually says 40003.
        const r = await auth.current({ token: acct.token, hif: hifFor(acct).headers() });
        if (r.code === 0) {
          console.log('[auth] keepalive ok (token verified alive)');
        } else if (r.code === 40003 || r.code === 40002) {
          noteInvalidToken(acct);
          markTokenDead(acct);
          console.error(`[auth] token rejected on keepalive (code ${r.code}: ${r.msg || 'no message'}); lane parked`);
          if (AUTO_LOGIN && acct.credentials) {
            const back = await reloginLane(acct).catch(() => null);
            if (back && back.token) clearDsGate('re-login');
            else console.error('[auth] no replacement token; lane parked');
          }
        } else {
          console.error(`[auth] keepalive inconclusive: status=${r.status} code=${r.code == null ? '?' : r.code} ${String(r.msg || '').slice(0, 120)}`);
        }
        // Rotation is opt-in and never implicit: a blind rotate on a live token
        // is how the bridge throws away the only credential it has.
        if (process.env.TOKEN_ROTATE === '1') {
          try {
            const rot = await auth.refresh({ token: acct.token, hif: hifFor(acct).headers() });
            if (rot.token && rot.token !== acct.token) {
              acct.token = rot.token;
              registry.updateLane(acct.id, { token: rot.token });
              console.log('[auth] token rotated and persisted');
            } else {
              console.log(`[auth] rotate returned no new token (code=${rot.code == null ? '?' : rot.code}); keeping current`);
            }
          } catch (e) {
            console.error('[auth] rotate failed:', String((e && e.message) || e).slice(0, 120));
          }
        }
      } catch (e) {
        console.error('[auth] keepalive error:', String((e && e.message) || e).slice(0, 120));
      }
    }
  } catch { /* registry not ready */ }
}

function parseEndpoint(s) {
  const [host, port] = String(s).replace(/^https?:\/\//, '').split(':');
  return { host, port: Number(port || 8787), profile: process.env.SIDECAR_PROFILE || 'chrome_android' };
}

function parseHostPort(s) {
  const [host, port] = String(s).replace(/^https?:\/\//, '').split(':');
  return { host, port: Number(port) };
}

// ---------------------------------------------------------------------------
// account registry (single-account bootstrap; multi-lane plugs in here)
// ---------------------------------------------------------------------------
function parseCookiesEnv(v) {
  if (!v) return null;
  const s = String(v).trim();
  if (!s) return null;
  if (s.startsWith('{')) { try { return JSON.parse(s); } catch { return null; } }
  const out = {};
  for (const part of s.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return Object.keys(out).length ? out : null;
}
function accountFromEnv() {
  const token = process.env.DEEPSEEK_TOKEN || '';
  const email = process.env.DEEPSEEK_EMAIL || '';
  const password = process.env.DEEPSEEK_PASSWORD || '';
  if (!token && !(email && password)) return null;
  return {
    id: process.env.DEEPSEEK_ACCOUNT || 'default',
    token,
    deviceId: process.env.DEEPSEEK_DEVICE_ID || '',
    shumeiId: process.env.DEEPSEEK_SHUMEI_ID || '',
    timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
    locale: DS_LOCALE,
    // WAF/CF clearance travels with the identity: aws-waf-token, ds_session_id,
    // cf_clearance, etc. (k=v; k=v or a JSON object).
    cookies: parseCookiesEnv(process.env.DEEPSEEK_COOKIES) || {},
    // Stored credentials let the lane mint a fresh token without a human when
    // DeepSeek signs the session out.
    credentials: email && password ? { email, password } : null,
    proxyOverride: process.env.DS_PROXY ? parseHostPort(process.env.DS_PROXY) : null,
  };
}

// One DeepSeek account answers roughly ten messages a minute before its rolling
// counter trips, so throughput scales with lanes, not with concurrency. Extra
// accounts go in DEEPSEEK_TOKENS (comma-separated userTokens) and, ideally,
// their own browser-minted DEEPSEEK_DEVICE_IDS: DeepSeek treats a device id as
// a hardware fingerprint and linking several accounts to one is exactly what
// the risk engine looks for.
function deriveDeviceId(token) {
  const h = crypto.createHash('sha256').update(String(token)).digest('hex');
  return [h.slice(0, 8), h.slice(8, 12), '4' + h.slice(13, 16),
    ((parseInt(h[16], 16) & 0x3) | 0x8).toString(16) + h.slice(17, 20), h.slice(20, 32)].join('-');
}

function accountsFromEnv() {
  const out = [];
  const base = accountFromEnv();
  if (base) out.push(base);
  const tokens = String(process.env.DEEPSEEK_TOKENS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const devices = String(process.env.DEEPSEEK_DEVICE_IDS || '').split(',').map((s) => s.trim());
  const shumeis = String(process.env.DEEPSEEK_SHUMEI_IDS || '').split(',').map((s) => s.trim());
  tokens.forEach((token, i) => {
    const id = 'lane' + (i + 2);
    if (out.some((a) => a.id === id || a.token === token)) return;
    out.push({
      ...(base || {}),
      id,
      token,
      deviceId: devices[i] || deriveDeviceId(token),
      shumeiId: shumeis[i] || (base ? base.shumeiId : '') || '',
      credentials: null,
      proxyOverride: base ? base.proxyOverride : null,
      timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
      locale: DS_LOCALE,
      // NEVER inherit the base lane's cookie jar: a new token with the aged
      // account's smidV2/aws-waf-token is a device mismatch and DeepSeek signs
      // the session out (40003 "signed out"). Each lane gets its own identity.
      cookies: {},
    });
  });
  return out;
}

/**
 * The env lane is only a bootstrap seed. After the first boot the persisted
 * registry (local file / private Gist) is authoritative, so a restarted Render
 * instance rehydrates every lane together with its mute/dead state.
 */
let registryReady = null;
function ensureRegistry() {
  if (!registryReady) {
    const seeds = accountsFromEnv();
    registryReady = registry.init({ bootstrap: seeds });
  }
  return registryReady;
}

/** Pick the next lane that is currently allowed to serve. */
async function pickAccount() {
  await ensureRegistry();
  return registry.pickLane();
}

/**
 * Token liveness for /healthz. GET /users/current is the cheapest definitive
 * probe: code 0 = alive, 40003 = revoked/expired, 40002 = no token sent.
 * Cached for 60s so a health poller cannot hammer DeepSeek.
 */
let TOKEN_CHECK = { at: 0, id: null, data: null };
/** Record a revoked token on the lane so /healthz and /admin/lanes agree. */
function markTokenDead(acct) {
  if (!acct) return;
  const err = Object.assign(new Error('INVALID_TOKEN 40003'), { name: 'TokenInvalid', code: '40003' });
  try { registry.reportFailure(acct, err); } catch { /* registry not ready */ }
}
async function tokenStatus(acct) {
  if (!acct) return null;
  if (TOKEN_CHECK.id === acct.id && Date.now() - TOKEN_CHECK.at < 60_000) return TOKEN_CHECK.data;
  let data;
  const probe = async (client) => {
    const r = await client.whoami();
    const j = (r && r.json) || {};
    // DeepSeek reports an auth failure as a top-level `code` (40003) but wraps
    // most other outcomes in data.biz_code. Reading only the top level made a
    // biz_code:40003 body look like a success.
    const biz = j.data ? (j.data.biz_code != null ? j.data.biz_code : j.data.bizCode) : null;
    const code = Number(biz != null ? biz : j.code);
    const okCode = (Number.isFinite(code) ? code : 0) === 0;
    return okCode && r.status < 400
      ? { valid: true, code: 0 }
      : { valid: false, code: Number.isFinite(code) ? code : null, msg: String(j.msg || (j.data && j.data.biz_msg) || r.text || '').slice(0, 80) };
  };
  const work = (async () => {
    try {
      return await probe(clientFor(acct));
    } catch (e) {
      // No exit, or the exit failed before DeepSeek answered: ask directly so
      // /healthz can still distinguish a dead token from a dead proxy.
      if (!/token|40003|auth/i.test(String((e && e.message) || e))) {
        return await probe(new DeepSeekClient({
          token: acct.token, deviceId: acct.deviceId, timezoneOffset: acct.timezoneOffset,
          locale: acct.locale || DS_LOCALE, cookies: acct.cookies || null, base: DS_BASE,
        }));
      }
      throw e;
    }
  })();
  try {
    // Render's health check must never wait on a slow proxy handshake. The
    // probe keeps running in the background and updates the cache when it lands.
    work.then((d) => { TOKEN_CHECK = { at: Date.now(), id: acct.id, data: d }; }).catch(() => {});
    data = await Promise.race([
      work,
      new Promise((resolve) => setTimeout(() => resolve(TOKEN_CHECK.data || { valid: null, pending: true }), 2500).unref()),
    ]);
  } catch (e) {
    data = { valid: false, error: String((e && e.message) || e).slice(0, 140) };
  }
  TOKEN_CHECK = { at: Date.now(), id: acct.id, data };
  return data;
}

/**
 * Resolve the egress for an account.
 *
 * DEFAULT IS `direct`, and that is a measured decision, not a shortcut.
 *
 * We ran the two targets against four egresses, four rounds each, every gate
 * every round (re_lab/harness/egress/egress-probe.js --repeat):
 *
 *   direct (datacenter)       API lanes open 100%, answered 100%, p50 135 ms
 *   Orange Cameroon (res.)                     83%            85%     2101 ms
 *   PT iForte                                  75%            65%     7744 ms
 *   China Telecom Global                       25%            95%     1543 ms
 *
 * `direct` was the only egress that answered EVERY gate in EVERY round. The
 * free residential exits drop 15-35% of requests and are ~16x slower, and the
 * survivors sit in the wrong country for an India-localised account - which
 * manufactures exactly the login-IP/use-IP contradiction the stealth layer
 * exists to avoid.
 *
 * The transport reason it works: both targets confine their bot-management
 * challenge (Cloudflare on chatgpt.com, AWS WAF on chat.deepseek.com) to
 * DOCUMENT navigation. Every JSON API lane we actually use stays open from a
 * datacenter IP. We never load a document.
 *
 * A proxy is therefore opt-in: set DS_EGRESS=proxy (or DS_PROXY) and it is
 * used, because a caller who configures one has a reason we cannot see.
 * An explicit DS_PROXY always wins.
 */
function upstreamFor(acct) {
  const mode = process.env.DS_EGRESS || 'direct';        // direct | hybrid | proxy
  if (process.env.DS_NO_PROXY === '1' || mode === 'direct') return null;
  if (acct.proxyOverride) return acct.proxyOverride;      // explicit DS_PROXY wins
  const now = Date.now();
  const r = ROUTES.get(acct.id);
  if (r && now - r.ts < PROXY_TTL_MS) return r.upstream;
  const attempt = r ? r.attempt : 0;
  // Render sits next door to DeepSeek, so the first attempt goes direct and is
  // fast. Once it fails, rotateProxy() bumps attempt and the retry leaves via a
  // residential exit, which is what the account's risk profile expects.
  if (mode === 'hybrid' && attempt === 0) {
    ROUTES.set(acct.id, { upstream: null, ts: now, attempt });
    return null;
  }
  let upstream = null;
  try {
    // The farm rejects datacenter exits and exits the targets refused. No
    // verified residential exit -> null, and the caller goes direct. It does
    // NOT fall back to another provider: there is no other provider.
    const key = acct.id + (attempt ? '#' + attempt : '');
    const p = farm.pick(key);
    if (p) upstream = { host: p.host, port: p.port, exitIp: p.exitIp, isp: p.isp, countryCode: p.countryCode, proxy: p.proxy };
  } catch { /* farm unavailable -> direct */ }
  ROUTES.set(acct.id, { upstream, ts: now, attempt });
  return upstream;
}
function rotateProxy(acct, cooldownMs) {
  const r = ROUTES.get(acct.id);
  if (r && r.upstream && r.upstream.proxy) farm.markFailure(r.upstream.proxy, cooldownMs);
  ROUTES.set(acct.id, { upstream: null, ts: 0, attempt: (r ? r.attempt : 0) + 1 });
}
/** Record a successful turn on both the lane and the exit proxy. */
function laneSuccess(acct) {
  noteDsSuccess();
  registry.reportSuccess(acct);
  const r = ROUTES.get(acct.id);
  if (r && r.upstream && r.upstream.proxy) farm.markSuccess(r.upstream.proxy);
}

function clientFor(acct) {
  const upstream = upstreamFor(acct);
  // Only proxy-only deployments refuse a direct attempt. In hybrid mode the
  // first attempt is deliberately direct (upstreamFor returns null for
  // attempt 0), so the invariant must not fire there.
  const directAllowed = process.env.ALLOW_DIRECT === '1'
    || process.env.DS_NO_PROXY === '1'
    || process.env.PROXY_FARM === '0'
    || (process.env.DS_EGRESS || 'direct') === 'direct'    // the default: direct is the lane
    || (process.env.DS_EGRESS || 'direct') === 'hybrid';
  if (!upstream && !directAllowed) {
    throw Object.assign(new Error('no verified residential proxy available'), { code: 'no_proxy', status: 503 });
  }
  return new DeepSeekClient({
    token: acct.token, deviceId: acct.deviceId, shumeiId: acct.shumeiId, timezoneOffset: acct.timezoneOffset,
    locale: acct.locale || DS_LOCALE,
    cookies: acct.cookies || null,
    upstream, sidecar: SIDECAR, base: DS_BASE,
    hif: hifFor(acct),
  });
}

/** Run a lane operation, retrying transport failures with backoff. */
async function withRetry(acct, fn) {
  const transportBudget = Number(process.env.LANE_TRANSPORT_ATTEMPTS || 3);
  // An hCaptcha challenge is per exit IP, not per account: the same turn from a
  // different residential exit usually goes straight through. Rotate and retry.
  const challengeBudget = Number(process.env.LANE_CHALLENGE_ATTEMPTS || 5);
  let transport = 0;
  let challenge = 0;
  let busy = 0;
  let busyServer = 0;
  let rateLimited = 0;
  const BUSY_ATTEMPTS = Number(process.env.LANE_BUSY_ATTEMPTS || 4);
  const RATE_ATTEMPTS = Number(process.env.LANE_RATE_ATTEMPTS || 3);
  let lastErr;
  while (true) {
    try {
      return await fn();
    } catch (e) {
      lastErr = e;
      const msg = String((e && e.message) || e);
      // A revoked token fails identically on every exit. Rotating would only
      // burn healthy proxies, so either re-login (when credentials are stored)
      // or surface it immediately.
      if ((e && e.name === 'TokenInvalid') || /40003|INVALID_TOKEN|signed out/i.test(msg)) {
        if (AUTO_LOGIN && acct && acct.credentials) {
          const r = await reloginLane(acct);
          if (r && r.token) return await fn();
        }
        throw e;
      }
      // DeepSeek runs one generation per account. A burst can still land on a
      // session that is finishing, and the server answers parallel_chat_limit.
      // That is a "wait and replay", not a failed turn: retry it in place
      // without touching the exit.
      if ((e && e.code === 'parallel_chat_limit') || /deepseek busy/i.test(msg)) {
        if (busy + 1 < BUSY_ATTEMPTS) {
          busy++;
          const wait = 1200 * busy + Math.floor(Math.random() * 600);
          console.error(`[api] account busy (one live generation); waiting ${wait}ms, retry ${busy + 1}/${BUSY_ATTEMPTS}`);
          await sleep(wait);
          continue;
        }
        throw e;
      }
      // Server-side load: a couple of seconds is enough, and it must not cost
      // the lane an exit.
      if ((e && e.code === 'server_busy') || /server busy|busy hai/i.test(msg)) {
        if (busyServer + 1 < 3) {
          busyServer++;
          const wait = 2000 * busyServer + Math.floor(Math.random() * 800);
          console.error(`[api] upstream busy; waiting ${wait}ms, retry ${busyServer + 1}/3`);
          await sleep(wait);
          continue;
        }
        throw e;
      }
      // The per-account message counter. Replaying too soon just extends the
      // penalty, so back off in seconds, not milliseconds.
      if ((e && e.code === 'rate_limit_frequent') || /too frequent|zyada aa rah/i.test(msg)) {
        if (rateLimited + 1 < RATE_ATTEMPTS) {
          rateLimited++;
          // Measured: the window clears in about 55 s and probing during it
          // neither helps nor extends it. One wait that covers the window beats
          // two that only graze its edge.
          const wait = 48000 + Math.floor(Math.random() * 6000);
          console.error(`[api] message counter hit; waiting ${Math.round(wait / 1000)}s, retry ${rateLimited + 1}/${RATE_ATTEMPTS}`);
          await sleep(wait);
          continue;
        }
        throw e;
      }
      const isChallenge = (e && e.name === 'ChallengeRequired') || /40303|CHALLENGE_REQUIRED|hCaptcha|captcha/i.test(msg);
      if (isChallenge && challenge + 1 < challengeBudget) {
        challenge++;
        // Without a solver the challenge can never be answered, so replaying on
        // the same exit only deepens the risk score. The gate is scored per
        // device + egress, so the one move that can change the outcome is a
        // different exit; with a solver configured, retry on the same one
        // because the hCaptcha token is bound to it.
        const solverReady = (() => { try { return captchaSolver.available(); } catch { return false; } })();
        if (solverReady) {
          console.error(`[api] exit challenged; solving on the same exit (${challenge + 1}/${challengeBudget})`);
          await sleep(300 + Math.floor(Math.random() * 400));
        } else {
          console.error(`[api] exit challenged and no solver; rotating exit (${challenge + 1}/${challengeBudget})`);
          rotateProxy(acct, Number(process.env.PROXY_CHALLENGE_COOLDOWN_MS || 180000));
        }
        continue;
      }
      if (isTransportError(e) && transport + 1 < transportBudget) {
        transport++;
        console.error(`[api] lane transport error (${msg.slice(0, 90)}); retry ${transport + 1}/${transportBudget}`);
        rotateProxy(acct, Number(process.env.PROXY_TRANSPORT_COOLDOWN_MS || 600000));
        await sleep(400 * transport + Math.floor(Math.random() * 250));
        continue;
      }
      // The challenge survived every retry: the account is gated, not the exit.
      if (isChallenge) {
        DS_GATE_UNTIL = Date.now() + DS_CHALLENGE_COOLDOWN_MS;
        console.error(`[api] DeepSeek is captcha-gating this account; fallback only for ${Math.round(DS_CHALLENGE_COOLDOWN_MS / 60000)}m`);
      }
      // A dead token can be refreshed from stored credentials without a human.
      if (AUTO_LOGIN && acct && acct.credentials) {
        const c = registry.classify(e);
        if (c.kind === 'dead') {
          const r = await reloginLane(acct);
          if (r && r.token) return await fn();
        }
      }
      throw e;
    }
  }
}
function isChallengeError(e) {
  return !!(e && (e.name === 'ChallengeRequired' || /40303|CHALLENGE_REQUIRED|captcha/i.test(String(e.message || ''))));
}
function isTransportError(e) {
  if (!e) return false;
  if (e.status === 403 || e.status === 429 || e.status >= 500) return true;
  return /timeout|ECONNRESET|ECONNREFUSED|socket|CONNECT|upstream|EPIPE|EAI_AGAIN|network|HTTP 202|no session/i.test(String(e.message || ''));
}

// conversationId -> { accountId, sessionId, lastResponseId, history }
const sessions = new Map();
const MAX_SESSIONS = Number(process.env.MAX_SESSIONS || 5000);

/**
 * A session is reusable only when the caller names it. Anonymous callers get no
 * shared session: the old `'anon'` key made every parallel request chain onto
 * one DeepSeek conversation, so replies interleaved and some came back empty.
 */
function sessionKey(body) {
  return body.conversation_id || body.session_id || body.user || null;
}
function pruneSessions() {
  if (sessions.size <= MAX_SESSIONS) return;
  const drop = sessions.size - MAX_SESSIONS;
  let i = 0;
  for (const k of sessions.keys()) { sessions.delete(k); if (++i >= drop) break; }
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------
function sendJson(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b) });
  res.end(b);
}

// ---------------------------------------------------------------------------
// Fallback upstream (OpenAI-compatible): keeps the endpoint alive when the
// DeepSeek lane is soft-blocked (HTTP 202), revoked, or muted.
// ---------------------------------------------------------------------------
function anthropicToOpenAI(body) {
  const messages = [];
  if (typeof body.system === 'string' && body.system) messages.push({ role: 'system', content: body.system });
  for (const m of body.messages || []) {
    if (!m || !m.role) continue;
    let content = m.content;
    if (Array.isArray(content)) content = content.map((p) => (typeof p === 'string' ? p : (p && p.text) || '')).join('');
    messages.push({ role: m.role, content: String(content == null ? '' : content) });
  }
  return messages;
}

/**
 * Turn an upstream failure into an HTTP status the caller can act on:
 * 401 = token dead (needs a new DEEPSEEK_TOKEN), 502 = anything else.
 */
function upstreamError(e) {
  const name = (e && e.name) || '';
  const msg = String((e && e.message) || e);
  if (name === 'TokenInvalid' || /40003/.test(msg)) {
    return { status: 401, body: { error: { message: msg, type: 'invalid_token', code: 'token_revoked' } } };
  }
  if (name === 'EmptyCompletion') {
    return { status: 502, body: { error: { message: msg, type: 'upstream_error', code: 'empty_completion' } } };
  }
  if (name === 'ChallengeRequired' || /challenge|hcaptcha|captcha/i.test(msg)) {
    return { status: 502, body: { error: { message: msg, type: 'captcha_required', code: 'challenge_required' } } };
  }
  if ((e && e.code === 'rate_limit_frequent') || /too frequent|zyada aa rah|rate.?limit/i.test(msg)) {
    return { status: 429, body: { error: { message: 'DeepSeek account is at its message-rate ceiling; retry shortly', type: 'rate_limit_error', code: 'rate_limited' } } };
  }
  return { status: 502, body: { error: { message: msg, type: 'upstream_error' } } };
}

/**
 * No lane can serve. Distinguish "never configured" from "all tokens dead",
 * because the fix is completely different for the caller.
 */
function noLane(res, anthropic = false) {
  let hint = 'all lanes muted/dead or none configured';
  let code = 'no_lane';
  try {
    const s = registry.status();
    const lanes = (s && s.lanes) || [];
    if (lanes.length && lanes.every((l) => l.last_error === 'token_dead')) {
      hint = 'the DeepSeek token is revoked/expired — set a fresh DEEPSEEK_TOKEN and redeploy';
      code = 'token_revoked';
    }
  } catch { /* registry not ready */ }
  if (TOKEN_CHECK.data && TOKEN_CHECK.data.valid === false
      && (TOKEN_CHECK.data.code === 40003 || TOKEN_CHECK.data.code === 40002)) {
    hint = 'the DeepSeek token is revoked/expired — set a fresh DEEPSEEK_TOKEN (localStorage "userToken") and redeploy';
    code = 'token_revoked';
  }
  const message = `no DeepSeek lane available (${hint})`;
  // The STATUS has to follow the CAUSE, or the same condition answers two
  // different things depending on which path noticed it first. mappedError()
  // documents "401 = token dead, 502 = anything else"; this function used to
  // break that by answering 503 for a dead token, so `/v1/chat/completions`
  // returned 401 mid-request but 503 when the lane was already parked.
  //
  //   401 token_revoked  - retrying is pointless, a human has to install a token
  //   503 no_lane        - nothing configured, or every lane is muted for now
  const status = code === 'token_revoked' ? 401 : 503;
  if (anthropic) return sendJson(res, status, { type: 'error', error: { type: 'api_error', message, code } });
  return sendJson(res, status, { error: { message, type: code } });
}
function readBody(req) {
  return new Promise((resolve) => {
    let d = '';
    req.on('data', (c) => { d += c; if (d.length > 8 << 20) req.destroy(); });
    req.on('end', () => { try { resolve(d ? JSON.parse(d) : {}); } catch { resolve({}); } });
  });
}
function authed(req) {
  if (!API_KEY) return true;
  const h = req.headers['authorization'] || '';
  return h === `Bearer ${API_KEY}` || h === API_KEY;
}

/**
 * Control-plane auth. FAILS CLOSED.
 *
 * This used to `return true` when ADMIN_KEY was unset, on the reasoning that a
 * local run should not need a key. That is the wrong default for a service that
 * deploys to a public URL: it means the box is live for however long it takes
 * someone to notice ADMIN_KEY was never set, and /admin/token installs an
 * account token, /admin/lanes reveals the lane inventory, and the login route
 * is reachable. An unauthenticated control plane is a far worse failure than a
 * local run that needs one extra env var — and the test suite already asserted
 * the 401 this now actually returns.
 *
 * If you need a keyless control plane for a local run, set ADMIN_KEY to
 * anything you like and send it; that is one line, and it is deliberate.
 */
function adminAuthed(req) {
  if (!ADMIN_KEY) return false;
  const h = req.headers['authorization'] || req.headers['x-admin-key'] || '';
  return h === `Bearer ${ADMIN_KEY}` || h === ADMIN_KEY;
}

// ---------------------------------------------------------------------------
// OpenAI chat
// ---------------------------------------------------------------------------
function contentText(m) {
  if (!m) return '';
  if (typeof m.content === 'string') return m.content;
  if (Array.isArray(m.content)) {
    return m.content.map((p) => (typeof p === 'string' ? p : (p && (p.text || p.content)) || '')).join('');
  }
  return '';
}
/** Last user message, used only as a fallback when a turn carries no new text. */
function lastUserPrompt(messages = []) {
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messages[i] && messages[i].role === 'user') return contentText(messages[i]);
  }
  return '';
}
/**
 * Flatten the whole conversation into one DeepSeek prompt. The web API takes a
 * single prompt per turn, so a stateless caller's history has to travel inside
 * that prompt; dropping it (the old behaviour) made every turn amnesiac.
 */
function transcript(messages = [], systemText = '') {
  const parts = [];
  if (systemText) parts.push('[System]\n' + systemText);
  for (const m of messages) {
    const text = contentText(m).trim();
    if (!text) continue;
    const who = m.role === 'assistant' ? 'Assistant' : m.role === 'system' ? 'System' : 'User';
    parts.push('[' + who + ']\n' + text);
  }
  return parts.join('\n\n');
}
function historyOf(messages = []) {
  return messages.map((m) => ({ role: m.role, text: contentText(m) }));
}
function prefixMatches(messages, history) {
  if (!Array.isArray(history) || !history.length) return false;
  if (messages.length < history.length) return false;
  for (let i = 0; i < history.length; i++) {
    if (messages[i].role !== history[i].role || contentText(messages[i]) !== history[i].text) return false;
  }
  return true;
}
/** New user text after the already-sent prefix (the assistant echo is skipped). */
function tailUserText(messages = [], from = 0) {
  const out = [];
  for (let i = from; i < messages.length; i++) {
    if (messages[i] && messages[i].role === 'user') {
      const t = contentText(messages[i]);
      if (t) out.push(t);
    }
  }
  return out.join('\n\n');
}
function estimateTokens(s) {
  return s ? Math.max(1, Math.ceil(String(s).length / 4)) : 0;
}

class EmptyCompletion extends Error {
  constructor(msg) {
    super(msg ? `upstream returned an empty completion (${msg})` : 'upstream returned an empty completion');
    this.name = 'EmptyCompletion';
    this.status = 502;
  }
}

/**
 * Run one turn on a lane.
 *
 * Named conversations (`conversation_id`/`session_id`/`user`) keep their DS
 * session and chain `parent_message_id`, sending only the new user text.
 * Anonymous callers get a private one-shot session seeded with the full
 * transcript, so concurrent requests can never share or poison a conversation.
 * An empty upstream stream is retried once on a fresh session.
 */
async function runTurn(acct, key, { messages, systemText = '', opts }) {
  const persistent = !!key;
  // 2 rounds for an empty stream, plus headroom for "a message is being
  // generated" (DeepSeek's one-live-generation limit), which clears on its own.
  for (let attempt = 0; attempt < 4; attempt++) {
    const client = clientFor(acct);
    let s = persistent && attempt === 0 ? sessions.get(key) : null;
    if (s && s.accountId !== acct.id) s = null;

    let prompt;
    if (s && s.sessionId && s.lastResponseId && prefixMatches(messages, s.history)) {
      prompt = tailUserText(messages, s.history.length) || lastUserPrompt(messages);
    } else {
      s = null;
      prompt = transcript(messages, systemText);
    }
    if (!prompt.trim()) throw Object.assign(new Error('no user message in `messages`'), { status: 400 });

    if (!s) {
      s = { accountId: acct.id, sessionId: await client.createSession(), lastResponseId: null, history: [] };
      if (persistent) { sessions.set(key, s); pruneSessions(); }
    }

    const deltas = [];
    try {
      for await (const d of client.completion({
        sessionId: s.sessionId, prompt, modelType: opts.modelType,
        thinking: opts.thinking, search: opts.search, refFileIds: opts.refFileIds,
        parentMessageId: s.lastResponseId || null,
        onReady: (r) => { if (r && r.response_message_id != null) s.lastResponseId = r.response_message_id; },
      })) deltas.push(d);
    } catch (e) {
      if (!e || e.code !== 'parallel_chat_limit') throw e;
      if (persistent) sessions.delete(key);
      if (attempt >= 3) throw new EmptyCompletion(e.message);
      const waitMs = 1500 + attempt * 1200 + Math.floor(Math.random() * 900);
      console.error(`[api] deepseek busy (one live generation); waiting ${waitMs}ms`);
      await sleep(waitMs);
      continue;
    }

    if (deltas.some((d) => d.content || d.reasoning)) {
      s.history = historyOf(messages);
      return { deltas, prompt };
    }
    // Empty stream: drop the (possibly wedged) session and retry from scratch.
    if (persistent) sessions.delete(key);
    if (attempt === 1) throw new EmptyCompletion();
  }
  throw new EmptyCompletion();
}

// Map request options onto DeepSeek's web-UI toggles.
//   deep_think / thinking      -> thinking_enabled   (the "DeepThink" button)
//   search / web_search        -> search_enabled     (the "Search" button)
//   file_ids / ref_file_ids    -> ref_file_ids       (uploaded files, parsed server-side)
//   model_type                 -> model_type
function laneOptions(body, model) {
  const thinking = body.deep_think != null ? !!body.deep_think
    : body.thinking != null ? !!body.thinking
    : /reason|think/.test(model);
  const search = !!(body.search != null ? body.search : (body.web_search != null ? body.web_search : (body.search_enabled != null ? body.search_enabled : true)));
  const modelType = body.model_type || 'default';
  const refFileIds = body.file_ids || body.ref_file_ids || [];
  return { thinking, search, modelType, refFileIds: Array.isArray(refFileIds) ? refFileIds : [] };
}

async function handleChat(req, res) {
  if (!authed(req)) return sendJson(res, 401, { error: { message: 'unauthorized' } });
  const body = await readBody(req);
  const acct = await pickAccount();
  if (!acct) return noLane(res);

  if (dsGatedFor(acct)) return noLane(res);
  // A revoked token is already known: do not pay for the retry dance again.
  if (TOKEN_CHECK.data && TOKEN_CHECK.data.valid === false
      && (TOKEN_CHECK.data.code === 40003 || TOKEN_CHECK.data.code === 40002)) {
    noteInvalidToken(acct);
    markTokenDead(acct);
    return noLane(res);
  }

  const model = body.model || 'deepseek-chat';
  const opts = laneOptions(body, model);
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const key = sessionKey(body);
  const stream = !!body.stream;
  const id = 'chatcmpl-' + crypto.randomBytes(12).toString('hex');
  const created = Math.floor(Date.now() / 1000);

  try {
    const { deltas: result, prompt } = await withDeadline(pacer.run(acct.id, () => withRetry(acct, () =>
      runTurn(acct, key, { messages, opts })), { maxWaitMs: PACER_MAX_WAIT_MS }), DS_TOTAL_BUDGET_MS, 'deepseek lane');
    laneSuccess(acct);
    persistHif(acct);

    if (!stream) {
      let content = ''; let reasoning_content = '';
      for (const d of result) { if (d.content) content += d.content; if (d.reasoning) reasoning_content += d.reasoning; }
      const msg = { role: 'assistant', content };
      if (reasoning_content) msg.reasoning_content = reasoning_content;
      const pt = estimateTokens(prompt);
      const ct = estimateTokens(content + reasoning_content);
      return sendJson(res, 200, {
        id, object: 'chat.completion', created, model,
        choices: [{ index: 0, message: msg, finish_reason: 'stop' }],
        usage: { prompt_tokens: pt, completion_tokens: ct, total_tokens: pt + ct },
      });
    }

    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
    const chunk = (delta, finish = null) => {
      res.write(`data: ${JSON.stringify({ id, object: 'chat.completion.chunk', created, model, choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`);
    };
    chunk({ role: 'assistant', content: '' });
    for (const d of result) {
      if (d.reasoning) chunk({ reasoning_content: d.reasoning });
      if (d.content) chunk({ content: d.content });
    }
    chunk({}, 'stop');
    res.write('data: [DONE]\n\n');
    res.end();
  } catch (e) {
    if (e && (e.code === 'lane_busy' || e.code === 'deadline')) {
      return sendJson(res, 429, { error: { message: 'DeepSeek lane is busy; retry shortly', type: 'rate_limit_error', code: 'lane_busy' } });
    }
    if (acct) registry.reportFailure(acct, e);
    // Only a captcha says something about the account. A slow or dead exit is
    // already retried on a rotated proxy; parking the lane for it turns one
    // burst into ten minutes of downtime.
    if (isChallengeError(e)) noteDsFailure();
    if ((e && e.name === 'TokenInvalid') || /40003|INVALID_TOKEN|signed out/i.test(String((e && e.message) || e))) {
      // Nobody can hand back a working token from here, so stop paying for the
      // probe: the fallback answers until an operator supplies new credentials.
      noteInvalidToken(acct);
      console.error('[api] DeepSeek token is revoked; parked for ' + Math.round(DS_INVALID_COOLDOWN_MS / 60000) + 'm or until the token changes');
    }
    if (!res.headersSent) {
      const { status, body } = upstreamError(e);
      sendJson(res, e && e.status === 429 ? 429 : status, body);
    } else res.end();
  }
}

// ---------------------------------------------------------------------------
// Anthropic messages (thin mapping onto the same DS lane)
// ---------------------------------------------------------------------------
async function handleMessages(req, res) {
  if (!authed(req)) return sendJson(res, 401, { type: 'error', error: { type: 'authentication_error', message: 'unauthorized' } });
  const body = await readBody(req);
  const acct = await pickAccount();
  if (!acct) return noLane(res, true);
  if (dsGatedFor(acct)) return noLane(res, true);
  if (TOKEN_CHECK.data && TOKEN_CHECK.data.valid === false
      && (TOKEN_CHECK.data.code === 40003 || TOKEN_CHECK.data.code === 40002)) {
    noteInvalidToken(acct);
    markTokenDead(acct);
    return noLane(res, true);
  }

  const model = body.model || 'deepseek-chat';
  const opts = laneOptions(body, model);
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const systemText = typeof body.system === 'string' ? body.system : '';
  const key = sessionKey(body);
  const stream = !!body.stream;
  const msgId = 'msg_' + crypto.randomBytes(12).toString('hex');
  try {
    const { deltas: result, prompt } = await withDeadline(pacer.run(acct.id, () => withRetry(acct, () =>
      runTurn(acct, key, { messages, systemText, opts })), { maxWaitMs: PACER_MAX_WAIT_MS }), DS_TOTAL_BUDGET_MS, 'deepseek lane');
    laneSuccess(acct);
    persistHif(acct);
    let text = ''; let think = '';
    for (const d of result) { if (d.content) text += d.content; if (d.reasoning) think += d.reasoning; }
    const inTok = estimateTokens((systemText ? systemText + '\n\n' : '') + prompt);
    const outTok = estimateTokens(text + think);
    if (!stream) {
      const content = [];
      if (think) content.push({ type: 'thinking', thinking: think });
      content.push({ type: 'text', text });
      return sendJson(res, 200, { id: msgId, type: 'message', role: 'assistant', model, content, stop_reason: 'end_turn', usage: { input_tokens: inTok, output_tokens: outTok } });
    }
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
    const ev = (t, d) => res.write(`event: ${t}\ndata: ${JSON.stringify(d)}\n\n`);
    ev('message_start', { type: 'message_start', message: { id: msgId, type: 'message', role: 'assistant', model, content: [], usage: { input_tokens: inTok, output_tokens: 0 } } });
    ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } });
    for (const d of result) if (d.content) ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: d.content } });
    ev('content_block_stop', { type: 'content_block_stop', index: 0 });
    ev('message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: outTok } });
    ev('message_stop', { type: 'message_stop' });
    res.end();
  } catch (e) {
    if (e && (e.code === 'lane_busy' || e.code === 'deadline')) {
      return sendJson(res, 429, { type: 'error', error: { type: 'rate_limit_error', message: 'DeepSeek lane is busy; retry shortly', code: 'lane_busy' } });
    }
    if (acct) registry.reportFailure(acct, e);
    if (isChallengeError(e)) noteDsFailure();
    if (!res.headersSent) {
      const { status, body } = upstreamError(e);
      sendJson(res, status, { type: 'error', error: { type: 'api_error', message: body.error.message } });
    } else res.end();
  }
}

// ---------------------------------------------------------------------------
// file upload (proxy to DeepSeek's parser -> returns a file id for chat turns)
// ---------------------------------------------------------------------------
function findFileId(j) {
  const stack = [j]; const seen = new Set();
  while (stack.length) {
    const x = stack.pop();
    if (!x || typeof x !== 'object' || seen.has(x)) continue;
    seen.add(x);
    for (const k of ['file_id', 'fileId', 'id']) {
      if (typeof x[k] === 'string' && x[k].length >= 4) return x[k];
    }
    for (const v of Object.values(x)) if (v && typeof v === 'object') stack.push(v);
  }
  return null;
}

async function handleFiles(req, res) {
  if (!authed(req)) return sendJson(res, 401, { error: { message: 'unauthorized' } });
  const body = await readBody(req);
  const acct = await pickAccount();
  if (!acct) return noLane(res);
  const b64 = body.content_base64 || body.data || body.file || '';
  let bytes;
  try { bytes = Buffer.from(String(b64), 'base64'); } catch { return sendJson(res, 400, { error: { message: 'invalid base64 content_base64' } }); }
  if (!bytes.length) return sendJson(res, 400, { error: { message: 'empty file — POST {filename, content_base64}' } });
  try {
    const client = clientFor(acct);
    const up = await withRetry(acct, () => client.uploadFile({
      filename: body.filename || 'upload.bin',
      contentType: body.content_type || 'application/octet-stream',
      data: bytes,
    }));
    if (up.status >= 400) {
      registry.reportFailure(acct, { status: up.status, message: 'upload failed: ' + String(up.text).slice(0, 200) });
      return sendJson(res, up.status, { error: { message: 'upstream upload failed', upstream: String(up.text).slice(0, 500) } });
    }
    registry.reportSuccess(acct);
    return sendJson(res, 200, {
      id: findFileId(up.json), object: 'file',
      filename: body.filename || 'upload.bin', bytes: bytes.length, upstream: up.json,
    });
  } catch (e) {
    if (acct) registry.reportFailure(acct, e);
    return sendJson(res, 502, { error: { message: String((e && e.message) || e) } });
  }
}

// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  try {
    if (path === '/healthz') {
      await ensureRegistry();
      const lanes = registry.status();
      const acct = registry.pickLane();
      // Probe the first configured lane even when it is dead, so /healthz keeps
      // explaining *why* (revoked token) instead of silently dropping `token`.
      const probe = acct || (lanes.lanes[0] ? registry.getLane(lanes.lanes[0].id) : null);
      const route = probe ? upstreamFor(probe) : null;
      return sendJson(res, 200, {
        ok: true, provider: 'deepseek-web', ds_base: DS_BASE,
        sidecar: SIDECAR, has_account: !!acct, token: await tokenStatus(probe), sessions: sessions.size,
        lanes,
        farm: farm.status(),
        ds_gate: { gated: dsGated(), fails: DS_FAILS, until: DS_GATE_UNTIL ? new Date(DS_GATE_UNTIL).toISOString() : null },
        admin_locked: true,        // the control plane always requires a key
        admin_enabled: !!ADMIN_KEY, // ...and is unreachable until one is configured
        fallback: { enabled: false },
        proxy_country: PROXY_COUNTRY,
        egress: route ? `${route.host}:${route.port}` : 'direct',
        egress_isp: route ? route.isp || null : null,
        uptime_s: Math.floor(process.uptime()),
      });
    }
    // Uptime monitors (UptimeRobot and friends) poll these. They are
    // answer-only on purpose: no registry init, no token probe, no network, so
    // a keep-alive ping can never be the thing that makes the service slow.
    if (path === '/health') {
      const f = farm.status();
      const body = {
        ok: true, status: 'ok', app: 'deepseek-web-bridge',
        uptime_s: Math.floor(process.uptime()),
        farm: { total: f.total, fresh: f.fresh, scanning: f.scanning },
      };
      if (req.method === 'HEAD') {
        const buf = Buffer.from(JSON.stringify(body));
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': buf.length });
        return res.end();
      }
      if (req.method === 'POST') return sendJson(res, 200, { ...body, ping: 'pong' });
      return sendJson(res, 200, body);
    }
    // The chat UI. Monitors that only need a 200 can use /health; a browser (or
    // anyone hitting /app) gets the real frontend.
    if (path === '/app' || path === '/app/' || path === '/' || path === '/index.html') {
      if (req.method === 'HEAD') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end();
      }
      if (req.method === 'POST') return sendJson(res, 200, { ok: true, app: 'deepseek-web-bridge', ping: 'pong' });
      if (APP_HTML) {
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-length': APP_HTML.length,
          'cache-control': 'no-cache',
        });
        return res.end(APP_HTML);
      }
      return sendJson(res, 200, { ok: true, app: 'deepseek-web-bridge', ui: 'missing public/app.html' });
    }
    if (path === '/proxyz') {
      const d = proxypool.read();
      await ensureRegistry();
      const acct = registry.pickLane();
      return sendJson(res, 200, {
        pool: d ? {
          updated: d.updated, countries: d.countries,
          tested: d.tested, alive: d.alive, clean: d.clean, mobile: d.mobile,
          top: d.entries.filter((e) => !e.hosting).slice(0, 10).map((e) => ({
            proxy: e.proxy, exitIp: e.exitIp, countryCode: e.countryCode, isp: e.isp,
            mobile: e.mobile, latencyMs: e.latencyMs, uptimePercent: e.uptimePercent, score: e.score,
          })),
        } : null,
        route: acct ? upstreamFor(acct) : null,
      });
    }
    if (path === '/v1/capabilities') {
      return sendJson(res, 200, {
        object: 'capabilities',
        features: {
          streaming: true, anthropic_messages: true, reasoning_content: true,
          deep_think: true, web_search: true, file_upload: true, file_ids: true,
          model_type: true, multi_turn: true, multi_lane: true, hif: true,
          auth_relogin: true, admin: true,
        },
        options: {
          deep_think: 'body.deep_think | body.thinking | model matching /reason|think/',
          web_search: 'body.search | body.web_search',
          file_ids: 'body.file_ids | body.ref_file_ids (from POST /v1/files)',
          model_type: 'body.model_type',
          conversation: 'body.conversation_id keeps multi-turn context (parent_message_id chaining)',
        },
        models: ['deepseek-chat', 'deepseek-reasoner'],
      });
    }
    if (path === '/v1/models') {
      return sendJson(res, 200, { object: 'list', data: [
        { id: 'deepseek-chat', object: 'model', owned_by: 'deepseek' },
        { id: 'deepseek-reasoner', object: 'model', owned_by: 'deepseek' },
      ] });
    }
    if (path === '/v1/files' && req.method === 'POST') return handleFiles(req, res);
    if (path === '/v1/chat/completions' && req.method === 'POST') return handleChat(req, res);
    if (path === '/v1/messages' && req.method === 'POST') return handleMessages(req, res);

    // ---- admin: token install / gate control ------------------------------
    if (path === '/admin/token' && req.method === 'POST') {
      if (!adminAuthed(req)) return sendJson(res, 401, { error: { message: 'unauthorized' } });
      await ensureRegistry();
      const body = await readBody(req);
      const token = String((body && body.token) || '').trim();
      if (!token) return sendJson(res, 400, { error: { message: 'token required' } });
      const id = (body.id && String(body.id)) || 'default';
      let lane = registry.getLane(id);
      const patch = { token };
      if (body.deviceId) patch.deviceId = String(body.deviceId);
      if (body.shumeiId) patch.shumeiId = String(body.shumeiId);
      if (body.cookies) patch.cookies = body.cookies;
      try {
        if (!lane) registry.addLane({ id, ...patch });
        else registry.updateLane(id, patch);
      } catch (e) { return sendJson(res, 400, { error: { message: e.message } }); }
      // The park was a verdict about the OLD token. Drop it, drop the cached
      // probe, unmute, and verify the new token right now so the caller learns
      // immediately whether it is any good.
      TOKEN_CHECK = { at: 0, id: null, data: null };
      clearDsGate('token installed');
      registry.unmute(id);
      lane = registry.getLane(id);
      const st = await tokenStatus(lane);
      if (st && st.valid === true) registry.reportSuccess(lane);
      else if (st && st.valid === false && (st.code === 40003 || st.code === 40002)) { noteInvalidToken(lane); markTokenDead(lane); }
      return sendJson(res, st && st.valid === true ? 200 : 502, {
        ok: !!(st && st.valid === true), token: st,
        lane: registry.listLanes().find((l) => l.id === id),
      });
    }
    if (path === '/admin/gate' && req.method === 'POST') {
      if (!adminAuthed(req)) return sendJson(res, 401, { error: { message: 'unauthorized' } });
      clearDsGate('manual');
      TOKEN_CHECK = { at: 0, id: null, data: null };
      return sendJson(res, 200, { ok: true, gated: dsGated() });
    }

    // ---- admin: multi-lane control (bearer-protected) ---------------------
    if (path === '/admin/lanes' || path.startsWith('/admin/lanes/') || path === '/admin/direct') {
      if (!adminAuthed(req)) return sendJson(res, 401, { error: { message: 'unauthorized' } });
      await ensureRegistry();
      if (path === '/admin/lanes' && req.method === 'GET') {
        return sendJson(res, 200, { lanes: registry.listLanes(), status: registry.status() });
      }
      if (path === '/admin/lanes' && req.method === 'POST') {
        const body = await readBody(req);
        if (!body || !body.id) return sendJson(res, 400, { error: { message: 'id required' } });
        try {
          const lane = registry.addLane(body);
          return sendJson(res, 200, { ok: true, lane: registry.listLanes().find((l) => l.id === lane.id) });
        } catch (e) { return sendJson(res, 400, { error: { message: e.message } }); }
      }
      const m = path.match(/^\/admin\/lanes\/([^/]+)(?:\/(login|mute|unmute|refresh))?$/);
      if (m) {
        const id = decodeURIComponent(m[1]);
        const action = m[2] || null;
        if (!action && req.method === 'DELETE') {
          return sendJson(res, registry.removeLane(id) ? 200 : 404, { ok: true, removed: id });
        }
        if (action === 'mute' && req.method === 'POST') {
          const body = await readBody(req);
          const ok = registry.mute(id, Number(body.ms || 0) || undefined);
          return sendJson(res, ok ? 200 : 404, { ok, muted: id });
        }
        if (action === 'unmute' && req.method === 'POST') {
          return sendJson(res, registry.unmute(id) ? 200 : 404, { ok: true, unmuted: id });
        }
        if (action === 'refresh' && req.method === 'POST') {
          const lane = registry.getLane(id);
          if (!lane) return sendJson(res, 404, { error: { message: 'lane not found' } });
          if (!lane.token) return sendJson(res, 400, { error: { message: 'lane has no token' } });
          const auth = new DeepSeekAuth({
            base: DS_BASE, sidecar: SIDECAR, upstream: upstreamFor(lane),
            deviceId: lane.deviceId, timezoneOffset: lane.timezoneOffset, cookies: lane.cookies,
            locale: lane.locale || DS_LOCALE,
          });
          const r = await auth.current({ token: lane.token, hif: hifFor(lane).headers() });
          hifFor(lane).capture(r.headers);
          if (r.token) registry.updateLane(id, { token: r.token });
          const snap = hifFor(lane).snapshot();
          if (Object.keys(snap.values).length) registry.updateLane(id, { hif: snap.values });
          if (r.status === 401 || r.code === 40003) registry.reportFailure(lane, { code: 40003, message: 'token dead on refresh' });
          return sendJson(res, 200, { ok: r.status < 400, code: r.code, hif: Object.keys(snap.values), fresh: snap.fresh });
        }
        if (action === 'login' && req.method === 'POST') {
          if (!LOGIN_ALLOWED) {
            return sendJson(res, 403, { error: { message: 'password login is disabled (set LOGIN_ALLOWED=1 to enable); install a token instead', code: 'login_disabled' } });
          }
          const body = await readBody(req);
          const lane = registry.getLane(id);
          if (!lane) return sendJson(res, 404, { error: { message: 'lane not found' } });
          const creds = {
            email: body.email || (lane.credentials && lane.credentials.email),
            password: body.password || (lane.credentials && lane.credentials.password),
          };
          if (!creds.email || !creds.password) return sendJson(res, 400, { error: { message: 'email + password required' } });
          const auth = new DeepSeekAuth({
            base: DS_BASE, sidecar: SIDECAR, upstream: upstreamFor(lane),
            deviceId: lane.deviceId,
            shumeiId: lane.shumeiId || process.env.DEEPSEEK_SHUMEI_ID || '',
            timezoneOffset: lane.timezoneOffset, cookies: lane.cookies,
            locale: lane.locale || DS_LOCALE,
          });
          const r = await auth.loginAndDecide({ ...creds, deviceId: lane.deviceId, hif: hifFor(lane).headers() });
          if (r.token) {
            registry.updateLane(id, {
              token: r.token,
              cookies: { ...(lane.cookies || {}), ...(r.cookies || {}) },
              credentials: { ...(lane.credentials || {}), ...creds },
            });
            registry.reportSuccess(lane);
          }
          return sendJson(res, r.token ? 200 : 401, { ok: !!r.token, mode: r.mode, code: r.code, msg: r.msg });
        }
      }
      // Diagnostic: one direct (no proxy) request from this instance. Used to
      // check whether a provider accepts the datacenter egress at all.
      if (path === '/admin/direct' && req.method === 'POST') {
        const body = await readBody(req);
        const t0 = Date.now();
        try {
          const r = await fetch(body.url, {
            method: body.method || 'POST',
            headers: { 'content-type': 'application/json', ...(body.headers || {}) },
            body: body.body ? (typeof body.body === 'string' ? body.body : JSON.stringify(body.body)) : undefined,
            signal: AbortSignal.timeout(Math.min(30000, body.timeout || 20000)),
          });
          const text = await r.text();
          return sendJson(res, 200, { status: r.status, ms: Date.now() - t0, text: text.slice(0, 900) });
        } catch (e) {
          return sendJson(res, 200, { status: 0, ms: Date.now() - t0, error: String((e && e.message) || e) });
        }
      }
      return sendJson(res, 404, { error: { message: 'unknown admin route' } });
    }

    return sendJson(res, 404, { error: { message: 'not found: ' + path } });
  } catch (e) {
    if (!res.headersSent) sendJson(res, 500, { error: { message: String(e) } });
  }
});

/**
 * Ask DeepSeek once per boot whether the stored token is still alive. A dead
 * token cannot be repaired from here, so parking the lane up front is the
 * difference between a 12 s first request and a 3 s one.
 */
async function probeLaneAtBoot(round = 0) {
  try {
    if (dsGated()) return;
    const acct = await pickAccount();
    if (!acct) return;
    const st = await tokenStatus(acct);
    if (st && st.valid === true) { console.log('[auth] lane token is alive'); return; }
    if (st && st.valid === false && (st.code === 40003 || st.code === 40002)) {
      noteInvalidToken(acct);
      // A dead token at boot is exactly the case the trusted-device signature
      // exists for: re-login headlessly instead of parking the lane until the
      // next keepalive tick.
      if (AUTO_LOGIN && acct.credentials) {
        const back = await reloginLane(acct).catch(() => null);
        if (back && back.token) {
          clearDsGate('re-login');
          console.log('[auth] boot re-login ok (trusted-device signature)');
          return;
        }
      }
      console.error('[auth] stored token is revoked (code ' + st.code + '); DeepSeek parked, fallback serving');
      return;
    }
    if (round < 4) {
      const t = setTimeout(() => probeLaneAtBoot(round + 1), 30000);
      t.unref?.();
    }
  } catch { /* not fatal */ }
}

server.listen(PORT, () => {
  console.log(`api_server listening on :${PORT}`);
  if (!ADMIN_KEY) console.warn('[warn] ADMIN_KEY is not set: the /admin/* control plane is DISABLED (fail closed). Set ADMIN_KEY to enable it, then use POST /admin/token to install a DeepSeek token without a redeploy.');
  if (!API_KEY) console.log('[info] API_KEY is not set: the public /v1/* surface is keyless (by design).');
  farm.start();
  // Probe the lane as soon as the sidecar and farm are up: if the stored token
  // is dead, park it now rather than making the first visitor wait for a
  // timeout that cannot succeed. Then settle into a slow keepalive.
  setTimeout(() => probeLaneAtBoot().catch(() => {}), Number(process.env.TOKEN_BOOT_PROBE_S || 12) * 1000).unref();
  setTimeout(() => keepaliveLanes().catch(() => {}), 120_000).unref();
  setInterval(() => keepaliveLanes().catch(() => {}), Math.max(1, KEEPALIVE_HOURS) * 3600_000).unref();
});

module.exports = { server, ensureRegistry, registry };
