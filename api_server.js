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
// so park the lane for much longer and let the fallback serve.
const DS_INVALID_COOLDOWN_MS = Number(process.env.DS_INVALID_COOLDOWN_MS || 6 * 60 * 60 * 1000);
let DS_GATE_UNTIL = 0;
let DS_FAILS = 0;
const dsGated = () => Date.now() < DS_GATE_UNTIL;
const DS_FAIL_THRESHOLD = Number(process.env.DS_FAIL_THRESHOLD || 3);
/** Consecutive lane failures park DeepSeek so requests are not taxed by it. */
function noteDsFailure() {
  DS_FAILS++;
  if (DS_FAILS >= DS_FAIL_THRESHOLD) DS_GATE_UNTIL = Date.now() + DS_CHALLENGE_COOLDOWN_MS;
}
function noteDsSuccess() {
  DS_FAILS = 0;
  DS_GATE_UNTIL = 0;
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

// A keyless OpenAI-compatible fallback keeps the public endpoint answering when
// DeepSeek soft-blocks the bridge's egress (HTTP 202). Off unless configured.
const FALLBACK_URL = process.env.FALLBACK_URL || '';
const FALLBACK_KEY = process.env.FALLBACK_KEY || '';
const FALLBACK_MODEL = process.env.FALLBACK_MODEL || 'openai';
// Second keyless provider. Its free window is independent of the first, so the
// two together serve roughly twice as many requests per minute from this IP.
const FALLBACK_URL_2 = process.env.FALLBACK_URL_2 || 'https://api.llm7.io/v1/chat/completions';
const FALLBACK_MODEL_2 = process.env.FALLBACK_MODEL_2 || 'gpt-oss:20b';
const FB_UA = process.env.FALLBACK_UA
  || 'Mozilla/5.0 (Linux; Android 10; TECNO KE5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
/** Browser-shaped headers shared by every fallback request. */
/** Browser-shaped headers for an arbitrary endpoint. */
function fbHeadersFor(url, accept) {
  const origin = new URL(url).origin;
  return {
    'content-type': 'application/json',
    'accept': accept || 'application/json, text/event-stream;q=0.9, */*;q=0.8',
    'accept-language': 'en-IN,en;q=0.9',
    'user-agent': FB_UA,
    'origin': origin,
    'referer': origin + '/',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
  };
}
function fbHeaders(extra) {
  return {
    'content-type': 'application/json',
    'accept': 'text/event-stream, application/json;q=0.9, */*;q=0.8',
    'accept-language': 'en-IN,en;q=0.9',
    'user-agent': FB_UA,
    'origin': new URL(FALLBACK_URL).origin,
    'referer': new URL(FALLBACK_URL).origin + '/',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    ...(extra || {}),
  };
}
const FALLBACK_TIMEOUT_MS = Number(process.env.FALLBACK_TIMEOUT_MS || 180000);
// A slow exit is a failed exit: cut it loose quickly so the next leased IP gets
// the request before the caller gives up.
// A free provider needs ~3 s to generate, so an exit that dies at 4.5 s is
// often a slow-but-good one. The sockets are cheap and they overlap, so the
// timeout is generous; the hedge schedule is what keeps latency down.
const FB_EXIT_TIMEOUT_MS = Number(process.env.FALLBACK_EXIT_TIMEOUT_MS || 8000);
const FB_DEBUG = process.env.FALLBACK_DEBUG === '1';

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
        deviceId: acct.deviceId, timezoneOffset: acct.timezoneOffset, cookies: acct.cookies,
        locale: acct.locale || DS_LOCALE,
      });
      const r = await auth.loginAndDecide({
        email: creds.email, password: creds.password, deviceId: acct.deviceId,
        hif: hifFor(acct).headers(),
      });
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
          deviceId: acct.deviceId, timezoneOffset: acct.timezoneOffset,
          cookies: acct.cookies, locale: acct.locale || DS_LOCALE,
        });
        const r = await auth.refresh({ token: acct.token, hif: hifFor(acct).headers() });
        if (r.token) {
          acct.token = r.token;
          registry.updateLane(acct.id, { token: r.token });
          console.log('[auth] token refreshed');
        } else if (r.code === 40003 || r.code === 40002) {
          console.error('[auth] token rejected on keepalive; re-login');
          const back = await reloginLane(acct).catch(() => null);
          if (!(back && back.token)) {
            DS_GATE_UNTIL = Date.now() + DS_INVALID_COOLDOWN_MS;
            console.error('[auth] no replacement token; parking the DeepSeek lane');
          }
        } else {
          console.log(`[auth] keepalive ok (code=${r.code == null ? '?' : r.code})`);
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

/**
 * The env lane is only a bootstrap seed. After the first boot the persisted
 * registry (local file / private Gist) is authoritative, so a restarted Render
 * instance rehydrates every lane together with its mute/dead state.
 */
let registryReady = null;
function ensureRegistry() {
  if (!registryReady) {
    const seed = accountFromEnv();
    registryReady = registry.init({ bootstrap: seed ? [seed] : [] });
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
async function tokenStatus(acct) {
  if (!acct) return null;
  if (TOKEN_CHECK.id === acct.id && Date.now() - TOKEN_CHECK.at < 60_000) return TOKEN_CHECK.data;
  let data;
  const probe = async (client) => {
    const r = await client.whoami();
    const code = r.json && r.json.code;
    return code === 0
      ? { valid: true, code: 0 }
      : { valid: false, code: code != null ? code : null, msg: (r.json && r.json.msg) || String(r.text || '').slice(0, 80) };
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
 * Resolve the egress for an account: an explicit DS_PROXY wins; otherwise a
 * sticky, country-matched residential proxy from the pool, cached for a while.
 * Returns null (direct from Render) only if no clean proxy is available.
 */
function upstreamFor(acct) {
  if (process.env.DS_NO_PROXY === '1') return null;      // force direct (tests / debugging)
  if (acct.proxyOverride) return acct.proxyOverride;      // explicit DS_PROXY wins
  const now = Date.now();
  const r = ROUTES.get(acct.id);
  if (r && now - r.ts < PROXY_TTL_MS) return r.upstream;
  const attempt = r ? r.attempt : 0;
  let upstream = null;
  try {
    // The farm already excludes datacenter exits and proxies that DeepSeek
    // refused. No verified residential exit -> null, and the caller uses the
    // fallback provider instead of leaking the Render IP.
    const key = acct.id + (attempt ? '#' + attempt : '');
    const p = farm.pick(key);
    if (p) upstream = { host: p.host, port: p.port, exitIp: p.exitIp, isp: p.isp, countryCode: p.countryCode, proxy: p.proxy };
  } catch { /* farm unavailable -> fallback */ }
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
  // Hard invariant: when the farm owns egress, a DS request without a verified
  // residential proxy is refused rather than sent from Render's datacenter IP.
  if (!upstream && process.env.ALLOW_DIRECT !== '1' && process.env.PROXY_FARM !== '0' && process.env.DS_NO_PROXY !== '1') {
    throw Object.assign(new Error('no verified residential proxy available'), { code: 'no_proxy', status: 503 });
  }
  return new DeepSeekClient({
    token: acct.token, deviceId: acct.deviceId, timezoneOffset: acct.timezoneOffset,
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
        if (process.env.DSAUTH_AUTO === '1' && acct && acct.credentials) {
          const r = await reloginLane(acct);
          if (r && r.token) return await fn();
        }
        throw e;
      }
      const isChallenge = (e && e.name === 'ChallengeRequired') || /40303|CHALLENGE_REQUIRED|hCaptcha|captcha/i.test(msg);
      if (isChallenge && challenge + 1 < challengeBudget) {
        challenge++;
        // The first challenge is often transient on the same exit; only start
        // hopping if it repeats, because a token that changes country every
        // request is exactly what DeepSeek signs out.
        if (challenge > 1) {
          console.error(`[api] exit challenged again; rotating for attempt ${challenge + 1}/${challengeBudget}`);
          rotateProxy(acct, Number(process.env.PROXY_CHALLENGE_COOLDOWN_MS || 180000));
        } else {
          console.error(`[api] exit challenged; retrying on the same exit (${challenge + 1}/${challengeBudget})`);
        }
        await sleep(400 + Math.floor(Math.random() * 600));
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
      if (process.env.DSAUTH_AUTO === '1' && acct && acct.credentials) {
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

function fallbackPayload(body, anthropic) {
  if (anthropic) {
    return {
      model: body.model || FALLBACK_MODEL,
      messages: anthropicToOpenAI(body),
      max_tokens: body.max_tokens || 1024,
      stream: false,
    };
  }
  const payload = {
    model: body.model || FALLBACK_MODEL,
    messages: Array.isArray(body.messages) ? body.messages : [],
    // Always buffered: the stream the caller asked for is re-emitted locally.
    stream: false,
  };
  for (const k of ['temperature', 'top_p', 'max_tokens', 'stop', 'presence_penalty', 'frequency_penalty', 'seed']) {
    if (body[k] != null) payload[k] = body[k];
  }
  return payload;
}

// The fallback provider allows one reply every ~45 s per egress IP, so an exit
// is a scarce resource that must be leased, not raced: two concurrent requests
// racing the same exit just make each other fail. `FB_BUSY` holds exits in use;
// `FB_CAPPED` holds exits the provider refused until its window passes.
const FB_DIRECT_BLOCKED = new Map(); // provider id -> not-before
const FB_DIRECT_BLOCK_MS = Number(process.env.FALLBACK_DIRECT_BLOCK_MS || 45000);
const FB_CAP2_MS = Number(process.env.FALLBACK_CAP2_MS || 65000);
const fbDirectBlocked = (id) => {
  if (id) return (FB_DIRECT_BLOCKED.get(id) || 0) > Date.now();
  return [...FB_DIRECT_BLOCKED.values()].some((t) => t > Date.now());
};
function fbNoteDirect(id, ms = FB_DIRECT_BLOCK_MS) {
  if (typeof id === 'string') FB_DIRECT_BLOCKED.set(id, Date.now() + ms);
}

// The Go sidecar gives fallback traffic a real Chrome TLS/HTTP2 fingerprint.
// Optional: a plain TLS tunnel is faster on some exits, so it is a knob.
const FB_SIDECAR = process.env.FALLBACK_SIDECAR === '1' ? (SIDECAR || null) : null;

const FB_BUSY = new Set();
// Exits that have actually answered a completion. Their tunnel is known good,
// so they are preferred over freshly scraped strangers: blindly fanning out
// over unproven exits burns a dozen of them per answer and starves the pool.
const FB_OK = new Map(); // proxy -> { at, ms }
const FB_OK_TTL_MS = Number(process.env.FALLBACK_OK_TTL_MS || 30 * 60 * 1000);
const FB_CAPPED = new Map();
const FB_CAP_MS = Number(process.env.FALLBACK_CAP_MS || 50000);
const FB_DEAD_MS = Number(process.env.FALLBACK_DEAD_MS || 300000);
const fbCapped = (proxy) => (FB_CAPPED.get(proxy) || 0) > Date.now();
function fbMarkCapped(proxy, ms = FB_CAP_MS) { if (proxy) FB_CAPPED.set(proxy, Date.now() + ms); }

/** Lease one idle exit, never one this request already tried. */
function fbAcquire(exclude) {
  const now = Date.now();
  const all = farm.all().filter((e) =>
    !fbCapped(e.proxy) && !FB_BUSY.has(e.proxy) && !(exclude && exclude.has(e.proxy)));
  if (!all.length) return null;

  // Tier 1: exits that already answered. Fastest historically first; they are
  // handed out one at a time, so a healthy proven exit is never raced.
  const proven = all
    .map((e) => ({ e, h: FB_OK.get(e.proxy) }))
    .filter((x) => x.h && now - x.h.at < FB_OK_TTL_MS)
    .sort((a, b) => a.h.ms - b.h.ms);
  if (proven.length) {
    const e = proven[0].e;
    FB_BUSY.add(e.proxy);
    return e;
  }

  // Tier 2: strangers. Freshest first, then fastest — a recently verified
  // tunnel is likelier to still be up than a fast one verified long ago.
  const at = (e) => Date.parse(e.verifiedAt || e.checkedAt || 0) || 0;
  const fresh = farm.candidates().filter((e) =>
    !fbCapped(e.proxy) && !FB_BUSY.has(e.proxy) && !(exclude && exclude.has(e.proxy)));
  if (!fresh.length) return null;
  fresh.sort((a, b) => (at(b) - at(a)) || ((a.latencyMs || 9000) - (b.latencyMs || 9000)));
  const best = fresh.slice(0, Math.max(4, Math.ceil(fresh.length * 0.3)));
  const e = best[Math.floor(Math.random() * best.length)];
  FB_BUSY.add(e.proxy);
  return e;
}
function fbRelease(e, ms) {
  if (!e) return;
  FB_BUSY.delete(e.proxy);
  if (ms) fbMarkCapped(e.proxy, ms);
}

/** Normalise a fetch body or a node stream into an async iterator of Buffers. */
function asChunks(streamLike) {
  if (!streamLike) return null;
  if (typeof streamLike[Symbol.asyncIterator] === 'function') return streamLike;
  const reader = streamLike.getReader();
  return {
    [Symbol.asyncIterator]() { return this; },
    async next() {
      const { done, value } = await reader.read();
      return done ? { done: true, value: undefined } : { done: false, value: Buffer.from(value) };
    },
  };
}

const fbSleep = (ms) => new Promise((r) => { const t = setTimeout(r, Math.max(0, ms)); t.unref?.(); });
const hasChoices = (text) => /"choices"\s*:\s*\[/.test(text || '');

/**
 * A 200 from a free provider is not automatically an answer: throttles and
 * upstream hiccups come back as a valid JSON envelope with empty content.
 * Accepting those would hand the caller a blank reply, so require real text.
 */
function hasAnswer(text) {
  if (!text) return false;
  try {
    const d = JSON.parse(text);
    const c = d && Array.isArray(d.choices) ? d.choices[0] : null;
    const m = c && (c.message || c.delta);
    const body = m && (m.content || m.reasoning_content || m.reasoning);
    return typeof body === 'string' && body.trim().length > 0;
  } catch {
    return /"(?:content|reasoning_content)"\s*:\s*"[^"\\]/.test(text);
  }
}

/**
 * Buffered completion from the fallback provider. The instance's own egress is
 * tried first when it is not capped (it is the fastest route), then one leased
 * residential exit at a time until the deadline, so a burst of parallel
 * requests each gets its own IP instead of fighting over the same one.
 */
async function fallbackRaw(payloadFor, deadline) {
  // Provider ladder. Both free providers accept this instance's own egress --
  // they meter it (one reply per window per IP) but they do not block it -- so
  // the fast path is a direct call with no proxy in the middle. Each provider
  // has its own window, which doubles the free capacity before a single socket
  // has to be spent on a residential exit.
  const routes = [];
  if (!fbDirectBlocked('pollinations')) {
    routes.push({
      id: 'pollinations', url: FALLBACK_URL, model: FALLBACK_MODEL,
      headers: fbHeaders(), capMs: FB_CAP_MS,
    });
  }
  if (!fbDirectBlocked('llm7')) {
    routes.push({
      id: 'llm7', url: FALLBACK_URL_2, model: FALLBACK_MODEL_2,
      headers: fbHeadersFor(FALLBACK_URL_2, 'application/json'), capMs: FB_CAP2_MS,
    });
  }

  let last = null;

  return await new Promise((resolve) => {
    let done = false;
    let inflight = 0;
    let provenSeen = false;
    const t0 = Date.now();
    const tried = new Set();
    const finish = (v) => {
      if (done) return;
      done = true;
      if (FB_DEBUG) console.log('[fb] winner after ' + (Date.now() - t0) + 'ms, ' + tried.size + ' exits tried');
      resolve(v);
    };

    // --- direct attempts: staggered, fastest provider first ------------------
    const directOne = async (rt) => {
      const t1 = Date.now();
      try {
        const r = await fetch(rt.url, {
          method: 'POST', headers: rt.headers, body: JSON.stringify(payloadFor(rt.model)),
          signal: AbortSignal.timeout(Math.max(2500, Math.min(7000, deadline - Date.now()))),
        });
        const text = await r.text().catch(() => '');
        if (r.status >= 200 && r.status < 300 && hasAnswer(text)) {
          if (FB_DEBUG) console.log('[fb] direct ok ' + rt.id + ' ' + (Date.now() - t1) + 'ms');
          return finish({ ok: true, status: r.status, text });
        }
        if (r.status === 402 || r.status === 429) {
          // Respect the provider's own retry hint when it gives one.
          const hint = Number((text.match(/retry in (\d+)/i) || [])[1]);
          fbNoteDirect(rt.id, hint ? Math.min(120000, hint * 1000) : rt.capMs);
        }
        last = { ok: false, status: r.status, text };
        if (FB_DEBUG) console.log('[fb] direct ' + rt.id + ' ' + r.status + ' ' + (Date.now() - t1) + 'ms ' + String(text).replace(/\s+/g, ' ').slice(0, 70));
      } catch (err) {
        last = { ok: false, status: 0, text: String((err && err.message) || err) };
        if (FB_DEBUG) console.log('[fb] direct ' + rt.id + ' ERR ' + (Date.now() - t1) + 'ms ' + String((err && err.message) || err).slice(0, 70));
      }
    };

    // --- leased residential exits -------------------------------------------
    const launch = async () => {
      const limit = provenSeen && Date.now() - t0 < 6000 ? 1 : Number(process.env.FALLBACK_INFLIGHT || 12);
      if (done || inflight >= limit) {
        if (!done && inflight < Number(process.env.FALLBACK_INFLIGHT || 12)) {
          const t = setTimeout(launch, 600); t.unref?.();
        }
        return;
      }
      const e = fbAcquire(tried);
      if (!e) {
        if (!done) { const t = setTimeout(launch, 700); t.unref?.(); }
        return;
      }
      tried.add(e.proxy);
      inflight++;
      if (FB_OK.has(e.proxy)) provenSeen = true;
      const t1 = Date.now();
      try {
        const r = await httpRequest({
          method: 'POST', url: FALLBACK_URL, headers: fbHeaders(), body: JSON.stringify(payloadFor(FALLBACK_MODEL)),
          upstream: { host: e.host, port: e.port },
          sidecar: FB_SIDECAR,
          connectTimeout: Number(process.env.FALLBACK_CONNECT_TIMEOUT_MS || 2600),
          timeout: Math.max(3000, Math.min(FB_EXIT_TIMEOUT_MS, deadline - Date.now())),
        });
        if (r.status >= 200 && r.status < 300 && hasAnswer(r.text)) {
          FB_OK.set(e.proxy, { at: Date.now(), ms: Date.now() - t1 });
          fbRelease(e, FB_CAP_MS);
          if (FB_DEBUG) console.log('[fb] ok ' + e.proxy + ' ' + (Date.now() - t1) + 'ms');
          return finish({ ok: true, status: r.status, text: r.text });
        }
        const soft = r.status === 402 || r.status === 429 || (r.status >= 200 && r.status < 300);
        fbRelease(e, soft ? FB_CAP_MS : FB_DEAD_MS);
        last = { ok: false, status: r.status, text: r.text };
      } catch (err) {
        fbRelease(e, FB_DEAD_MS);
        last = { ok: false, status: 0, text: String((err && err.message) || err) };
      } finally {
        inflight--;
        if (FB_DEBUG) console.log('[fb] ' + e.proxy + ' ' + (last ? last.status : '?') + ' ' + (Date.now() - t1) + 'ms ' + String((last && last.text) || '').replace(/\s+/g, ' ').slice(0, 60));
      }
      if (!done) { const t = setTimeout(launch, 0); t.unref?.(); }
    };

    // Direct first: it answers in well under a second when the window is open.
    if (routes.length) {
      directOne(routes[0]);
      if (routes[1]) { const t = setTimeout(() => { if (!done) directOne(routes[1]); }, 900); t.unref?.(); }
    }
    // Proxy hedges only if the direct lane has not answered in ~1.4 s.
    const hedgeAt = routes.length ? 1400 : 0;
    const h0 = setTimeout(() => { if (!done) { launch(); launch(); launch(); launch(); } }, hedgeAt); h0.unref?.();
    for (const at of [300, 600, 1000, 1500, 2100, 2800, 3600]) {
      const t = setTimeout(() => { if (!done) launch(); }, hedgeAt + at);
      t.unref?.();
    }
    const cap = setTimeout(() => {
      finish(last || { ok: false, status: 0, text: 'no fallback route answered in time' });
    }, Math.max(1000, deadline - Date.now()));
    cap.unref?.();
  });
}

/**
 * Stream the provider straight through on one leased exit, rewriting its chunk
 * shape to the one this bridge promises (model name, `reasoning` ->
 * `reasoning_content`). Returns false when no route answers in time, so the
 * caller can buffer instead.
 */
async function fallbackStream(body, res, model, deadline) {
  const headers = fbHeaders();
  if (FALLBACK_KEY) headers.authorization = 'Bearer ' + FALLBACK_KEY;
  const payload = { ...fallbackPayload(body, false), stream: true };
  const text = JSON.stringify(payload);

  let win = null;
  let leased = null;

  if (!fbDirectBlocked()) {
    try {
      const r = await fetch(FALLBACK_URL, {
        method: 'POST', headers, body: text,
        signal: AbortSignal.timeout(Math.max(3000, Math.min(8000, deadline - Date.now()))),
      });
      if (r.ok && r.body) win = { iter: asChunks(r.body), socket: null };
      else {
        if (!r.ok) fbNoteDirect(r.status);
        try { await r.text(); } catch {}
      }
    } catch { /* residential exits below */ }
  }

  const tried = new Set();
  while (!win && Date.now() < deadline) {
    const e = fbAcquire(tried);
    if (!e) { await fbSleep(Math.min(1200, Math.max(200, deadline - Date.now()))); continue; }
    tried.add(e.proxy);
    try {
      const s = await httpStream({
        method: 'POST', url: FALLBACK_URL, headers, body: text,
        upstream: { host: e.host, port: e.port },
        sidecar: SIDECAR || null,
        timeout: Math.max(3000, Math.min(FB_EXIT_TIMEOUT_MS, deadline - Date.now())),
      });
      win = { iter: asChunks(s.body), socket: s.socket };
      leased = e;
    } catch (err) {
      fbRelease(e, err && (err.status === 402 || err.status === 429) ? FB_CAP_MS : FB_DEAD_MS);
    }
  }
  if (!win) return false;

  const it = win.iter[Symbol.asyncIterator]();
  let first;
  try {
    first = await Promise.race([
      it.next(),
      new Promise((resolve) => { const t = setTimeout(() => resolve(null), Number(process.env.FALLBACK_STREAM_HEAD_MS || 12000)); t.unref?.(); }),
    ]);
  } catch { first = null; }
  if (!first || first.done) {
    try { win.socket && win.socket.destroy(); } catch {}
    if (leased) fbRelease(leased, FB_DEAD_MS);
    return false;
  }
  // A 200 carrying a JSON error body is a refusal, not a stream.
  const headText = first.value.toString('utf8');
  if (!/^data:/m.test(headText) && /"error"|"status"\s*:\s*4\d\d|Free limit/i.test(headText)) {
    try { win.socket && win.socket.destroy(); } catch {}
    if (leased) fbRelease(leased, FB_CAP_MS);
    return false;
  }

  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
  const dec = new TextDecoder();
  let buf = '';
  let sawData = false;
  const pump = (chunk) => {
    buf += dec.decode(chunk, { stream: true });
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).replace(/\r$/, '');
      buf = buf.slice(idx + 1);
      if (!line.startsWith('data:')) { if (line.trim()) res.write(line + '\n'); continue; }
      const data = line.slice(5).trim();
      if (data === '[DONE]') { res.write('data: [DONE]\n\n'); continue; }
      let j;
      try { j = JSON.parse(data); } catch { continue; }
      j.model = model;
      for (const c of j.choices || []) {
        const d = c && c.delta;
        if (d && d.reasoning != null && d.reasoning_content == null) {
          d.reasoning_content = d.reasoning;
          delete d.reasoning;
        }
      }
      sawData = true;
      res.write(`data: ${JSON.stringify(j)}\n\n`);
    }
  };

  try {
    pump(first.value);
    for (;;) {
      const { done, value } = await it.next();
      if (done) break;
      pump(value);
    }
  } catch { /* upstream cut mid-stream: keep what was delivered */ }
  finally {
    try { win.socket && win.socket.destroy(); } catch {}
    if (leased) fbRelease(leased, FB_CAP_MS);
  }
  res.end();
  return sawData;
}

async function fallbackChat(body, res, anthropic = false) {
  const model = body.model || 'deepseek-chat';
  const stream = anthropic ? false : !!body.stream;
  const headers = fbHeaders();
  if (FALLBACK_KEY) headers.authorization = 'Bearer ' + FALLBACK_KEY;

  // Streaming callers get the provider's own SSE immediately; only a refusal
  // (free-tier cap on this IP) drops back to the buffered proxied request.
  const deadline = Date.now() + Number(process.env.FALLBACK_TOTAL_MS || 45000);
  // Native SSE is opportunistic. Most free providers rate-limit the stream
  // route much harder than the buffered one, so by default fetch the answer
  // in one call and re-emit it as SSE; that keeps the stream fast and complete.
  if (stream && process.env.FALLBACK_STREAM === '1') {
    try { if (await fallbackStream(body, res, model, deadline)) return; } catch { /* buffered below */ }
    if (res.headersSent) return;
  }

  let r;
  try {
    r = await fallbackRaw((model) => fallbackPayload({ ...body, model }, anthropic), deadline);
  } catch (e) {
    const message = 'fallback upstream unreachable: ' + String((e && e.message) || e).slice(0, 160);
    if (anthropic) return sendJson(res, 502, { type: 'error', error: { type: 'api_error', message } });
    return sendJson(res, 502, { error: { message, type: 'upstream_error', code: 'fallback_unreachable' } });
  }
  if (!r.ok) {
    const message = `fallback upstream ${r.status}: ${String(r.text || '').slice(0, 200)}`;
    if (anthropic) return sendJson(res, 502, { type: 'error', error: { type: 'api_error', message } });
    return sendJson(res, 502, { error: { message, type: 'upstream_error', code: 'fallback_failed' } });
  }

  let json = null;
  try { json = JSON.parse(r.text); } catch { /* handled below */ }
  if (!json) {
    const message = 'fallback returned a non-JSON body: ' + String(r.text || '').slice(0, 160);
    if (anthropic) return sendJson(res, 502, { type: 'error', error: { type: 'api_error', message } });
    return sendJson(res, 502, { error: { message, type: 'upstream_error', code: 'fallback_failed' } });
  }

  const msg = (json.choices && json.choices[0] && json.choices[0].message) || {};
  const content = String(msg.content || '');
  const reasoning = String(msg.reasoning_content || msg.reasoning || '');
  const pt = (json.usage && json.usage.prompt_tokens) || 0;
  const ct = (json.usage && json.usage.completion_tokens) || estimateTokens(content + reasoning);

  if (anthropic) {
    const blocks = [];
    if (reasoning) blocks.push({ type: 'thinking', thinking: reasoning });
    blocks.push({ type: 'text', text: content });
    return sendJson(res, 200, {
      id: 'msg_' + crypto.randomBytes(12).toString('hex'), type: 'message', role: 'assistant', model,
      content: blocks, stop_reason: 'end_turn',
      usage: { input_tokens: pt, output_tokens: ct },
    });
  }

  const id = 'chatcmpl-' + crypto.randomBytes(12).toString('hex');
  const created = Math.floor(Date.now() / 1000);
  if (stream) {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
    const chunk = (delta, finish = null) => res.write(`data: ${JSON.stringify({ id, object: 'chat.completion.chunk', created, model, choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`);
    chunk({ role: 'assistant', content: '' });
    for (let i = 0; i < reasoning.length; i += 24) chunk({ reasoning_content: reasoning.slice(i, i + 24) });
    for (let i = 0; i < content.length; i += 24) chunk({ content: content.slice(i, i + 24) });
    chunk({}, 'stop');
    res.write('data: [DONE]\n\n');
    return res.end();
  }
  const message = { role: 'assistant', content };
  if (reasoning) message.reasoning_content = reasoning;
  return sendJson(res, 200, {
    id, object: 'chat.completion', created, model,
    choices: [{ index: 0, message, finish_reason: 'stop' }],
    usage: { prompt_tokens: pt, completion_tokens: ct, total_tokens: pt + ct },
  });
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
  const message = `no DeepSeek lane available (${hint})`;
  if (anthropic) return sendJson(res, 503, { type: 'error', error: { type: 'api_error', message, code } });
  return sendJson(res, 503, { error: { message, type: code } });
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
  const search = !!(body.search != null ? body.search : (body.web_search != null ? body.web_search : body.search_enabled));
  const modelType = body.model_type || 'default';
  const refFileIds = body.file_ids || body.ref_file_ids || [];
  return { thinking, search, modelType, refFileIds: Array.isArray(refFileIds) ? refFileIds : [] };
}

async function handleChat(req, res) {
  if (!authed(req)) return sendJson(res, 401, { error: { message: 'unauthorized' } });
  const body = await readBody(req);
  const acct = await pickAccount();
  if (!acct) {
    if (FALLBACK_URL) return fallbackChat(body, res);
    return noLane(res);
  }

  if (FALLBACK_URL && dsGated()) return fallbackChat(body, res);
  // A revoked token is already known: do not pay for the retry dance again.
  if (FALLBACK_URL && TOKEN_CHECK.data && TOKEN_CHECK.data.valid === false
      && (TOKEN_CHECK.data.code === 40003 || TOKEN_CHECK.data.code === 40002)) {
    DS_GATE_UNTIL = Date.now() + DS_INVALID_COOLDOWN_MS;
    return fallbackChat(body, res);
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
      if (FALLBACK_URL) {
        console.error('[api] ' + (e.code === 'deadline' ? 'lane deadline' : 'queue budget') + ' exceeded; using fallback');
        return fallbackChat(body, res);
      }
      return sendJson(res, 429, { error: { message: 'DeepSeek lane is busy; retry shortly', type: 'rate_limit_error', code: 'lane_busy' } });
    }
    if (acct) registry.reportFailure(acct, e);
    noteDsFailure();
    if ((e && e.name === 'TokenInvalid') || /40003|INVALID_TOKEN|signed out/i.test(String((e && e.message) || e))) {
      // Nobody can hand back a working token from here, so stop paying for the
      // probe: the fallback answers until an operator supplies new credentials.
      DS_GATE_UNTIL = Date.now() + DS_INVALID_COOLDOWN_MS;
      console.error('[api] DeepSeek token is revoked; fallback only for ' + Math.round(DS_INVALID_COOLDOWN_MS / 3600000) + 'h');
    }
    if (FALLBACK_URL && !res.headersSent) {
      console.error('[api] DeepSeek lane failed (' + String((e && e.message) || e).slice(0, 120) + '); using fallback');
      return fallbackChat(body, res);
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
  if (!acct) {
    if (FALLBACK_URL) return fallbackChat(body, res, true);
    return noLane(res, true);
  }
  if (FALLBACK_URL && dsGated()) return fallbackChat(body, res, true);
  if (FALLBACK_URL && TOKEN_CHECK.data && TOKEN_CHECK.data.valid === false
      && (TOKEN_CHECK.data.code === 40003 || TOKEN_CHECK.data.code === 40002)) {
    DS_GATE_UNTIL = Date.now() + DS_INVALID_COOLDOWN_MS;
    return fallbackChat(body, res, true);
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
      if (FALLBACK_URL) {
        console.error('[api] ' + (e.code === 'deadline' ? 'lane deadline' : 'queue budget') + ' exceeded; using fallback');
        return fallbackChat(body, res, true);
      }
      return sendJson(res, 429, { type: 'error', error: { type: 'rate_limit_error', message: 'DeepSeek lane is busy; retry shortly', code: 'lane_busy' } });
    }
    if (acct) registry.reportFailure(acct, e);
    noteDsFailure();
    if (FALLBACK_URL && !res.headersSent) {
      console.error('[api] DeepSeek lane failed (' + String((e && e.message) || e).slice(0, 120) + '); using fallback');
      return fallbackChat(body, res, true);
    }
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
        fallback: FALLBACK_URL ? {
          enabled: true, model: FALLBACK_MODEL,
          busy: FB_BUSY.size,
          capped: [...FB_CAPPED.values()].filter((t) => t > Date.now()).length,
          direct_blocked: fbDirectBlocked(),
        } : { enabled: false },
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

    // ---- admin: multi-lane control (bearer-protected) ---------------------
    if (path === '/admin/lanes' || path.startsWith('/admin/lanes/') || path === '/admin/direct') {
      if (!authed(req)) return sendJson(res, 401, { error: { message: 'unauthorized' } });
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
            deviceId: lane.deviceId, timezoneOffset: lane.timezoneOffset, cookies: lane.cookies,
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
      DS_GATE_UNTIL = Date.now() + DS_INVALID_COOLDOWN_MS;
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
  farm.start();
  // Probe the lane as soon as the sidecar and farm are up: if the stored token
  // is dead, park it now rather than making the first visitor wait for a
  // timeout that cannot succeed. Then settle into a slow keepalive.
  setTimeout(() => probeLaneAtBoot().catch(() => {}), Number(process.env.TOKEN_BOOT_PROBE_S || 12) * 1000).unref();
  setTimeout(() => keepaliveLanes().catch(() => {}), 120_000).unref();
  setInterval(() => keepaliveLanes().catch(() => {}), Math.max(1, KEEPALIVE_HOURS) * 3600_000).unref();
});

module.exports = { server, ensureRegistry, registry };
