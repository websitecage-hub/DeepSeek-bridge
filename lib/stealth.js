#!/usr/bin/env node
/**
 * stealth.js — the browser-fingerprint profile layer.
 *
 * Keeps every outbound request internally coherent with the identity we claim:
 * a Chrome-on-Android client of chat.deepseek.com. That means the header *set*,
 * the header *order*, the sec-ch-ua / sec-fetch-* values, and the client
 * version fields all agree with each other and with the TLS/H2 fingerprint the
 * Go sidecar presents.
 *
 * A "tell" is any single field that contradicts the rest. This module exists so
 * there is exactly one source of truth for the profile.
 */
'use strict';

// Chrome's XHR/fetch header order for chat.deepseek.com (h2).
const CHROME_API_ORDER = [
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'content-type',
  'accept',
  'origin',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'referer',
  'accept-encoding',
  'accept-language',
  'authorization',
  'priority',
  'user-agent',
  'x-client-version',
  'x-client-bundle-id',
  'x-client-platform',
  'x-client-locale',
  'x-client-timezone-offset',
  'x-device-id',
  'x-device-model',
  'x-hif-leim',
  'x-hif-dliq',
  'x-ds-pow-response',
  'cookie',
];

const CHROME_NAV_ORDER = [
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'upgrade-insecure-requests',
  'user-agent',
  'accept',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-user',
  'sec-fetch-dest',
  'accept-encoding',
  'accept-language',
  'cookie',
];

// The profile is chosen from the lane's device object. A lane with an Android
// model/OS renders the same Chrome-on-Android UA, client hints and platform
// that the browser on the user's phone presents. A lane without one renders
// desktop Chrome on Windows. Both are internally consistent: mobile hints with
// x-client-platform:web are normal for Chrome on Android, but Android hints
// under a Windows UA are not.
function isMobileDevice(device, override) {
  if (override === true) return true;
  if (override === false) return false;
  return !!(device && (device.mobile === true || device.os || device.model));
}

function chromeUA(version, device = {}) {
  const full = String(version).includes('.') ? String(version) : `${version}.0.0.0`;
  if (isMobileDevice(device)) {
    const model = device.model ? ` ${device.model}` : '';
    const build = device.build ? ` ${device.build}` : '';
    return `Mozilla/5.0 (Linux; Android ${device.os || '10'};${model}${build}) ` +
      `AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${full} Mobile Safari/537.36`;
  }
  return `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ` +
    `Chrome/${full} Safari/537.36`;
}

function brandList(version) {
  const major = String(version).split('.')[0];
  // Exact list captured from a real Chrome 159 (Windows) HAR on chat.deepseek.com:
  //   "Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"
  // The GREASE brand/value changes per major; the old hardcoded
  // `Not.A/Brand`;v=24 was a Chrome-120-era value and is itself a tell.
  if (major === '159') return '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"';
  return `"Google Chrome";v="${major}", "Not/A)Brand";v="8", "Chromium";v="${major}"`;
}

/**
 * Build the ordered header object + order array for an API (XHR) call.
 */
/**
 * A Shumei device id as DeepSeek actually sends it: `"B"` + 88 chars of base64
 * ending in `==`, so 89 characters. It travels as a BODY field on
 * /chat/completion (`shumei_device_id`), not as a header.
 *
 * This validator exists because I once sent a 63-char `smidV2` cookie value in
 * that slot. It is a different Shumei product, and a device id that does not
 * match the session is worse than none: it says "this device changed", which is
 * exactly the signal a risk engine revokes on. Measured from a real HAR.
 */
const SHUMEI_DEVICE_ID_RE = /^B[A-Za-z0-9+/]{86}==$/;

function isValidShumeiDeviceId(v) {
  return SHUMEI_DEVICE_ID_RE.test(String(v == null ? '' : v));
}

/**
 * The browser's own Accept-Language string for a locale. Real values look like
 * `en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7` — several entries with descending q,
 * not the `en-IN,en;q=0.9` a naive builder produces. It is a fingerprint detail,
 * and it is free to get right.
 */
function acceptLanguageFor(locale, explicit) {
  if (explicit) return explicit;
  const l = String(locale || 'en_US').replace('_', '-');
  const base = l.split('-')[0];
  const alts = [l, base + '-GB', base + '-US'].filter((x, i, a) => a.indexOf(x) === i);
  // Real browsers descend 0.9, 0.8, ... across the alternates, then the bare
  // language last. Measured string: `en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7`.
  return alts.map((v, i) => (i === 0 ? v : `${v};q=0.${10 - i}`))
    .concat([`${base};q=0.7`]).join(',');
}

function apiHeaders(opts = {}) {
  const {
    device = {},
    token = '',
    deviceId = '',
    deviceModel = '',
    timezoneOffset = 19800,
    locale = 'en_US',
    clientVersion = '2.10.2',
    bundleId = 'com.deepseek.chat',
    chromeVersion = '158',
    referer = 'https://chat.deepseek.com/',
    origin = 'https://chat.deepseek.com',
    cookies = null,
    pow = null,
    hif = null,
    sessionId = null,
    mobile = null,
  } = opts;

  const mobileProfile = isMobileDevice(device, mobile);
  const headers = {
    'sec-ch-ua': brandList(chromeVersion),
    'sec-ch-ua-mobile': mobileProfile ? '?1' : '?0',
    'sec-ch-ua-platform': mobileProfile ? '"Android"' : '"Windows"',
    'content-type': 'application/json',
    accept: '*/*',
    origin,
    'sec-fetch-site': 'same-origin',
    'sec-fetch-mode': 'cors',
    'sec-fetch-dest': 'empty',
    referer,
    'accept-encoding': 'gzip, deflate, br, zstd',
    'accept-language': acceptLanguageFor(locale, opts.acceptLanguage),
    'user-agent': chromeUA(chromeVersion, device),
    'x-client-version': clientVersion,
    'x-client-bundle-id': bundleId,
    'x-client-platform': 'web',
    'x-client-locale': locale,
    'x-client-timezone-offset': String(timezoneOffset),
    priority: 'u=1, i',
  };
  if (deviceId) {
    headers['x-device-id'] = deviceId;
    // The web client always sends the model field (empty on desktop).
    headers['x-device-model'] = deviceModel || '';
  }
  if (hif) {
    if (hif['x-hif-leim']) headers['x-hif-leim'] = hif['x-hif-leim'];
    if (hif['x-hif-dliq']) headers['x-hif-dliq'] = hif['x-hif-dliq'];
  }
  if (token) headers.authorization = `Bearer ${token}`;
  if (pow) headers['x-ds-pow-response'] = pow;
  if (cookies) headers.cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ');

  const order = CHROME_API_ORDER.filter((k) => headers[k] != null);
  return { headers, order };
}

function navigationHeaders(opts = {}) {
  const {
    device = {}, chromeVersion = '158.0.8127.92', cookies = null,
    referer = 'https://chat.deepseek.com/', locale = 'en_US', mobile = null,
  } = opts;
  const mobileProfile = isMobileDevice(device, mobile);
  const headers = {
    'sec-ch-ua': brandList(chromeVersion),
    'sec-ch-ua-mobile': mobileProfile ? '?1' : '?0',
    'sec-ch-ua-platform': mobileProfile ? '"Android"' : '"Windows"',
    'upgrade-insecure-requests': '1',
    'user-agent': chromeUA(chromeVersion, device),
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
    'sec-fetch-site': 'none',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-user': '?1',
    'sec-fetch-dest': 'document',
    'accept-encoding': 'gzip, deflate, br, zstd',
    'accept-language': acceptLanguageFor(locale, opts.acceptLanguage),
  };
  if (referer) headers.referer = referer;
  if (cookies) headers.cookie = Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ');
  const order = CHROME_NAV_ORDER.filter((k) => headers[k] != null);
  return { headers, order };
}

// ---------------------------------------------------------------------------
// behavioral shaping
// ---------------------------------------------------------------------------
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function jitterInt(minMs, maxMs) {
  return Math.floor(minMs + Math.random() * (maxMs - minMs));
}

/**
 * A per-identity pacer.
 *
 * DeepSeek meters one identity with a small burst allowance plus a slow refill
 * (measured: ~10 messages instantly, then roughly one per 4-5 s). A fixed gap
 * is the wrong shape: it adds seconds to every ordinary chat turn, which is
 * exactly what the real UI never does. A token bucket reproduces the real
 * behaviour — immediate answers while the allowance holds, a short wait once
 * it is spent — while `maxConcurrent` keeps a single identity from ever having
 * two live generations (which DeepSeek rejects outright).
 */
class Pacer {
  constructor(opts = {}) {
    const env = process.env;
    const pick = (v, ev, d) => (v != null ? v : (env[ev] != null && env[ev] !== '' ? Number(env[ev]) : d));
    this.minGapMs = pick(opts.minGapMs, 'PACER_MIN_GAP_MS', 350);
    this.jitterMs = pick(opts.jitterMs, 'PACER_JITTER_MS', 250);
    this.maxConcurrent = pick(opts.maxConcurrent, 'PACER_MAX_CONCURRENT', 1);
    this.burst = Math.max(1, pick(opts.burst, 'PACER_BURST', 10));
    this.refillMs = Math.max(250, pick(opts.refillMs, 'PACER_REFILL_MS', 4500));
    this.state = new Map(); // accountId -> { tokens, last, startAt, active }
  }

  _state(id) {
    let s = this.state.get(id);
    if (!s) { s = { tokens: this.burst, last: Date.now(), startAt: 0, active: 0 }; this.state.set(id, s); }
    return s;
  }

  async run(accountId, fn, opts = {}) {
    const maxWaitMs = Number(opts.maxWaitMs || 0);
    const deadline = maxWaitMs > 0 ? Date.now() + maxWaitMs : 0;
    const busy = () => Object.assign(new Error('lane busy: concurrent generation in progress'), { code: 'lane_busy' });
    const s = this._state(accountId);
    while (s.active >= this.maxConcurrent) {
      // A queued burst must not stall forever: past the budget the caller gets a
      // retryable 429 instead of an open socket.
      if (deadline && Date.now() >= deadline) throw busy();
      await sleep(40);
    }

    // Refill the bucket for the time that passed, then wait for one token.
    const now = Date.now();
    s.tokens = Math.min(this.burst, s.tokens + Math.max(0, now - s.last) / this.refillMs);
    s.last = now;
    const gapWait = Math.max(0, s.startAt + jitterInt(this.minGapMs, this.minGapMs + this.jitterMs) - now);
    const bucketWait = s.tokens >= 1 ? 0 : Math.ceil((1 - s.tokens) * this.refillMs);
    const wait = Math.max(gapWait, bucketWait);
    if (deadline && wait > 0 && now + wait > deadline) throw busy();
    if (wait) await sleep(wait);

    s.tokens = Math.max(0, s.tokens - 1);
    s.startAt = Date.now();
    s.active++;
    try {
      return await fn();
    } finally {
      s.active--;
      s.last = Date.now();
    }
  }
}

module.exports = {
  CHROME_API_ORDER,
  CHROME_NAV_ORDER,
  apiHeaders,
  acceptLanguageFor,
  isValidShumeiDeviceId,
  SHUMEI_DEVICE_ID_RE,
  navigationHeaders,
  chromeUA,
  brandList,
  sleep,
  jitterInt,
  Pacer,
};
