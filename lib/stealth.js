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

function chromeUA(version, device) {
  return `Mozilla/5.0 (Linux; Android ${device.os || '10'}; ${device.model || 'TECNO KE5'}) ` +
    `AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${version}.0.0.0 Mobile Safari/537.36`;
}

function brandList(version) {
  const major = String(version).split('.')[0];
  // Chromium's brand list is stable per major; derived from the GREASE scheme.
  return `"Chromium";v="${major}", "Not;A=Brand";v="24"`;
}

/**
 * Build the ordered header object + order array for an API (XHR) call.
 */
function apiHeaders(opts = {}) {
  const {
    device = {},
    token = '',
    deviceId = '',
    deviceModel = '',
    timezoneOffset = 19800,
    locale = 'en_US',
    clientVersion = '2.10.0',
    bundleId = 'com.deepseek.chat',
    chromeVersion = '157',
    referer = 'https://chat.deepseek.com/',
    origin = 'https://chat.deepseek.com',
    cookies = null,
    pow = null,
    hif = null,
    sessionId = null,
  } = opts;

  const headers = {
    'sec-ch-ua': brandList(chromeVersion),
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'content-type': 'application/json',
    accept: '*/*',
    origin,
    'sec-fetch-site': 'same-origin',
    'sec-fetch-mode': 'cors',
    'sec-fetch-dest': 'empty',
    referer,
    'accept-encoding': 'gzip, deflate, br, zstd',
    'accept-language': 'en-US,en;q=0.9',
    'user-agent': chromeUA(chromeVersion, device),
    'x-client-version': clientVersion,
    'x-client-bundle-id': bundleId,
    'x-client-platform': 'web',
    'x-client-locale': locale,
    'x-client-timezone-offset': String(timezoneOffset),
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
  const { device = {}, chromeVersion = '157', cookies = null, referer = 'https://chat.deepseek.com/' } = opts;
  const headers = {
    'sec-ch-ua': brandList(chromeVersion),
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'upgrade-insecure-requests': '1',
    'user-agent': chromeUA(chromeVersion, device),
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
    'sec-fetch-site': 'none',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-user': '?1',
    'sec-fetch-dest': 'document',
    'accept-encoding': 'gzip, deflate, br, zstd',
    'accept-language': 'en-US,en;q=0.9',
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
 * A per-identity pacer: guarantees at least `minGapMs` between calls for one
 * account and serializes them, so a single identity never bursts.
 */
class Pacer {
  constructor(opts = {}) {
    const env = process.env;
    const pick = (v, ev, d) => (v != null ? v : (env[ev] != null && env[ev] !== '' ? Number(env[ev]) : d));
    this.minGapMs = pick(opts.minGapMs, 'PACER_MIN_GAP_MS', 1200);
    this.jitterMs = pick(opts.jitterMs, 'PACER_JITTER_MS', 2500);
    this.maxConcurrent = pick(opts.maxConcurrent, 'PACER_MAX_CONCURRENT', 1);
    this.state = new Map(); // accountId -> { last, active }
  }

  async run(accountId, fn, opts = {}) {
    const maxWaitMs = Number(opts.maxWaitMs || 0);
    const deadline = maxWaitMs > 0 ? Date.now() + maxWaitMs : 0;
    const busy = () => Object.assign(new Error('lane busy: concurrent generation in progress'), { code: 'lane_busy' });
    const s = this.state.get(accountId) || { last: 0, active: 0 };
    this.state.set(accountId, s);
    while (s.active >= this.maxConcurrent) {
      // A queued burst must not stall the caller: past the budget the request
      // is better served by the fallback provider than by an open socket.
      if (deadline && Date.now() >= deadline) throw busy();
      await sleep(50);
    }
    const now = Date.now();
    const wait = Math.max(0, s.last + jitterInt(this.minGapMs, this.minGapMs + this.jitterMs) - now);
    if (deadline && wait > 0 && now + wait > deadline) throw busy();
    if (wait) await sleep(wait);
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
  navigationHeaders,
  chromeUA,
  brandList,
  sleep,
  jitterInt,
  Pacer,
};
