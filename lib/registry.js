#!/usr/bin/env node
/**
 * registry.js — multi-lane account registry with health-aware lane selection.
 *
 * The registry is the single place that decides which identity may serve a
 * request. A lane that the upstream has muted is parked until `mute_until`;
 * a lane that fails repeatedly is backed off exponentially. Retry-After is
 * honoured verbatim instead of being argued with.
 *
 * Persistence goes through tokenstore (local file / private Gist), so the
 * registry survives Render's ephemeral filesystem and restarts.
 *
 * State shape (v2, backwards compatible with the old `{accounts:[{id,token,
 * device_id,mute_until}],ts}` file):
 *   { version:2, updatedAt, accounts:[{
 *       id, token, deviceId, timezoneOffset, cookies, hif, proxyOverride, weight,
 *       health:{ state:'healthy'|'muted'|'dead', muteUntil, consecutiveFailures,
 *                backoffMs, lastSuccess, lastFailure, lastError }
 *     }] }
 */
'use strict';

const tokenstore = require('./tokenstore');

const DEFAULT_MUTE_MS = 60 * 1000;
const MAX_MUTE_MS = 30 * 60 * 1000;
const FAIL_THRESHOLD = 2;
// A transient 5xx on the only lane must not take the public endpoint offline for
// a minute. Transport failures degrade the lane and only park it briefly after
// repeated, consecutive failures; real throttles still use their own backoff.
const TRANSPORT_FAIL_THRESHOLD = Number(process.env.TRANSPORT_FAIL_THRESHOLD || 5);
const TRANSPORT_MUTE_MS = Number(process.env.TRANSPORT_MUTE_MS || 15 * 1000);

let state = null;
let initPromise = null;
let saveTimer = null;
let saveChain = Promise.resolve();
let rr = 0;

const now = () => Date.now();

function normalizeLane(raw, i) {
  const h = raw.health || {};
  const legacyMute = Number(raw.mute_until || 0) || 0;
  return {
    id: String(raw.id || raw.account || `lane-${i + 1}`),
    token: raw.token || raw.userToken || '',
    deviceId: raw.deviceId || raw.device_id || '',
    // Shumei device-risk id: the browser sends it inside the completion body.
    shumeiId: raw.shumeiId || raw.shumei_id || '',
    timezoneOffset: Number(raw.timezoneOffset || raw.tz || 19800),
    cookies: raw.cookies || {},
    hif: raw.hif || {},
    credentials: raw.credentials || null,
    proxyOverride: raw.proxyOverride || null,
    weight: Math.max(1, Number(raw.weight || 1)),
    health: {
      state: h.state || (legacyMute > now() ? 'muted' : 'healthy'),
      muteUntil: Number(h.muteUntil || legacyMute || 0) || 0,
      consecutiveFailures: Number(h.consecutiveFailures || 0) || 0,
      backoffMs: Number(h.backoffMs || 0) || 0,
      lastSuccess: Number(h.lastSuccess || 0) || 0,
      lastFailure: Number(h.lastFailure || 0) || 0,
      lastError: h.lastError || null,
    },
  };
}

function normalize(raw) {
  const src = raw && Array.isArray(raw.accounts) ? raw : { accounts: [] };
  return {
    version: 2,
    accounts: src.accounts.map(normalizeLane),
    updatedAt: Number(src.updatedAt || src.ts || now()) || now(),
  };
}

function doSave() {
  saveChain = saveChain.then(async () => {
    if (!state) return;
    try {
      state.updatedAt = now();
      await tokenstore.save(state);
    } catch (e) {
      console.error('registry save:', e.message);
    }
  });
  return saveChain;
}
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    doSave();
  }, 50);
}

/** Load (once) the persisted registry and optionally seed it from the env lane. */
function init({ bootstrap = [] } = {}) {
  if (!initPromise) {
    initPromise = (async () => {
      const raw = await tokenstore.load();
      state = normalize(raw);
      // Env/bootstrap lanes are authoritative for their id: a persisted
      // placeholder must never shadow a freshly-provided live token.
      for (const b of bootstrap) {
        const lane = normalizeLane(b, state.accounts.length);
        const idx = state.accounts.findIndex((a) => a.id === lane.id);
        if (idx >= 0) {
          const prev = state.accounts[idx];
          const tokenChanged = !!prev.token && prev.token !== lane.token;
          state.accounts[idx] = {
            ...prev,
            ...lane,
            // A replacement token invalidates the old lane's breaker. Without
            // this, a revoked token would keep the lane dead forever after
            // DEEPSEEK_TOKEN is updated.
            health: tokenChanged ? lane.health : prev.health,
          };
        } else {
          state.accounts.push(lane);
        }
      }
      const seen = new Set();
      state.accounts = state.accounts.filter((a) => {
        if (!a.token || seen.has(a.id)) return false;
        seen.add(a.id);
        return true;
      });
      state.updatedAt = now();
      await tokenstore.save(state);
      return state;
    })();
  }
  return initPromise;
}

function ready() {
  return initPromise || init();
}

/** Ensure init() has run. Handlers call this before touching the registry. */
async function ensure() {
  await ready();
  return state;
}

function isAvailable(lane, t = now()) {
  if (!lane || !lane.health) return false;
  if (lane.health.state === 'dead') return false;
  if (lane.health.muteUntil > t) return false;
  return true;
}

/** Round-robin, weighted, over lanes that are currently allowed to serve. */
function pickLane({ exclude = [] } = {}) {
  if (!state) return null;
  const lanes = state.accounts.filter((a) => isAvailable(a) && !exclude.includes(a.id));
  if (!lanes.length) return null;
  const total = lanes.reduce((s, l) => s + l.weight, 0);
  let n = rr++ % total;
  for (const lane of lanes) {
    if (n < lane.weight) return lane;
    n -= lane.weight;
  }
  return lanes[0];
}

function parseRetryAfter(value) {
  if (value == null) return 0;
  if (typeof value === 'number') return value > 1e9 ? value - now() : value * 1000;
  const s = String(value).trim();
  if (/^\d+$/.test(s)) return Number(s) * 1000; // HTTP Retry-After: seconds
  const t = Date.parse(s); // or an HTTP date
  return Number.isFinite(t) ? Math.max(0, t - now()) : 0;
}

/**
 * Turn an upstream error into a health decision. Deliberately conservative:
 * rate limits / mutes park the lane, token-death retires it, and only repeated
 * transport failures trip the breaker.
 */
function classify(err) {
  const status = Number((err && (err.status || err.statusCode)) || 0) ||
    Number((err && err.response && err.response.status) || 0);
  const d = (err && (err.data || err.json || err.body)) || {};
  const code = String((err && (err.code || err.biz_code)) || d.code || d.biz_code || '');
  const msg = String((err && err.message) || (typeof err === 'string' ? err : 'upstream error'));
  const hdr = (err && err.headers) || {};
  const retry = parseRetryAfter(
    (err && (err.retryAfter || err.retry_after)) ||
    hdr['retry-after'] || (typeof hdr.get === 'function' ? hdr.get('retry-after') : null)
  );
  const both = code + ' ' + msg;
  // DeepSeek's per-account quotas (one live generation, short-window message
  // counter). They say nothing about lane health: the request-level retry waits
  // and replays on the same identity, so parking the lane only multiplies the
  // outage. The message text is localized ("Messages zyada aa rahe hain"), so
  // the stable reason codes are what matters.
  if (/server_busy/i.test(code)) {
    return { kind: 'quota', muteMs: 0, reason: 'server_busy' };
  }
  if (/rate_limit_reached|parallel_chat_limit|rate_limit_frequent/i.test(code)
      || status === 429
      || /rate.?limit|too many requests|too frequent|zyada aa rah|being generated/i.test(both)) {
    return { kind: 'quota', muteMs: 0, reason: 'rate_limited' };
  }
  if (/40003|token[_ ]?(expired|dead|invalid)/i.test(both)) {
    return { kind: 'dead', muteMs: 0, reason: 'token_dead' };
  }
  if (/40002|re-?auth|unauthorized|401\b/i.test(both)) {
    return { kind: 'muted', muteMs: retry || 5 * 60 * 1000, reason: 'reauth' };
  }
  if (/mute|risk|forbidden|403\b/i.test(both)) {
    return { kind: 'muted', muteMs: retry || 10 * 60 * 1000, reason: 'risk_mute' };
  }
  if (status >= 500 || /timeout|ECONN|socket|network|upstream/i.test(both)) {
    return { kind: 'transport', muteMs: retry || DEFAULT_MUTE_MS, reason: 'transport' };
  }
  return { kind: 'transport', muteMs: DEFAULT_MUTE_MS, reason: 'unknown' };
}

function reportFailure(lane, err) {
  if (!lane || !lane.health) return null;
  const c = classify(err);
  const h = lane.health;
  const t = now();
  h.lastFailure = t;
  h.lastError = c.reason;
  // A quota hit is recorded for diagnostics but must not count against the
  // lane: it is the account's throughput ceiling, already handled by pacing.
  if (c.kind === 'quota') {
    scheduleSave();
    return c;
  }
  h.consecutiveFailures += 1;

  if (c.kind === 'dead') {
    h.state = 'dead';
  } else if (c.kind === 'muted') {
    h.state = 'muted';
    h.backoffMs = c.muteMs;
    h.muteUntil = t + c.muteMs;
  } else if (c.kind === 'transport') {
    if (h.consecutiveFailures >= TRANSPORT_FAIL_THRESHOLD) {
      h.state = 'muted';
      h.backoffMs = TRANSPORT_MUTE_MS;
      h.muteUntil = t + TRANSPORT_MUTE_MS;
    }
  } else if (h.consecutiveFailures >= FAIL_THRESHOLD) {
    h.state = 'muted';
    h.backoffMs = Math.min(MAX_MUTE_MS, Math.max(DEFAULT_MUTE_MS, (h.backoffMs || DEFAULT_MUTE_MS) * 2));
    h.muteUntil = t + h.backoffMs;
  }
  scheduleSave();
  return c;
}

function reportSuccess(lane) {
  if (!lane || !lane.health) return;
  const h = lane.health;
  h.state = 'healthy';
  h.muteUntil = 0;
  h.consecutiveFailures = 0;
  h.backoffMs = 0;
  h.lastSuccess = now();
  h.lastError = null;
  scheduleSave();
}

/** Explicitly park a lane (admin / control-plane use). */
function mute(laneId, ms = DEFAULT_MUTE_MS) {
  const lane = state && state.accounts.find((a) => a.id === laneId);
  if (!lane) return false;
  lane.health.state = 'muted';
  lane.health.muteUntil = now() + ms;
  lane.health.backoffMs = ms;
  scheduleSave();
  return true;
}

/** Public, secret-free view of a lane (for /admin/lanes and /healthz). */
function publicLane(a) {
  return {
    id: a.id,
    deviceId: a.deviceId || '',
    weight: a.weight,
    hasToken: !!a.token,
    hasCredentials: !!(a.credentials && a.credentials.email && a.credentials.password),
    hif: Object.keys(a.hif || {}),
    health: { ...a.health },
  };
}

/** Add or replace a lane by id. Requires a token or stored credentials. */
function addLane(raw) {
  if (!state) throw new Error('registry not initialized');
  const lane = normalizeLane(raw, state.accounts.length);
  if (!lane.token && !(lane.credentials && lane.credentials.password)) {
    throw new Error('lane requires a token or credentials');
  }
  const idx = state.accounts.findIndex((a) => a.id === lane.id);
  if (idx >= 0) state.accounts[idx] = { ...state.accounts[idx], ...lane, health: state.accounts[idx].health };
  else state.accounts.push(lane);
  scheduleSave();
  return lane;
}

function updateLane(id, patch = {}) {
  if (!state) throw new Error('registry not initialized');
  const lane = state.accounts.find((a) => a.id === id);
  if (!lane) return null;
  const merged = normalizeLane({ ...lane, ...patch }, 0);
  Object.assign(lane, merged, { health: lane.health });
  scheduleSave();
  return lane;
}

function removeLane(id) {
  if (!state) return false;
  const i = state.accounts.findIndex((a) => a.id === id);
  if (i < 0) return false;
  state.accounts.splice(i, 1);
  scheduleSave();
  return true;
}

function getLane(id) {
  return state ? state.accounts.find((a) => a.id === id) || null : null;
}

function listLanes() {
  return state ? state.accounts.map(publicLane) : [];
}

function unmute(id) {
  const lane = getLane(id);
  if (!lane) return false;
  lane.health.state = 'healthy';
  lane.health.muteUntil = 0;
  lane.health.backoffMs = 0;
  lane.health.consecutiveFailures = 0;
  scheduleSave();
  return true;
}

function status() {
  const t = now();
  const lanes = (state ? state.accounts : []).map((a) => ({
    id: a.id,
    state: a.health.muteUntil > t && a.health.state !== 'dead' ? 'muted' : a.health.state,
    available: isAvailable(a, t),
    mute_for_s: Math.max(0, Math.ceil((a.health.muteUntil - t) / 1000)),
    consecutive_failures: a.health.consecutiveFailures,
    last_success: a.health.lastSuccess || null,
    last_failure: a.health.lastFailure || null,
    last_error: a.health.lastError,
  }));
  return { lanes, available: lanes.filter((l) => l.available).length, total: lanes.length };
}

async function flush() {
  if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; doSave(); }
  await saveChain;
}

module.exports = {
  init, ready, ensure, pickLane, isAvailable, classify,
  reportFailure, reportSuccess, mute, unmute, status, flush, normalize,
  addLane, updateLane, removeLane, getLane, listLanes, publicLane,
  DEFAULT_MUTE_MS, MAX_MUTE_MS, FAIL_THRESHOLD,
};
