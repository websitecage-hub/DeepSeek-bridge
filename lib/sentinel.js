#!/usr/bin/env node
/**
 * sentinel.js — chatgpt.com Sentinel: proof-of-work, requirements token and
 * the Turnstile XOR stage. Pure Node, no browser, no JS runtime.
 *
 * Ported from the upstream implementations pulled into re_lab/upstream/:
 *   proofofwork.py   generate_proof_token / generate_answer
 *   new.py           get_requirements_token, process_turnstile_token
 *
 * The two challenges are DIFFERENT and must not be confused:
 *
 *   requirements token   generate_answer(seed=random(), diff="0fffff")
 *                        -> "gAAAAAC" + b64      (diff is 6 HEX CHARS)
 *   proof token          generate_proof_token(seed, difficulty)
 *                        -> "gAAAAAB" + b64      (diff is compared as a HEX STRING)
 *
 * In both cases the grind input is `seed + base64(payload)` hashed with
 * SHA3-512, and the first `len(difficulty)` characters of the hex digest must
 * compare <= difficulty.
 */
'use strict';

const crypto = require('crypto');

// Version-pinned, and both WILL drift. When chat-requirements starts rejecting
// tokens, re-scrape these two from the live payload before touching anything
// else. Exported so they can be overridden from config without a code change.
const DEFAULTS = {
  sentinelUrl: 'https://tcr9i.chat.openai.com/v2/35536E1E-65B4-4D96-9D97-6ADB7EFF8147/api.js',
  dpl: 'dpl=1440a687921de39ff5ee56b92807faaadce73f13',
  maxAttempts: 100000,
};

// Exact fingerprint tables lifted from upstream's new.py (lib/cgpt_fp.json),
// not re-invented. navigator_keys has 100 entries and window_keys 245; both are
// sampled by get_config().
const FP = require('./cgpt_fp.json');
const NAVIGATOR_KEYS = FP.navigator_keys;
const WINDOW_KEYS = FP.window_keys;
const CORES = FP.cores;          // [16, 24, 32]
const SCREENS = FP.screens;      // [3000, 4000, 6000]
const DATA_BUILD = 'prod-329d9af90bc80a50b17d4b6f95c261f7c70f5a9b';
const MAX_ATTEMPTS = FP.maxAttempts || 500000;

const PLUGINS = 'plugins\u2212[object PluginArray]';
const REACT_LISTEN = ['_reactListeningcfilawjnerp', '_reactListening9ne2dfo1i47', '_reactListening410nzwhan2a'];
const EVENTS = ['alert', 'ontransitionend', 'onprogress'];

function pick(a) { return a[Math.floor(Math.random() * a.length)]; }

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** `Tue Dec 10 2026 18:22:04 GMT+0200 (Central European Summer Time)` */
function getParseTime() {
  return httpParseTime(new Date());
}

function httpParseTime(d) {
  const p = (n) => String(n).padStart(2, '0');
  // Upstream reads a UTC-5 clock but stamps the result GMT+0200 CEST. That is
  // self-contradictory and it is reproduced verbatim, because the server sees
  // this exact string inside the config that gets hashed.
  const t = new Date(d.getTime() - 5 * 3600e3);
  return `${DAYS[t.getUTCDay()]} ${MONTHS[t.getUTCMonth()]} ${p(t.getUTCDate())} `
       + `${t.getUTCFullYear()} ${p(t.getUTCHours())}:${p(t.getUTCMinutes())}:${p(t.getUTCSeconds())} `
       + 'GMT+0200 (Central European Summer Time)';
}

/** `Tue, 10 Dec 2026 18:12:00 GMT` — the HTTP-date form used by the proof token. */
function httpDate(d = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return `${DAYS[d.getUTCDay()]}, ${p(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]} `
       + `${d.getUTCFullYear()} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} GMT`;
}

function sha3hex(buf) { return crypto.createHash('sha3-512').update(buf).digest('hex'); }

/**
 * get_config() — the 18-element browser config, in the EXACT order upstream
 * uses. Indices 3 and 9 are the two grind slots for the gAAAAAC challenge and
 * are overwritten by generateAnswer, so their values here only matter for the
 * gAAAAAB challenge (which grinds index 3).
 */
function buildConfig({ userAgent } = {}) {
  return [
    pick(CORES) + pick(SCREENS),               // 0  core + screen (number)
    getParseTime(),                            // 1
    null,                                      // 2
    Math.random(),                             // 3  -> d1 slot / proof counter
    userAgent,                                 // 4
    null,                                      // 5
    DATA_BUILD,                                // 6
    'en-US',                                   // 7
    'en-US,es-US,en,es',                       // 8
    0,                                         // 9  -> d2 slot
    pick(NAVIGATOR_KEYS),                      // 10
    'location',                                // 11
    pick(WINDOW_KEYS),                         // 12
    Number(process.uptime()) + Math.random() / 1000,  // 13 time.perf_counter()
    crypto.randomUUID(),                       // 14
    '',                                        // 15
    8,                                         // 16
    Math.floor(Date.now() / 1000),             // 17
  ];
}

/**
 * generate_answer — the gAAAAAC challenge.
 *
 * The payload is assembled as three byte-slices so the two counters can be
 * spliced in without re-serialising the whole array per attempt:
 *
 *   [c0,c1,c2 , i , c4..c8 , i>>1 , c10.. ]
 *     ^-- p1 --^     ^-- p2 --^        ^-- p3 --^
 */
function generateAnswer(seed, diff, config, maxAttempts = DEFAULTS.maxAttempts) {
  const diffLen = diff.length;
  const target = Buffer.from(diff, 'hex');
  const p1 = Buffer.from(JSON.stringify(config.slice(0, 3)).slice(0, -1) + ',');
  const p2 = Buffer.from(',' + JSON.stringify(config.slice(4, 9)).slice(1, -1) + ',');
  const p3 = Buffer.from(',' + JSON.stringify(config.slice(10)).slice(1));
  const seedBuf = Buffer.from(seed);

  for (let i = 0; i < maxAttempts; i++) {
    const raw = Buffer.concat([p1, Buffer.from(String(i)), p2, Buffer.from(String(i >> 1)), p3]);
    const b64 = raw.toString('base64');
    const h = sha3hex(Buffer.concat([seedBuf, Buffer.from(b64)]));
    if (h.slice(0, diffLen) <= diff) return { ok: true, answer: b64, attempts: i + 1 };
  }
  // Upstream's failure shape — a token that will be rejected, never a throw,
  // so a caller can decide to retry instead of crashing a request.
  const fallback = 'wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D'
    + Buffer.from(JSON.stringify(seed)).toString('base64');
  return { ok: false, answer: fallback, attempts: maxAttempts };
}

function generateRequirementsToken(opts = {}) {
  const seed = opts.seed || String(Math.random());
  const diff = opts.difficulty || '0fffff';
  const r = generateAnswer(seed, diff, opts.config || buildConfig(opts), opts.maxAttempts);
  // seed + difficulty come back because a caller holding the token needs them
  // to re-verify it; the requirements seed is client-generated, not a secret.
  return r.ok
    ? { ...r, seed, difficulty: diff, token: 'gAAAAAC' + r.answer }
    : { ...r, seed, difficulty: diff, token: null };
}

/**
 * generate_proof_token — the gAAAAAB challenge. Here index 3 is the ONLY grind
 * slot and the digest is compared as a string, exactly as upstream does.
 */
function generateProofToken({ required = true, seed = '', difficulty = '', userAgent, config } = {}) {
  if (!required) return { ok: true, token: null, skipped: true };
  // Copy: grinding mutates index 3, and the caller reuses the same config for
  // the requirements token.
  const pt = config ? config.slice() : [
    pick(SCREENS) * pick([1, 2, 4]),
    httpDate(),
    null,
    0,
    userAgent,
    DEFAULTS.sentinelUrl,
    DEFAULTS.dpl,
    'en',
    'en-US',
    null,
    PLUGINS,
    pick(REACT_LISTEN),
    pick(EVENTS),
  ];
  const diffLen = String(difficulty).length;
  for (let i = 0; i < DEFAULTS.maxAttempts; i++) {
    pt[3] = i;
    const base = Buffer.from(JSON.stringify(pt)).toString('base64');
    if (sha3hex(Buffer.from(seed + base)).slice(0, diffLen) <= String(difficulty)) {
      return { ok: true, token: 'gAAAAAB' + base, attempts: i + 1 };
    }
  }
  const fallback = 'gAAAAABwQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D'
    + Buffer.from(JSON.stringify(seed)).toString('base64');
  return { ok: false, token: fallback, attempts: DEFAULTS.maxAttempts };
}

/** Independent check, used by the offline mock and by the self-test. */
function verifyToken(token, seed, difficulty) {
  if (!token) return false;
  const body = token.replace(/^gAAAAAB|^gAAAAAC/, '');
  const h = sha3hex(Buffer.from(seed + body));
  return h.slice(0, String(difficulty).length) <= String(difficulty);
}

/** Turnstile stage: XOR the decoded blob with a repeating key. */
function processTurnstileToken(dx, p) {
  const src = String(dx);
  if (!p) return src;
  const out = [];
  for (let i = 0; i < src.length; i++) {
    out.push(String.fromCharCode(src.charCodeAt(i) ^ p.charCodeAt(i % p.length)));
  }
  return out.join('');
}

function getTurnstileToken(dxB64, p) {
  return processTurnstileToken(Buffer.from(dxB64, 'base64').toString('binary'), p);
}

module.exports = {
  DEFAULTS, buildConfig, generateAnswer, generateRequirementsToken,
  generateProofToken, verifyToken, processTurnstileToken, getTurnstileToken,
  httpDate, getParseTime, DATA_BUILD, MAX_ATTEMPTS,
};
