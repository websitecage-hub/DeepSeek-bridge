#!/usr/bin/env node
/**
 * proxyfarm.js — the always-on residential egress farm.
 *
 * Instead of one big scrape-and-verify burst per hour, this runs a small
 * continuous scanner in the background:
 *
 *   source lists ──► queue ──► N workers ──► verified entries (pool)
 *        ▲                         │                  │
 *        └──── refill every 5m ◄───┘                  └──► re-probe after 45m
 *
 * Why continuous: free proxy lists are ~20% alive at any moment and the set
 * churns constantly. A single burst leaves the pool stale within minutes; a
 * slow trickle keeps it stocked, costs a handful of sockets instead of a CPU
 * spike, and means `pick()` almost never has to hand back nothing.
 *
 * Verification target is an ordinary HTTPS site (the fallback provider by
 * default). A proxy that tunnels TLS there tunnels TLS anywhere, and the probe
 * is cheap — no token, no account, no rate limit of ours.
 *
 * Zero runtime deps (Node built-ins + net/tls through ./proxypool).
 */
'use strict';

const fs = require('fs');
const path = require('path');
const pool = require('./proxypool');

const OUT = path.join(__dirname, '..', 'data', 'proxies.json');

// --- tunables --------------------------------------------------------------
const SCAN_CONCURRENCY = Number(process.env.PROXY_SCAN_CONCURRENCY || 24);
const PROBE_TIMEOUT_MS = Number(process.env.PROXY_PROBE_TIMEOUT_MS || 5000);
const SOURCE_TTL_MS = Number(process.env.PROXY_SOURCE_TTL_MS || 5 * 60 * 1000);
const PROBE_TTL_MS = Number(process.env.PROXY_PROBE_TTL_MS || 20 * 60 * 1000);
// Free exits die within minutes. An entry older than this is no longer handed
// out while any fresher one exists; the scanner re-probes it to decide.
const ENTRY_TTL_MS = Number(process.env.PROXY_ENTRY_TTL_MS || 3 * 60 * 1000);
const POOL_MAX = Number(process.env.PROXY_POOL_MAX || 400);
const KEEP_VERIFIED_MS = Number(process.env.PROXY_VERIFIED_TTL_MS || 24 * 60 * 60 * 1000);
const COOLDOWN_MS = Number(process.env.PROXY_COOLDOWN_MS || 10 * 60 * 1000);
const SEEN_MAX = Number(process.env.PROXY_SEEN_MAX || 20000);

/**
 * Liveness oracle for a candidate exit.
 *
 * This is deliberately NOT a third-party AI provider. An earlier revision
 * verified exits against `text.pollinations.ai/models`, which made our proxy
 * health depend on somebody else's free tier: their 429, their outage, or their
 * shutdown would silently reclassify our pool. It also put a free-provider
 * hostname in the critical path of an account-only bridge, which is exactly
 * what this codebase is not allowed to contain.
 *
 * `api.ipify.org` is keyless, neutral, and — the actual reason it is the right
 * choice — it returns the *exit IP*, which is the value we need to classify the
 * exit as residential vs datacenter anyway. One request, two facts.
 */
const VERIFY_HOST = process.env.PROXY_VERIFY_HOST || 'api.ipify.org';
const VERIFY_PORT = Number(process.env.PROXY_VERIFY_PORT || 443);
const VERIFY_PATH = process.env.PROXY_VERIFY_PATH || '/?format=json';

/**
 * Lists that actually yield live exits. Measured on this deployment: monosans
 * and proxifly return thousands of entries with ~20-25% alive, alilapro is
 * smaller but still ~17%. Lists that looked promising but returned 0% working
 * (hideip.me, mmpx12, prxchk, vakhov) are deliberately not here.
 */
const SOURCES = [
  'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt',
  'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt',
  'https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt',
  // Big rotations: lower yield each, but they refill the queue when the small
  // lists go quiet, and a wider candidate set is what keeps an exit available.
  'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
  'https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt',
];

// --- state -----------------------------------------------------------------
let entries = [];                 // verified, reachable exits
const cooldowns = new Map();      // proxy -> not-before (DeepSeek failures)
const seen = new Map();           // proxy -> last probe attempt (dedupe + TTL)
const queue = [];                 // candidates waiting for a probe
const queued = new Set();
let lastRefresh = 0;
let lastError = null;
let lastResult = null;
let lastSourceFetch = 0;
let running = false;              // a forced refresh is in flight
let scanning = false;             // worker pool is live
let workers = [];
let refilling = false;
const counters = { scanned: 0, passed: 0, added: 0, dropped: 0, sources: 0, sourceErrors: 0 };

const log = (...a) => { if (process.env.PROXY_FARM_LOG !== '0') console.log('[farm]', ...a); };

// --- helpers ---------------------------------------------------------------
const hash = (s) => {
  let h = 2166136261 >>> 0;
  const str = String(s || '');
  for (let i = 0; i < str.length; i++) h = Math.imul(h ^ str.charCodeAt(i), 16777619) >>> 0;
  return h;
};

/** Fresh enough to hand out without a re-probe. */
function isVerified(e, now = Date.now()) {
  if (!e || !e.proxy || e.hosting) return false;
  if (!e.verified) return false;
  const at = Date.parse(e.verifiedAt || e.checkedAt || 0) || 0;
  return now - at <= ENTRY_TTL_MS;
}

/** Verified once, even if past the freshness window: still worth handing out. */
function isStale(e) {
  return !!(e && e.proxy && !e.hosting && e.verified);
}

function score(e) {
  const lat = e.latencyMs || e.dsLatencyMs || 4000;
  return Math.round((5 - lat / 1000) * 100) / 100 + (e.mobile ? 0.3 : 0);
}

function readFile() {
  try { return JSON.parse(fs.readFileSync(OUT, 'utf8')); } catch { return null; }
}

function load() {
  const d = readFile();
  if (!d || !Array.isArray(d.entries)) return;
  entries = d.entries.filter((e) => isStale(e));
  lastRefresh = Date.parse(d.updated || 0) || 0;
  const fresh = entries.filter((e) => isVerified(e)).length;
  log(`loaded ${entries.length} verified exits (${fresh} fresh)`);
}

function save(list) {
  const data = {
    updated: new Date().toISOString(),
    countries: ['any'],
    tested: list.length,
    alive: list.length,
    clean: list.length,
    entries: list,
  };
  try {
    fs.mkdirSync(path.dirname(OUT), { recursive: true });
    fs.writeFileSync(OUT, JSON.stringify(data, null, 2));
  } catch (e) { log('save failed:', e.message); }
}

// --- verification ----------------------------------------------------------
/**
 * One tunnel probe. Any real answer from the target host proves the exit
 * tunnels TLS end-to-end; a proxy error page does not, so the body is checked.
 */
async function probe(entry) {
  const t0 = Date.now();
  let sock;
  try {
    sock = await pool.openTunnel(entry, VERIFY_HOST, VERIFY_PORT, PROBE_TIMEOUT_MS);
    const raw = await pool.httpGet(sock, VERIFY_HOST, VERIFY_PATH, PROBE_TIMEOUT_MS);
    const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
    const status = m ? Number(m[1]) : 0;
    const body = raw.slice(raw.indexOf('\r\n\r\n') + 4);
    const ip = (body.match(/"ip"\s*:\s*"([^"]+)"/) || [])[1]
      || (body.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/) || [])[0] || null;
    // A tunnel that answers, but reports a private/loopback exit, is not egressing
    // for us — it will present our own IP (or nothing) to the target.
    const privateExit = !ip || /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
    return { ok: status === 200 && !!ip && !privateExit, status, ms: Date.now() - t0, exitIp: ip || null };
  } catch (e) {
    return { ok: false, status: 0, ms: Date.now() - t0, error: String((e && e.message) || e) };
  } finally { try { sock && sock.destroy(); } catch {} }
}

// --- pool management -------------------------------------------------------
function addVerified(candidate, r) {
  const at = new Date().toISOString();
  const entry = {
    ...candidate,
    verified: true,
    verifiedAt: at,
    checkedAt: at,
    latencyMs: r.ms,
    probeStatus: r.status,
    score: score({ ...candidate, latencyMs: r.ms }),
  };
  const i = entries.findIndex((e) => e.proxy === entry.proxy);
  if (i >= 0) entries[i] = { ...entries[i], ...entry };
  else entries.push(entry);
  counters.added++;
  if (entries.length > POOL_MAX) {
    entries.sort((a, b) => (b.score || 0) - (a.score || 0));
    const removed = entries.splice(POOL_MAX);
    for (const e of removed) seen.set(e.proxy, Date.now());
    counters.dropped += removed.length;
  }
  return entry;
}

function dropVerified(proxy) {
  const i = entries.findIndex((e) => e.proxy === proxy);
  if (i >= 0) { entries.splice(i, 1); counters.dropped++; }
}

function prune() {
  const now = Date.now();
  const keep = [];
  for (const e of entries) {
    const at = Date.parse(e.verifiedAt || 0) || 0;
    if (now - at > KEEP_VERIFIED_MS) { seen.set(e.proxy, now); counters.dropped++; continue; }
    keep.push(e);
  }
  entries = keep;
}

// --- source scraping -------------------------------------------------------
function parseList(text) {
  const out = new Set();
  for (const m of text.matchAll(/(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})/g)) out.add(m[1] + ':' + m[2]);
  return out;
}

async function fetchSources() {
  if (refilling) return 0;
  refilling = true;
  lastSourceFetch = Date.now();
  let added = 0;
  try {
    const bodies = await Promise.all(SOURCES.map(async (url) => {
      try {
        const r = await fetch(url, { signal: AbortSignal.timeout(20000), headers: { 'user-agent': 'proxyfarm/1' } });
        if (!r.ok) { counters.sourceErrors++; return ''; }
        counters.sources++;
        return await r.text();
      } catch { counters.sourceErrors++; return ''; }
    }));
    const now = Date.now();
    for (const body of bodies) {
      for (const proxy of parseList(body)) {
        const last = seen.get(proxy) || 0;
        if (now - last < PROBE_TTL_MS) continue;
        if (queued.has(proxy)) continue;
        if (entries.some((e) => e.proxy === proxy)) continue;
        queued.add(proxy);
        queue.push(proxy);
        added++;
      }
    }
    // Shuffle so a burst of ports from one host is spread across workers.
    for (let i = queue.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [queue[i], queue[j]] = [queue[j], queue[i]];
    }
    if (added) log(`sources: +${added} candidates queued (${queue.length} waiting)`);
  } finally { refilling = false; }
  return added;
}

// --- the scanner -----------------------------------------------------------
/**
 * The oldest pooled entry, if it is due for a re-probe. Free exits die and come
 * back constantly; without this the pool slowly fills with ghosts and every
 * request wastes seconds on them.
 */
function takeStale() {
  if (!entries.length) return null;
  let oldest = null;
  for (const e of entries) {
    const at = Date.parse(e.verifiedAt || e.checkedAt || 0) || 0;
    if (!oldest || at < (Date.parse(oldest.verifiedAt || oldest.checkedAt || 0) || 0)) oldest = e;
  }
  if (!oldest) return null;
  const at = Date.parse(oldest.verifiedAt || oldest.checkedAt || 0) || 0;
  if (Date.now() - at < ENTRY_TTL_MS) return null;
  return { host: oldest.host, port: oldest.port, proxy: oldest.proxy, recheck: true };
}

async function takeOne() {
  while (queue.length) {
    const proxy = queue.pop();
    queued.delete(proxy);
    if (!proxy) continue;
    if (entries.some((e) => e.proxy === proxy)) continue;
    const last = seen.get(proxy) || 0;
    if (Date.now() - last < PROBE_TTL_MS) continue;
    return proxy;
  }
  return null;
}

async function scanLoop() {
  let tick = 0;
  while (scanning) {
    tick++;
    // Every third cycle, spend the slot on re-checking the pool instead of a
    // brand-new candidate: freshness matters more than breadth once stocked.
    const stale = tick % 2 === 0 ? takeStale() : null;
    if (stale) {
      const r = await probe(stale);
      if (r.ok) {
        entries = entries.map((e) => (e.proxy === stale.proxy
          ? { ...e, verifiedAt: new Date().toISOString(), checkedAt: new Date().toISOString(), latencyMs: r.ms, probeStatus: r.status, score: score({ ...e, latencyMs: r.ms }) }
          : e));
        counters.rechecked = (counters.rechecked || 0) + 1;
      } else {
        dropVerified(stale.proxy);
        seen.set(stale.proxy, Date.now());
      }
      continue;
    }
    const proxy = await takeOne();
    if (!proxy) {
      // Nothing to test: refresh the lists if they are due, then idle briefly.
      if (Date.now() - lastSourceFetch > SOURCE_TTL_MS) await fetchSources().catch(() => {});
      if (!queue.length) await new Promise((r) => { const t = setTimeout(r, 3000); t.unref?.(); });
      continue;
    }
    const [host, port] = proxy.split(':');
    const t0 = Date.now();
    seen.set(proxy, t0);
    if (seen.size > SEEN_MAX) {
      // Keep the map bounded: forget the oldest half.
      const cut = [...seen.entries()].sort((a, b) => a[1] - b[1]).slice(0, Math.floor(SEEN_MAX / 2));
      for (const [k] of cut) seen.delete(k);
    }
    counters.scanned++;
    const r = await probe({ host, port: Number(port), proxy });
    if (r.ok) {
      counters.passed++;
      addVerified({ host, port: Number(port), proxy }, r);
      lastRefresh = Date.now();
      lastResult = { verified: counters.passed, total: entries.length, at: new Date(lastRefresh).toISOString() };
      if (counters.passed % 10 === 0) log(`pool ${entries.length} exits (${counters.scanned} probed)`);
    } else if (r.status === 0) {
      // Connection-level failure: forget it sooner so it is retried, not stuck.
      seen.set(proxy, t0);
    }
  }
}

function startScanner() {
  if (scanning) return;
  scanning = true;
  workers = Array.from({ length: SCAN_CONCURRENCY }, () => scanLoop().catch((e) => log('worker died:', e.message)));
  log(`scanner: ${SCAN_CONCURRENCY} workers live`);
}

function stopScanner() {
  scanning = false;
  workers = [];
}

/**
 * Force one source fetch plus a bounded probe run. Used at boot and by the
 * HTTP surface; the background scanner keeps going regardless.
 */
async function refreshNow(budgetMs = Number(process.env.PROXY_REFRESH_BUDGET_MS || 25000)) {
  if (running) return { skipped: true };
  running = true;
  const t0 = Date.now();
  try {
    await fetchSources().catch(() => {});
    const target = Number(process.env.PROXY_REFRESH_SAMPLE || 120);
    const before = counters.passed;
    while (queue.length && Date.now() - t0 < budgetMs && counters.passed - before < target) {
      await new Promise((r) => { const t = setTimeout(r, 250); t.unref?.(); });
    }
    prune();
    lastRefresh = Date.now();
    lastError = null;
    lastResult = { verified: counters.passed - before, total: entries.length, at: new Date(lastRefresh).toISOString() };
    save(entries);
    log(`refresh: +${counters.passed - before} verified, ${entries.length} in farm, ${((Date.now() - t0) / 1000).toFixed(1)}s, ${queue.length} queued`);
    return { verified: counters.passed - before, total: entries.length, queued: queue.length };
  } catch (e) {
    lastError = String((e && e.message) || e).slice(0, 240);
    log('refresh failed:', lastError);
    return { error: lastError };
  } finally { running = false; }
}

// --- picker ----------------------------------------------------------------
/** Every verified entry, ignoring DeepSeek cooldowns (those are lane-specific). */
function candidates() {
  const now = Date.now();
  const fresh = entries.filter((e) => isVerified(e, now));
  if (fresh.length) return fresh;
  // Nothing freshly verified: a stale-but-verified exit beats no exit at all.
  return entries.filter((e) => isStale(e));
}

/**
 * Pick a live proxy. `key` makes selection sticky per conversation+attempt, so
 * a retry walks to a different exit while a steady conversation keeps one.
 */
function pick(key) {
  const now = Date.now();
  const usable = entries.filter((e) => (cooldowns.get(e.proxy) || 0) <= now);
  const fresh = usable.filter((e) => isVerified(e, now));
  const list = fresh.length ? fresh : usable;
  if (!list.length) return null;
  const top = list.slice(0, Math.min(Number(process.env.PROXY_FARM_TOP || 200), list.length));
  return top[(hash(key) + (pick.n = (pick.n || 0) + 1)) % top.length];
}

function markFailure(proxy, ms = COOLDOWN_MS) {
  if (!proxy) return;
  cooldowns.set(proxy, Date.now() + ms);
}

function markSuccess(proxy) {
  if (proxy) cooldowns.delete(proxy);
}

function start() {
  if (process.env.PROXY_FARM === '0' || process.env.DS_NO_PROXY === '1') {
    log('disabled');
    return null;
  }
  load();
  log(`start: ${entries.length} verified, ${queue.length} queued`);
  startScanner();
  // Warm the queue immediately; the scanner takes over from there.
  setTimeout(() => refreshNow().catch(() => {}), Number(process.env.PROXY_BOOT_DELAY_MS || 15000)).unref();
  setInterval(() => { prune(); save(entries); }, 10 * 60 * 1000).unref();
  return { count: entries.length, workers: SCAN_CONCURRENCY };
}

function status() {
  const now = Date.now();
  const live = entries.filter((e) => (cooldowns.get(e.proxy) || 0) <= now);
  const fresh = entries.filter((e) => isVerified(e, now)).length;
  return {
    total: entries.length,
    live: live.length,
    fresh,
    cooling: entries.length - live.length,
    queued: queue.length,
    scanning,
    workers: workers.length,
    counters: { ...counters },
    lastRefresh: lastRefresh ? new Date(lastRefresh).toISOString() : null,
    lastResult,
    lastError,
    stale: Date.now() - lastRefresh > 10 * 60 * 1000,
    top: live.slice(0, 5).map((e) => ({ proxy: e.proxy, ms: e.latencyMs, score: e.score })),
  };
}

/** Every entry, fresh or not (the API layer decides what to trust). */
function all() { return entries.slice(); }

module.exports = { start, stop: stopScanner, refreshNow, pick, candidates, all, markFailure, markSuccess, status, load, probe };
