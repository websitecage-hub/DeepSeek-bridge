#!/usr/bin/env node
/**
 * proxyfarm.js — the always-on residential egress farm.
 *
 * Responsibilities:
 *   1. Load the persisted pool and keep it in memory (no per-request disk I/O).
 *   2. Scrape + health-check + classify fresh proxies in the background.
 *   3. Verify every candidate against chat.deepseek.com through the tunnel, so
 *      only proxies that actually reach DeepSeek (and are not WAF-soft-blocked
 *      with HTTP 202/403) are ever handed to a lane.
 *   4. Rotate: failed proxies get a cooldown, successes clear it; the picker
 *      never returns the same entry twice in a row for the same account.
 *   5. Never hand out a datacenter/hosting exit. If the farm is empty the
 *      caller gets null, and the API answers from its fallback provider instead
 *      of silently leaking Render's datacenter IP to DeepSeek.
 *
 * Background cadence: refresh every PROXY_REFRESH_MIN minutes (default 20).
 * A refresh only replaces entries it verified; still-fresh verified proxies are
 * retained so a bad scrape cannot shrink the farm to zero.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const pool = require('./proxypool');

const OUT = path.join(__dirname, '..', 'data', 'proxies.json');
const REFRESH_MIN = Number(process.env.PROXY_REFRESH_MIN || 20);
const SCRAPE_LIMIT = Number(process.env.PROXY_SCRAPE_LIMIT || 200);
const SCRAPE_CONCURRENCY = Number(process.env.PROXY_SCRAPE_CONCURRENCY || 12);
const SCRAPE_TIMEOUT_MS = Number(process.env.PROXY_SCRAPE_TIMEOUT_MS || 4500);
const VERIFY_CONCURRENCY = Number(process.env.PROXY_VERIFY_CONCURRENCY || 8);
const VERIFY_TIMEOUT_MS = Number(process.env.PROXY_VERIFY_TIMEOUT_MS || 7000);
const KEEP_VERIFIED_MS = Number(process.env.PROXY_VERIFIED_TTL_MS || 24 * 60 * 60 * 1000);
const COOLDOWN_MS = Number(process.env.PROXY_COOLDOWN_MS || 10 * 60 * 1000);
const REFRESH_MAX_MS = Number(process.env.PROXY_REFRESH_MAX_MS || 240000);
const DS_HOST = 'chat.deepseek.com';
const DS_PATH = '/api/v0/users/current';

let entries = [];              // verified, non-hosting entries
const cooldowns = new Map();   // proxy -> until (epoch ms)
let lastRefresh = 0;
let lastError = null;
let lastResult = null;
let running = false;
let timer = null;
let rotation = 0;

function readFile() {
  try { return JSON.parse(fs.readFileSync(OUT, 'utf8')); } catch { return null; }
}

function isVerified(e, now = Date.now()) {
  if (!e || !e.proxy || e.hosting) return false;
  if (!e.verified) return false;
  const at = Date.parse(e.verifiedAt || e.checkedAt || 0) || 0;
  return now - at <= KEEP_VERIFIED_MS;
}

/** Verified once, but past the freshness window: usable until a scrape lands. */
function isStale(e) {
  return !!(e && e.proxy && !e.hosting && e.verified);
}

function load() {
  const d = readFile();
  if (!d || !Array.isArray(d.entries)) return;
  // Keep entries that were verified at build time even if they are older than
  // the freshness window: a Render restart starts with an empty process, and
  // an empty farm means every request falls back for the first ~2 minutes.
  entries = d.entries.filter((e) => isStale(e));
  lastRefresh = Date.parse(d.updated || 0) || 0;
  const fresh = entries.filter((e) => isVerified(e)).length;
  log(`loaded ${entries.length} verified residential proxies (${fresh} fresh)`);
}

function log(...a) {
  if (process.env.PROXY_FARM_LOG === '0') return;
  console.log('[farm]', ...a);
}

/** One DeepSeek reachability probe through a proxy. 202/403/429 are refusals. */
async function probe(entry) {
  const t0 = Date.now();
  let sock;
  try {
    sock = await pool.openTunnel(entry, DS_HOST, 443, VERIFY_TIMEOUT_MS);
    const raw = await pool.httpGet(sock, DS_HOST, DS_PATH, VERIFY_TIMEOUT_MS);
    const m = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
    const status = m ? Number(m[1]) : 0;
    // 200/400/401 all prove the tunnel reaches DeepSeek itself: 400/401 is the
    // documented "no token" answer. 202/403/429/5xx mean the exit is refused.
    const ok = status === 200 || status === 400 || status === 401;
    return { ok, status, ms: Date.now() - t0 };
  } catch (e) {
    return { ok: false, status: 0, ms: Date.now() - t0, error: String((e && e.message) || e) };
  } finally {
    try { sock && sock.destroy(); } catch {}
  }
}

async function verifyAll(candidates) {
  const pass = [];
  let i = 0;
  const n = Math.min(VERIFY_CONCURRENCY, candidates.length || 1);
  await Promise.all(Array.from({ length: n }, async () => {
    while (true) {
      const k = i++;
      if (k >= candidates.length) break;
      const r = await probe(candidates[k]);
      if (r.ok) {
        pass.push({
          ...candidates[k],
          verified: true,
          verifiedAt: new Date().toISOString(),
          dsStatus: r.status,
          dsLatencyMs: r.ms,
        });
      }
    }
  }));
  return pass;
}

function score(e) {
  const lat = e.dsLatencyMs || e.latencyMs || 4000;
  return Math.round((5 - lat / 1000) * 100) / 100 + (e.mobile ? 0.3 : 0);
}

function mergeVerified(fresh) {
  const now = Date.now();
  const seen = new Set();
  const out = [];
  for (const e of fresh) {
    const key = e.proxy;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...e, score: score(e) });
  }
  for (const e of entries) {
    if (!e || seen.has(e.proxy)) continue;
    if (!isVerified(e, now)) continue;
    seen.add(e.proxy);
    out.push(e);
  }
  out.sort((a, b) => (b.score || 0) - (a.score || 0));
  return out;
}

function save(list) {
  const data = {
    updated: new Date().toISOString(),
    countries: ['any'],
    tested: list.length,
    alive: list.length,
    clean: list.length,
    mobile: list.filter((e) => e.mobile).length,
    entries: list,
  };
  try {
    fs.mkdirSync(path.dirname(OUT), { recursive: true });
    fs.writeFileSync(OUT, JSON.stringify(data, null, 2));
  } catch (e) {
    log('save failed:', e.message);
  }
}

/** Scrape -> health-check -> classify -> DeepSeek-verify -> swap in. */
async function refreshNow() {
  if (running) return { skipped: true };
  running = true;
  const t0 = Date.now();
  try {
    log('refresh: scraping...');
    const d = await Promise.race([
      pool.refresh({
        limit: SCRAPE_LIMIT,
        timeout: SCRAPE_TIMEOUT_MS,
        concurrency: SCRAPE_CONCURRENCY,
        residentialOnly: true,
      }),
      new Promise((_, rej) => setTimeout(() => rej(new Error('refresh deadline ' + REFRESH_MAX_MS + 'ms')), REFRESH_MAX_MS).unref()),
    ]);
    const candidates = (d.entries || []).filter((e) => e.alive !== false && !e.hosting);
    log(`refresh: ${candidates.length} residential candidates; verifying against DeepSeek...`);
    const fresh = await verifyAll(candidates);
    entries = mergeVerified(fresh);
    lastRefresh = Date.now();
    lastError = null;
    lastResult = { verified: fresh.length, total: entries.length, at: new Date(lastRefresh).toISOString() };
    save(entries);
    log(`refresh: ${fresh.length} verified this round, ${entries.length} in farm, ${((Date.now() - t0) / 1000).toFixed(1)}s`);
    return { verified: fresh.length, total: entries.length };
  } catch (e) {
    lastError = String((e && e.message) || e).slice(0, 240);
    log('refresh failed:', lastError);
    return { error: lastError };
  } finally {
    running = false;
  }
}

function hash(s) {
  let h = 2166136261 >>> 0;
  const str = String(s || '');
  for (let i = 0; i < str.length; i++) { h = Math.imul(h ^ str.charCodeAt(i), 16777619) >>> 0; }
  return h;
}

/**
 * Pick a live proxy. `key` makes selection sticky per conversation+attempt, so
 * a retry walks to a different exit while a steady conversation keeps one.
 */
/**
 * Every entry in the farm, ignoring DeepSeek cooldowns. A DeepSeek refusal says
 * nothing about the fallback provider, so the two purposes keep separate health
 * bookkeeping: the caller leases these and applies its own provider caps.
 */
function candidates() {
  return entries.slice();
}

function pick(key) {
  const now = Date.now();
  const usable = entries.filter((e) => (cooldowns.get(e.proxy) || 0) <= now);
  // Fresh exits first; if a refresh has not landed yet, fall back to exits that
  // were verified earlier instead of handing the caller nothing.
  const fresh = usable.filter((e) => isVerified(e, now));
  const pool = fresh.length ? fresh : usable;
  if (!pool.length) return null;
  const top = pool.slice(0, Math.min(Number(process.env.PROXY_FARM_TOP || 8), pool.length));
  const idx = (hash(key) + rotation++) % top.length;
  return top[idx];
}

function markFailure(proxy, ms = COOLDOWN_MS) {
  if (!proxy) return;
  cooldowns.set(proxy, Date.now() + ms);
  log('cooldown', proxy, Math.round(ms / 1000) + 's');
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
  const stale = Date.now() - lastRefresh > REFRESH_MIN * 60 * 1000;
  log(`start: ${entries.length} verified, stale=${stale}; refresh in 20s`);
  // Let the first health check and requests settle before a scrape starts.
  setTimeout(() => refreshNow().catch(() => {}), 20000).unref();
  if (!timer) {
    timer = setInterval(() => refreshNow().catch(() => {}), REFRESH_MIN * 60 * 1000);
    timer.unref();
  }
  return { count: entries.length, refreshIn: REFRESH_MIN + 'm' };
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
    lastRefresh: lastRefresh ? new Date(lastRefresh).toISOString() : null,
    lastResult,
    lastError,
    stale: Date.now() - lastRefresh > REFRESH_MIN * 60 * 1000,
    refreshMin: REFRESH_MIN,
    running,
    top: live.slice(0, 5).map((e) => ({ proxy: e.proxy, country: e.countryCode, ms: e.dsLatencyMs, score: e.score })),
  };
}

module.exports = { start, stop: () => timer && clearInterval(timer), refreshNow, pick, candidates, markFailure, markSuccess, status, load, probe };
