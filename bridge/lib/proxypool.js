#!/usr/bin/env node
/**
 * proxypool.js — scrape free proxy lists, health-check them, CLASSIFY each exit
 * IP (residential/mobile vs datacenter), score, persist, and hand out a sticky
 * "clean" proxy per account.
 *
 * The point: free lists are ~95% datacenter IPs. Datacenter == the same signal
 * as Render itself, so they are useless (or harmful) for DeepSeek identity.
 * We keep them only for non-identity traffic (reaching free providers), and
 * reserve `!hosting` (residential/mobile) IPs for DS lanes.
 *
 * Two classes of source:
 *   - BARE lists      : "host:port" lines. No metadata. Must be health-checked
 *                       and then geo/ASN-classified with ip-api.
 *   - METADATA lists  : ProxyScrape's v4 mirror (raw GitHub, refreshed ~5 min).
 *                       JSON with country / anonymity / uptime / ASN / **ISP**,
 *                       so we can pre-filter obvious datacenter (Microsoft,
 *                       Oracle, AWS, ...) BEFORE spending a health-check, and
 *                       prefer residential carriers (Airtel, Jio, ...). Includes
 *                       per-country slices -> `proxies/countries/<cc>/http/`.
 *
 * Zero runtime deps (Node >= 18 built-in fetch + net/tls).
 *
 * CLI:
 *   node lib/proxypool.js refresh [--country in] [--residential-only]
 *                                 [--limit N] [--timeout MS] [--concurrency N]
 *   node lib/proxypool.js stats
 *   node lib/proxypool.js list [--clean]
 *   node lib/proxypool.js pick --account <id> [--country in]
 */
'use strict';

const fs = require('fs');
const path = require('path');
const net = require('net');
const tls = require('tls');

const DATA_DIR = path.join(__dirname, '..', 'data');
const OUT = path.join(DATA_DIR, 'proxies.json');

// ---------------------------------------------------------------------------
// sources
// ---------------------------------------------------------------------------
// Actively-maintained open-source BARE lists (http/https only — our checker
// speaks HTTP CONNECT; socks is intentionally excluded to stay zero-dep).
const BARE_SOURCES = [
  'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt',
  'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
  'https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt',
  'https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt',
  'https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt',
  'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt',
];

// ProxyScrape v4 mirror: metadata-rich, auto-refreshed every ~5 minutes from
// the official v4 API. raw.githubusercontent raw files, no key required.
const PROXYSCRAPE = 'https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies';
// protocol-wide slices (whole world, still metadata-rich)
const PS_PROTOCOL = [
  `${PROXYSCRAPE}/protocols/http/data.json`,
  `${PROXYSCRAPE}/protocols/https/data.json`,
];
// country slice builder; each country has http/ and (sometimes) https/ dirs
const psCountry = (cc, proto) => `${PROXYSCRAPE}/countries/${cc}/${proto}/data.json`;

// Default countries to pull. The account's own country matters most (matches
// the device's timezone/locale); a few neighbours soften proxy outages.
const DEFAULT_COUNTRIES = (process.env.PROXY_COUNTRIES || 'in').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

const EXIT_CHECK = { host: 'api.ipify.org', port: 443, path: '/?format=json' };
const IPAPI_BATCH = 'http://ip-api.com/batch?fields=status,country,countryCode,isp,as,hosting,mobile,proxy,query';

// ---------------------------------------------------------------------------
// ISP classification heuristics (cheap pre-filter; ip-api is the authority)
// ---------------------------------------------------------------------------
// Names that mean "this is a cloud/hosting provider" -> useless for DS identity.
const HOSTING_ISP = new RegExp(
  '(' + [
    'microsoft', 'azure', 'amazon', 'aws', 'google', 'gcp', 'oracle', 'digitalocean',
    'digital ocean', 'ovh', 'hetzner', 'linode', 'akamai', 'vultr', 'contabo',
    'alibaba', 'aliyun', 'tencent', 'cloudflare', 'm247', 'leaseweb', 'colocrossing',
    'quadranet', 'psychz', 'hostwinds', 'choopa', 'zenlayer', 'ionos', 'scaleway',
    'aruba', 'fastly', 'gcore', 'limestone', 'fdcservers', 'steadfast', 'hostkey',
    'aeza', 'performive', 'datacamp', 'servers\\.com', 'hostinger', 'namecheap',
    'hosting', 'data ?center', 'datacenter', 'colocation', 'dedicated', 'vps',
    'server', 'cloud', 'gsl networks', 'the constant company', 'nwt', 'pakistan telecom',
  ].join('|') + ')', 'i'
);

// Names that mean "consumer / broadband / mobile carrier" -> great for identity.
const RESIDENTIAL_ISP = new RegExp(
  '(' + [
    'airtel', 'jio', 'reliance', 'vodafone', 'bsnl', 'tata tele', 'tata communications',
    'meghbela', 'gtpl', 'hathway', 'den networks', 'siti', 'tikona', 'act fibernet',
    'excitel', 'alliance broadband', 'broadband', 'telecom', 'telefon', 'telekom',
    'communications', 'cable', 'fiber', 'fios', 'internet', 'net\\.', 'network',
    'mobile', 'cellular', 'comcast', 'spectrum', 'verizon', 'at&t', 'centurylink',
    'charter', 'cox', 'orange', 'ziggo', 'kpn', 'dtac', 'true internet', 'ais ',
    'globe telecom', 'pldt', 'smart communications',
  ].join('|') + ')', 'i'
);

function isHostingIsp(isp, asn) {
  const s = `${isp || ''} ${asn || ''}`;
  if (!s.trim()) return null; // unknown -> let ip-api decide
  if (HOSTING_ISP.test(s)) return true;
  if (RESIDENTIAL_ISP.test(s)) return false;
  return null; // unknown -> let ip-api decide
}

// ---------------------------------------------------------------------------
// fetching / parsing
// ---------------------------------------------------------------------------
async function fetchText(url, ms = 25000) {
  const r = await fetch(url, { signal: AbortSignal.timeout(ms) });
  if (!r.ok) throw new Error(url + ' -> ' + r.status);
  return r.text();
}

function parseLine(line) {
  line = (line || '').trim();
  if (!line || line.startsWith('#')) return null;
  // accept "host:port" or "http://host:port" / "https://host:port"
  let proto = 'http';
  if (line.includes('://')) {
    const u = line.split('://');
    proto = u[0].toLowerCase();
    line = u[1];
  }
  if (!/^http|https/.test(proto)) return null; // skip socks etc.
  const m = line.match(/^([\d.]+|[a-zA-Z0-9.-]+):(\d{1,5})$/);
  if (!m) return null;
  const port = Number(m[2]);
  if (!(port > 0 && port < 65536)) return null;
  return { host: m[1], port, proxy: m[1] + ':' + port };
}

/** Parse a ProxyScrape data.json array into candidate entries with metadata. */
function parseProxyScrape(text) {
  const out = [];
  let arr;
  try { arr = JSON.parse(text); } catch { return out; }
  if (!Array.isArray(arr)) return out;
  for (const e of arr) {
    if (!e || !e.ip || !e.port) continue;
    out.push({
      host: e.ip,
      port: Number(e.port),
      proxy: e.ip + ':' + e.port,
      country: e.country || null,
      countryCode: e.country_code || null,
      city: e.city || null,
      anonymity: e.anonymity || null,
      ssl: !!e.ssl,
      uptimePercent: typeof e.uptime_percent === 'number' ? e.uptime_percent : null,
      asn: e.asn || null,
      isp: e.isp || null,
      hostingHint: isHostingIsp(e.isp, e.asn),
    });
  }
  return out;
}

/** Merge a candidate into the set: metadata beats bare, richer beats poorer. */
function merge(set, p) {
  if (!p || !p.proxy) return;
  const cur = set.get(p.proxy);
  if (!cur) { set.set(p.proxy, p); return; }
  const richness = (x) => (x.isp ? 2 : 0) + (x.uptimePercent != null ? 1 : 0);
  if (richness(p) > richness(cur)) set.set(p.proxy, { ...cur, ...p });
}

async function gather(opts = {}) {
  const countries = opts.countries && opts.countries.length ? opts.countries : DEFAULT_COUNTRIES;
  const set = new Map();
  const jobs = [];

  for (const src of BARE_SOURCES) {
    jobs.push((async () => {
      try {
        const t = await fetchText(src);
        let n = 0;
        for (const line of t.split(/\r?\n/)) {
          const p = parseLine(line);
          if (p) { merge(set, p); n++; }
        }
        console.log(`      bare   ${String(n).padStart(5)}  ${src.split('/').slice(-2).join('/')}`);
      } catch (e) {
        console.error('      bare FAIL', src.split('/').slice(-2).join('/'), '-', e.message);
      }
    })());
  }

  for (const src of PS_PROTOCOL) {
    jobs.push((async () => {
      try {
        const arr = parseProxyScrape(await fetchText(src));
        for (const p of arr) merge(set, p);
        console.log(`      PS     ${String(arr.length).padStart(5)}  ${src.split('/').slice(-3).join('/')}`);
      } catch (e) {
        console.error('      PS FAIL', src.split('/').slice(-3).join('/'), '-', e.message);
      }
    })());
  }

  for (const cc of countries) {
    for (const proto of ['http', 'https']) {
      const src = psCountry(cc, proto);
      jobs.push((async () => {
        try {
          const arr = parseProxyScrape(await fetchText(src));
          for (const p of arr) merge(set, p);
          console.log(`      PS-${cc.padEnd(2)} ${String(arr.length).padStart(5)}  ${proto}`);
        } catch { /* country may not have this proto slice */ }
      })());
    }
  }

  await Promise.all(jobs);
  return [...set.values()];
}

// ---------------------------------------------------------------------------
// CONNECT tunnel through an HTTP proxy, then a TLS GET, measuring latency
// ---------------------------------------------------------------------------
function openTunnel(proxy, targetHost, targetPort, timeout) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxy.port, proxy.host);
    let stage = 'connect';
    let settled = false;
    const fail = (e) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch {}
      reject(e);
    };
    sock.setTimeout(timeout, () => fail(new Error(stage + ' timeout')));
    sock.on('error', fail);
    sock.on('close', () => fail(new Error('closed before CONNECT reply')));
    sock.on('end', () => fail(new Error('ended before CONNECT reply')));
    sock.on('connect', () => {
      stage = 'reply';
      sock.write(
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n` +
        `Host: ${targetHost}:${targetPort}\r\nProxy-Connection: keep-alive\r\n\r\n`
      );
    });
    let buf = '';
    const onData = (c) => {
      buf += c.toString('latin1');
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return;
      sock.removeListener('data', onData);
      const m = buf.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      if (!m || m[1] !== '200') return fail(new Error('CONNECT ' + (m ? m[1] : '?')));
      stage = 'tls';
      const t = tls.connect({ socket: sock, servername: targetHost }, () => {
        if (settled) return;
        settled = true;
        t.setTimeout(0);
        resolve(t);
      });
      t.on('error', fail);
      t.on('close', () => fail(new Error('closed during TLS')));
      t.on('end', () => fail(new Error('ended during TLS')));
      t.setTimeout(timeout, () => fail(new Error('tls timeout')));
    };
    sock.on('data', onData);
  });
}

function httpGet(sock, host, path, timeout) {
  return new Promise((resolve, reject) => {
    let data = '';
    let settled = false;
    const done = (e, v) => {
      if (settled) return;
      settled = true;
      clearTimeout(overall);
      try { sock.destroy(); } catch {}
      e ? reject(e) : resolve(v);
    };
    const overall = setTimeout(() => done(new Error('overall timeout')), timeout + 500);
    sock.setTimeout(timeout, () => done(new Error('read timeout')));
    sock.on('data', (d) => (data += d.toString('utf8')));
    sock.on('end', () => done(null, data));
    sock.on('error', (e) => done(e));
    sock.write(
      `GET ${path} HTTP/1.1\r\nHost: ${host}\r\n` +
      `User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`
    );
  });
}

async function checkOne(p, timeout) {
  const t0 = Date.now();
  let sock;
  let hardTimer;
  // A ref'd hard deadline: guarantees this promise settles AND keeps the event
  // loop alive, so a misbehaving socket can never let Node exit mid-refresh.
  const hard = new Promise((_, reject) => {
    hardTimer = setTimeout(() => {
      try { sock && sock.destroy(); } catch {}
      reject(new Error('hard deadline'));
    }, timeout + 2000);
  });
  try {
    const work = (async () => {
      sock = await openTunnel(p, EXIT_CHECK.host, EXIT_CHECK.port, timeout);
      const raw = await httpGet(sock, EXIT_CHECK.host, EXIT_CHECK.path, timeout);
      const st = raw.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      if (!st || st[1] !== '200') throw new Error('status ' + (st ? st[1] : '?'));
      const ipm = raw.match(/"ip"\s*:\s*"([^"]+)"/);
      if (!ipm) throw new Error('no ip in body');
      return { ok: true, exitIp: ipm[1], latencyMs: Date.now() - t0 };
    })();
    return await Promise.race([work, hard]);
  } catch (e) {
    try { sock && sock.destroy(); } catch {}
    return { ok: false, error: String((e && e.message) || e) };
  } finally {
    clearTimeout(hardTimer);
  }
}

// ---------------------------------------------------------------------------
// classify exit IPs in batches (direct from us, not through the proxy)
// ---------------------------------------------------------------------------
async function classifyBatch(ips) {
  const out = {};
  for (let i = 0; i < ips.length; i += 100) {
    const chunk = ips.slice(i, i + 100);
    try {
      const r = await fetch(IPAPI_BATCH, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(chunk.map((ip) => ({ query: ip }))),
        signal: AbortSignal.timeout(20000),
      });
      const arr = await r.json();
      if (Array.isArray(arr)) for (const e of arr) if (e && e.query) out[e.query] = e;
    } catch (e) {
      console.error('  classify batch failed:', e.message);
    }
    await new Promise((r) => setTimeout(r, 200)); // be polite to ip-api's rate limit
  }
  return out;
}

// ---------------------------------------------------------------------------
// scoring
// ---------------------------------------------------------------------------
function score(e) {
  if (!e.alive) return 0;
  let s = 1.0;
  if (e.hosting) s *= 0.05;              // datacenter -> effectively rejected for DS
  if (e.residentialHint) s += 0.5;       // named consumer carrier
  if (e.mobile) s += 0.6;               // mobile = best identity
  if (e.anonymity === 'elite') s += 0.2;
  else if (e.anonymity === 'anonymous') s += 0.1;
  if (e.uptimePercent != null) s += (e.uptimePercent / 100) * 0.5;
  if (e.proxyFlag) s -= 0.2;            // publicly-known proxy = extra scrutiny
  s += Math.max(0, 0.4 - (e.latencyMs / 1000) * 0.1);
  return Math.round(s * 1000) / 1000;
}

// ---------------------------------------------------------------------------
// refresh
// ---------------------------------------------------------------------------
async function refresh(opts = {}) {
  const { limit = 0, timeout = 5000, concurrency = 150, countries = DEFAULT_COUNTRIES, residentialOnly = false } = opts;

  console.log('[1/3] gathering sources...');
  let arr = await gather({ countries });
  console.log('      gathered', arr.length, 'unique proxies');

  // Pre-filter using ProxyScrape's ISP metadata so we don't burn health-checks
  // on obvious cloud providers (the dominant class in free lists).
  const before = arr.length;
  arr = arr.filter((p) => {
    if (p.hostingHint === true) return false;              // known cloud -> drop
    if (residentialOnly && p.hostingHint !== false) return false; // keep only known residential
    return true;
  });
  const dropped = before - arr.length;
  console.log(`      pre-filtered ${dropped} obvious-datacenter/unknown -> ${arr.length} candidates`);

  if (limit) {
    arr = arr.sort(() => Math.random() - 0.5).slice(0, limit);
    console.log('      sampling', arr.length);
  }

  console.log('[2/3] health-checking (CONNECT + TLS + exit-IP)...');
  const results = [];
  let idx = 0, done = 0;
  await new Promise((res) => {
    const n = Math.min(concurrency, arr.length || 1);
    const worker = async () => {
      while (true) {
        const k = idx++;
        if (k >= arr.length) break;
        const p = arr[k];
        const r = await checkOne(p, timeout);
        if (r.ok) results.push({ ...p, ...r });
        done++;
        if (done % 100 === 0) console.log(`      ${done}/${arr.length} alive=${results.length}`);
      }
    };
    Promise.all(Array.from({ length: n }, worker)).then(res);
  });
  console.log('      alive:', results.length);

  console.log('[3/3] classifying exit IPs (hosting vs residential)...');
  const ips = [...new Set(results.map((r) => r.exitIp))];
  const geo = ips.length ? await classifyBatch(ips) : {};
  const entries = results.map((r) => {
    const g = geo[r.exitIp] || {};
    const providerHint = isHostingIsp(r.isp, r.asn); // metadata says
    const apiHosting = typeof g.hosting === 'boolean' ? g.hosting : null; // ip-api says
    const e = {
      proxy: r.proxy, host: r.host, port: r.port, exitIp: r.exitIp,
      alive: true,
      latencyMs: r.latencyMs,
      country: g.country || r.country || null,
      countryCode: g.countryCode || r.countryCode || null,
      city: r.city || null,
      anonymity: r.anonymity || null,
      uptimePercent: r.uptimePercent != null ? r.uptimePercent : null,
      as: g.as || r.asn || null,
      isp: g.isp || r.isp || null,
      // ip-api is the authority; provider name is the fallback
      hosting: apiHosting != null ? apiHosting : (providerHint === true),
      mobile: !!g.mobile,
      proxyFlag: !!g.proxy,
      residentialHint: providerHint === false,
    };
    e.score = score(e);
    return e;
  });
  entries.sort((a, b) => b.score - a.score);

  const data = {
    updated: new Date().toISOString(),
    countries,
    tested: arr.length,
    alive: entries.length,
    clean: entries.filter((e) => !e.hosting).length,
    mobile: entries.filter((e) => e.mobile).length,
    entries,
  };
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify(data, null, 2));
  console.log(`      saved ${OUT}`);
  console.log(`      alive=${data.alive} clean(residential)=${data.clean} mobile=${data.mobile}`);
  return data;
}

// ---------------------------------------------------------------------------
// read / pick
// ---------------------------------------------------------------------------
function read() {
  try { return JSON.parse(fs.readFileSync(OUT, 'utf8')); } catch { return null; }
}

function hashStr(s) {
  let h = 2166136261 >>> 0;
  for (const ch of String(s)) h = (Math.imul(h ^ ch.charCodeAt(0), 16777619)) >>> 0;
  return h;
}

/**
 * Sticky pick: same account -> same proxy for as long as it's in the pool.
 * Filters to clean (non-hosting) by default, and optionally to a country.
 * Selects from the top-N best-scoring candidates (so it's sticky *and* good),
 * then relaxes to any clean proxy if the country slice is empty (fallback).
 */
/**
 * Operator-supplied proxies. These are a deliberate choice, so they are trusted:
 * they bypass the residential/hosting filter and outrank every scraped entry.
 *
 *   PROXY_LIST="host:port,host:port:user:pass,user:pass@host:port"
 *   PROXY_LIST_FILE=/path/to/list.txt        (one per line, # comments ok)
 *
 * This is how a Webshare free plan (or any paid residential provider) plugs in:
 * their dashboard hands you `host:port:user:pass` lines, and that is the format
 * accepted here. Scraped free lists remain the fallback.
 *
 * Note what Webshare's free tier is NOT: it is datacenter egress, the same class
 * as running direct, and capped at ~1 GB/month. Worth having as an option, not
 * an answer to an account-risk problem.
 */
function parseProxyLine(raw) {
  let s = String(raw || '').trim();
  if (!s || s.startsWith('#')) return null;
  s = s.replace(/^https?:\/\//i, '');
  let auth = null;
  if (s.includes('@')) { const parts0 = s.split('@'); auth = parts0[0]; s = parts0[1]; }
  const parts = s.split(':');
  let host, port, user, pass;
  if (parts.length === 2) { host = parts[0]; port = parts[1]; }
  else if (parts.length === 4) { host = parts[0]; port = parts[1]; user = parts[2]; pass = parts[3]; }
  else if (parts.length === 3) { host = parts[0]; port = parts[1]; user = parts[2]; }
  else return null;
  if (auth) { const a = auth.split(':'); user = a[0]; pass = a[1]; }
  port = Number(port);
  if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) return null;
  const proxy = user ? `${host}:${port}:${user}:${pass == null ? '' : pass}` : `${host}:${port}`;
  return { proxy, host, port, username: user || null, password: pass == null ? null : pass, source: 'operator' };
}

function userProxies() {
  const out = [];
  const inline = process.env.PROXY_LIST;
  if (inline) for (const tok of inline.split(/[,\n]/)) { const p = parseProxyLine(tok); if (p) out.push(p); }
  const file = process.env.PROXY_LIST_FILE;
  if (file) {
    try {
      for (const line of fs.readFileSync(file, 'utf8').split('\n')) { const p = parseProxyLine(line); if (p) out.push(p); }
    } catch (e) { console.error('[proxypool] PROXY_LIST_FILE unreadable:', e.message); }
  }
  return out;
}

/** Operator proxies as pool entries, scored above everything scraped. */
function userEntries() {
  const cc = (process.env.PROXY_COUNTRY || '').toLowerCase() || null;
  return userProxies().map((p) => ({
    proxy: p.proxy, host: p.host, port: p.port,
    username: p.username, password: p.password,
    alive: true, hosting: false, residentialHint: false,
    score: 1e6, source: 'operator', anonymity: 'operator', countryCode: cc,
  }));
}

function pick(account, { allowDatacenter = false, country = null, topN = 8, fallback = true } = {}) {
  // An operator-supplied proxy is a decision, not a guess: honour it first.
  const mine = userEntries();
  if (mine.length) {
    const cc0 = country ? String(country).toLowerCase() : null;
    const c = cc0 ? mine.filter((e) => !e.countryCode || e.countryCode === cc0) : mine;
    const use = c.length ? c : mine;
    return use[hashStr(account || 'default') % use.length];
  }
  const d = read();
  if (!d) return null;
  const cc = country ? String(country).toLowerCase() : null;
  let pool = d.entries.filter((e) => e.alive !== false && (allowDatacenter || !e.hosting));
  if (cc) {
    const inC = pool.filter((e) => String(e.countryCode || e.country || '').toLowerCase() === cc);
    if (inC.length) pool = inC;
    else if (!fallback) return null;
  }
  if (!pool.length) return null;
  pool = pool.slice().sort((a, b) => (b.score || 0) - (a.score || 0));
  const slice = pool.slice(0, Math.max(1, Math.min(topN, pool.length)));
  return slice[hashStr(account || 'default') % slice.length];
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const arg = (name, def) => {
    const i = rest.indexOf('--' + name);
    return i >= 0 && rest[i + 1] && !rest[i + 1].startsWith('--') ? rest[i + 1] : def;
  };
  if (cmd === 'refresh') {
    const country = arg('country', null);
    await refresh({
      limit: Number(arg('limit', 0)),
      timeout: Number(arg('timeout', 5000)),
      concurrency: Number(arg('concurrency', 150)),
      countries: country ? [country.toLowerCase()] : DEFAULT_COUNTRIES,
      residentialOnly: rest.includes('--residential-only'),
    });
  } else if (cmd === 'stats') {
    const d = read();
    if (!d) return console.log('no data — run: refresh');
    const byCountry = {};
    for (const e of d.entries) if (!e.hosting) byCountry[e.country || '?'] = (byCountry[e.country || '?'] || 0) + 1;
    console.log(JSON.stringify({
      updated: d.updated, countries: d.countries, tested: d.tested, alive: d.alive, clean: d.clean, mobile: d.mobile,
      cleanByCountry: byCountry,
    }, null, 2));
  } else if (cmd === 'list') {
    const d = read();
    if (!d) return console.log('no data — run: refresh');
    const clean = rest.includes('--clean');
    for (const e of d.entries.slice(0, 50)) {
      if (clean && e.hosting) continue;
      console.log(`${e.proxy.padEnd(22)} ${String(e.exitIp).padEnd(16)} ${String(e.latencyMs).padStart(5)}ms ` +
        `${e.hosting ? 'DATACENTER' : e.mobile ? 'MOBILE    ' : 'residential'} ${(e.countryCode || '')} ` +
        `${(e.isp || e.as || '').slice(0, 40)} [${e.anonymity || '-'}${e.uptimePercent != null ? ' ' + e.uptimePercent + '%' : ''}]`);
    }
  } else if (cmd === 'pick') {
    const acc = arg('account', 'default');
    const country = arg('country', null);
    const p = pick(acc, { country });
    console.log(p ? JSON.stringify(p) : 'no clean proxy available');
  } else {
    console.log('usage: proxypool.js <refresh|stats|list|pick> [--country cc] [--residential-only] [--limit N] [--timeout MS] [--concurrency N] [--clean] [--account id]');
  }
}

if (require.main === module) main().catch((e) => { console.error(e); process.exit(1); });

module.exports = {
  refresh, read, pick, checkOne, score, gather,
  openTunnel, httpGet,
  SOURCES: BARE_SOURCES, BARE_SOURCES, PROXYSCRAPE, PS_PROTOCOL, psCountry,
  parseProxyScrape, isHostingIsp, classifyBatch, DEFAULT_COUNTRIES,
  // operator-supplied exits: Webshare free, a paid residential provider, or a
  // single pinned host. Exported so the parsing is testable without a network.
  parseProxyLine, userProxies, userEntries,
};
