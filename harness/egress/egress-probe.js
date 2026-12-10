#!/usr/bin/env node
/**
 * egress-probe.js — characterize an egress by what the TARGETS actually do to it.
 *
 * The question this answers is not "is the proxy alive" (proxypool already does
 * that) and not "does it have a nice ASN". It is:
 *
 *     For THIS exit path, which of the five gates we must cross are open?
 *
 * Because the two targets gate different paths differently, and the difference
 * is the entire egress strategy:
 *
 *   chatgpt.com      GET /                      -> Cloudflare bot mgmt (document nav)
 *                    ALL /backend-api/*         -> open (JSON)
 *                    /api/auth/session          -> open (JSON)
 *
 *   chat.deepseek.com  GET /                    -> AWS WAF challenge (document nav)
 *                      ALL /api/v0/*            -> open (JSON)
 *
 * Our bridge never navigates a document. It only speaks JSON APIs. So the
 * scored question is: does this egress keep the API lanes open, and is its IP
 * identity clean enough to be worth using for account-bound traffic?
 *
 * Zero deps. Usage:
 *   node egress-probe.js direct
 *   node egress-probe.js --proxies ../../bridge/data/proxies.json [--limit 8]
 *   node egress-probe.js --proxy 1.2.3.4:8080
 *   node egress-probe.js --json > report.json
 */
'use strict';

const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36';
const TIMEOUT = Number(process.env.EGRESS_TIMEOUT_MS || 8000);
const CONCURRENCY = Number(process.env.EGRESS_CONCURRENCY || 3);

const CHROME_HEADERS = {
  'user-agent': UA,
  accept: '*/*',
  'accept-language': 'en-US,en;q=0.9',
  'sec-ch-ua': '"Chromium";v="157", "Not:A-Brand";v="24"',
  'sec-ch-ua-mobile': '?0',
  'sec-ch-ua-platform': '"Windows"',
};

// ---------------------------------------------------------------------------
// transport: optional HTTP CONNECT tunnel, then TLS, then one HTTP/1.1 exchange
// ---------------------------------------------------------------------------
function connectTunnel(proxy, host, port, timeout) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxy.port, proxy.host);
    let done = false;
    const hard = setTimeout(() => fail(new Error('proxy deadline')), timeout);
    const fail = (e) => { if (done) return; done = true; clearTimeout(hard); try { sock.destroy(); } catch {} reject(e); };
    sock.setTimeout(timeout, () => fail(new Error('proxy connect timeout')));
    sock.on('error', fail);
    sock.on('connect', () => sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\nProxy-Connection: keep-alive\r\n\r\n`));
    let buf = '';
    const onData = (c) => {
      buf += c.toString('latin1');
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return;
      sock.removeListener('data', onData);
      const m = buf.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      if (!m || m[1] !== '200') return fail(new Error('CONNECT ' + (m ? m[1] : '?')));
      const t = tls.connect({ socket: sock, servername: host, ALPNProtocols: ['http/1.1'] }, () => {
        if (done) return; done = true; clearTimeout(hard); t.setTimeout(0); resolve(t);
      });
      t.on('error', fail);
      t.setTimeout(timeout, () => fail(new Error('tls timeout')));
    };
    sock.on('data', onData);
  });
}

function connectDirect(host, port, timeout) {
  return new Promise((resolve, reject) => {
    const t = tls.connect({ host, port, servername: host, ALPNProtocols: ['http/1.1'] }, () => { t.setTimeout(0); resolve(t); });
    t.setTimeout(timeout, () => { try { t.destroy(); } catch {} reject(new Error('tls timeout')); });
    t.on('error', reject);
  });
}

/** One HTTP/1.1 request/response over an already-open TLS socket. */
function exchange(sock, { host, method = 'GET', path: p, headers = {}, body = null, timeout }) {
  return new Promise((resolve, reject) => {
    let done = false;
    const hard = setTimeout(() => fail(new Error('response deadline')), timeout);
    const fail = (e) => { if (done) return; done = true; clearTimeout(hard); try { sock.destroy(); } catch {} reject(e); };
    const chunks = [];
    let head = null;
    let headBuf = '';
    let remaining = 0;
    const h = {
      host, ...CHROME_HEADERS, ...headers,
      'accept-encoding': 'identity',
      connection: 'close',
    };
    if (body != null) { h['content-length'] = Buffer.byteLength(body); if (!h['content-type']) h['content-type'] = 'application/json'; }
    const headText = `${method} ${p} HTTP/1.1\r\n` + Object.entries(h).map(([k, v]) => `${k}: ${v}`).join('\r\n') + '\r\n\r\n';
    sock.on('data', (c) => {
      if (!head) {
        headBuf += c.toString('latin1');
        const i = headBuf.indexOf('\r\n\r\n');
        if (i < 0) return;
        const rawHead = headBuf.slice(0, i);
        const rest = Buffer.from(headBuf.slice(i + 4), 'latin1');
        const lines = rawHead.split('\r\n');
        const m = lines[0].match(/^HTTP\/1\.[01]\s+(\d{3})\s*(.*)$/);
        if (!m) return fail(new Error('bad status line'));
        const hs = {};
        for (const l of lines.slice(1)) { const j = l.indexOf(':'); if (j > 0) hs[l.slice(0, j).trim().toLowerCase()] = l.slice(j + 1).trim(); }
        head = { status: Number(m[1]), statusText: m[2], headers: hs };
        remaining = hs['content-length'] != null ? Number(hs['content-length']) : -1;
        if (rest.length) chunks.push(rest);
        maybeDone();
        return;
      }
      chunks.push(c);
      maybeDone();
    });
    function maybeDone() {
      const buf = Buffer.concat(chunks);
      if (remaining >= 0 && buf.length >= remaining) return finish(buf.slice(0, remaining));
      if (remaining < 0 && done === false && buf.length > 0) {
        // no content-length: best effort, short settle
        clearTimeout(hard);
        const settle = setTimeout(() => finish(buf), 350);
        settle.unref?.();
      }
    }
    function finish(buf) {
      if (done) return; done = true; clearTimeout(hard);
      try { sock.destroy(); } catch {}
      resolve({ ...head, body: buf.toString('utf8') });
    }
    sock.on('error', fail);
    sock.on('end', () => { const buf = Buffer.concat(chunks); if (!done) finish(remaining >= 0 ? buf.slice(0, remaining) : buf); });
    sock.write(headText + (body != null ? body : ''));
  });
}

async function fetchThrough(proxy, url, opts = {}) {
  const u = new URL(url);
  const port = u.port ? Number(u.port) : 443;
  const timeout = opts.timeout || TIMEOUT;
  const sock = proxy && proxy.host
    ? await connectTunnel(proxy, u.hostname, port, timeout)
    : await connectDirect(u.hostname, port, timeout);
  try {
    return await exchange(sock, { host: u.hostname, method: opts.method || 'GET', path: u.pathname + u.search, headers: opts.headers, body: opts.body, timeout });
  } finally { try { sock.destroy(); } catch {} }
}

// ---------------------------------------------------------------------------
// identity classification (ip-api batch is free & keyless; 100 per request)
// ---------------------------------------------------------------------------
const IPAPI_BATCH = 'http://ip-api.com/batch?fields=status,country,countryCode,isp,org,as,hosting,mobile,proxy,query';

function localHttpGet(url, { timeout = 8000, method = 'GET', body = null, headers = {} } = {}) {
  const http = require('http');
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = http.request({ host: u.hostname, port: u.port || 80, path: u.pathname + u.search, method, headers, timeout }, (res) => {
      const c = []; res.on('data', (d) => c.push(d)); res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(c).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function classifyBatch(ips) {
  const out = {};
  for (let i = 0; i < ips.length; i += 100) {
    const slice = ips.slice(i, i + 100).filter(Boolean);
    if (!slice.length) continue;
    try {
      const r = await localHttpGet(IPAPI_BATCH, { method: 'POST', body: JSON.stringify(slice), headers: { 'content-type': 'application/json' } });
      for (const row of JSON.parse(r.body)) if (row.query) out[row.query] = row;
    } catch (e) { /* classification is best-effort; probe results stand on their own */ }
  }
  return out;
}

// ---------------------------------------------------------------------------
// the gates
// ---------------------------------------------------------------------------
const GATES = [
  { id: 'cgpt:doc',   target: 'chatgpt', kind: 'document', url: 'https://chatgpt.com/', expect: 'challenge-ok' },
  { id: 'cgpt:api',   target: 'chatgpt', kind: 'api', url: 'https://chatgpt.com/api/auth/session', expect: 'open' },
  { id: 'cgpt:models',target: 'chatgpt', kind: 'api', url: 'https://chatgpt.com/backend-api/models', expect: 'open' },
  { id: 'ds:doc',     target: 'deepseek', kind: 'document', url: 'https://chat.deepseek.com/', expect: 'challenge-ok' },
  { id: 'ds:api',     target: 'deepseek', kind: 'api', url: 'https://chat.deepseek.com/api/v0/users/current', expect: 'open' },
];

function classifyGate(g, res) {
  const h = (res && res.headers) || {};
  const b = (res && res.body) || '';
  const waf = h['x-amzn-waf-action'] || null;
  const cfMit = h['cf-mitigated'] || null;
  const challenge = !!(waf || cfMit || /awsWafCookie|Just a moment|cf-chl/i.test(b));
  const json = /application\/json/.test(h['content-type'] || '');
  const status = res ? res.status : null;
  // "open" = we reached the real application and got a real application answer
  // (JSON, incl. 401/405/422 — those are the app telling us it heard us).
  const open = status != null && json && !challenge;
  const blocked = status === 403 || status === 202 || challenge;
  return { status, waf, cfMit, challenge, json, open, blocked, snippet: b.slice(0, 120).replace(/\s+/g, ' ') };
}

/**
 * One round = walk every gate once. When `repeat > 1` we keep every round's
 * outcome, because the thing that matters for "always works" is not whether an
 * exit answered once, it is the *distribution*.
 */
async function probeEgress(label, proxy, repeat = 1) {
  const rec = { label, proxy: proxy ? `${proxy.host}:${proxy.port}` : 'direct', gates: {}, exit: null, identity: null, errors: [], rounds: [] };
  for (let r = 0; r < repeat; r++) {
    const round = {};
    for (const g of GATES) {
      const t0 = Date.now();
      try {
        const res = await fetchThrough(proxy, g.url, g.method ? { method: g.method, body: g.body } : {});
        round[g.id] = { ...classifyGate(g, res), expect: g.expect, ms: Date.now() - t0 };
      } catch (e) {
        round[g.id] = { status: null, error: String(e.message || e), expect: g.expect, open: false, blocked: false, challenge: false, ms: Date.now() - t0 };
        rec.errors.push(`${g.id}: ${e.message || e}`);
      }
    }
    rec.rounds.push(round);
    // last round wins for the snapshot view
    rec.gates = round;
  }
  return rec;
}

/** Distribution over rounds — the only honest input to an "always works" claim. */
function reliability(rec) {
  const rounds = rec.rounds && rec.rounds.length ? rec.rounds : [rec.gates];
  const n = rounds.length;
  const per = {};
  for (const g of GATES) {
    const rows = rounds.map((r) => r[g.id]).filter(Boolean);
    const got = rows.filter((x) => x.status != null && !x.error).length;
    const open = rows.filter((x) => x.open).length;
    const lats = rows.map((x) => x.ms).filter((x) => typeof x === 'number').sort((a, b) => a - b);
    per[g.id] = {
      rounds: n, answered: got, open,
      answerRate: n ? got / n : 0,
      openRate: n ? open / n : 0,
      p50ms: lats.length ? lats[Math.floor(lats.length / 2)] : null,
      maxMs: lats.length ? lats[lats.length - 1] : null,
    };
  }
  const apiIds = GATES.filter((g) => g.kind === 'api').map((g) => g.id);
  const apiOpen = apiIds.reduce((a, id) => a + per[id].open, 0);
  const apiTotal = apiIds.length * n;
  const answers = GATES.reduce((a, g) => a + per[g.id].answered, 0);
  const attempts = GATES.length * n;
  return {
    rounds: n,
    per,
    apiOpenRate: apiTotal ? apiOpen / apiTotal : 0,
    answerRate: attempts ? answers / attempts : 0,
    // "always works" == every gate, every round
    perfect: apiOpen === apiTotal && answers === attempts,
  };
}

/** resolve the exit IP as the target would see it */
async function resolveExit(proxy) {
  try {
    const r = await fetchThrough(proxy, 'https://api.ipify.org/?format=json', { timeout: 6000 });
    const m = r.body.match(/\d{1,3}(?:\.\d{1,3}){3}/);
    return m ? m[0] : null;
  } catch { return null; }
}

function scoreEgress(rec) {
  const api = GATES.filter((g) => g.kind === 'api').map((g) => rec.gates[g.id]);
  const openApi = api.filter((g) => g && g.open).length;
  const closedByChallenge = api.filter((g) => g && g.challenge).length;
  const transportOk = openApi === api.length;
  const id = rec.identity || {};
  // identity quality: what an account-risk engine would see
  const residential = id.hosting === false || id.mobile === true;
  const flaggedProxy = id.proxy === true;
  return {
    transportOk,
    openApi,
    apiTotal: api.length,
    closedByChallenge,
    residential,
    flaggedProxy,
    // usable for account-bound identity traffic only if transport is open AND
    // the IP is not itself advertised as a hosting/proxy exit
    identityGrade: transportOk && residential && !flaggedProxy ? 'A'
      : transportOk && residential ? 'B'
      : transportOk ? 'C' : 'F',
  };
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
function parseProxy(s) {
  const m = String(s).trim().match(/^(?:https?:\/\/)?([^:\/\s]+):(\d+)/);
  return m ? { host: m[1], port: Number(m[2]) } : null;
}

async function main() {
  const argv = process.argv.slice(2);
  const arg = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
  const pad = (s, n) => String(s == null ? '-' : s).padEnd(n).slice(0, n);
  const asJson = argv.includes('--json');

  const candidates = [{ label: 'direct', proxy: null }];
  for (const p of argv.filter((a) => a.includes(':') && !a.startsWith('--') && /^\d/.test(a))) {
    const parsed = parseProxy(p);
    if (parsed) candidates.push({ label: p, proxy: parsed });
  }
  const proxyFile = arg('proxies', null);
  if (proxyFile) {
    const data = JSON.parse(fs.readFileSync(path.resolve(proxyFile), 'utf8'));
    const limit = Number(arg('limit', 8));
    for (const e of (data.entries || []).slice(0, limit)) {
      candidates.push({ label: `${e.proxy} ${e.isp || e.org || '?'} ${e.country || ''}`.trim(), proxy: { host: e.host, port: e.port } });
    }
  }

  const results = [];
  const repeat = Number(arg('repeat', 1));
  // staggered, low concurrency: free exits dislike parallel bursts and ip-api rate-limits
  const queue = candidates.slice();
  const workers = Array.from({ length: Math.min(CONCURRENCY, queue.length) }, async () => {
    while (queue.length) {
      const c = queue.shift();
      if (!c) break;
      const rec = await probeEgress(c.label, c.proxy, repeat);
      rec.exit = await resolveExit(c.proxy);
      results.push(rec);
    }
  });
  await Promise.all(workers);

  // classify every distinct exit IP in one batch
  const ips = [...new Set(results.map((r) => r.exit).filter(Boolean))];
  const idmap = await classifyBatch(ips);
  for (const r of results) {
    r.identity = (r.exit && idmap[r.exit]) || null;
    r.score = scoreEgress(r);
    r.reliability = reliability(r);
  }

  if (asJson) { console.log(JSON.stringify({ generatedAt: new Date().toISOString(), results }, null, 2)); return; }

  if (repeat > 1) {
    console.log(`\n=== EGRESS RELIABILITY (${repeat} rounds, every gate every round) ===`);
    console.log(`generated ${new Date().toISOString()}\n`);
    const head = pad('egress', 32) + pad('exit-ip', 17) + pad('rounds', 8) + pad('api-open', 10) + pad('answered', 10) + pad('p50ms', 8) + pad('maxMs', 8) + 'always?';
    console.log(head);
    console.log('-'.repeat(head.length));
    for (const r of results) {
      const rel = r.reliability;
      const lats = Object.values(rel.per).map((p) => p.p50ms).filter((x) => x != null);
      const maxes = Object.values(rel.per).map((p) => p.maxMs).filter((x) => x != null);
      console.log(
        pad(r.label, 32) + pad(r.exit || '-', 17) + pad(rel.rounds, 8) +
        pad(`${(rel.apiOpenRate * 100).toFixed(0)}%`, 10) + pad(`${(rel.answerRate * 100).toFixed(0)}%`, 10) +
        pad(lats.length ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length) : '-', 8) +
        pad(maxes.length ? Math.max(...maxes) : '-', 8) +
        (rel.perfect ? 'YES' : 'no')
      );
    }
    console.log('\n--- per-gate open rate ---');
    for (const r of results) {
      console.log(`\n${r.label}  [${r.score.identityGrade}]`);
      for (const g of GATES) {
        const p = r.reliability.per[g.id];
        console.log(`    ${pad(g.id, 12)} open ${pad((p.openRate * 100).toFixed(0) + '%', 6)} answered ${pad((p.answerRate * 100).toFixed(0) + '%', 6)} p50 ${pad(p.p50ms, 7)}ms`);
      }
    }
    const perfect = results.filter((r) => r.reliability.perfect);
    console.log(`\nsummary: ${perfect.length}/${results.length} egress answered EVERY gate in EVERY round`);
    return;
  }

  // human report
  console.log('\n=== EGRESS CHARACTERIZATION ===');
  console.log(`generated ${new Date().toISOString()}`);
  console.log('\nFor each egress: what the two targets actually do.\n');
  const head = pad('egress', 34) + pad('exit-ip', 17) + pad('asn/isp', 26) + pad('dc/mob/px', 11) + pad('api-open', 9) + pad('doc', 8) + 'grade';
  console.log(head);
  console.log('-'.repeat(head.length));
  for (const r of results) {
    const ip = r.identity || {};
    const cls = `${ip.hosting === true ? 'DC' : ip.hosting === false ? 'res' : '?'}/${ip.mobile ? 'mob' : '-'}/${ip.proxy ? 'PX' : '-'}`;
    const apiGates = GATES.filter((g) => g.kind === 'api').map((g) => r.gates[g.id]);
    const apiOpen = `${apiGates.filter((g) => g && g.open).length}/${apiGates.length}`;
    const docGates = GATES.filter((g) => g.kind === 'document').map((g) => r.gates[g.id]);
    const docS = docGates.map((g) => (g && g.challenge) ? 'chal' : (g && g.status) || 'err').join(',');
    console.log(
      pad(r.label, 34) + pad(r.exit || '-', 17) +
      pad((ip.isp || ip.org || '-').slice(0, 25), 26) + pad(cls, 11) + pad(apiOpen, 9) + pad(docS, 8) + r.score.identityGrade
    );
  }
  console.log('\n--- per-gate detail ---');
  for (const r of results) {
    console.log(`\n${r.label}  [${r.score.identityGrade}]`);
    for (const g of GATES) {
      const x = r.gates[g.id] || {};
      const tag = x.error ? `ERR ${x.error}` : `HTTP ${x.status}${x.challenge ? ' CHALLENGE' : x.open ? ' OPEN' : x.json ? ' json' : ''}`;
      console.log(`    ${pad(g.id, 12)} ${pad(g.kind, 9)} ${tag}`);
    }
  }
  const best = results.filter((r) => r.score.identityGrade !== 'F').sort((a, b) => 'ABC'.indexOf(a.score.identityGrade) - 'ABC'.indexOf(b.score.identityGrade));
  console.log(`\nsummary: ${best.length}/${results.length} usable (A/B/C), ${results.filter((r) => r.score.identityGrade === 'F').length} unusable`);
  if (best[0]) console.log(`best: ${best[0].label}  grade=${best[0].score.identityGrade}  exit=${best[0].exit || '?'}`);
}

if (require.main === module) main().catch((e) => { console.error(e); process.exit(1); });
module.exports = { fetchThrough, probeEgress, reliability, classifyBatch, GATES, scoreEgress };
