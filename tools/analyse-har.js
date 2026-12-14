#!/usr/bin/env node
/**
 * analyse-har.js — read a DeepSeek (or ChatGPT) HAR and report what the REAL
 * browser sends, so the hand-built client can be diffed against it.
 *
 *   node tools/analyse-har.js <file.har>              # summary
 *   node tools/analyse-har.js <file.har> --api        # every API call in order
 *   node tools/analyse-har.js <file.har> --headers /api/v0/chat/completion
 *   node tools/analyse-har.js <file.har> --body <substring>
 *   node tools/analyse-har.js <file.har> --secrets    # tokens/cookies (redacted echo)
 *
 * Why this exists: my client already drives the lane end to end, but the real
 * page sends headers mine does not, and a missing device-identity header is the
 * difference between "a browser" and "a new device" to the risk engine. A HAR is
 * the only honest source for that list.
 *
 * Everything here is READ-ONLY: it never makes a request, and it redacts secrets
 * unless asked for them explicitly.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const argv = process.argv.slice(2);
const file = argv[0];
if (!file || !fs.existsSync(file)) {
  console.error('usage: node tools/analyse-har.js <file.har> [--api|--headers <substr>|--body <substr>|--secrets]');
  process.exit(2);
}
const has = (f) => argv.includes(f);
const argVal = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : null; };

const har = JSON.parse(fs.readFileSync(file, 'utf8'));
const entries = ((har.log && har.log.entries) || []).slice();
const t0 = entries.length ? Date.parse(entries[0].startedDateTime) : 0;

const redact = (s) => {
  const v = String(s == null ? '' : s);
  if (v.length <= 12) return v;
  return v.slice(0, 6) + '…' + v.slice(-4) + ` (${v.length} chars)`;
};
const short = (s, n = 110) => { const v = String(s == null ? '' : s).replace(/\s+/g, ' '); return v.length > n ? v.slice(0, n) + '…' : v; };
const hdr = (e, name) => {
  const h = (e.request.headers || []).find((x) => x.name.toLowerCase() === name.toLowerCase());
  return h ? h.value : null;
};
const bodyText = (b) => {
  if (!b || b.text == null) return '';
  if (b.encoding === 'base64') { try { return Buffer.from(b.text, 'base64').toString('utf8'); } catch { return ''; } }
  return b.text;
};
const u = (e) => { try { return new URL(e.request.url); } catch { return { host: '', pathname: e.request.url, search: '' }; } };

// ---- mode: --secrets --------------------------------------------------------
if (has('--secrets')) {
  console.log('credentials recovered from the HAR (echoed redacted; values are in the file)\n');
  const seen = new Set();
  for (const e of entries) {
    const auth = hdr(e, 'authorization');
    if (auth && !seen.has('auth|' + auth)) {
      seen.add('auth|' + auth);
      const tok = auth.replace(/^Bearer\s+/i, '');
      console.log(`  authority  ${u(e).host}${u(e).pathname}`);
      console.log(`             Bearer ${redact(tok)}`);
      console.log(`             shape: ${tok.split('.').length === 3 ? 'JWT' : 'opaque ' + tok.length + ' chars'}`);
      console.log('');
    }
    for (const h of e.request.headers || []) {
      if (!/^cookie$/i.test(h.name)) continue;
      for (const part of String(h.value).split(';')) {
        const kv = part.trim();
        if (!kv || seen.has('c:' + kv.split('=')[0])) continue;
        seen.add('c:' + kv.split('=')[0]);
        const [k, ...r] = kv.split('=');
        console.log(`  cookie     ${k} = ${redact(r.join('='))}`);
      }
    }
  }
  process.exit(0);
}

// ---- mode: --headers <substr> ----------------------------------------------
const hSub = argVal('--headers');
if (hSub) {
  const match = entries.filter((e) => e.request.url.includes(hSub));
  console.log(`${match.length} request(s) matching ${JSON.stringify(hSub)}\n`);
  match.slice(0, 3).forEach((e, i) => {
    console.log(`--- #${i + 1}  ${e.request.method} ${e.request.url.slice(0, 140)}`);
    console.log(`    status ${e.response && e.response.status}  ${(e.response && e.response.content && e.response.content.mimeType) || ''}`);
    console.log('    request headers:');
    for (const h of e.request.headers || []) {
      const val = /authorization|cookie/i.test(h.name) ? redact(h.value) : h.value;
      console.log(`      ${h.name}: ${short(val, 150)}`);
    }
    const q = bodyText(e.request.postData);
    if (q) console.log('    request body: ' + short(q, 400));
    console.log('');
  });
  process.exit(0);
}

// ---- mode: --body <substr> -------------------------------------------------
const bSub = argVal('--body');
if (bSub) {
  const match = entries.filter((e) => {
    const rt = bodyText(e.request.postData);
    const st = bodyText(e.response && e.response.content);
    return rt.includes(bSub) || st.includes(bSub);
  });
  console.log(`${match.length} entr(ies) whose request or response body contains ${JSON.stringify(bSub)}\n`);
  for (const e of match.slice(0, 5)) {
    console.log(`--- ${e.request.method} ${u(e).pathname}  [${e.response && e.response.status}]`);
    const rt = bodyText(e.request.postData);
    if (rt.includes(bSub)) console.log('    REQ : ' + short(rt, 500));
    const st = bodyText(e.response && e.response.content);
    if (st.includes(bSub)) console.log('    RESP: ' + short(st, 700));
    console.log('');
  }
  process.exit(0);
}

// ---- mode: --api -----------------------------------------------------------
// Both providers: DeepSeek uses /api/... , ChatGPT uses /backend-api/... and
// /backend-anon/... . Filtering only on "/api/" silently reported zero calls on
// a ChatGPT capture, which is exactly the kind of empty-but-green result this
// file is supposed to prevent.
const API_RE = /\/api\/|\/backend-api\/|\/backend-anon\//;
const api = entries.filter((e) => API_RE.test(e.request.url));
if (has('--api')) {
  console.log(`API calls in order (${api.length})\n`);
  console.log('  t+       status  method  path                                      ct');
  console.log('  -------  ------  ------  ----------------------------------------  --------------------');
  for (const e of api) {
    const t = ((Date.parse(e.startedDateTime) - t0) / 1000).toFixed(1).padStart(6) + 's';
    const ct = ((e.response && e.response.content && e.response.content.mimeType) || '').split(';')[0];
    console.log(`  ${t}  ${String(e.response && e.response.status).padStart(6)}  ${e.request.method.padEnd(6)}  ${(u(e).pathname + u(e).search).slice(0, 40).padEnd(40)}  ${ct}`);
  }
  process.exit(0);
}

// ---- default: summary ------------------------------------------------------
const hosts = {};
for (const e of entries) hosts[u(e).host] = (hosts[u(e).host] || 0) + 1;
console.log(`HAR: ${path.basename(file)}`);
console.log(`  entries   ${entries.length}`);
console.log(`  window    ${entries.length ? new Date(t0).toISOString() : '-'} .. ${entries.length ? new Date(Date.parse(entries[entries.length - 1].startedDateTime)).toISOString() : '-'}`);
console.log(`  page      ${((har.log.pages || [])[0] || {}).title || '-'}`);
console.log('\n  hosts:');
for (const [h, n] of Object.entries(hosts).sort((a, b) => b[1] - a[1])) console.log(`    ${String(n).padStart(4)}  ${h}`);

console.log('\n  API endpoints hit:');
const eps = {};
for (const e of api) {
  const k = e.request.method + ' ' + u(e).pathname;
  eps[k] = eps[k] || { n: 0, statuses: new Set() };
  eps[k].n++;
  eps[k].statuses.add(e.response && e.response.status);
}
for (const [k, v] of Object.entries(eps)) console.log(`    ${String(v.n).padStart(3)}x  ${k}  [${[...v.statuses].join(',')}]`);

console.log('\n  custom request headers seen (the ones a hand-built client should match):');
const names = new Map();
for (const e of entries) for (const h of e.request.headers || []) {
  const n = h.name.toLowerCase();
  if (/^(x-|authorization|cookie|accept-language|sec-ch|priority|origin|referer)/.test(n)) {
    if (!names.has(n)) names.set(n, new Set());
    names.get(n).add(/authorization|cookie/i.test(n) ? '«redacted»' : h.value);
  }
}
for (const [n, vals] of [...names.entries()].sort()) {
  const v = [...vals];
  console.log(`    ${n.padEnd(32)} ${short(v[0], 60)}${v.length > 1 ? `   (+${v.length - 1} other value(s))` : ''}`);
}