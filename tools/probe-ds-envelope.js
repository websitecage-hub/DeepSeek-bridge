#!/usr/bin/env node
/**
 * probe-ds-envelope.js — does the REAL DeepSeek server accept our encrypted
 * refresh envelope, or only our mock?
 *
 *   node tools/probe-ds-envelope.js
 *
 * lib/dsauth.js's refreshEncrypted() sends an AES-128-CBC + RSA-OAEP-SHA256 body
 * under x-request-encryption-key. That was reverse-engineered and proved against
 * lib/mockds.js (15/15) — but a mock accepts whatever we taught it to accept.
 * The question this answers is whether the *production* server agrees with our
 * reading of the envelope.
 *
 * It can be answered without a live token, because a correct envelope and a
 * malformed one fail DIFFERENTLY:
 *
 *   - envelope understood, credentials rejected -> a BUSINESS error (a code in
 *     the JSON body, e.g. 40003 / invalid token)
 *   - envelope not understood -> a TRANSPORT/parse error: 400/422, an HTML
 *     error page, or a crypto/decrypt complaint
 *
 * So a business error is the PASS: it proves the server decrypted our body far
 * enough to judge the credential. A parse error is the finding, and it is much
 * better found here than during a deploy.
 *
 * The token used is a deliberately invalid dummy. This touches nothing real: an
 * invalid refresh is a no-op server-side.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const { DeepSeekAuth, encryptLoginBody } = require('../lib/dsauth');

const REAL_BASE = process.env.DS_REAL_BASE || 'https://chat.deepseek.com/api/v0';
const SIDECAR_PORT = Number(process.env.PROBE_SIDECAR_PORT || 9798);
const SIDECAR_BIN = process.env.SIDECAR_BIN || path.join(__dirname, '..', 'sidecar', 'ds-sidecar-static');
const DUMMY = process.env.DS_DUMMY_TOKEN || 'A'.repeat(64);

let sidecarProc = null;

function startSidecar() {
  return new Promise((resolve) => {
    sidecarProc = spawn(SIDECAR_BIN, [], { env: { ...process.env, SIDECAR_LISTEN: `127.0.0.1:${SIDECAR_PORT}` }, stdio: ['ignore', 'pipe', 'pipe'] });
    sidecarProc.stderr.on('data', (d) => { if (/listening/.test(String(d))) resolve(true); });
    sidecarProc.on('error', () => resolve(false));
    setTimeout(() => resolve(true), 2500);
  });
}

function parseProxy(s) {
  const m = String(s || '').match(/^([^:]+):(\d+)$/);
  return m ? { host: m[1], port: Number(m[2]) } : null;
}

function mk(upstream = null) {
  return new DeepSeekAuth({
    base: REAL_BASE,
    sidecar: { host: '127.0.0.1', port: SIDECAR_PORT, profile: 'chrome_android' },
    upstream,
    deviceId: process.env.DEEPSEEK_DEVICE_ID || '3d8632e8-b835-4582-b605-00612ef747e1',
    shumeiId: process.env.DEEPSEEK_SHUMEI_ID || '',
    timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
    locale: process.env.DEEPSEEK_LOCALE || 'en_IN',
    chromeVersion: '158.0.8127.92',
    device: { model: 'TECNO KE5', os: '10', build: 'Build/QP1A.190711.020', mobile: true },
  });
}

/** Raw refresh with an arbitrary body/header, so controls can be constructed. */
async function rawRefresh(upstream, rawBody, keyHeader) {
  const a = mk(upstream);
  const res = await a._post(a.paths.refresh, null, {
    token: DUMMY, hif: null, rawBody,
    extraHeaders: keyHeader ? { 'x-request-encryption-key': keyHeader } : {},
  });
  return res;
}

/** One encrypted refresh through a given exit. Returns the bucket. */
async function encThrough(upstream) {
  try {
    const out = await mk(upstream).refreshEncrypted({ token: DUMMY });
    return bucket(out, out && out.raw);
  } catch (e) {
    return { tag: 'THREW', code: null, why: String(e.message || e).slice(0, 90) };
  }
}

function summarise(res) {
  let j = null;
  try { j = JSON.parse(res.text); } catch {}
  return { status: res.status, code: j && j.code != null ? j.code : null, msg: (j && j.msg) || '', raw: (res.text || '').replace(/\s+/g, ' ').slice(0, 90) };
}

/**
 * The control that makes the result mean something.
 *
 * A residential exit returning code=0 instead of 40007 is ambiguous: either the
 * server decrypted our envelope and answered differently, or a transparent proxy
 * stripped x-request-encryption-key and the server saw an ordinary plaintext
 * request (which, for an invalid token, also answers code=0 - the known lie).
 *
 * So per exit, send three requests holding the token and URL constant:
 *
 *   P  plaintext body, no encryption header      the known-liar baseline
 *   G  GOOD envelope, valid key header           what we care about
 *   C  same valid key header, CORRUPT payload    the discriminator
 *
 * If G and C differ, the server is genuinely decrypting the payload - it can
 * tell valid ciphertext from garbage under an identical header. If G == C, it is
 * not looking at the body at all and the exit tells us nothing about our format.
 */
async function control(upstream, label) {
  const { body, key } = encryptLoginBody({ device_id: 'control-device', os: 'web', credential_id: '' });
  const corrupt = Buffer.from(require('crypto').randomBytes(body.length)).toString('base64');
  const [p, g, c] = await Promise.all([
    rawRefresh(upstream, '{}', null).then(summarise).catch((e) => ({ status: 0, code: null, msg: 'THREW ' + e.message, raw: '' })),
    rawRefresh(upstream, body, key).then(summarise).catch((e) => ({ status: 0, code: null, msg: 'THREW ' + e.message, raw: '' })),
    rawRefresh(upstream, corrupt, key).then(summarise).catch((e) => ({ status: 0, code: null, msg: 'THREW ' + e.message, raw: '' })),
  ]);
  const distinguishes = !(g.code === c.code && g.status === c.status);
  return { label, p, g, c, distinguishes };
}

/**
 * Bucket an outcome so POLICY and FORMAT cannot be confused.
 *
 * This distinction is the whole point, and the first version of this probe got
 * it wrong: it matched /decrypt/i and declared the envelope malformed, when the
 * server had actually said REQUEST_DECRYPT_NOT_ALLOWED - a statement about
 * whether it is *permitted* to decrypt, not about whether it *could*. Those two
 * lead to opposite conclusions about the deploy, so they are separated here and
 * neither is inferred from the other.
 */
function bucket(out, raw) {
  const rawObj = out && out.raw;
  const text = rawObj && typeof rawObj === 'object' ? JSON.stringify(rawObj) : String(rawObj || raw || '');
  const status = out && out.status != null ? out.status : null;
  const code = out && out.code != null ? out.code : (out && out.json && out.json.code);
  const msg = (out && out.msg) || (rawObj && rawObj.msg) || '';

  // POLICY: the request was understood and refused on verification grounds.
  // Presence of a business code + a permission-flavoured message.
  if (/NOT_ALLOWED|VERIF|FORBIDDEN|RISK|DENIED/i.test(String(msg) + text)) {
    return { tag: 'POLICY REFUSAL', code, why: `code=${code} ${msg || text.replace(/\s+/g, ' ').slice(0, 90)}` };
  }
  // FORMAT: the bytes could not be turned into a request at all.
  if (/invalid key|bad decrypt|padding|malformed|unparseable|cannot parse|invalid base64/i.test(text)) {
    return { tag: 'ENVELOPE FORMAT REJECTED', code, why: text.replace(/\s+/g, ' ').slice(0, 110) };
  }
  if (status === 400 || status === 422) {
    return { tag: 'HTTP REJECTED (ambiguous)', code, why: `HTTP ${status} ${text.replace(/\s+/g, ' ').slice(0, 100)}` };
  }
  if (code != null || (out && out.ok !== undefined)) {
    return { tag: 'BUSINESS ANSWER', code, why: `code=${code} ok=${out.ok} ${text.replace(/\s+/g, ' ').slice(0, 80)}` };
  }
  if (status && status >= 500) return { tag: 'SERVER ERROR', code, why: `HTTP ${status}` };
  return { tag: 'UNCLASSIFIED', code, why: `status=${status} ${text.replace(/\s+/g, ' ').slice(0, 90)}` };
}

(async () => {
  const up = await startSidecar();
  console.log('\n=== DeepSeek refresh envelope vs the REAL server ===');
  console.log(`base=${REAL_BASE}  sidecar=${up ? 'up' : 'DOWN'}  token=<deliberately invalid dummy>\n`);

  const results = {};

  console.log('1. plaintext refresh (the known-liar path)');
  try {
    const a = mk();
    const out = await a.refresh({ token: DUMMY });
    const b = bucket(out, out && out.raw);
    results.plain = b;
    console.log(`   ${b.tag}  —  ${b.why}`);
    if (out && out.raw != null) console.log(`   raw body: ${JSON.stringify(out.raw).slice(0, 300)}`);
  } catch (e) {
    const b = { tag: 'THREW', why: String(e.message || e).slice(0, 120) };
    results.plain = b;
    console.log(`   ${b.tag}  —  ${b.why}`);
  }

  console.log('\n2. encrypted refresh (AES-128-CBC + RSA-OAEP-SHA256 under x-request-encryption-key)');
  try {
    const a = mk();
    const out = await a.refreshEncrypted({ token: DUMMY });
    const b = bucket(out, out && out.raw);
    results.enc = b;
    console.log(`   ${b.tag}  —  ${b.why}`);
    if (out && out.raw != null) console.log(`   raw body: ${JSON.stringify(out.raw).slice(0, 300)}`);
  } catch (e) {
    const b = { tag: 'THREW', why: String(e.message || e).slice(0, 120) };
    results.enc = b;
    console.log(`   ${b.tag}  —  ${b.why}`);
  }

  console.log('\nverdict');
  if (results.enc && results.enc.tag === 'BUSINESS ANSWER') {
    console.log('  The production server DECRYPTED our envelope and answered at the business');
    console.log('  layer. Our reading of the format matches what production expects.');
  } else if (results.enc && results.enc.tag === 'POLICY REFUSAL') {
    console.log('  The server did not fail to read the envelope - it declined to try.');
    console.log(`  "${results.enc.why}" says nothing about our crypto, and everything about`);
    console.log('  the CONDITIONS of the request. Two readings, opposite consequences:');
    console.log('    (a) decryption is gated on a trusted context, and this datacenter IP /');
    console.log('        device is not trusted -> no headless DeepSeek remint from a datacenter,');
    console.log('        regardless of correct crypto;');
    console.log('    (b) our envelope is malformed and the server rejects it with a generic');
    console.log('        permission error.');
    console.log('  Run this same probe from a residential exit to decide: --pool or --proxy.');
    console.log('  If ANY other exit returns a different code (e.g. 40003 invalid token), the');
    console.log('  envelope is fine and the gate is the exit. If every exit returns 40007, look');
    console.log('  at the format.');
  } else if (results.enc && /FORMAT/.test(results.enc.tag)) {
    console.log('  The server could not turn our bytes into a request: the envelope IS wrong.');
    console.log('  Fix it before deploying - this is the path that can re-mint a DeepSeek token.');
  } else {
    console.log(`  Inconclusive (${results.enc && results.enc.tag}). See the raw bodies above.`);
  }
  if (results.plain && results.plain.tag === 'BUSINESS ANSWER' && results.plain.code === 0) {
    console.log('\n  The plaintext path returned code=0 for a GARBAGE token. That is the lie,');
    console.log('  now demonstrated against production rather than inferred, and it is exactly');
    console.log('  why refreshEncrypted exists. Never treat a plaintext code:0 as success.');
  }

  // ---- is the refusal the exit, or the envelope? -------------------------
  const poolArg = process.argv.indexOf('--pool');
  const proxyArg = process.argv.indexOf('--proxy');
  let exits = [];
  if (proxyArg >= 0 && process.argv[proxyArg + 1]) {
    const p = parseProxy(process.argv[proxyArg + 1]);
    if (p) exits = [{ label: process.argv[proxyArg + 1], proxy: p }];
  } else if (poolArg >= 0) {
    const n = Number(process.argv[poolArg + 1] || 6);
    try {
      const data = JSON.parse(require('fs').readFileSync(path.join(__dirname, '..', 'data', 'proxies.json'), 'utf8'));
      exits = (data.entries || []).slice(0, n).map((e) => ({ label: `${e.proxy} ${e.isp || e.org || '?'}`.slice(0, 46), proxy: { host: e.host, port: e.port } }));
    } catch (e) { console.log(`\n  (could not read the proxy pool: ${e.message})`); }
  }

  if (exits.length) {
    console.log(`\n=== same encrypted call, ${exits.length} different exits ===`);
    console.log('exit                                           result');
    console.log('-'.repeat(96));
    const codes = new Set();
    for (const ex of exits) {
      const b = await encThrough(ex.proxy);
      if (b.code != null) codes.add(String(b.code));
      console.log(`${String(ex.label).padEnd(47)}${b.tag} ${b.code != null ? 'code=' + b.code : ''} ${b.why.slice(0, 40)}`);
    }
    console.log('\n  distinct business codes seen across exits: ' + ([...codes].join(', ') || 'none'));
    if (codes.size > 1 || (codes.size === 1 && !codes.has('40007'))) {
      console.log('  => the refusal IS the exit, not the envelope. Our format is accepted;');
      console.log('     DeepSeek gates decryption by the requesting context.');
    } else if (codes.has('40007')) {
      console.log('  => every exit returns 40007. That points at the envelope format (or at a');
      console.log('     gate stricter than an IP - e.g. a trusted-device binding).');
    }
  } else {
    console.log('\n  (pass --pool N or --proxy host:port to test whether the refusal is the exit)');
  }

  // ---- the control: is the server actually reading our ciphertext? --------
  if (process.argv.includes('--control')) {
    const targets = [{ label: 'direct (this host)', proxy: null }, ...exits];
    console.log('\n=== CONTROL: plaintext vs good vs corrupt, same token, same exit ===');
    console.log('  P = plaintext, no header      G = good envelope      C = corrupt payload, SAME header\n');
    const pad = (s, n) => String(s == null ? '-' : s).padEnd(n).slice(0, n);
    console.log(pad('exit', 34) + pad('P (plaintext)', 18) + pad('G (good)', 18) + pad('C (corrupt)', 18) + 'G!=C');
    console.log('-'.repeat(106));
    let anyDistinguishes = false;
    for (const t of targets) {
      const r = await control(t.proxy, t.label);
      if (r.distinguishes) anyDistinguishes = true;
      const f = (x) => `${x.status || 'ERR'}${x.code != null ? '/' + x.code : ''}`;
      console.log(pad(t.label, 34) + pad(f(r.p), 18) + pad(f(r.g), 18) + pad(f(r.c), 18) + (r.distinguishes ? 'YES' : 'no'));
    }
    console.log('');
    if (anyDistinguishes) {
      console.log('  At least one exit returns a DIFFERENT answer for good vs corrupt ciphertext under an');
      console.log('  identical header. The server is genuinely decrypting the payload, so our envelope');
      console.log('  format is being read. Where good == corrupt, the exit (or a transparent proxy) is');
      console.log('  swallowing the header and that exit says nothing about our format either way.');
    } else {
      console.log('  No exit distinguished good from corrupt ciphertext. The server is not reaching the');
      console.log('  payload on any of these paths, so this cannot yet confirm the envelope format.');
    }
  }

  process.exit(0);
})().catch((e) => { console.error('probe failed:', e && e.message); process.exit(1); })
  .finally(() => { try { sidecarProc && sidecarProc.kill('SIGKILL'); } catch {} });
