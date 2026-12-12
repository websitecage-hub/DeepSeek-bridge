#!/usr/bin/env node
/**
 * probe-ds-envelope.js — is the DeepSeek login envelope actually correct, and is
 * the 202 that blocks it a property of the EXIT or of our request?
 *
 *   node tools/probe-ds-envelope.js              # direct (this host's exit)
 *   node tools/probe-ds-envelope.js --pool 6     # through residential exits
 *   node tools/probe-ds-envelope.js --proxy h:p  # through one exit
 *
 * The history of this file is the reason to trust it.
 *
 * v1 encrypted a body for `/users/refresh_token` and got 40007, which it read as
 * "our crypto is wrong", then as "DeepSeek refuses decryption from a datacenter
 * IP". Both were wrong: 40007 means the ENDPOINT is not one of the 12 the server
 * will decrypt, and the body was never examined.
 *
 * v2 sent the envelope where it belongs, `/users/login`, and got 202 with an
 * empty body. That is the risk-verification gate: the request is held BEFORE the
 * body is inspected, so it tells us nothing about our crypto either.
 *
 * v3 (this one) resolves the only question left, by varying the one thing that
 * has not been varied yet - the exit. The four outcomes are distinguishable:
 *
 *   202 empty        -> risk gate; the exit is still the problem, crypto unexamined
 *   40007            -> wrong endpoint (cannot happen here; login IS whitelisted)
 *   40006            -> right endpoint, our ENVELOPE is wrong. Fix the crypto.
 *   biz_code 2       -> the server DECRYPTED our body and judged the credential.
 *                       THIS IS THE PASS. It is the only outcome that proves our
 *                       reading of the envelope matches production, and no mock
 *                       can establish it.
 *
 * The account is invalid by construction, so nothing real is touched.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const { DeepSeekAuth } = require('../lib/dsauth');

const REAL_BASE = process.env.DS_REAL_BASE || 'https://chat.deepseek.com/api/v0';
const SIDECAR_PORT = Number(process.env.PROBE_SIDECAR_PORT || 9798);
const SIDECAR_BIN = process.env.SIDECAR_BIN || path.join(__dirname, '..', 'sidecar', 'ds-sidecar-static');
const FAKE_EMAIL = process.env.DS_FAKE_EMAIL || 'envelope-probe@example.invalid';
const FAKE_PASSWORD = 'not-a-real-password';
// Shumei ids are 88 base64 chars; the login body wants "B" + that.
const SHUMEI = 'A'.repeat(86) + '==';

let sidecarProc = null;

function startSidecar() {
  return new Promise((resolve) => {
    sidecarProc = spawn(SIDECAR_BIN, [], { env: { ...process.env, SIDECAR_LISTEN: `127.0.0.1:${SIDECAR_PORT}` }, stdio: ['ignore', 'pipe', 'pipe'] });
    sidecarProc.stderr.on('data', (d) => { if (/listening/.test(String(d))) resolve(true); });
    sidecarProc.on('error', () => resolve(false));
    setTimeout(() => resolve(true), 2500);
  });
}

function mk({ withShumei = true, upstream = null } = {}) {
  return new DeepSeekAuth({
    base: REAL_BASE,
    sidecar: { host: '127.0.0.1', port: SIDECAR_PORT, profile: 'chrome_android' },
    upstream,
    deviceId: process.env.DEEPSEEK_DEVICE_ID || '3d8632e8-b835-4582-b605-00612ef747e1',
    shumeiId: withShumei ? SHUMEI : '',
    timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
    locale: process.env.DEEPSEEK_LOCALE || 'en_IN',
    chromeVersion: '158.0.8127.92',
    device: { model: 'TECNO KE5', os: '10', build: 'Build/QP1A.190711.020', mobile: true },
  });
}

function describe(status, json, text) {
  const d = (json && json.data) || {};
  const globalCode = json && json.code;
  const biz = d.biz_code;
  const empty = (json == null || Object.keys(json).length === 0) && !text;
  let tag, verdict;
  if (status === 202 && empty) {
    tag = 'RISK-GATE';
    verdict = '202 empty - held before the body is inspected';
  } else if (globalCode === 40007) {
    tag = 'WRONG-ENDPOINT';
    verdict = '40007 not on the encrypt whitelist (should be impossible here)';
  } else if (globalCode === 40006) {
    tag = 'CRYPTO-WRONG';
    verdict = '40006 REQUEST_DECRYPT_FAILED - the envelope is wrong';
  } else if (biz != null) {
    tag = biz === 2 ? 'PROVEN' : `BIZ-${biz}`;
    verdict = `decrypted and judged: biz_code ${biz} (${d.biz_msg || ''})`;
  } else if (globalCode != null) {
    tag = `CODE-${globalCode}`;
    verdict = `global code ${globalCode} ${d.biz_msg || (json && json.msg) || ''}`;
  } else {
    tag = 'OTHER';
    verdict = `status=${status} ${String(text || '').slice(0, 60)}`;
  }
  return { status, globalCode, biz, tag, verdict };
}

async function attempt(label, upstream) {
  try {
    const r = await mk({ withShumei: true, upstream }).login({ email: FAKE_EMAIL, password: FAKE_PASSWORD });
    return { label, ...describe(r.status, r.raw, r.text) };
  } catch (e) {
    return { label, tag: 'THREW', verdict: String(e.message || e).slice(0, 80) };
  }
}

function parseProxy(s) {
  const m = String(s || '').match(/^([^:]+):(\d+)$/);
  return m ? { host: m[1], port: Number(m[2]) } : null;
}

(async () => {
  const argv = process.argv.slice(2);
  const arg = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };

  if (!process.env.DS_SKIP_SIDECAR) await startSidecar();

  const exits = [{ label: 'direct (this host)', upstream: null }];
  const one = parseProxy(arg('proxy', null));
  if (one) exits.push({ label: arg('proxy'), upstream: one });
  if (argv.includes('--pool')) {
    const n = Number(arg('pool', 6));
    try {
      const data = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'proxies.json'), 'utf8'));
      for (const e of (data.entries || []).slice(0, n)) {
        exits.push({ label: `${e.proxy} ${(e.isp || e.org || '?')}`.slice(0, 44), upstream: { host: e.host, port: e.port } });
      }
    } catch (err) { console.log(`(could not read the proxy pool: ${err.message})`); }
  }

  console.log('\n=== DeepSeek login envelope: is 202 the EXIT or our request? ===');
  console.log(`base=${REAL_BASE}  account=<invalid by construction>  exits=${exits.length}\n`);
  const pad = (s, n) => String(s == null ? '-' : s).padEnd(n).slice(0, n);
  console.log(pad('exit', 46) + pad('result', 16) + 'detail');
  console.log('-'.repeat(112));

  const rows = [];
  for (const ex of exits) {
    const r = await attempt(ex.label, ex.upstream);
    rows.push(r);
    console.log(pad(ex.label, 46) + pad(r.tag, 16) + r.verdict);
  }

  const proven = rows.filter((r) => r.tag === 'PROVEN');
  const crypto = rows.filter((r) => r.tag === 'CRYPTO-WRONG');
  const gated = rows.filter((r) => r.tag === 'RISK-GATE');

  console.log('\nverdict');
  if (proven.length) {
    console.log('  ENVELOPE PROVEN against production.');
    console.log(`  ${proven.length}/${rows.length} exits decrypted our body and answered at the business`);
    console.log('  layer (biz_code 2 = bad credentials, which is exactly right for a fake');
    console.log('  account). Our AES-128-CBC + RSA-OAEP-SHA256 envelope, the SPKI key and the');
    console.log('  "B"-prefixed device_id are all accepted. No mock can establish this.');
    if (gated.length) {
      console.log(`  ${gated.length} exit(s) still 202-empty: the risk gate is per-EXIT, so the same`);
      console.log('  binary works from a good exit and is held from a bad one.');
    }
  } else if (crypto.length) {
    console.log('  The endpoint is right and the exit got through, but decryption FAILED (40006).');
    console.log('  Our envelope is wrong somewhere: check AES-128-CBC PKCS7, the key||iv order,');
    console.log('  the SPKI DER public key, and that the ciphertext is the raw body.');
  } else if (gated.length === rows.length) {
    console.log('  Every exit 202-empty, so this run cannot reach a verdict. Either none of these');
    console.log('  exits is clean enough, or the gate is not purely the exit. Refresh the pool and');
    console.log('  retry: --pool 10 after `node lib/proxypool.js refresh --residential-only`.');
  } else {
    console.log('  Inconclusive - see the rows above.');
  }

  process.exit(0);
})().catch((e) => { console.error('probe failed:', e && e.message); process.exit(1); })
  .finally(() => { try { sidecarProc && sidecarProc.kill('SIGKILL'); } catch {} });