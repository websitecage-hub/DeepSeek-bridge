#!/usr/bin/env node
/**
 * probe-ds-envelope.js — does PRODUCTION accept our envelope, now that we are
 * sending it to a whitelisted endpoint?
 *
 *   node tools/probe-ds-envelope.js
 *
 * The history of this file is the point of it.
 *
 * v1 encrypted a body for `/users/refresh_token` and got 40007
 * REQUEST_DECRYPT_NOT_ALLOWED. It read that as "our crypto is wrong", then as
 * "DeepSeek refuses decryption from a datacenter IP". Both were wrong. 40007
 * means the ENDPOINT is not on the 12-path encrypt whitelist, and nothing about
 * our crypto or our IP was ever examined.
 *
 * v2 tests the thing that was actually in question, on the endpoint that is
 * actually whitelisted:
 *
 *   POST /api/v0/users/login  with a correctly-built envelope and an invalid
 *   credential.
 *
 * The three outcomes are all distinguishable, which is the whole design:
 *
 *   40007 -> still the wrong endpoint
 *   40006 -> right endpoint, our crypto is wrong (fix the envelope)
 *   biz_code 2 -> the server DECRYPTED our body and judged the credentials.
 *                 That is the pass. It means our reading of the envelope matches
 *                 production, which is something no mock can tell us.
 *
 * Credentials here are deliberately invalid, so nothing real is touched.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const { DeepSeekAuth, encryptLoginBody } = require('../lib/dsauth');

const REAL_BASE = process.env.DS_REAL_BASE || 'https://chat.deepseek.com/api/v0';
const SIDECAR_PORT = Number(process.env.PROBE_SIDECAR_PORT || 9798);
const SIDECAR_BIN = process.env.SIDECAR_BIN || path.join(__dirname, '..', 'sidecar', 'ds-sidecar-static');
// A syntactically valid but nonexistent account. If the server decrypts and
// rejects these, we learn exactly what we came for.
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

function mk(withShumei) {
  return new DeepSeekAuth({
    base: REAL_BASE,
    sidecar: { host: '127.0.0.1', port: SIDECAR_PORT, profile: 'chrome_android' },
    deviceId: process.env.DEEPSEEK_DEVICE_ID || '3d8632e8-b835-4582-b605-00612ef747e1',
    shumeiId: withShumei ? SHUMEI : '',
    timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
    locale: process.env.DEEPSEEK_LOCALE || 'en_IN',
    chromeVersion: '158.0.8127.92',
    device: { model: 'TECNO KE5', os: '10', build: 'Build/QP1A.190711.020', mobile: true },
  });
}

function describe(status, json) {
  const d = (json && json.data) || {};
  const globalCode = json && json.code;
  const biz = d.biz_code;
  const empty = json == null || Object.keys(json).length === 0;
  let verdict;
  if (status === 202 && empty) {
    // THE ACTUAL GATE on /users/login. It is not a crypto answer and not a
    // credential answer: the request is held for risk verification and the body
    // is discarded. Nothing about our envelope is ever examined, which is why
    // neither 40006 nor 40007 appears.
    verdict = 'RISK VERIFICATION (202, empty body) - request held before inspection';
  } else if (globalCode === 40007) verdict = 'WRONG ENDPOINT (not on the encrypt whitelist)';
  else if (globalCode === 40006) verdict = 'RIGHT ENDPOINT, CRYPTO WRONG (decryption failed)';
  else if (biz != null) verdict = `DECRYPTED AND JUDGED -> biz_code ${biz} (${d.biz_msg || ''})`;
  else if (globalCode != null) verdict = `global code ${globalCode}`;
  else verdict = 'unclassified';
  return { status, globalCode, biz, msg: d.biz_msg || (json && json.msg) || '', verdict, empty };
}

(async () => {
  if (!process.env.DS_SKIP_SIDECAR) await startSidecar();
  console.log('\n=== DeepSeek envelope vs PRODUCTION, on the whitelisted endpoint ===');
  console.log(`base=${REAL_BASE}  account=<invalid by construction>\n`);

  console.log('1. legacy/plaintext login (os=android, no encryption)');
  try {
    const r = await mk(false).login({ email: FAKE_EMAIL, password: FAKE_PASSWORD });
    const d = describe(r.status, r.raw);
    console.log(`   ${d.verdict}`);
    console.log(`   status=${r.status} raw=${JSON.stringify(r.raw).slice(0, 200)} text=${JSON.stringify(String(r.text || '').slice(0, 200))}`);
  } catch (e) { console.log(`   THREW ${String(e.message).slice(0, 100)}`); }

  console.log('\n2. web/encrypted login (AES-128-CBC + RSA-OAEP-SHA256, device_id = "B"+shumei)');
  try {
    const r = await mk(true).login({ email: FAKE_EMAIL, password: FAKE_PASSWORD });
    const d = describe(r.status, r.raw);
    console.log(`   ${d.verdict}`);
    console.log(`   status=${r.status} raw=${JSON.stringify(r.raw).slice(0, 200)} text=${JSON.stringify(String(r.text || '').slice(0, 200))}`);
    console.log('');
    if (d.status === 202 && d.empty) {
      console.log('   => the LOGIN ENDPOINT is risk-gated from this exit. 202 with an empty body,');
      console.log('      before the body is looked at - so this says nothing about our envelope and');
      console.log('      nothing about the credentials. It is the same 202 documented for this');
      console.log('      endpoint from datacenter egress, and it is why a human is needed: the');
      console.log('      crypto is not the blocker, the exit is.');
      console.log('      Re-run through a residential exit (DS_PROXY / --proxy) to prove the envelope.');
    } else if (d.globalCode === 40007) {
      console.log('   => still the wrong endpoint. Nothing about our crypto was examined.');
    } else if (d.globalCode === 40006) {
      console.log('   => the endpoint is right, the ENVELOPE is wrong. Fix the crypto before');
      console.log('      deploying: AES-128-CBC, key||iv RSA-OAEP-SHA256, SPKI DER key, and the');
      console.log('      ciphertext as the raw body with x-request-encryption-key.');
    } else if (d.biz != null) {
      console.log('   => PASS. Production decrypted our envelope far enough to evaluate the');
      console.log(`      credentials and answered at the business layer (biz_code ${d.biz}). Our reading`);
      console.log('      of the envelope matches production - something no mock could establish.');
    }
  } catch (e) { console.log(`   THREW ${String(e.message).slice(0, 100)}`); }

  console.log('\nnote: an earlier version of this probe encrypted the body for');
  console.log('/users/refresh_token and reported 40007 as a crypto or IP problem. It was');
  console.log('neither - that path is simply not one of the 12 the server will decrypt.');

  process.exit(0);
})().catch((e) => { console.error('probe failed:', e && e.message); process.exit(1); })
  .finally(() => { try { sidecarProc && sidecarProc.kill('SIGKILL'); } catch {} });
