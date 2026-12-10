#!/usr/bin/env node
/**
 * test-ds-refresh.js — the DeepSeek open question, made mechanical.
 *
 * Measured against production on 2026-12-09:
 *   POST /users/refresh_token   plaintext {"device_id": ...}
 *   -> HTTP 200  {"code":0}  EMPTY body  even for a REVOKED token
 *
 * Two readings, and this test separates them:
 *   A. it is a genuine no-op for that request shape
 *   B. it only rotates when the body arrives the way the web client sends it --
 *      AES-128-CBC, key+iv wrapped RSA-OAEP-SHA256, in x-request-encryption-key
 *
 * mockds.js runs in strict mode here and reproduces production's plaintext
 * answer byte for byte (200, code 0, no token). So if the encrypted call comes
 * back with a token and the plaintext one does not, reading B is the one the
 * code has to be built around.
 *
 * This does NOT prove production behaves the same -- that needs the account back
 * on the 12th. It proves the mechanics are right so the live experiment is a
 * single command when it is.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const { DeepSeekAuth } = require('./lib/dsauth');

const MOCK_PORT = 9561;
const BASE = `http://127.0.0.1:${MOCK_PORT}/api/v0`;
const DEVICE_ID = '3d8632e8-b835-4582-b605-00612ef747e1';
const procs = [];
let pass = 0, fail = 0;

function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitPort(p, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(`http://127.0.0.1:${p}/__state`); if (r.status) return true; } catch {}
    await sleep(200);
  }
  return false;
}

function mk(token) {
  return new DeepSeekAuth({
    base: BASE,
    sidecar: null,                       // direct; the mock is plain http
    deviceId: DEVICE_ID,
    shumeiId: 'BY0-shumei-test',
    timezoneOffset: 19800,
    locale: 'en_US',
  });
}

(async () => {
  const mock = spawn('node', [path.join(__dirname, 'lib', 'mockds.js'), String(MOCK_PORT)], {
    stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, MOCK_DS_REFRESH_STRICT: '1', DISABLE_SIDECAR: '1' },
  });
  procs.push(mock);
  if (!await waitPort(MOCK_PORT)) { console.error('mockds did not start'); process.exit(1); }

  console.log('\n1. plaintext refresh reproduces the production dead end');
  const auth = mk('P1_live_token');
  const plain = await auth.refresh({ token: 'P1_live_token' });
  check('plaintext call returns HTTP 200', plain.status === 200, `status=${plain.status}`);
  check('plaintext call reports code 0 (success)', plain.code === 0, `code=${plain.code}`);
  check('plaintext call yields NO token', !plain.token, JSON.stringify(plain.token));

  console.log('\n2. encrypted refresh is a different call');
  const enc = await auth.refreshEncrypted({ token: 'P1_live_token' });
  check('encrypted call returns a token', !!enc.token, JSON.stringify(enc.token));
  check('token is marked encrypted', enc.encrypted === true);
  check('token differs from the old one', enc.token !== 'P1_live_token');

  console.log('\n3. what the mock actually received');
  const st = await (await fetch(`http://127.0.0.1:${MOCK_PORT}/__state`)).json();
  const obs = st.refreshObservations;
  check('strict mode active', st.strictRefresh === true);
  check('two refreshes observed', obs.length === 2, `n=${obs.length}`);
  const [o1, o2] = obs;
  check('plaintext had no encryption key', o1 && o1.hasEncryptionKey === false);
  check('plaintext body was JSON', o1 && o1.bodyIsJson === true, `${o1 && o1.bodyBytes} bytes`);
  check('encrypted had an encryption key', o2 && o2.hasEncryptionKey === true,
    `${o2 && o2.encryptionKeyLenB64} b64 chars (RSA-2048 ciphertext)`);
  check('encrypted body was NOT JSON', o2 && o2.bodyIsJson === false, `${o2 && o2.bodyBytes} bytes`);
  check('encrypted body is AES block-aligned', o2 && o2.bodyBytes % 16 === 0, `${o2 && o2.bodyBytes} bytes`);

  console.log('\n4. the new token is usable');
  const cur = await auth.current({ token: enc.token });
  check('/users/current accepts it', cur.code === 0, `code=${cur.code}`);

  console.log('\n5. a revoked token still fails loudly');
  const cur2 = await auth.current({ token: 'P1_dead' });
  check('/users/current rejects P1_dead', cur2.code === 40003, `code=${cur2.code}`);

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('harness error:', e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});