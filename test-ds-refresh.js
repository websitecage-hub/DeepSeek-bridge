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
const { DeepSeekAuth, ENCRYPT_WHITELIST, GUEST_POW_WHITELIST, GUEST_POW_TARGETS_ACCEPTED, encryptable, needsGuestPow, wafChallenged } = require('./lib/dsauth');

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

  console.log('\n2. the encrypted-refresh call is refused CLIENT-SIDE, with the path named');
  // This used to be asserted as working. It never worked against production:
  // /users/refresh_token is not on the 12-endpoint encrypt whitelist, so the
  // server answers 40007 REQUEST_DECRYPT_NOT_ALLOWED. It "passed" here only
  // because this mock accepted an encrypted body on any path - a test that
  // accepts everything tests nothing. The mock now enforces the whitelist, and
  // the client refuses to build the request at all.
  let encErr = null;
  try { await auth.refreshEncrypted({ token: 'P1_live_token' }); } catch (e) { encErr = e; }
  check('encrypted refresh throws instead of silently 40007-ing', !!encErr, encErr && encErr.name);
  check('the error names the offending path', encErr && encErr.path === '/api/v0/users/refresh_token', encErr && encErr.path);
  check('the error names the server code it prevents', encErr && encErr.code === 40007, `code=${encErr && encErr.code}`);

  console.log('\n3. the whitelist itself');
  check('exactly 12 endpoints may be encrypted', ENCRYPT_WHITELIST.size === 12, `${ENCRYPT_WHITELIST.size}`);
  check('/users/login IS whitelisted', encryptable('/users/login'));
  check('/users/refresh_token is NOT whitelisted', !encryptable('/users/refresh_token'));
  check('MFA create_verification_code is NOT whitelisted (documented exception)', !encryptable('/users/mfa/create_verification_code'));
  check('MFA check_verification_code is NOT whitelisted', !encryptable('/users/mfa/check_verification_code'));
  // The guest-PoW list is the client's own (`eN.chat` in main.7fa3602dac.js). Note
  // the two questions it answers differently for `login`, which is exactly the
  // distinction that used to be collapsed into one wrong claim:
  //   does the CLIENT attach the header to login?          yes
  //   will the SERVER mint a challenge for login?           no (INVALID_TARGET_PATH)
  check('the guest-PoW list is the client list', GUEST_POW_WHITELIST.size === 16, `${GUEST_POW_WHITELIST.size}`);
  check('register needs GuestPoW', needsGuestPow('/users/register'));
  check('login IS in the client guest-PoW list', needsGuestPow('/users/login'));
  check('...but the server will not mint a login challenge',
    !GUEST_POW_TARGETS_ACCEPTED.has('/v0/users/login'));
  check('login is the one WAF-challenged path', wafChallenged('/users/login'));
  check('/users/register is NOT WAF-challenged', !wafChallenged('/users/register'));

  console.log('\n4. the mock now enforces what production enforces');
  // Hand-craft the request the client refuses to make, straight at the mock.
  // A faithful mock must answer 40007 exactly as production does.
  const faked = await fetch(`http://127.0.0.1:${MOCK_PORT}/api/v0/users/refresh_token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer P1_live_token', 'x-request-encryption-key': 'ZmFrZWtleQ==' },
    body: 'not-json-not-really',
  });
  const fj = await faked.json();
  check('encrypted body on a non-whitelisted path -> 40007', fj && fj.data && fj.data.biz_code === 40007,
    `biz_code=${fj && fj.data && fj.data.biz_code} ${fj && fj.data && fj.data.biz_msg}`);

  console.log('\n5. what the mock actually received');
  const st = await (await fetch(`http://127.0.0.1:${MOCK_PORT}/__state`)).json();
  const obs = st.refreshObservations;
  const rej = st.whitelistRejections;
  check('strict mode active', st.strictRefresh === true);
  check('exactly one refresh reached the endpoint', obs.length === 1, `n=${obs.length}`);
  check('it was the plaintext one', obs[0] && obs[0].hasEncryptionKey === false);
  check('and its body was JSON', obs[0] && obs[0].bodyIsJson === true, `${obs[0] && obs[0].bodyBytes} bytes`);
  check('the encrypted attempt was refused BEFORE becoming a refresh', rej.length === 1, `n=${rej.length}`);
  check('the refusal names the path', rej[0] && rej[0].path === '/api/v0/users/refresh_token', rej[0] && rej[0].path);

  console.log('\n6. the practical consequence, stated plainly');
  // Under strict mode (i.e. production behaviour) a plaintext refresh yields NO
  // token. That dead end is the whole reason an encrypted refresh was attempted.
  // The research settles it: refresh is not the re-mint path at all. /users/login
  // is, and that one IS on the whitelist.
  const good = await auth.refresh({ token: 'P1_live_token' });
  check('plaintext refresh still yields no token', !good.token, JSON.stringify(good.token));
  const cur = await auth.current({ token: 'P1_live_token' });
  check('an existing token still validates via /users/current', cur.code === 0, `code=${cur.code}`);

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