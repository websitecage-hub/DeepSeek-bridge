#!/usr/bin/env node
/**
 * test-ds-token.js — the liveness contract, and the trap in it.
 *
 *   node test-ds-token.js
 *
 * DeepSeek never answers 401. A dead token comes back **HTTP 200** with
 * `code 40003`; a missing one is **HTTP 200** with `code 40002`. Anything that
 * decides liveness from the HTTP status will call a revoked token healthy, and
 * the bridge will then serve the caller a confident 200 built from nothing.
 *
 * This is the same failure shape as ChatGPT's `RefreshAccessTokenError` arriving
 * as HTTP 200 on /api/auth/session — two platforms, same trap, and it is worth
 * one test each.
 *
 * The mock used to send 401 here, which is how the trap stayed hidden: the
 * client that checked `res.ok` looked correct against a mock that lied. The mock
 * now mirrors production, and this file asserts BOTH the wire contract and the
 * client's reading of it.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');

const MOCK_PORT = 9457;
const procs = [];
let pass = 0, fail = 0;

const check = (name, ok, detail = '') => {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
};

const { DeepSeekAuth, classifyToken, TOKEN_CODE } = require('./lib/dsauth');

function mk() {
  return new DeepSeekAuth({
    base: `http://127.0.0.1:${MOCK_PORT}/api/v0`,
    deviceId: '3d8632e8-b835-4582-b605-00612ef747e1',
    timezoneOffset: 19800, locale: 'en_IN', chromeVersion: '158.0.8127.92',
  });
}

async function waitPort(port, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/`); if (r.status) return true; } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

const raw = (tok) => fetch(`http://127.0.0.1:${MOCK_PORT}/api/v0/users/current`, {
  headers: tok ? { authorization: 'Bearer ' + tok } : {},
}).then(async (r) => ({ status: r.status, json: await r.json() }));

(async () => {
  // Port is argv[2] (lib/mockds.js ignores $PORT). stderr must NOT be inherited:
  // an inherited stderr keeps the shell's output pipe open after this process
  // exits, so `node test-ds-token.js | tail` never sees EOF and appears to hang.
  procs.push(spawn(process.execPath, [path.join(__dirname, 'lib', 'mockds.js'), String(MOCK_PORT)], {
    env: Object.assign({}, process.env, { DS_MOCK_QUIET: '1' }),
    stdio: ['ignore', 'ignore', 'ignore'],
  }));
  if (!await waitPort(MOCK_PORT)) { console.error('mock did not come up'); process.exit(1); }

  console.log('1. the wire contract (against the mock, which now mirrors production)');
  {
    const missing = await raw(null);
    check('/users/current with no Authorization is HTTP 200', missing.status === 200, `HTTP ${missing.status}`);
    check('  ...and code 40002 Missing Token', missing.json.code === 40002, `code=${missing.json.code}`);

    const bad = await raw('eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.x');
    check('/users/current with a garbage bearer is HTTP 200', bad.status === 200, `HTTP ${bad.status}`);
    check('  ...and code 40003', bad.json.code === 40003, `code=${bad.json.code}`);

    const dead = await raw('P1_dead');
    check('/users/current with a revoked token is HTTP 200', dead.status === 200, `HTTP ${dead.status}`);
    check('  ...and code 40003, NOT 401', dead.json.code === 40003 && dead.status !== 401, `HTTP ${dead.status} code=${dead.json.code}`);
  }

  console.log('\n2. classification');
  check('code 0 -> ok', classifyToken({ code: 0 }) === 'ok');
  check('40002 -> missing_token', classifyToken({ code: 40002 }) === 'missing_token');
  check('40003 -> authorization_failed', classifyToken({ code: 40003 }) === 'authorization_failed');
  check('an unknown code is not silently ok', classifyToken({ code: 49999 }) !== 'ok');
  check('unparseable input is not silently ok', classifyToken(null) !== 'ok' && classifyToken('nope') !== 'ok');
  check('TOKEN_CODE separates 40002 from 40003', TOKEN_CODE[40002] !== TOKEN_CODE[40003]);

  console.log('\n3. checkToken(), the client-side reading');
  {
    const auth = mk();
    const live = await auth.checkToken('P1_live');
    check('a good token is alive', live.alive === true, JSON.stringify(live.verdict));
    check('  ...and yields user info', !!(live.user && live.user.email), JSON.stringify(live.user));

    const dead = await auth.checkToken('P1_dead');
    check('a revoked token is NOT alive', dead.alive === false, JSON.stringify(dead.verdict));
    check('  ...verdict is authorization_failed', dead.verdict === 'authorization_failed', dead.verdict);
    check('  ...even though the HTTP status was 200', dead.status === 200, `HTTP ${dead.status}`);

    const none = await auth.checkToken(null);
    check('a missing token short-circuits with no request', none.alive === false && none.verdict === 'missing_token', none.verdict);

    const junk = await auth.checkToken('not-a-real-token');
    check('junk is not alive', junk.alive === false, junk.verdict);
  }

  console.log('\n4. the trap, stated as an assertion');
  {
    // If anyone ever "simplifies" this to `res.ok`, this is the test that dies.
    const dead = await raw('P1_dead');
    const naive = dead.status >= 200 && dead.status < 300;   // what res.ok would say
    check('a naive res.ok check WOULD have called this dead token a success', naive === true);
    check('...and the code field is what saves us', dead.json.code !== 0, `code=${dead.json.code}`);
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('suite error:', e && e.stack || e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});
