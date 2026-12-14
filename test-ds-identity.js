#!/usr/bin/env node
/**
 * test-ds-identity.js — the device identity DeepSeek actually checks.
 *
 *   node test-ds-identity.js
 *
 * Everything here comes from a real browser HAR (2026-12-14), not from reading
 * the bundle and hoping:
 *
 *   x-client-version      2.10.2                     (I was sending 2.10.0)
 *   accept-language       en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7
 *                         (I was sending `en-IN,en;q=0.9` — a fingerprint tell)
 *   x-device-id           a UUID header
 *   shumei_device_id      a BODY field on /chat/completion:
 *                         89 chars = "B" + 88 base64 ending "=="
 *                         (I once put a 63-char smidV2 cookie in that slot)
 *
 * The Shumei one is the interesting one. A `smidV2` cookie is a different Shumei
 * product; sending it as the device id says "this device changed", which is far
 * worse than sending nothing. So the client validates and OMITS rather than lie,
 * and this file asserts both halves of that.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');

const MOCK_PORT = 9463;
const procs = [];
let pass = 0, fail = 0;
const check = (n, ok, d = '') => {
  if (ok) { pass++; console.log(`  ok   ${n}${d ? '  — ' + d : ''}`); }
  else { fail++; console.log(`  FAIL ${n}${d ? '  — ' + d : ''}`); }
};

const stealth = require('./lib/stealth');

// A synthetic id with the real SHAPE. The account-specific value from the HAR is
// deliberately not in here: this repo is public, and a device id is a per-account
// identifier even when it is not a credential. The tests only ever needed the
// shape -- 89 chars, "B" + 86 base64 + "==".
const REAL_SHUMEI = 'B' + 'A'.repeat(86) + '==';
// A real smidV2 cookie value — 63 chars, a DIFFERENT Shumei identifier.
const SMIDV2_COOKIE = '20261201021759fa5a613fec82711200c9a7812042a00b00e1ad77dd18d3880';

async function waitPort(port, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/`); if (r.status) return true; } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

(async () => {
  console.log('1. the Shumei device id shape');
  check('the real 89-char id is accepted', stealth.isValidShumeiDeviceId(REAL_SHUMEI) === true, `${REAL_SHUMEI.length} chars`);
  check('a 63-char smidV2 cookie is rejected', stealth.isValidShumeiDeviceId(SMIDV2_COOKIE) === false, `${SMIDV2_COOKIE.length} chars`);
  check('empty is rejected', stealth.isValidShumeiDeviceId('') === false);
  check('null is rejected', stealth.isValidShumeiDeviceId(null) === false);
  check('88 chars without the B is rejected', stealth.isValidShumeiDeviceId(REAL_SHUMEI.slice(1)) === false);
  check('89 chars without the trailing == is rejected',
    stealth.isValidShumeiDeviceId(REAL_SHUMEI.slice(0, -2) + 'AA') === false);

  console.log('\n2. Accept-Language, byte-for-byte against the browser');
  check('en_IN matches the captured string exactly',
    stealth.acceptLanguageFor('en_IN') === 'en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7',
    stealth.acceptLanguageFor('en_IN'));
  check('an explicit value passes through untouched',
    stealth.acceptLanguageFor('en_IN', 'xx,yy') === 'xx,yy');
  check('en_US still descends properly', /^en-US,en-GB;q=0\.9,en;q=0\.7$/.test(stealth.acceptLanguageFor('en_US')),
    stealth.acceptLanguageFor('en_US'));

  console.log('\n3. the headers the browser sends');
  {
    const { headers } = stealth.apiHeaders({
      deviceId: 'd6c17538-3fdf-489a-89c1-dcf63b2d03c0',
      locale: 'en_IN', timezoneOffset: -28800, token: 'x',
    });
    check('x-client-version is 2.10.2', headers['x-client-version'] === '2.10.2', headers['x-client-version']);
    check('x-client-bundle-id', headers['x-client-bundle-id'] === 'com.deepseek.chat', headers['x-client-bundle-id']);
    check('x-client-platform is web', headers['x-client-platform'] === 'web', headers['x-client-platform']);
    check('x-client-locale', headers['x-client-locale'] === 'en_IN', headers['x-client-locale']);
    check('x-client-timezone-offset', headers['x-client-timezone-offset'] === '-28800', headers['x-client-timezone-offset']);
    check('x-device-id is present', headers['x-device-id'] === 'd6c17538-3fdf-489a-89c1-dcf63b2d03c0');
    check('x-device-model is sent even when empty', 'x-device-model' in headers);
    check('accept-language matches the HAR',
      headers['accept-language'] === 'en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7', headers['accept-language']);
  }

  console.log('\n4. what actually goes on the wire (mock-backed)');
  procs.push(spawn(process.execPath, [path.join(__dirname, 'lib', 'mockds.js'), String(MOCK_PORT)], {
    stdio: ['ignore', 'ignore', 'ignore'],
  }));
  if (!await waitPort(MOCK_PORT)) { console.error('mock did not come up'); process.exit(1); }

  const { DeepSeekClient } = require('./lib/dsclient');
  const mkClient = (shumeiId) => new DeepSeekClient({
    base: `http://127.0.0.1:${MOCK_PORT}/api/v0`,
    token: 'P1_live',
    deviceId: 'd6c17538-3fdf-489a-89c1-dcf63b2d03c0',
    shumeiId,
    locale: 'en_IN', timezoneOffset: -28800, clientVersion: '2.10.2',
  });

  const completionBody = async () => {
    const st = await (await fetch(`http://127.0.0.1:${MOCK_PORT}/__state`)).json();
    return st.lastCompletionBody || {};
  };

  const sess = await mkClient(REAL_SHUMEI).createSession();
  const cl = mkClient(REAL_SHUMEI);
  const run = async (client) => {
    // one turn; the mock streams a canned reply
    for await (const ev of client.completion({ sessionId: sess, prompt: 'hi' })) { void ev; }
  };
  try { await run(cl); } catch (e) { /* stream shape varies; the body is what we check */ }
  const good = await completionBody();
  check('a valid id is sent as shumei_device_id', good.shumei_device_id === REAL_SHUMEI, String(good.shumei_device_id).slice(0, 24));
  check('  ...89 chars, B-prefixed', good.shumei_device_id && good.shumei_device_id.length === 89 && good.shumei_device_id[0] === 'B');
  check('  ...and carries the other real body fields',
    good.chat_session_id === sess && Array.isArray(good.ref_file_ids) && 'thinking_enabled' in good,
    Object.keys(good).join(','));

  const cl2 = mkClient(SMIDV2_COOKIE);
  try { await run(cl2); } catch (e) { /* ignore */ }
  const bad = await completionBody();
  check('a malformed id is OMITTED, not sent', bad.shumei_device_id === undefined, JSON.stringify(bad.shumei_device_id));
  check('  ...and the rest of the body is still valid', bad.chat_session_id === sess);

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('suite error:', e && e.stack || e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});