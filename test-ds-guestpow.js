#!/usr/bin/env node
/**
 * test-ds-guestpow.js — the guest PoW contract, offline, against a mock that can
 * actually produce the failures.
 *
 *   node test-ds-guestpow.js
 *
 * The four outcomes, all measured against production first and reproduced here:
 *
 *   no header                 -> {"code":40300,"msg":"Missing Header"}
 *   header, wrong answer      -> {"code":40301,"msg":"Invalid PoW Response"}
 *   header, same one twice    -> 40301  (the guest PoW is SINGLE USE)
 *   header, valid, bad body   -> 422 naming the missing members
 *   header, valid, good body  -> biz_code 7 EMAIL_EXPIRED for a placeholder code
 *
 * The single-use rule is the one that will bite a real client: a retry with a
 * cached header answers 40301 forever, and 40301 reads like "your PoW is wrong"
 * when it actually means "you already spent it".
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const crypto = require('crypto');

const MOCK_PORT = 9461;
const procs = [];
let pass = 0, fail = 0;

const check = (name, ok, detail = '') => {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
};

const dspow = require('./lib/dspow');
const { registerBody, GUEST_POW_SINGLE_USE } = require('./lib/dsauth');

const BASE = `http://127.0.0.1:${MOCK_PORT}/api/v0`;

async function jpost(url, body, headers = {}) {
  const r = await fetch(url, {
    method: 'POST',
    headers: Object.assign({ 'content-type': 'application/json' }, headers),
    body: JSON.stringify(body),
  });
  let json = null; try { json = await r.json(); } catch {}
  return { status: r.status, json };
}

/** Mint one guest challenge and solve it. Returns { challenge, answer, header }. */
async function mint(target) {
  const g = await jpost(`${BASE}/users/create_guest_challenge`, { target_path: target });
  const ch = g.json.data.biz_data.guest_challenge;
  const t0 = Date.now();
  const answer = dspow.solve(ch);
  const [, header] = dspow.guestHeaders(ch, answer);
  return { challenge: ch, answer, header, ms: Date.now() - t0 };
}

const body = () => registerBody({
  email: 'probe@example.invalid', code: '000000', password: 'Zx9probePassw0rd',
  deviceId: crypto.randomUUID(),
});

async function waitPort(port, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/`); if (r.status) return true; } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

(async () => {
  procs.push(spawn(process.execPath, [path.join(__dirname, 'lib', 'mockds.js'), String(MOCK_PORT)], {
    stdio: ['ignore', 'ignore', 'ignore'],
  }));
  if (!await waitPort(MOCK_PORT)) { console.error('mock did not come up'); process.exit(1); }

  console.log('1. the challenge the mock hands out is genuinely solvable');
  {
    const m = await mint('/v0/users/register');
    check('challenge carries algorithm/salt/difficulty/expire_at/target_path',
      m.challenge.algorithm === 'DeepSeekHashV1' && !!m.challenge.salt &&
      m.challenge.difficulty > 0 && m.challenge.expire_at > Date.now() &&
      m.challenge.target_path === '/v0/users/register');
    check('the answer verifies against the challenge', dspow.verify(m.challenge, m.answer), `answer=${m.answer}`);
    check('the answer is inside the difficulty cap', m.answer < m.challenge.difficulty, `${m.answer} < ${m.challenge.difficulty}`);
    check('solved fast enough to be a test', m.ms < 20000, `${m.ms}ms`);
  }

  console.log('\n2. gate: presence');
  {
    const r = await jpost(`${BASE}/users/register`, body());
    check('no header is 40300 Missing Header', r.json.code === 40300, `code=${r.json.code} msg=${r.json.msg}`);
    check('  ...served as HTTP 200, as production does', r.status === 200, `HTTP ${r.status}`);
  }

  console.log('\n3. gate: validity');
  {
    const m = await mint('/v0/users/register');
    const [, good] = dspow.guestHeaders(m.challenge, m.answer);
    const tampered = Buffer.from(JSON.stringify({
      salt: m.challenge.salt, answer: m.answer + 1,
    })).toString('base64');
    const r = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': tampered });
    check('a wrong answer is 40301 Invalid PoW Response', r.json.code === 40301, `code=${r.json.code}`);

    const garbage = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': 'not-base64!!' });
    check('unparseable header is 40301', garbage.json.code === 40301, `code=${garbage.json.code}`);

    const extra = Buffer.from(JSON.stringify({
      salt: m.challenge.salt, answer: m.answer, algorithm: 'DeepSeekHashV1',
    })).toString('base64');
    const r2 = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': extra });
    check('extra keys are rejected (production wants exactly {salt,answer})', r2.json.code === 40301, `code=${r2.json.code}`);

    const unknown = Buffer.from(JSON.stringify({ salt: 'nope', answer: 1 })).toString('base64');
    const r3 = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': unknown });
    check('an unknown salt is 40301', r3.json.code === 40301, `code=${r3.json.code}`);
    void good;
  }

  console.log('\n4. gate: single use  <- the one that bites');
  {
    check('GUEST_POW_SINGLE_USE is declared', GUEST_POW_SINGLE_USE === true);
    const m = await mint('/v0/users/register');
    const first = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': m.header });
    check('a fresh valid PoW is accepted', first.json.code !== 40301 && first.json.code !== 40300,
      `code=${first.json.code} msg=${first.json.msg || (first.json.data && first.json.data.biz_msg)}`);
    const replay = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': m.header });
    check('replaying the SAME header is 40301', replay.json.code === 40301, `code=${replay.json.code}`);

    const m2 = await mint('/v0/users/register');
    const again = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': m2.header });
    check('a NEW challenge for the same request works', again.json.code !== 40301, `code=${again.json.code}`);
  }

  console.log('\n5. gate: body schema, reported outer-then-inner');
  {
    const m = await mint('/v0/users/register');
    const outer = await jpost(`${BASE}/users/register`, {}, { 'X-DS-Guest-PoW-Response': m.header });
    const locs = (outer.json.detail || []).map((d) => d.loc);
    check('an empty body 422s on the OUTER members', locs.includes('body.region') && locs.includes('body.payload'),
      JSON.stringify(locs));

    const m2 = await mint('/v0/users/register');
    const b = body(); delete b.payload.email_verification_code;
    const inner = await jpost(`${BASE}/users/register`, b, { 'X-DS-Guest-PoW-Response': m2.header });
    const locs2 = (inner.json.detail || []).map((d) => d.loc);
    check('once the outer shape is right it 422s on the INNER members',
      locs2.includes('body.payload.email_verification_code'), JSON.stringify(locs2));
    check('registerBody() produces the shape the validator wants',
      registerBody({ email: 'a@b.c', code: '1', password: 'p' }).payload.email_verification_code === '1');
  }

  console.log('\n6. the whole ladder, ending where production ends it');
  {
    // A placeholder code must NOT pass. Production says 7 EMAIL_EXPIRED; a mock
    // that accepted "000000" would let a client that never reads the mailbox
    // look finished.
    const m = await mint('/v0/users/register');
    const r = await jpost(`${BASE}/users/register`, body(), { 'X-DS-Guest-PoW-Response': m.header });
    check('a placeholder code is EMAIL_EXPIRED, not a token',
      !(r.json.data && r.json.data.biz_data && r.json.data.biz_data.user_token),
      JSON.stringify(r.json.data));
    check('  ...with biz_code 7', r.json.data && r.json.data.biz_code === 7,
      `biz_code=${r.json.data && r.json.data.biz_code} ${r.json.data && r.json.data.biz_msg}`);

    // The happy path: ask for a code, read it back from state, register.
    const email = 'happy-' + crypto.randomBytes(4).toString('hex') + '@example.invalid';
    const sv = await jpost(`${BASE}/users/create_email_verification_code`, {
      email, scenario: 'register', locale: 'en_US', device_id: crypto.randomUUID(),
      shumei_verification: { rid: 'r', region: 'in' },
    });
    check('create_email_verification_code needs no PoW header', sv.json.code === 0, JSON.stringify(sv.json).slice(0, 90));

    const state = await (await fetch(`http://127.0.0.1:${MOCK_PORT}/__state`)).json();
    const code = state.emailCodes[email.toLowerCase()];
    check('the mock reveals the code it would have emailed', typeof code === 'string' && code.length === 6, String(code));

    const m2 = await mint('/v0/users/register');
    const b = registerBody({ email, code, password: 'Zx9probePassw0rd', deviceId: crypto.randomUUID() });
    const r2 = await jpost(`${BASE}/users/register`, b, { 'X-DS-Guest-PoW-Response': m2.header });
    const issued = r2.json.data && r2.json.data.biz_data && r2.json.data.biz_data.user_token;
    check('the happy path issues a token', typeof issued === 'string' && issued.length > 8, String(issued));

    const m3 = await mint('/v0/users/register');
    const r3 = await jpost(`${BASE}/users/register`, b, { 'X-DS-Guest-PoW-Response': m3.header });
    check('registering the same address twice is rejected',
      r3.json.data && r3.json.data.biz_code === 8, `biz_code=${r3.json.data && r3.json.data.biz_code}`);
  }

  console.log('\n7. create_email_verification_code: the scenario enum, measured live');
  {
    for (const sc of ['register', 'reset_password']) {
      const r = await jpost(`${BASE}/users/create_email_verification_code`, {
        email: 'x@example.invalid', scenario: sc,
        shumei_verification: { rid: 'r', region: 'in' },
      });
      check(`scenario=${sc} is accepted (not a 422 on scenario)`,
        !(r.json.detail || []).some((d) => d.loc === 'body.scenario'),
        JSON.stringify(r.json).slice(0, 110));
    }
    for (const sc of ['normal', 'login', 'signup']) {
      const r = await jpost(`${BASE}/users/create_email_verification_code`, {
        email: 'x@example.invalid', scenario: sc,
        shumei_verification: { rid: 'r', region: 'in' },
      });
      check(`scenario=${sc} is rejected as an invalid enum`,
        (r.json.detail || []).some((d) => d.loc === 'body.scenario'), JSON.stringify(r.json).slice(0, 90));
    }
    const noShumei = await jpost(`${BASE}/users/create_email_verification_code`, {
      email: 'x@example.invalid', scenario: 'register',
    });
    check('shumei_verification is required', (noShumei.json.detail || []).some((d) => d.loc === 'body.shumei_verification'));
    const partial = await jpost(`${BASE}/users/create_email_verification_code`, {
      email: 'x@example.invalid', scenario: 'register', shumei_verification: { rid: 1 },
    });
    check('rid must be a string', (partial.json.detail || []).some((d) => d.loc === 'body.shumei_verification.rid'));
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('suite error:', e && e.stack || e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});
