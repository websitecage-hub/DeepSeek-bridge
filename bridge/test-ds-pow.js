#!/usr/bin/env node
/**
 * test-ds-pow.js — lock the DeepSeekHashV1 layer against real captures.
 *
 *   node test-ds-pow.js
 *
 * Every vector in here is either published upstream or captured from
 * production by this repo; none of them were invented. The point of the file is
 * that the wasm can be swapped, the pure-JS port can rot, and this still fails
 * loudly — because the one thing the bridge cannot afford is to send a header
 * that is subtly, silently wrong. cf. the "B" prefix bug, which cost 13
 * upstream experiments and read exactly like an account ban.
 */
'use strict';

const assert = require('assert');
const pow = require('./lib/pow');
const dspow = require('./lib/dspow');

let pass = 0, fail = 0;
const check = (name, ok, detail) => {
  if (ok) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
};
// BigInt is all over this file and JSON.stringify refuses it by default.
const J = (v) => JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? `${x}n` : x));
const eq = (name, got, want) => check(name, got === want, `got ${J(got)} want ${J(want)}`);

console.log('DeepSeekHashV1');

// --- 1. the permutation constants are the real Keccak ones ------------------
eq('RC[1] is 0x8082 (round 0 is skipped, so this is the first applied)',
  dspow.RC[1], 0x0000000000008082n);
eq('RC[0] is present but unused', dspow.RC[0], 0x0000000000000001n);
eq('RC has 24 entries', dspow.RC.length, 24);
eq('rate is 136', dspow.RATE, 136);
eq('rho[0][0] is 0 (lane 0 is never rotated)', dspow.RHO[0][0], 0);
eq('rho[1][0] is 1', dspow.RHO[1][0], 1);

// --- 2. every vector solves, and the headers are byte-exact -----------------
console.log('\nvectors (wasm)');
for (const [name, v] of Object.entries(dspow.VECTORS)) {
  const t0 = Date.now();
  let answer = null, err = null;
  try { answer = dspow.solve(v.challenge); } catch (e) { err = e.message; }
  check(`${name}: solves to ${v.answer}`, answer === v.answer,
    err ? `threw ${err}` : `got ${answer} (${Date.now() - t0}ms)`);

  if (v.header) {
    const [hname, hval] = v.lane === 'guest'
      ? dspow.guestHeaders(v.challenge, answer)
      : dspow.chatHeaders(v.challenge, answer);
    check(`${name}: header value is byte-exact`, hval === v.header,
      `got ${hval.slice(0, 40)}…`);
    eq(`${name}: header name`, hname, v.lane === 'guest' ? 'X-DS-Guest-PoW-Response' : 'X-DS-PoW-Response');
  }
}

// --- 3. the guest header is TWO keys, and only two --------------------------
console.log('\nguest header shape');
{
  const v = dspow.VECTORS['guest/live-2026-12-12'];
  const [, val] = dspow.guestHeaders(v.challenge, v.answer);
  const decoded = JSON.parse(Buffer.from(val, 'base64').toString('utf8'));
  eq('guest payload key count', Object.keys(decoded).length, 2);
  eq('guest payload has salt', decoded.salt, v.challenge.salt);
  eq('guest payload has answer', decoded.answer, v.answer);
  check('guest payload carries no algorithm/signature/target_path',
    !('algorithm' in decoded) && !('signature' in decoded) && !('target_path' in decoded),
    JSON.stringify(Object.keys(decoded)));
}

// --- 4. the chat header carries six keys ------------------------------------
console.log('\nchat header shape');
{
  const v = dspow.VECTORS['chat/public-2026-10'];
  const [, val] = dspow.chatHeaders(v.challenge, v.answer);
  const decoded = JSON.parse(Buffer.from(val, 'base64').toString('utf8'));
  eq('chat payload keys', Object.keys(decoded).sort().join(','),
    'algorithm,answer,challenge,salt,signature,target_path');
  eq('chat payload keeps target_path verbatim', decoded.target_path, v.challenge.target_path);
}

// --- 5. the prefix is `${salt}_${expire_at}_` for BOTH lanes ----------------
console.log('\nprefix');
for (const [name, v] of Object.entries(dspow.VECTORS)) {
  eq(`${name}: prefix`, dspow.prefixFor(v.challenge), `${v.challenge.salt}_${v.challenge.expire_at}_`);
}
{
  // The three plausible-but-wrong templates, scanned over the whole nonce space.
  // This is the experiment that identified the right one; keeping it here means
  // a future "cleanup" that changes the prefix fails immediately.
  const v = dspow.VECTORS['guest/live-2026-12-12'];
  const wrong = [
    `${v.challenge.salt}_`,
    `${v.challenge.salt}_${v.challenge.difficulty}_`,
    `${v.challenge.salt}_${v.challenge.target_path}_`,
  ];
  for (const p of wrong) {
    // Scan the FULL nonce space, but hash with the wasm. The pure-JS BigInt port
    // is ~5000x slower and made this file exceed a 200s timeout while still
    // printing nothing -- a test that silently never finishes is worse than no
    // test. The wasm/pure-JS agreement is asserted separately in section 6.
    let hit = null;
    const t0 = Date.now();
    for (let n = 0; n < v.challenge.difficulty; n++) {
      if (dspow.hashV1(p + n) === v.challenge.challenge) { hit = n; break; }
    }
    check(`wrong prefix ${JSON.stringify(p)} finds nothing in ${v.challenge.difficulty} nonces`,
      hit === null, `found ${hit} (${Date.now() - t0}ms)`);
  }
}

// --- 6. solvePure and the wasm agree, on the message, not just the answer ---
console.log('\npure-JS vs wasm');
for (const [name, v] of Object.entries(dspow.VECTORS)) {
  const msg = dspow.prefixFor(v.challenge) + v.answer;
  const wasmHex = pow.hashV1(msg);
  const jsHex = dspow.deepseekHashHex(msg);
  eq(`${name}: hash agrees`, jsHex, wasmHex);
  eq(`${name}: hash equals the challenge`, jsHex, v.challenge.challenge);
}

// --- 7. negative cases: a wrong answer must not verify ----------------------
console.log('\nnegatives');
{
  const v = dspow.VECTORS['guest/live-2026-12-12'];
  check('verify rejects answer+1', dspow.verify(v.challenge, v.answer + 1) === false);
  check('verify rejects null', dspow.verify(v.challenge, null) === false);
  check('verify accepts the real answer', dspow.verify(v.challenge, v.answer) === true);
  const tampered = Object.assign({}, v.challenge, { salt: v.challenge.salt + 'x' });
  check('a tampered salt no longer verifies', dspow.verify(tampered, v.answer) === false);
}

// --- 8. difficulty is an iteration CAP, not a leading-zero count -----------
console.log('\ndifficulty semantics');
{
  const v = dspow.VECTORS['chat/public-2026-10'];
  check('the true answer sits inside the cap', v.answer < v.challenge.difficulty,
    `${v.answer} < ${v.challenge.difficulty}`);
  check('solvePure with a cap below the answer finds nothing',
    dspow.solvePure(v.challenge, { limit: v.answer }) === null);
  check('solvePure with a cap of answer+1 finds it',
    dspow.solvePure(v.challenge, { limit: v.answer + 1 }) === v.answer);
}

// --- 9. envelope unwrapping for both lanes ----------------------------------
console.log('\nchallenge envelope');
{
  const v = dspow.VECTORS['guest/live-2026-12-12'];
  const guestEnv = { code: 0, msg: '', data: { biz_code: 0, biz_msg: '', biz_data: { guest_challenge: v.challenge } } };
  eq('guest envelope', dspow.challengeFrom(guestEnv, 'guest').challenge, v.challenge.challenge);
  // The chat lane nests one level deeper than the guest lane, under its own key.
  // This is the REAL shape; the test used to assert the flattening the mock had,
  // which is why the mock's shape could never have caught the live bug.
  //   guest: {"data":{"biz_data":{"guest_challenge":{...}}}}
  //   chat : {"data":{"biz_data":{"challenge":       {...}}}}
  const chatEnv = { code: 0, msg: '', data: { biz_code: 0, biz_msg: '', biz_data: { challenge: v.challenge } } };
  eq('chat envelope (nested under biz_data.challenge)',
    dspow.challengeFrom(chatEnv, 'chat').challenge, v.challenge.challenge);
  let threw = false;
  try {
    // An unnested biz_data is what the mock used to produce: the field named
    // `challenge` is an OBJECT there, so a naive unwrap returns an object where
    // a hex string is expected and Buffer.from blows up much later.
    dspow.challengeFrom({ data: { biz_data: v.challenge } }, 'chat');
  } catch { threw = true; }
  check('an unnested chat biz_data is rejected instead of half-working', threw);
  threw = false;
  try { dspow.challengeFrom({ data: {} }, 'chat'); } catch { threw = true; }
  check('a payload with no biz_data throws instead of returning undefined', threw);
  threw = false;
  try { dspow.challengeFrom({ data: { biz_data: { guest_challenge: null } } }, 'guest'); } catch { threw = true; }
  check('an empty guest_challenge throws', threw);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
