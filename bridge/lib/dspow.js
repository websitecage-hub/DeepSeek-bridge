#!/usr/bin/env node
/**
 * dspow.js — the DeepSeek proof-of-work layer, both lanes, one algorithm.
 *
 * WHAT THE PROTOCOL ACTUALLY IS (all of this is verified, sources below):
 *
 *   algorithm : "DeepSeekHashV1"
 *   hash      : Keccak-f[1600] sponge, rate 136, pad 0x06 .. 0x80, and — the
 *               one non-standard part — only rounds 1..23 of the 24-round
 *               permutation are executed. Round 0 is skipped, RC[1] is applied
 *               first. Standard SHA3-256 is NOT this; neither is plain Keccak.
 *   message   : `${salt}_${expire_at}_${answer}`  (ASCII, decimal answer)
 *   search    : answer is the smallest integer n < difficulty with
 *               hash(message) === challenge  (an EXACT 32-byte match, not a
 *               leading-zero prefix test — `difficulty` is the iteration cap)
 *
 *   Lane        challenge endpoint                     response header
 *   ---------   ------------------------------------   ----------------------
 *   chat        /api/v0/chat/create_pow_challenge      X-DS-PoW-Response
 *   guest       /api/v0/users/create_guest_challenge   X-DS-Guest-PoW-Response
 *
 *   chat  header = b64(JSON{algorithm,challenge,salt,answer,signature,target_path})
 *   guest header = b64(JSON{salt,answer})           <- yes, really, just two keys
 *
 * THE GUEST PREFIX IS THE SAME AS THE CHAT PREFIX. That is not a guess: a live
 * guest challenge was solved offline by scanning prefix templates, and
 * `${salt}_${expire_at}_` was the only one that matched (the three plausible
 * alternatives — `${salt}_`, `${salt}_${difficulty}_`, `${salt}_${target_path}_`
 * — were each scanned over the full 160 000 nonce space and produced nothing).
 * Then the answer was posted back and the server stopped answering
 * `40300 Missing Header`, answering a body-schema error instead. Proof of
 * acceptance, not just of arithmetic. See VECTORS and tools/probe-ds-guestpow.js.
 *
 * Two implementations live here on purpose:
 *   - hashV1()   uses DeepSeek's own sha3_wasm_bg.wasm (lib/pow.js). Fast.
 *   - deepseekHashV1() is a from-scratch BigInt port of the permutation. Slow,
 *     but it is the thing that turns the wasm from "trusted blob" into
 *     "checked blob": the suite asserts the two agree on every vector, so a
 *     swapped or corrupted .wasm cannot silently change what we send.
 */
'use strict';

const crypto = require('crypto');
const pow = require('./pow');

// ---------------------------------------------------------------------------
// the permutation
// ---------------------------------------------------------------------------

const MASK64 = (1n << 64n) - 1n;

const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

// rho offsets, indexed [x][y]; lane (x,y) lives at flat index x + 5y
const RHO = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

const rotl64 = (x, k) => (k === 0 ? x : (((x << BigInt(k)) | (x >> BigInt(64 - k))) & MASK64));

function keccakF23(s) {
  for (let round = 1; round < 24; round++) {
    const c = new Array(5);
    for (let x = 0; x < 5; x++) c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    const d = new Array(5);
    for (let x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) s[x + 5 * y] = (s[x + 5 * y] ^ d[x]) & MASK64;
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(s[x + 5 * y], RHO[x][y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        s[i] = (b[i] ^ ((~b[((x + 1) % 5) + 5 * y] & MASK64) & b[((x + 2) % 5) + 5 * y])) & MASK64;
      }
    }
    s[0] = (s[0] ^ RC[round]) & MASK64;
  }
  return s;
}

const RATE = 136;

/** Pure-JS DeepSeekHashV1. Returns a 32-byte Buffer. */
function deepseekHashV1(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const s = new Array(25).fill(0n);

  let off = 0;
  while (off + RATE <= buf.length) {
    for (let i = 0; i < RATE / 8; i++) s[i] ^= buf.readBigUInt64LE(off + i * 8);
    keccakF23(s);
    off += RATE;
  }

  const final = Buffer.alloc(RATE);
  buf.copy(final, 0, off);
  final[buf.length - off] = 0x06;
  final[RATE - 1] |= 0x80;
  for (let i = 0; i < RATE / 8; i++) s[i] ^= final.readBigUInt64LE(i * 8);
  keccakF23(s);

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], i * 8);
  return out;
}

const deepseekHashHex = (data) => deepseekHashV1(data).toString('hex');

// ---------------------------------------------------------------------------
// the two lanes
// ---------------------------------------------------------------------------

const CHAT_CHALLENGE_PATH = '/api/v0/chat/create_pow_challenge';
const GUEST_CHALLENGE_PATH = '/api/v0/users/create_guest_challenge';
const CHAT_HEADER = 'X-DS-PoW-Response';
const GUEST_HEADER = 'X-DS-Guest-PoW-Response';

const b64 = (o) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64');

/** The prefix. Identical for both lanes — see the header comment. */
const prefixFor = (challenge) => `${challenge.salt}_${challenge.expire_at}_`;

/** Solve with the site's own wasm. Throws if the nonce space is exhausted. */
function solve(challenge, wasmPath) {
  const prefix = prefixFor(challenge);
  const answer = pow.solve(challenge.challenge, prefix, challenge.difficulty, wasmPath);
  if (answer == null) throw new Error('pow did not converge within difficulty=' + challenge.difficulty);
  return answer;
}

/** Solve in pure JS. Used to cross-check solve(), and as a wasm-free fallback. */
function solvePure(challenge, { limit } = {}) {
  const prefix = prefixFor(challenge);
  const cap = limit == null ? challenge.difficulty : limit;
  for (let n = 0; n < cap; n++) {
    if (deepseekHashHex(prefix + n) === challenge.challenge) return n;
  }
  return null;
}

/** Verify an answer against the challenge it claims to solve. */
function verify(challenge, answer) {
  if (answer == null) return false;
  return deepseekHashHex(prefixFor(challenge) + answer) === challenge.challenge;
}

/** `[name, value]` for the chat lane — what the request needs. */
function chatHeaders(challenge, answer) {
  const ans = answer == null ? solve(challenge) : answer;
  return [CHAT_HEADER, b64({
    algorithm: challenge.algorithm || 'DeepSeekHashV1',
    challenge: challenge.challenge,
    salt: challenge.salt,
    answer: ans,
    signature: challenge.signature,
    target_path: challenge.target_path,
  })];
}

/**
 * `[name, value]` for the guest lane. Two keys only — the bundle is explicit:
 *   fg = (e, t) => ['X-DS-Guest-PoW-Response', t(JSON.stringify({salt: e.salt, answer: e.answer}))]
 */
function guestHeaders(challenge, answer) {
  const ans = answer == null ? solve(challenge) : answer;
  return [GUEST_HEADER, b64({ salt: challenge.salt, answer: ans })];
}

/**
 * Pull the challenge object out of whichever envelope the server used.
 *
 * Both endpoints nest it one level under `data.biz_data`, but under DIFFERENT
 * keys — verified against the live server, and this is easy to get wrong because
 * the unauthenticated guest response and the authenticated chat response look
 * similar until you print `biz_data.challenge` and get `[object Object]`:
 *
 *   guest: {"data":{"biz_data":{"guest_challenge":{algorithm,challenge,salt,...}}}}
 *   chat : {"data":{"biz_data":{"challenge":      {algorithm,challenge,salt,...}}}}
 *
 * Order matters: `challenge` is also a *field name inside* the challenge object,
 * so unwrapping the wrong level yields an object where a hex string is expected.
 */
function challengeFrom(payload, kind) {
  const bd = payload && payload.data && payload.data.biz_data;
  if (!bd) throw new Error('no biz_data in payload');
  const ch = (kind === 'guest' ? bd.guest_challenge : null) || bd.challenge || bd.guest_challenge || bd;
  if (!ch || typeof ch.challenge !== 'string') throw new Error('no challenge in payload');
  return ch;
}

// ---------------------------------------------------------------------------
// vectors — every one of these is a real capture, and the suite locks them
// ---------------------------------------------------------------------------

const VECTORS = {
  // Published by AmanCode22/deepseek_pow_solver (README), solved by their
  // Rust/wasm port. Our wasm and our BigInt port must both reproduce 86022.
  'chat/public-2026-10': {
    lane: 'chat',
    challenge: {
      algorithm: 'DeepSeekHashV1',
      challenge: '34d4c336676aa2e83c3308148e12ba8bc5e77ccb2fc12eeea1046e20c4c64eec',
      salt: '6c3a962c828dd81d7d69',
      signature: 'f68a3f7b13fde1a3c5f484869bed76d82160e39b401172865e31485219682b74',
      difficulty: 144000,
      expire_at: 1780227446451,
      target_path: '/api/v0/chat/completion',
    },
    answer: 86022,
    header:
      'eyJhbGdvcml0aG0iOiJEZWVwU2Vla0hhc2hWMSIsImNoYWxsZW5nZSI6IjM0ZDRjMzM2Njc2YWEyZTgzYzMzMDgxNDhlMTJiYThiYzVlNzdjY2IyZmMxMmVlZWExMDQ2ZTIwYzRjNjRlZWMiLCJzYWx0IjoiNmMzYTk2MmM4MjhkZDgxZDdkNjkiLCJhbnN3ZXIiOjg2MDIyLCJzaWduYXR1cmUiOiJmNjhhM2Y3YjEzZmRlMWEzYzVmNDg0ODY5YmVkNzZkODIxNjBlMzliNDAxMTcyODY1ZTMxNDg1MjE5NjgyYjc0IiwidGFyZ2V0X3BhdGgiOiIvYXBpL3YwL2NoYXQvY29tcGxldGlvbiJ9',
  },
  // Captured live from chat.deepseek.com (2026-11-30) by this repo.
  'chat/captured-2026-11-30': {
    lane: 'chat',
    challenge: {
      algorithm: 'DeepSeekHashV1',
      challenge: 'bc3102adee573d4909a7a359f52a391470df5dc16dda3ae7d4f007b6c26e89de',
      salt: 'ee9f7cb732e01a1b82b3',
      signature: '818f0d8f8bfa42e3d34b3551116c6dd5a392694cd69753251fc4f27ece7e411b',
      difficulty: 144000,
      expire_at: 1796072269227,
      target_path: '/api/v0/chat/completion',
    },
    answer: 65821,
  },
  // Captured live from /api/v0/users/create_guest_challenge (2026-12-12), then
  // solved offline and accepted by the server. This vector is what pinned the
  // guest prefix to `${salt}_${expire_at}_`.
  'guest/live-2026-12-12': {
    lane: 'guest',
    challenge: {
      algorithm: 'DeepSeekHashV1',
      challenge: 'e5920cbaabaf1ed704759629906c7ea6c68785a1416f45e2321e80ce9ec4186c',
      salt: '4e11937ce2159351e440',
      signature: '838eafd5648e868019c70cc7e8cdd96738ca751763d89ea1a986c87d9a74f869',
      difficulty: 160000,
      expire_at: 1797041358042,
      expire_after: 300000,
      target_path: '/v0/users/register',
    },
    answer: 58480,
    header: 'eyJzYWx0IjoiNGUxMTkzN2NlMjE1OTM1MWU0NDAiLCJhbnN3ZXIiOjU4NDgwfQ==',
  },
};

// ---------------------------------------------------------------------------
// self-test
// ---------------------------------------------------------------------------

function selftest({ pure = false } = {}) {
  const results = [];
  for (const [name, v] of Object.entries(VECTORS)) {
    const t0 = Date.now();
    let answer;
    try {
      answer = pure ? solvePure(v.challenge) : solve(v.challenge);
    } catch (e) {
      results.push({ name, ok: false, error: e.message });
      continue;
    }
    const row = { name, answer, expected: v.answer, ms: Date.now() - t0, ok: answer === v.answer };
    if (v.header) {
      const [h, val] = v.lane === 'guest' ? guestHeaders(v.challenge, answer) : chatHeaders(v.challenge, answer);
      row.header_ok = val === v.header;
      row.header_name = h;
      row.ok = row.ok && row.header_ok;
    }
    results.push(row);
  }
  return results;
}

module.exports = {
  RC, RHO, RATE,
  keccakF23, rotl64,
  deepseekHashV1, deepseekHashHex,
  hashV1: pow.hashV1,                 // wasm-backed, returns hex
  solve, solvePure, verify,
  chatHeaders, guestHeaders, challengeFrom,
  prefixFor,
  CHAT_CHALLENGE_PATH, GUEST_CHALLENGE_PATH, CHAT_HEADER, GUEST_HEADER,
  VECTORS, selftest,
};

if (require.main === module) {
  const args = process.argv.slice(2);
  const pure = args.includes('--pure');
  console.log('DeepSeekHashV1 self-test' + (pure ? ' (pure JS)' : ' (wasm), cross-checked with pure JS'));
  for (const r of selftest({ pure })) {
    const bits = [`${r.ok ? 'ok  ' : 'FAIL'} ${r.name}`, `answer=${r.answer}`, `want=${r.expected}`, `${r.ms}ms`];
    if (r.header_ok != null) bits.push(`header=${r.header_ok ? 'match' : 'MISMATCH'}`);
    if (r.error) bits.push('error=' + r.error);
    console.log('  ' + bits.join('  '));
  }
  if (!pure && !args.includes('--no-cross')) {
    let bad = 0;
    for (const [name, v] of Object.entries(VECTORS)) {
      const m = [v.challenge.salt, v.challenge.expire_at, v.answer].join('_');
      const wasm = pow.hashV1(m);
      const js = deepseekHashHex(m);
      const agree = wasm === js && js === v.challenge.challenge;
      if (!agree) bad++;
      console.log(`  ${agree ? 'ok  ' : 'FAIL'} cross-check ${name}: wasm=${wasm.slice(0, 16)}… js=${js.slice(0, 16)}…`);
    }
    console.log(bad ? `\n${bad} cross-check failure(s)` : '\nwasm and pure-JS agree on every vector');
    process.exit(bad ? 1 : 0);
  }
}
