#!/usr/bin/env node
/**
 * pow.js — DeepSeek "DeepSeekHashV1" proof-of-work, running the site's OWN
 * sha3_wasm_bg.wasm inside Node's built-in WebAssembly. Zero dependencies.
 *
 * The wasm exports no imports (verified: WebAssembly.Module.imports() === []),
 * so it instantiates with an empty import object — perfect for Render free.
 *
 * Exports mirror the well-known reference implementation:
 *
 *   prefix = `${salt}_${expire_at}_`
 *   answer = wasm_solve(challenge, prefix, difficulty)     // int
 *   response = base64(JSON({algorithm, challenge, salt, answer, signature, target_path}))
 *
 * The caller sends `response` as the `x-ds-pow-response` header on the next call.
 *
 *   const { solveChallenge } = require('./pow');
 *   const header = solveChallenge(challengeObj);   // -> base64 string
 */
'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULT_WASM = path.join(__dirname, '..', 'wasm', 'sha3_wasm_bg.wasm');

let _inst = null;
let _wasmPath = null;

function load(wasmPath = DEFAULT_WASM) {
  if (_inst && _wasmPath === wasmPath) return _inst;
  const bytes = fs.readFileSync(wasmPath);
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length) {
    // We expect zero imports; fail loudly if a future build adds some.
    throw new Error('sha3 wasm unexpectedly has imports: ' + JSON.stringify(imports));
  }
  _inst = new WebAssembly.Instance(mod, {}).exports;
  _wasmPath = wasmPath;
  return _inst;
}

function writeString(ex, str) {
  const buf = Buffer.from(str, 'utf8');
  const len = buf.length;
  const ptr = ex.__wbindgen_export_0(len, 1); // (len, align) -> ptr
  new Uint8Array(ex.memory.buffer, ptr, len).set(buf);
  return { ptr, len };
}

/**
 * Low-level solve. Returns the answer as an integer, or null if the solver
 * reported failure (status 0).
 */
function solve(challenge, prefix, difficulty, wasmPath = DEFAULT_WASM) {
  const ex = load(wasmPath);
  const retptr = ex.__wbindgen_add_to_stack_pointer(-16);
  try {
    const c = writeString(ex, challenge);
    const p = writeString(ex, prefix);
    ex.wasm_solve(retptr, c.ptr, c.len, p.ptr, p.len, Number(difficulty));
    const dv = new DataView(ex.memory.buffer);
    const status = dv.getInt32(retptr, true);
    if (status === 0) return null;
    const value = dv.getFloat64(retptr + 8, true);
    return Math.trunc(value);
  } finally {
    ex.__wbindgen_add_to_stack_pointer(16);
  }
}

/**
 * Direct DeepSeekHashV1 hash of a string -> 64-char hex (the site's own custom
 * hash; NOT standard SHA3). Signature reverse-engineered:
 *   wasm_deepseek_hash_v1(retptr, ptr, len) -> writes a Rust String (ptr,len).
 *
 * Verified: hashV1("ee9f7cb732e01a1b82b3_1796072269227_65821")
 *        === "bc3102adee573d4909a7a359f52a391470df5dc16dda3ae7d4f007b6c26e89de"
 */
function hashV1(str, wasmPath = DEFAULT_WASM) {
  const ex = load(wasmPath);
  const buf = Buffer.from(str, 'utf8');
  const p = ex.__wbindgen_export_0(buf.length, 1);
  new Uint8Array(ex.memory.buffer, p, buf.length).set(buf);
  const rp = ex.__wbindgen_add_to_stack_pointer(-16);
  try {
    ex.wasm_deepseek_hash_v1(rp, p, buf.length);
    const dv = new DataView(ex.memory.buffer);
    const optr = dv.getUint32(rp, true);
    const olen = dv.getUint32(rp + 4, true);
    return Buffer.from(new Uint8Array(ex.memory.buffer, optr, olen)).toString('utf8');
  } finally {
    ex.__wbindgen_add_to_stack_pointer(16);
  }
}

/** Verify a solved response object: H(`${salt}_${expire_at}_${answer}`) === challenge. */
function verify(cfg, wasmPath = DEFAULT_WASM) {
  if (cfg == null || cfg.answer == null) return false;
  return hashV1(`${cfg.salt}_${cfg.expire_at}_${cfg.answer}`, wasmPath) === cfg.challenge;
}

/**
 * Solve a challenge object (as returned by /chat/create_pow_challenge) and
 * return the base64 `x-ds-pow-response` header value.
 *
 * @param {object} cfg {algorithm, challenge, salt, signature, difficulty, expire_at, target_path}
 * @param {string} [wasmPath]
 */
function solveChallenge(cfg, wasmPath = DEFAULT_WASM) {
  for (const k of ['challenge', 'salt', 'difficulty', 'expire_at', 'target_path']) {
    if (cfg[k] == null) throw new Error('challenge missing field: ' + k);
  }
  const prefix = `${cfg.salt}_${cfg.expire_at}_`;
  const answer = solve(cfg.challenge, prefix, cfg.difficulty, wasmPath);
  if (answer == null) throw new Error('pow did not converge');
  const result = {
    algorithm: cfg.algorithm || 'DeepSeekHashV1',
    challenge: cfg.challenge,
    salt: cfg.salt,
    answer,
    signature: cfg.signature,
    target_path: cfg.target_path,
  };
  return Buffer.from(JSON.stringify(result), 'utf8').toString('base64');
}

module.exports = { solve, solveChallenge, hashV1, verify, load, DEFAULT_WASM };

if (require.main === module) {
  // Test vector captured live from chat.deepseek.com (2026-11-30).
  const captured = {
    algorithm: 'DeepSeekHashV1',
    challenge: 'bc3102adee573d4909a7a359f52a391470df5dc16dda3ae7d4f007b6c26e89de',
    salt: 'ee9f7cb732e01a1b82b3',
    signature: '818f0d8f8bfa42e3d34b3551116c6dd5a392694cd69753251fc4f27ece7e411b',
    difficulty: 144000,
    expire_at: 1796072269227,
    target_path: '/api/v0/chat/completion',
  };
  const t0 = Date.now();
  const out = solveChallenge(captured);
  const decoded = JSON.parse(Buffer.from(out, 'base64').toString('utf8'));
  console.log('solved in', Date.now() - t0, 'ms');
  console.log('answer    =', decoded.answer);
  console.log('header    =', out);
}
