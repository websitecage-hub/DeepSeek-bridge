#!/usr/bin/env node
/**
 * repro-ds-concurrency.js — isolate WHY concurrent DeepSeek turns fail.
 *
 * The unified Render-sim found 3/3 DeepSeek turns returning 502 when fired
 * concurrently with ChatGPT turns inside a 0.1-CPU container, while the same
 * turns succeed one at a time and streaming works. Two very different causes
 * produce that symptom:
 *
 *   (a) CPU starvation - the pacer/session bootstrap simply cannot finish in
 *       time at 0.1 CPU, so it is a capacity problem; or
 *   (b) a real concurrency bug - shared session/token state races, so it would
 *       fail on a fast box too and no amount of CPU would fix it.
 *
 * Running the same shape UNCONSTRAINED separates them. If it passes here, the
 * cause is (a) and the fix is pacing/limits, not protocol.
 *
 *   node harness/unified-sim/repro-ds-concurrency.js [n]
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');

const BRIDGE = process.env.BRIDGE_DIR || path.resolve(__dirname, '..', '..', '..', 'bridge');
const REPO = path.resolve(__dirname, '..', '..');
const N = Number(process.argv[2] || 3);
const MOCK_DS = 9611;
const SIDECAR = 9791;
const BRIDGE_PORT = 9792;
const RELAY_PORT = 9793;

const procs = [];
const logs = [];
function spawnP(cmd, args, env, cwd) {
  const p = spawn(cmd, args, { cwd, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  p.stdout.on('data', (d) => logs.push(String(d)));
  p.stderr.on('data', (d) => logs.push(String(d)));
  procs.push(p);
  return p;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitHttp(url, tries = 200) {
  for (let i = 0; i < tries; i++) { try { const r = await fetch(url); if (r.status) return true; } catch {} await sleep(150); }
  return false;
}

(async () => {
  try {
    spawnP(process.execPath, [path.join(BRIDGE, 'lib', 'mockds.js'), String(MOCK_DS)], {}, BRIDGE);
    await waitHttp(`http://127.0.0.1:${MOCK_DS}/`);

    // NOTE: start.js spawns the sidecar itself via SIDECAR_BIN. Spawning one here
    // as well makes the two race for the port, one dies with "address already in
    // use", and the failure looks like a bridge bug. It is not.
    spawnP(process.execPath, ['start.js'], {
      PORT: String(BRIDGE_PORT),
      SIDECAR_BIN: path.join(BRIDGE, 'sidecar', 'ds-sidecar-static'),
      SIDECAR: `127.0.0.1:${SIDECAR}`,
      SIDECAR_LISTEN: `127.0.0.1:${SIDECAR}`,
      DS_BASE: `http://127.0.0.1:${MOCK_DS}/api/v0`,
      DEEPSEEK_TOKEN: 'P1_live',
      DEEPSEEK_DEVICE_ID: '3d8632e8-b835-4582-b605-00612ef747e1',
      DS_NO_PROXY: '1', PROXY_FARM: '0',
      TOKENSTORE_FILE: '/tmp/repro-state.json',
      TOKEN_BOOT_PROBE_S: '1',
    }, BRIDGE);
    if (!await waitHttp(`http://127.0.0.1:${BRIDGE_PORT}/healthz`)) throw new Error('bridge down');
    await sleep(1500);

    console.log(`\nfiring ${N} concurrent deepseek-chat turns at the bridge (unconstrained CPU)\n`);
    const t0 = Date.now();
    const out = await Promise.all(Array.from({ length: N }, async (_, i) => {
      try {
        const r = await fetch(`http://127.0.0.1:${BRIDGE_PORT}/v1/chat/completions`, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'turn ' + i }] }),
        });
        const j = await r.json().catch(() => null);
        return { i, status: r.status, err: j && j.error ? JSON.stringify(j.error).slice(0, 200) : null };
      } catch (e) { return { i, status: 0, err: String(e.message || e) }; }
    }));
    const wall = Date.now() - t0;
    for (const r of out) console.log(`  turn ${r.i}: ${r.status}${r.err ? '  ' + r.err : ''}`);
    const ok = out.filter((r) => r.status === 200).length;
    console.log(`\n  ${ok}/${N} succeeded in ${wall} ms (unconstrained)`);
    console.log(`  sidecar dial address used: 127.0.0.1:${SIDECAR}  (env SIDECAR, not SIDECAR_LISTEN)`);
    if (ok === N) {
      console.log('  => concurrency is FINE on a fast box, so a failure inside the container is');
      console.log('     environmental. Check these before blaming the protocol, in this order:');
      console.log('       1. SIDECAR (dial) vs SIDECAR_LISTEN (bind) - if they disagree the bridge');
      console.log('          dials a port nobody serves and every DS call ECONNREFUSEs. This was');
      console.log('          the actual cause of the first 3/3 failure, not CPU.');
      console.log('       2. only one sidecar process - start.js spawns one, so do not spawn another.');
    } else {
      console.log('  => a REAL concurrency bug: it fails even unconstrained, so no CPU budget fixes it.');
    }
    if (ok !== N) { console.log('\n--- bridge log tail ---'); console.log(logs.join('').split('\n').slice(-40).join('\n')); }
  } finally {
    for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  }
  process.exit(0);
})();
