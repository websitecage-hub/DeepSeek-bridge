#!/usr/bin/env node
/**
 * test-token-swap.js — offline proof of the failure the live bridge hit.
 *
 *   dead token -> chat answers "token_revoked" -> POST /admin/token with a good
 *   token -> the SAME process answers normally again.
 *
 * Before the fix, step 3 was impossible: the 40003 park was global and only a
 * redeploy lifted it, so a fresh token looked dead too.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');

const MOCK_PORT = 9411;
const API_PORT = 9412;
const ADMIN = 'testadmin';
const procs = [];

function spawnProc(cmd, args, env, logfile) {
  const fs = require('fs');
  const out = fs.openSync(logfile, 'a');
  const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ['ignore', out, out] });
  procs.push(p);
  return p;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitPort(port, pathname = '/', tries = 60) {
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}${pathname}`);
      if (r.status) return true;
    } catch {}
    await sleep(250);
  }
  return false;
}

let pass = 0, fail = 0;
function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}

async function chat() {
  const r = await fetch(`http://127.0.0.1:${API_PORT}/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'ping' }] }),
  });
  return { status: r.status, json: await r.json().catch(() => null) };
}

(async () => {
  for (const f of ['/tmp/swap_mock.log', '/tmp/swap_api.log']) { try { require('fs').unlinkSync(f); } catch {} }
  spawnProc('node', ['lib/mockds.js', String(MOCK_PORT)], {}, '/tmp/swap_mock.log');
  await waitPort(MOCK_PORT);
  // Every DeepSeek call goes through the Go uTLS sidecar, so the test does too.
  spawnProc(path.join(__dirname, 'sidecar', 'ds-sidecar'), [], { SIDECAR_LISTEN: '127.0.0.1:8787' }, '/tmp/swap_sidecar.log');
  await waitPort(8787);

  spawnProc('node', ['-e', "require('./api_server.js')"], {
    PORT: String(API_PORT),
    DS_BASE: `http://127.0.0.1:${MOCK_PORT}/api/v0`,
    DEEPSEEK_TOKEN: 'P1_dead',
    DEEPSEEK_DEVICE_ID: '3d8632e8-b835-4582-b605-00612ef747e1',
    DEEPSEEK_SHUMEI_ID: '',
    DEEPSEEK_EMAIL: '', DEEPSEEK_PASSWORD: '',
    API_KEY: '', ADMIN_KEY: ADMIN,
    SIDECAR: '127.0.0.1:8787',
    DS_NO_PROXY: '1', PROXY_FARM: '0',
    TOKEN_BOOT_PROBE_S: '1', TOKEN_KEEPALIVE_HOURS: '6',
  }, '/tmp/swap_api.log');
  await waitPort(API_PORT, '/healthz');
  await sleep(2500); // let the boot probe park the dead token

  console.log('\n1. dead token');
  const h1 = await (await fetch(`http://127.0.0.1:${API_PORT}/healthz`)).json();
  check('boot probe parked the lane', h1.ds_gate && h1.ds_gate.gated === true);
  check('token reported invalid', h1.token && h1.token.valid === false, JSON.stringify(h1.token));
  const c1 = await chat();
  check('chat is refused while parked', c1.status !== 200, `status=${c1.status} ${c1.json && c1.json.error && c1.json.error.type}`);

  console.log('\n2. admin is locked');
  const a1 = await fetch(`http://127.0.0.1:${API_PORT}/admin/lanes`);
  check('GET /admin/lanes without key -> 401', a1.status === 401, `status=${a1.status}`);
  const a2 = await fetch(`http://127.0.0.1:${API_PORT}/admin/lanes`, { headers: { authorization: `Bearer ${ADMIN}` } });
  check('GET /admin/lanes with key -> 200', a2.status === 200, `status=${a2.status}`);

  console.log('\n3. install a good token on the LIVE process');
  const t = await fetch(`http://127.0.0.1:${API_PORT}/admin/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN}` },
    body: JSON.stringify({ id: 'default', token: 'P1_live' }),
  });
  const tj = await t.json().catch(() => null);
  check('POST /admin/token -> 200', t.status === 200, `status=${t.status} ${JSON.stringify(tj && tj.token)}`);

  console.log('\n4. same process, no restart');
  const h2 = await (await fetch(`http://127.0.0.1:${API_PORT}/healthz`)).json();
  check('gate cleared', h2.ds_gate && h2.ds_gate.gated === false);
  check('token now valid', h2.token && h2.token.valid === true, JSON.stringify(h2.token));
  const c2 = await chat();
  check('chat works again', c2.status === 200, `status=${c2.status} ${c2.json && c2.json.choices ? JSON.stringify(c2.json.choices[0].message.content).slice(0, 60) : JSON.stringify(c2.json)}`);

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('harness error:', e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});
