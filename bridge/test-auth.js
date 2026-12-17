#!/usr/bin/env node
/**
 * test-auth.js — offline certification of the identity layer.
 *
 * Boots the real mock DeepSeek + Go sidecar + api_server and exercises:
 *   - dsauth: password login, MFA, trusted-device, hardware-bound, bad password
 *   - hif: capture from real response headers, TTL freshness
 *   - registry: add/list/remove/mute, multi-lane failover (dead lane -> next)
 *   - api_server admin surface + /healthz lane reporting
 *
 *   node test-auth.js
 */
'use strict';

const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = __dirname;
const MOCK_PORT = 9401;
const SIDECAR_PORT = 8793;
const API_PORT = 8181;
const API_KEY = 'auth-test-key';
const TMP_REG = path.join(os.tmpdir(), `ds-auth-reg-${process.pid}.json`);
const TMP_API = path.join(os.tmpdir(), `ds-auth-api-${process.pid}.json`);
for (const f of [TMP_REG, TMP_API]) { try { fs.unlinkSync(f); } catch {} }
process.env.TOKENSTORE_FILE = TMP_REG;

const { DeepSeekAuth } = require('./lib/dsauth');
const { HifManager } = require('./lib/hif');
const registry = require('./lib/registry');

let pass = 0; let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}${detail ? '  \x1b[2m— ' + detail + '\x1b[0m' : ''}`); }
  else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? '  — ' + detail : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function req(port, method, p, { headers = {}, body = null, timeout = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const h = { ...headers };
    if (body != null) h['content-length'] = Buffer.byteLength(body);
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, (res) => {
      let d = ''; res.on('data', (c) => (d += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: d, ms: Date.now() - t0 }));
    });
    r.on('error', reject);
    r.setTimeout(timeout, () => r.destroy(new Error('timeout')));
    if (body != null) r.write(body);
    r.end();
  });
}
function jpost(port, p, obj, key = API_KEY) {
  return req(port, 'POST', p, {
    headers: { 'content-type': 'application/json', ...(key ? { authorization: 'Bearer ' + key } : {}) },
    body: JSON.stringify(obj),
  });
}
async function waitFor(port, p, ms = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    try { const r = await req(port, 'GET', p, { timeout: 1500 }); if (r.status < 500) return; } catch {}
    await sleep(150);
  }
  throw new Error('not ready: ' + port);
}

const procs = [];
function spawnProc(cmd, args, env, logfile) {
  const fd = fs.openSync(logfile, 'a');
  const p = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', fd, fd] });
  procs.push(p); return p;
}
function cleanup() { for (const p of procs) { try { p.kill('SIGKILL'); } catch {} } procs.length = 0; }
process.on('exit', cleanup);

(async () => {
  console.log('\n\x1b[1m  ds_bridge_v2 — AUTH / HIF / MULTI-LANE\x1b[0m\n');
  for (const f of ['/tmp/auth_mock.log', '/tmp/auth_sidecar.log', '/tmp/auth_api.log']) { try { fs.unlinkSync(f); } catch {} }

  spawnProc('node', ['lib/mockds.js', String(MOCK_PORT)], {}, '/tmp/auth_mock.log');
  spawnProc('./sidecar/ds-sidecar', [], { SIDECAR_LISTEN: `127.0.0.1:${SIDECAR_PORT}` }, '/tmp/auth_sidecar.log');
  await waitFor(MOCK_PORT, '/').catch(() => {});
  await waitFor(SIDECAR_PORT, '/health');
  spawnProc('node', ['api_server.js'], {
    PORT: String(API_PORT),
    DS_BASE: `http://127.0.0.1:${MOCK_PORT}/api/v0`,
    DS_NO_PROXY: '1',
    SIDECAR: `127.0.0.1:${SIDECAR_PORT}`,
    API_KEY,
    // The control plane fails closed, so a test that drives /admin/* must hold a
    // key. Same value as API_KEY keeps every existing Bearer call valid while
    // letting the "admin requires bearer" assertion actually mean something.
    ADMIN_KEY: API_KEY,
    PROXY_AUTOREFRESH: '0',
    PACER_MIN_GAP_MS: '0',
    PACER_JITTER_MS: '0',
    PACER_MAX_CONCURRENT: '8',
    TOKENSTORE_FILE: TMP_API,
  }, '/tmp/auth_api.log');
  await waitFor(API_PORT, '/healthz');

  const base = `http://127.0.0.1:${MOCK_PORT}/api/v0`;

  // ---- dsauth: direct against the mock -----------------------------------
  console.log('\x1b[1m  1. dsauth — login / MFA / trusted device\x1b[0m');
  const a1 = new DeepSeekAuth({ base, deviceId: 'dev-1' });
  const ok = await a1.loginAndDecide({ email: 'user@x', password: 'pw' });
  check('password login returns a token', !!ok.token && ok.mode === 'token', `mode=${ok.mode}`);
  const bad = await a1.loginAndDecide({ email: 'user@x', password: 'wrong' });
  check('bad password is rejected (40002)', !bad.token && bad.code === 40002, `code=${bad.code}`);
  const mfa = await a1.loginAndDecide({ email: 'mfa@x', password: 'pw' });
  check('MFA account is flagged, not tokened', !mfa.token && mfa.mfaRequired && mfa.mode === 'mfa');
  const sent = await a1.sendMfaCode({ email: 'mfa@x' });
  check('send_code accepted', sent.status === 200);
  const badCode = await a1.verifyMfa({ email: 'mfa@x', code: '000000' });
  check('wrong OTP rejected', !badCode.token && badCode.code === 40002);
  const verified = await a1.verifyMfa({ email: 'mfa@x', code: '123456' });
  check('correct OTP yields a token', !!verified.token);
  const hw = await a1.loginAndDecide({ email: 'hw@x', password: 'pw' });
  check('hardware-bound trust reported (biz_code 14)', hw.hardwareBound && hw.mode === 'hardware_bound', `code=${hw.code}`);
  const reg = await a1.registerTrustedDevice({ deviceId: 'dev-1' });
  check('trusted_device/register accepted', reg.status === 200);
  const chk = await a1.checkDevice({ deviceId: 'dev-1' });
  check('check_device reports trusted', chk.trusted === true);
  const mfa2 = await a1.loginAndDecide({ email: 'mfa@x', password: 'pw', deviceId: 'dev-1' });
  check('trusted device skips MFA on re-login', !!mfa2.token && mfa2.mode === 'token');

  // ---- hif --------------------------------------------------------------
  console.log('\n\x1b[1m  2. hif — capture from real response headers\x1b[0m');
  const h = new HifManager();
  const cur = await a1.current({ token: ok.token });
  const got = h.capture(cur.headers);
  check('response carries x-hif-* headers', got && !!h.headers()['x-hif-leim'], Object.keys(h.headers()).join(','));
  check('fresh hif is exposed', h.fresh() === true);
  const shortTtl = new HifManager({ ttlMs: 20, initial: h.headers() });
  await sleep(40);
  check('stale hif is withheld', shortTtl.stale() === true && Object.keys(shortTtl.headers()).length === 0);

  // ---- registry lane CRUD ------------------------------------------------
  console.log('\n\x1b[1m  3. registry — lane CRUD\x1b[0m');
  await registry.init();
  registry.addLane({ id: 'L1', token: 'P1_live', deviceId: 'd1' });
  registry.addLane({ id: 'L2', token: 'P1_live2', deviceId: 'd2', weight: 2 });
  check('two lanes registered', registry.status().total === 2);
  check('listLanes never leaks token', registry.listLanes().every((l) => !('token' in l) && l.hasToken));
  registry.removeLane('L2');
  check('removeLane works', registry.status().total === 1);
  registry.addLane({ id: 'L2', token: 'P1_live2', deviceId: 'd2' });

  // ---- api_server admin + multi-lane failover ---------------------------
  console.log('\n\x1b[1m  4. api_server — admin + failover\x1b[0m');
  const empty = await req(API_PORT, 'GET', '/admin/lanes', { headers: { authorization: 'Bearer ' + API_KEY } });
  let ej = null; try { ej = JSON.parse(empty.text); } catch {}
  check('GET /admin/lanes 200 (empty)', empty.status === 200 && ej && ej.status.total === 0);
  const noAuth = await req(API_PORT, 'GET', '/admin/lanes');
  check('admin requires bearer', noAuth.status === 401);

  await jpost(API_PORT, '/admin/lanes', { id: 'A', token: 'P1_dead', deviceId: 'da' });
  await jpost(API_PORT, '/admin/lanes', { id: 'B', token: 'P1_live', deviceId: 'db' });
  const listed = await req(API_PORT, 'GET', '/admin/lanes', { headers: { authorization: 'Bearer ' + API_KEY } });
  let lj = null; try { lj = JSON.parse(listed.text); } catch {}
  check('admin lists 2 lanes without secrets', listed.status === 200 && lj.status.total === 2 && lj.lanes.every((l) => !('token' in l)));

  const chat = (conv) => jpost(API_PORT, '/v1/chat/completions', {
    conversation_id: conv, model: 'deepseek-chat', messages: [{ role: 'user', content: 'hi ' + conv }],
  });
  const first = await chat('c1'); // round-robin starts at A (dead)
  // This used to assert 502. The mock used to answer 401 for a dead token, the
  // bridge saw a generic upstream failure, and 502 was "correct" against a mock
  // that lied. Production answers HTTP 200 with `code 40003`, and the bridge
  // classifies that as TokenInvalid — which is its own documented contract
  // ("401 = token dead (needs a new DEEPSEEK_TOKEN), 502 = anything else").
  // Assert the MEANING, not the transport: a dead lane must never yield 200, and
  // it must say the token is dead rather than blame the gateway.
  check('dead lane does not serve the request', first.status !== 200, `got ${first.status}`);
  check('dead lane reports a dead token, not a gateway fault', first.status === 401, `got ${first.status}`);
  const after = await req(API_PORT, 'GET', '/admin/lanes', { headers: { authorization: 'Bearer ' + API_KEY } });
  let aj = null; try { aj = JSON.parse(after.text); } catch {}
  const laneA = aj.lanes.find((l) => l.id === 'A');
  check('dead lane retired (40003)', laneA && laneA.health.state === 'dead', laneA && laneA.health.state);
  const second = await chat('c2');
  let sj = null; try { sj = JSON.parse(second.text); } catch {}
  check('next lane serves the retry', second.status === 200 && sj && sj.choices[0].message.content.length > 0, `got ${second.status}`);
  // The SAME condition has to answer the SAME thing once every lane is dead.
  // It used to be 401 mid-request (mappedError) but 503 once the lanes were all
  // parked (noLane), so a client that retried on 5xx would retry forever against
  // a token that only a human can replace.
  await jpost(API_PORT, '/admin/token', { id: 'B', token: 'P1_dead' });
  const allDead = await chat('c3');
  let dj = null; try { dj = JSON.parse(allDead.text); } catch {}
  check('all lanes dead answers the same 401 as a mid-request death',
    allDead.status === first.status, `mid-request ${first.status} vs all-dead ${allDead.status}`);
  check('  ...and still names token_revoked', dj && dj.error && dj.error.type === 'token_revoked',
    dj && dj.error && dj.error.type);
  // Put B back so the assertions below see the state they expect.
  await jpost(API_PORT, '/admin/token', { id: 'B', token: 'P1_live' });

  const hz = await req(API_PORT, 'GET', '/healthz');
  let hzj = null; try { hzj = JSON.parse(hz.text); } catch {}
  check('/healthz reports lanes', hz.status === 200 && hzj.lanes && hzj.lanes.total === 2, `total=${hzj && hzj.lanes && hzj.lanes.total}`);

  const refresh = await jpost(API_PORT, '/admin/lanes/B/refresh', {});
  let rj = null; try { rj = JSON.parse(refresh.text); } catch {}
  check('admin refresh captures hif', refresh.status === 200 && rj.ok && rj.hif.length >= 1, rj && rj.hif.join(','));
  const del = await req(API_PORT, 'DELETE', '/admin/lanes/A', { headers: { authorization: 'Bearer ' + API_KEY } });
  check('admin delete lane', del.status === 200);

  console.log(`\n\x1b[1m  RESULT: ${pass}/${pass + fail}${fail ? `, \x1b[31m${fail} failed\x1b[0m` : ', ALL GREEN'}\x1b[0m\n`);
  cleanup();
  for (const f of [TMP_REG, TMP_API]) { try { fs.unlinkSync(f); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('\nCRASHED:', e); cleanup(); process.exit(2); });
