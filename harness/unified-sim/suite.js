#!/usr/bin/env node
/**
 * suite.js — runs INSIDE the unified Render-sim container (0.1 CPU, 512 MB).
 *
 * The existing harness/suite.js validates the ChatGPT relay alone. That is not
 * the artifact we deploy. The artifact is the UNIFIED stack:
 *
 *     Go uTLS sidecar  +  DeepSeek bridge  +  unified relay
 *
 * three processes, two runtimes, one 512 MB cgroup. Nothing had ever measured
 * whether that fits on Render's free tier, and "does it fit" is the difference
 * between a working deploy and one that OOMs on the first request. So this
 * measures the deployable thing, not a convenient subset of it.
 *
 * The mocks run on the HOST and are reached over the network (--network=host),
 * which is faithful: on Render the real upstreams are remote too, and running
 * the mocks in-container would have inflated the very memory figure under test.
 *
 *   1. cgroup limits  - the container really is 0.1 CPU / 512 MB
 *   2. cold start     - spawn start.js -> unified relay answers, measured
 *   3. both lanes     - /health reports chatgpt AND deepseek usable
 *   4. concurrency    - turns on BOTH lanes at once, all answered
 *   5. memory         - cgroup high-water for all three processes
 *   6. secrecy        - neither credential reaches a log line
 *   7. streaming      - SSE on both lanes
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const REPO = path.resolve(__dirname, '..', '..');            // /app/re_lab
const BRIDGE = process.env.BRIDGE_DIR || '/app/bridge';
const MOCK_CGPT = Number(process.env.MOCK_CGPT_PORT || 9602);
const MOCK_DS = Number(process.env.MOCK_DS_PORT || 9611);

const SIDECAR_PORT = 9790;
const BRIDGE_PORT = 9700;
const RELAY_PORT = 9701;
const CONCURRENCY_PER_LANE = 3;
const MAX_COLD_MS = Number(process.env.MAX_COLD_MS || 15000);
const MEMORY_LIMIT_MB = 512;

const procs = [];
const log = [];
let pass = 0, fail = 0;

function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function spawnProc(script, args, env) {
  // Absolute paths are used as-is: the unified relay lives in re_lab, the bridge
  // processes live in the bridge checkout, and both run in this one container.
  const resolved = path.isAbsolute(script) ? script : path.join(BRIDGE, script);
  const p = spawn(process.execPath, [resolved, ...args], {
    cwd: path.dirname(resolved), env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  p.stdout.on('data', (d) => log.push(String(d)));
  p.stderr.on('data', (d) => log.push(String(d)));
  procs.push(p);
  return p;
}

async function waitHttp(url, tries = 200, gap = 150) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(url); if (r.status) return true; } catch {}
    await sleep(gap);
  }
  return false;
}

function cgroupRead(file) {
  try { return fs.readFileSync(`/sys/fs/cgroup/${file}`, 'utf8').trim(); } catch { return null; }
}
function cgroupLimitMB() {
  const v = cgroupRead('memory.max');
  if (!v || v === 'max') return null;
  return Math.round(Number(v) / 1048576);
}
/** high-water if the kernel exposes it, else current. */
function cgroupMemMB() {
  const peak = cgroupRead('memory.peak');
  const cur = cgroupRead('memory.current');
  const pick = peak || cur;
  if (!pick) return null;
  return Math.round(Number(pick) / 1048576);
}
function cpuQuota() {
  const v = cgroupRead('cpu.max');
  if (!v) return null;
  const [q, p] = v.split(/\s+/);
  return q === 'max' ? null : (Number(q) / Number(p)).toFixed(2);
}

const api = (p) => `http://127.0.0.1:${RELAY_PORT}${p}`;

async function turn(model) {
  try {
    const r = await fetch(api('/v1/chat/completions'), {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model, messages: [{ role: 'user', content: 'concurrent turn ' + model }] }),
    });
    const j = await r.json().catch(() => null);
    const text = j && j.choices && j.choices[0] && j.choices[0].message ? j.choices[0].message.content : '';
    return { status: r.status, text: text || '', lane: j && j._lane, err: j && j.error && j.error.message };
  } catch (e) { return { status: 0, text: '', err: String(e.message || e) }; }
}

async function streamCheck(model) {
  const r = await fetch(api('/v1/chat/completions'), {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model, stream: true, messages: [{ role: 'user', content: 'stream please' }] }),
  });
  const text = await r.text();
  // A stream that carries only {"error":...} then [DONE] is a FAILED stream, and
  // an earlier version of this check passed on exactly that: it looked for
  // [DONE], and the bridge dutifully terminated an error stream with it. Assert
  // on content, and treat any error frame as a failure.
  let content = '';
  let sawError = null;
  for (const line of text.split('\n')) {
    if (!line.startsWith('data: ')) continue;
    const d = line.slice(6).trim();
    if (d === '[DONE]') continue;
    try {
      const j = JSON.parse(d);
      if (j.error) sawError = j.error.message || 'error frame';
      const c = j.choices && j.choices[0] && j.choices[0].delta && j.choices[0].delta.content;
      if (typeof c === 'string') content += c;
    } catch {}
  }
  return { status: r.status, done: text.includes('[DONE]'), bytes: text.length, content, error: sawError };
}

(async () => {
  console.log('\n=== UNIFIED Render-sim: sidecar + bridge + relay ===');
  const limit = cgroupLimitMB();
  const quota = cpuQuota();
  console.log(`container: cpu ${quota || '?'}  memory ${limit || '?'} MB\n`);

  // ---- 1. the container really is Render's free tier ----------------------
  console.log('1. container limits');
  check('memory limit is 512 MB', limit === MEMORY_LIMIT_MB, `${limit} MB`);
  check('cpu quota is 0.10', quota === '0.10', `${quota}`);
  check('bridge checkout is mounted', fs.existsSync(path.join(BRIDGE, 'start.js')), BRIDGE);

  // the static sidecar the Dockerfile builds; alpine has no glibc
  const sidecarBin = path.join(BRIDGE, 'sidecar', 'ds-sidecar-static');
  check('static sidecar binary present', fs.existsSync(sidecarBin), sidecarBin);

  // mocks must be reachable, else every number below is meaningless
  const hostOk = await waitHttp(`http://127.0.0.1:${MOCK_CGPT}/health`, 20, 200)
    && await waitHttp(`http://127.0.0.1:${MOCK_DS}/`, 20, 200);
  check('host mocks reachable over the network', hostOk, `cgpt:${MOCK_CGPT} ds:${MOCK_DS}`);

  // ---- 2. cold start: the whole stack, timed ------------------------------
  console.log('\n2. full-stack cold start');
  const t0 = Date.now();
  spawnProc('start.js', [], {
    PORT: String(BRIDGE_PORT),
    SIDECAR_BIN: sidecarBin,
    // TWO variables, two different jobs, and conflating them silently breaks the
    // DeepSeek lane: SIDECAR_LISTEN is where start.js binds the sidecar, SIDECAR
    // is the address the BRIDGE DIALS. Setting only the first left the bridge
    // dialling its 8787 default, so every DeepSeek call went to a port nobody
    // was serving. The failure was invisible to /healthz (which only checks that
    // an account exists) and to a naive [DONE] streaming check.
    SIDECAR: `127.0.0.1:${SIDECAR_PORT}`,
    SIDECAR_LISTEN: `127.0.0.1:${SIDECAR_PORT}`,
    SIDECAR_PROFILE: 'chrome_android',
    DS_BASE: `http://127.0.0.1:${MOCK_DS}/api/v0`,
    DEEPSEEK_TOKEN: 'P1_live',
    DEEPSEEK_DEVICE_ID: '3d8632e8-b835-4582-b605-00612ef747e1',
    DS_NO_PROXY: '1', PROXY_FARM: '0',
    TOKENSTORE_FILE: '/tmp/unified-sim-state.json',
    TOKEN_BOOT_PROBE_S: '1',
  });
  const bridgeUp = await waitHttp(`http://127.0.0.1:${BRIDGE_PORT}/healthz`);
  const bridgeMs = Date.now() - t0;
  check('bridge answered /healthz', bridgeUp, `${bridgeMs} ms`);

  spawnProc(path.join(REPO, 'unified', 'relay.js'), [], {
    PORT: String(RELAY_PORT),
    CGPT_BASE: `http://127.0.0.1:${MOCK_CGPT}`,
    CGPT_SESSION_COOKIE: '__Secure-next-auth.session-token=sess-live-1',
    DS_BASE_URL: `http://127.0.0.1:${BRIDGE_PORT}`,
  });
  const relayUp = await waitHttp(api('/health'));
  const coldMs = Date.now() - t0;
  check('unified relay answered /health', relayUp, `${coldMs} ms end to end`);
  check(`full-stack cold start under ${MAX_COLD_MS} ms`, coldMs < MAX_COLD_MS, `${coldMs} ms on 0.1 CPU`);

  // ---- 3. both lanes ------------------------------------------------------
  console.log('\n3. both accounts live through one endpoint');
  await sleep(1500);   // let the boot probe settle the DS lane
  const h = await (await fetch(api('/health'))).json().catch(() => null);
  check('health returned', !!h);
  check('chatgpt lane usable', !!(h && h.lanes && h.lanes.chatgpt && h.lanes.chatgpt.usable), JSON.stringify(h && h.lanes && h.lanes.chatgpt).slice(0, 100));
  check('deepseek lane usable', !!(h && h.lanes && h.lanes.deepseek && h.lanes.deepseek.usable), JSON.stringify(h && h.lanes && h.lanes.deepseek).slice(0, 100));

  // ---- 4. concurrency across BOTH lanes ----------------------------------
  console.log(`\n4. ${CONCURRENCY_PER_LANE * 2} concurrent turns across both lanes`);
  const t1 = Date.now();
  const jobs = [
    ...Array.from({ length: CONCURRENCY_PER_LANE }, () => turn('gpt-5')),
    ...Array.from({ length: CONCURRENCY_PER_LANE }, () => turn('deepseek-chat')),
  ];
  const res = await Promise.all(jobs);
  const wallMs = Date.now() - t1;
  const okAll = res.filter((r) => r.status === 200 && r.text).length;
  check('every request answered 200', res.every((r) => r.status === 200), `${okAll}/${res.length} ok ${res.filter((r) => r.status !== 200).map((r) => r.status + ':' + r.err).join(' ')}`);
  check('every answer non-empty', res.every((r) => r.text.length > 0));
  check('chatgpt turns routed to chatgpt', res.slice(0, CONCURRENCY_PER_LANE).every((r) => r.lane === 'chatgpt'));
  check('deepseek turns routed to deepseek', res.slice(CONCURRENCY_PER_LANE).every((r) => r.lane === 'deepseek'));
  console.log(`     wall ${wallMs} ms for ${res.length} turns (~${Math.round(wallMs / res.length)} ms/turn)`);

  // ---- 5. memory: the check that decides whether this fits ---------------
  console.log('\n5. memory (the reason this suite exists)');
  const memMB = cgroupMemMB();
  check('cgroup memory readable', memMB != null, `${memMB} MB`);
  check(`all three processes inside ${MEMORY_LIMIT_MB} MB`, memMB != null && memMB < MEMORY_LIMIT_MB,
    `${memMB} MB / ${MEMORY_LIMIT_MB} MB`);
  const headroom = memMB != null ? MEMORY_LIMIT_MB - memMB : null;
  if (headroom != null) console.log(`     headroom ${headroom} MB (${Math.round((headroom / MEMORY_LIMIT_MB) * 100)}% free)`);

  // ---- 6. secrecy ---------------------------------------------------------
  console.log('\n6. secrecy');
  const blob = log.join('\n');
  check('session cookie value never logged', !blob.includes('sess-live-1'));
  check('no JWT prefix in any log line', !/eyJ[A-Za-z0-9_-]{6,}\./.test(blob));
  check('no Bearer token echoed', !/Bearer\s+[A-Za-z0-9._-]{16,}/.test(blob));

  // ---- 7. streaming -------------------------------------------------------
  console.log('\n7. streaming on both lanes');
  const sg = await streamCheck('gpt-5');
  check('chatgpt streamed content', sg.status === 200 && sg.content.length > 0 && !sg.error, `${sg.bytes} bytes, ${JSON.stringify(sg.content).slice(0, 40)}${sg.error ? ' ERR ' + sg.error : ''}`);
  check('chatgpt stream terminated with [DONE]', sg.done);
  const sd = await streamCheck('deepseek-chat');
  check('deepseek streamed content', sd.status === 200 && sd.content.length > 0 && !sd.error, `${sd.bytes} bytes, ${JSON.stringify(sd.content).slice(0, 40)}${sd.error ? ' ERR ' + sd.error : ''}`);
  check('deepseek stream terminated with [DONE]', sd.done);

  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  console.log(`\n  RESULT: ${pass}/${pass + fail}${fail ? `, ${fail} FAILED` : ', ALL GREEN'}\n`);
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('suite error:', e && e.stack || e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});
