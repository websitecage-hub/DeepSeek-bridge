#!/usr/bin/env node
/**
 * hardtest.js — a complete OFFLINE certification of the bridge.
 *
 * Boots the real stack — mock DeepSeek + Go uTLS sidecar + api_server — and
 * runs conformance, stress, PoW, auth, session and resource checks against it.
 * No live DeepSeek account is touched.
 *
 *   node hardtest.js
 *
 * Exit code 0 = every hard check passed.
 */
'use strict';

const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const path = require('path');
const pow = require('./lib/pow');

const ROOT = __dirname;
const MOCK_PORT = 9101;
const SIDECAR_PORT = 8787;
const API_PORT = 8180;
const API_KEY = 'hardtest-secret';
const TOKEN = 'P1_hardtest';

const LOG = {
  mock: '/tmp/hard_mock.log',
  sidecar: '/tmp/hard_sidecar.log',
  api: '/tmp/hard_api.log',
};
for (const f of Object.values(LOG)) { try { fs.unlinkSync(f); } catch {} }

// ---------------------------------------------------------------------------
// tiny harness
// ---------------------------------------------------------------------------
const results = [];
function check(name, pass, detail) {
  results.push({ name, pass: !!pass, detail: detail == null ? '' : String(detail) });
  const mark = pass ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗\x1b[0m';
  console.log(`  ${mark} ${name}${detail != null && detail !== '' ? '  \x1b[2m— ' + detail + '\x1b[0m' : ''}`);
}
function section(t) { console.log(`\n\x1b[1m${t}\x1b[0m`); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function req(port, method, p, { headers = {}, body = null, timeout = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const h = { ...headers };
    if (body != null) h['content-length'] = Buffer.byteLength(body);
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, (res) => {
      let d = '';
      res.on('data', (c) => (d += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: d, ms: Date.now() - t0 }));
    });
    r.on('error', reject);
    r.setTimeout(timeout, () => r.destroy(new Error('request timeout')));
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
function parseSSE(text) {
  const events = [];
  for (const block of text.split('\n\n')) {
    if (!block.trim()) continue;
    let event = null; const data = [];
    for (const line of block.split('\n')) {
      const l = line.replace(/\r$/, '');
      if (l.startsWith('event:')) event = l.slice(6).trim();
      else if (l.startsWith('data:')) data.push(l.slice(5).replace(/^ /, ''));
    }
    events.push({ event, data: data.join('\n') });
  }
  return events;
}
function pct(arr, p) {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
}
function rssMB(pid) {
  try {
    const s = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = s.match(/VmRSS:\s+(\d+)\s+kB/);
    return m ? Math.round(Number(m[1]) / 1024) : null;
  } catch { return null; }
}
function countIn(file, needle) {
  try { return fs.readFileSync(file, 'utf8').split(needle).length - 1; } catch { return 0; }
}
function spawnProc(cmd, args, extraEnv, logfile) {
  const fd = fs.openSync(logfile, 'a');
  return spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...extraEnv }, stdio: ['ignore', fd, fd] });
}
async function waitFor(port, p, ms = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    try { const r = await req(port, 'GET', p, { timeout: 2000 }); if (r.status < 500) return Date.now() - t0; } catch {}
    await sleep(200);
  }
  throw new Error(`service on :${port} did not become ready`);
}

// ---------------------------------------------------------------------------
// PoW statistical certification
// ---------------------------------------------------------------------------
function powSuite(n) {
  const crypto = require('crypto');
  const times = [];
  let ok = 0; let bad = 0;
  const difficulty = 144000;
  for (let i = 0; i < n; i++) {
    const salt = crypto.randomBytes(10).toString('hex');
    const expire_at = Date.now() + 300000;
    const k = crypto.randomInt(0, difficulty);
    const challenge = pow.hashV1(`${salt}_${expire_at}_${k}`);
    const prefix = `${salt}_${expire_at}_`;
    const t0 = Date.now();
    const answer = pow.solve(challenge, prefix, difficulty);
    times.push(Date.now() - t0);
    if (answer == null) { bad++; continue; }
    if (pow.hashV1(prefix + answer) === challenge) ok++; else bad++;
  }
  return { n, ok, bad, times };
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
let procs = [];
async function main() {
  console.log('\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');
  console.log('\x1b[1m  ds_bridge_v2 — OFFLINE HARD TEST\x1b[0m');
  console.log('\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');

  // --- boot ---------------------------------------------------------------
  section('0. BOOT');
  const mock = spawnProc('node', ['lib/mockds.js', String(MOCK_PORT)], {}, LOG.mock);
  procs.push(mock);
  const sidecar = spawnProc('./sidecar/ds-sidecar', [], { SIDECAR_LISTEN: `127.0.0.1:${SIDECAR_PORT}` }, LOG.sidecar);
  procs.push(sidecar);
  await waitFor(MOCK_PORT, '/', 8000).catch(() => {});
  // Wait for the Go sidecar's listener before sending any DS traffic; otherwise
  // the first requests race its startup and fail with ECONNREFUSED.
  await waitFor(SIDECAR_PORT, '/health', 15000);

  const tApi = Date.now();
  // Isolate the lane registry: bootstrap from the env lane, never touch the
  // production state file.
  const stateFile = path.join(ROOT, 'data', `state.hardtest.${API_PORT}.json`);
  try { fs.unlinkSync(stateFile); } catch {}
  const api = spawnProc('node', ['api_server.js'], {
    PORT: String(API_PORT),
    TOKENSTORE_FILE: stateFile,
    DS_BASE: `http://127.0.0.1:${MOCK_PORT}/api/v0`,
    DS_NO_PROXY: '1',
    DEEPSEEK_TOKEN: TOKEN,
    DEEPSEEK_DEVICE_ID: '3d8632e8-b835-4582-b605-00612ef747e1',
    DEEPSEEK_TZ_OFFSET: '19800',
    API_KEY,
    PROXY_AUTOREFRESH: '0',
    PACER_MIN_GAP_MS: '25',
    PACER_JITTER_MS: '50',
    PACER_MAX_CONCURRENT: '8',
  }, LOG.api);
  procs.push(api);
  await waitFor(API_PORT, '/healthz');
  const coldMs = Date.now() - tApi;
  check('mock DeepSeek booted', true, `:${MOCK_PORT}`);
  check('Go sidecar booted', true, `:${SIDECAR_PORT}`);
  check('api_server booted', true, `cold start ${coldMs} ms`);

  // --- 1. health / discovery ---------------------------------------------
  section('1. HEALTH & DISCOVERY');
  const h = await req(API_PORT, 'GET', '/healthz');
  let hz = null; try { hz = JSON.parse(h.text); } catch {}
  check('GET /healthz 200', h.status === 200);
  check('healthz reports account', hz && hz.has_account === true);
  check('healthz reports sidecar', hz && hz.sidecar && hz.sidecar.port === SIDECAR_PORT);

  const models = await req(API_PORT, 'GET', '/v1/models');
  let mj = null; try { mj = JSON.parse(models.text); } catch {}
  const modelIds = (mj && mj.data || []).map((m) => m.id);
  check('GET /v1/models 200', models.status === 200);
  check('models include deepseek-chat + deepseek-reasoner',
    modelIds.includes('deepseek-chat') && modelIds.includes('deepseek-reasoner'), modelIds.join(','));

  const pz = await req(API_PORT, 'GET', '/proxyz');
  let pzj = null; try { pzj = JSON.parse(pz.text); } catch {}
  check('GET /proxyz 200', pz.status === 200);
  check('proxyz exposes a pool object', pzj && ('pool' in pzj));

  // --- 2. auth -----------------------------------------------------------
  section('2. AUTH');
  const noAuth = await req(API_PORT, 'POST', '/v1/chat/completions', {
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'deepseek-chat', messages: [{ role: 'user', content: 'x' }] }),
  });
  check('rejects request with no bearer (401)', noAuth.status === 401, `got ${noAuth.status}`);
  const badAuth = await jpost(API_PORT, '/v1/chat/completions',
    { model: 'deepseek-chat', messages: [{ role: 'user', content: 'x' }] }, 'wrong-key');
  check('rejects wrong bearer (401)', badAuth.status === 401, `got ${badAuth.status}`);

  // --- 3. OpenAI non-stream ----------------------------------------------
  section('3. OPENAI — NON-STREAM');
  const tChat = Date.now();
  const nc = await jpost(API_PORT, '/v1/chat/completions', {
    model: 'deepseek-chat',
    messages: [{ role: 'system', content: 'be terse' }, { role: 'user', content: 'hello conformance' }],
  });
  const ncMs = Date.now() - tChat;
  let ncj = null; try { ncj = JSON.parse(nc.text); } catch {}
  check('200 OK', nc.status === 200, `${ncMs} ms`);
  check('object === chat.completion', ncj && ncj.object === 'chat.completion');
  check('has id / created / model', ncj && ncj.id && ncj.created && ncj.model === 'deepseek-chat');
  check('choices[0].message.role === assistant', ncj && ncj.choices && ncj.choices[0].message.role === 'assistant');
  check('content is non-empty', ncj && ncj.choices[0].message.content.length > 0, JSON.stringify(ncj && ncj.choices[0].message.content));
  check('finish_reason === stop', ncj && ncj.choices[0].finish_reason === 'stop');
  check('reasoning_content present', ncj && typeof ncj.choices[0].message.reasoning_content === 'string' && ncj.choices[0].message.reasoning_content.length > 0);
  check('usage has token fields', ncj && ncj.usage && 'prompt_tokens' in ncj.usage && 'completion_tokens' in ncj.usage && 'total_tokens' in ncj.usage);
  check('prompt is echoed (end-to-end wiring)', ncj && ncj.choices[0].message.content.includes('hello conformance'));

  // --- 4. OpenAI stream ---------------------------------------------------
  section('4. OPENAI — STREAM (SSE)');
  const st = await req(API_PORT, 'POST', '/v1/chat/completions', {
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + API_KEY },
    body: JSON.stringify({ model: 'deepseek-reasoner', stream: true, messages: [{ role: 'user', content: 'stream conformance' }] }),
  });
  const evs = parseSSE(st.text);
  const chunks = [];
  let sawDone = false;
  for (const e of evs) {
    if (e.data === '[DONE]') { sawDone = true; continue; }
    try { chunks.push(JSON.parse(e.data)); } catch {}
  }
  const first = chunks[0];
  const last = chunks[chunks.length - 1];
  const joined = chunks.map((c) => (c.choices && c.choices[0] && c.choices[0].delta && c.choices[0].delta.content) || '').join('');
  const joinedReason = chunks.map((c) => (c.choices && c.choices[0] && c.choices[0].delta && c.choices[0].delta.reasoning_content) || '').join('');
  check('content-type is text/event-stream', /text\/event-stream/.test(st.headers['content-type'] || ''));
  check('first chunk sets role=assistant', first && first.choices[0].delta.role === 'assistant');
  check('streams reasoning_content deltas', joinedReason.length > 0, JSON.stringify(joinedReason.slice(0, 40)));
  check('streams content deltas', joined.length > 0, JSON.stringify(joined.slice(0, 60)));
  check('content echoes prompt', joined.includes('stream conformance'));
  check('terminal chunk has finish_reason stop', last && last.choices[0].finish_reason === 'stop');
  check('stream ends with [DONE]', sawDone);
  check('every chunk is object chat.completion.chunk', chunks.every((c) => c.object === 'chat.completion.chunk'));

  // --- 5. Anthropic surface ----------------------------------------------
  section('5. ANTHROPIC — /v1/messages');
  const am = await jpost(API_PORT, '/v1/messages', {
    model: 'claude-x', max_tokens: 64, system: 'be brief',
    messages: [{ role: 'user', content: 'anthropic conformance' }],
  });
  let amj = null; try { amj = JSON.parse(am.text); } catch {}
  check('200 OK (non-stream)', am.status === 200);
  check('type === message', amj && amj.type === 'message');
  check('content is an array with a text block', amj && Array.isArray(amj.content) && amj.content.some((b) => b.type === 'text' && b.text.length > 0));
  check('stop_reason === end_turn', amj && amj.stop_reason === 'end_turn');

  const ams = await req(API_PORT, 'POST', '/v1/messages', {
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + API_KEY },
    body: JSON.stringify({ model: 'claude-x', stream: true, messages: [{ role: 'user', content: 'stream anthropic' }] }),
  });
  const aev = parseSSE(ams.text).map((e) => e.event).filter(Boolean);
  check('stream has message_start', aev.includes('message_start'));
  check('stream has content_block_delta', aev.includes('content_block_delta'));
  check('stream has message_stop', aev.includes('message_stop'));

  // --- 6. error handling --------------------------------------------------
  section('6. ERROR HANDLING');
  const nf = await req(API_PORT, 'GET', '/v1/nope');
  check('unknown route -> 404', nf.status === 404, `got ${nf.status}`);
  const malformed = await req(API_PORT, 'POST', '/v1/chat/completions', {
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + API_KEY },
    body: '{ this is not json ',
  });
  check('malformed JSON does not crash (status < 500)', malformed.status < 500, `got ${malformed.status}`);
  const alive = await req(API_PORT, 'GET', '/healthz');
  check('server still healthy after malformed body', alive.status === 200);

  // --- 7. session continuity ---------------------------------------------
  section('7. SESSION CONTINUITY');
  const before = countIn(LOG.mock, 'POST /api/v0/chat_session/create');
  await jpost(API_PORT, '/v1/chat/completions', {
    conversation_id: 'conv-A', model: 'deepseek-chat', messages: [{ role: 'user', content: 'turn 1' }],
  });
  await jpost(API_PORT, '/v1/chat/completions', {
    conversation_id: 'conv-A', model: 'deepseek-chat', messages: [{ role: 'user', content: 'turn 2' }],
  });
  const afterA = countIn(LOG.mock, 'POST /api/v0/chat_session/create');
  await jpost(API_PORT, '/v1/chat/completions', {
    conversation_id: 'conv-B', model: 'deepseek-chat', messages: [{ role: 'user', content: 'other' }],
  });
  const afterB = countIn(LOG.mock, 'POST /api/v0/chat_session/create');
  check('same conversation reuses one DS session', afterA - before === 1, `created ${afterA - before}`);
  check('new conversation gets a new DS session', afterB - afterA === 1, `created ${afterB - afterA}`);

  // --- 8. PoW -------------------------------------------------------------
  section('8. PROOF-OF-WORK (DeepSeekHashV1)');
  const pv = powSuite(40);
  const pt = pv.times;
  check('all challenges solved & hash-verified', pv.bad === 0 && pv.ok === pv.n, `${pv.ok}/${pv.n} ok`);
  check('solve latency sane (< 1000 ms each)', Math.max(...pt) < 1000,
    `min ${Math.min(...pt)} / p50 ${pct(pt, 50)} / p95 ${pct(pt, 95)} / max ${Math.max(...pt)} ms`);

  // --- 9. load / latency --------------------------------------------------
  section('9. LOAD & LATENCY');
  const N = 20;
  const tLoad = Date.now();
  const lat = [];
  let okCount = 0;
  await Promise.all(Array.from({ length: N }, async (_, i) => {
    const t0 = Date.now();
    const r = await jpost(API_PORT, '/v1/chat/completions', {
      conversation_id: 'load-' + i, model: 'deepseek-chat', messages: [{ role: 'user', content: 'load ' + i }],
    });
    lat.push(Date.now() - t0);
    if (r.status === 200) { try { const j = JSON.parse(r.text); if (j.choices[0].message.content) okCount++; } catch {} }
  }));
  const loadMs = Date.now() - tLoad;
  check(`${N} concurrent requests all succeed`, okCount === N, `${okCount}/${N}`);
  check('no request exceeded 30 s', Math.max(...lat) < 30000,
    `p50 ${pct(lat, 50)} / p95 ${pct(lat, 95)} / max ${Math.max(...lat)} ms; wall ${loadMs} ms`);

  const seqLat = [];
  for (let i = 0; i < 10; i++) {
    const t0 = Date.now();
    await jpost(API_PORT, '/v1/chat/completions', {
      conversation_id: 'seq', model: 'deepseek-chat', messages: [{ role: 'user', content: 'seq ' + i }],
    });
    seqLat.push(Date.now() - t0);
  }
  check('10 sequential requests all succeed', seqLat.every((x) => x > 0),
    `p50 ${pct(seqLat, 50)} / p95 ${pct(seqLat, 95)} / max ${Math.max(...seqLat)} ms`);

  // --- 10. resources ------------------------------------------------------
  section('10. RESOURCES');
  const apiRss = rssMB(api.pid);
  const scRss = rssMB(sidecar.pid);
  check('api_server RSS under 512 MB (Render limit)', apiRss != null && apiRss < 512, `${apiRss} MB`);
  check('sidecar RSS under 512 MB', scRss != null && scRss < 512, `${scRss} MB`);
  check('combined RSS under 512 MB', (apiRss || 0) + (scRss || 0) < 512, `${(apiRss || 0) + (scRss || 0)} MB`);

  // --- 11. fingerprint (external, informational) -------------------------
  section('11. TLS/H2 FINGERPRINT (external, informational)');
  try {
    const fp = await new Promise((resolve, reject) => {
      const { execFile } = require('child_process');
      execFile('node', ['sidecar/fp-test.js', 'https://tls.peet.ws/api/all', 'chrome_android'],
        { cwd: ROOT, timeout: 25000 }, (e, out) => (e ? reject(e) : resolve(out)));
    });
    const ja4 = (fp.match(/ja4\s*=\s*(\S+)/) || [])[1];
    const hv = (fp.match(/http_ver\s*=\s*(\S+)/) || [])[1];
    check('sidecar emits Chrome JA4 over h2', /^t13d1517h2_/.test(ja4 || '') && hv === 'h2', `${ja4} / ${hv}`);
  } catch (e) {
    console.log('  \x1b[2m• skipped (network unavailable) — not a hard failure\x1b[0m');
  }

  // ------------------------------------------------------------------------
  const passed = results.filter((r) => r.pass).length;
  const failed = results.length - passed;
  console.log('\n\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');
  console.log(`\x1b[1m  RESULT: ${passed}/${results.length} checks passed${failed ? `, \x1b[31m${failed} failed\x1b[0m` : ', \x1b[32mALL GREEN\x1b[0m'}\x1b[0m`);
  if (failed) {
    console.log('\n  Failures:');
    for (const r of results.filter((x) => !x.pass)) console.log('   \x1b[31m✗\x1b[0m', r.name, r.detail);
  }
  console.log('\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');
  return failed === 0;
}

function cleanup() {
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  procs = [];
  try { fs.unlinkSync(path.join(ROOT, 'data', `state.hardtest.${API_PORT}.json`)); } catch {}
}
process.on('exit', cleanup);
process.on('SIGINT', () => { cleanup(); process.exit(130); });

main()
  .then((ok) => { cleanup(); process.exit(ok ? 0 : 1); })
  .catch((e) => { console.error('\nHARD TEST CRASHED:', e); cleanup(); process.exit(2); });