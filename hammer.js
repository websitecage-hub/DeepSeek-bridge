#!/usr/bin/env node
/**
 * hammer.js — realistic load / hammer test for agent & automation traffic.
 *
 * Unlike a plain burst, this models what agents actually do:
 *   - many persistent conversations (stable conversation_id per agent)
 *   - multi-turn continuity (parent_message_id chaining)
 *   - a mix of streaming and non-streaming calls
 *   - random web_search / deep_think toggles
 *   - sustained traffic for a duration (not one spike)
 * plus a peak burst to see the ceiling, and feature checks.
 *
 *   node hammer.js [agents] [durationSeconds]
 */
'use strict';

const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const MOCK_PORT = 9301;
const SIDECAR_PORT = 8792;
const API_PORT = 8381;
const API_KEY = 'hammer-key';
const AGENTS = Number(process.argv[2] || 16);
const DURATION_S = Number(process.argv[3] || 18);
const LOG = { mock: '/tmp/ham_mock.log', sidecar: '/tmp/ham_sidecar.log', api: '/tmp/ham_api.log' };
for (const f of Object.values(LOG)) { try { fs.unlinkSync(f); } catch {} }

const procs = [];
function spawnProc(cmd, args, env, log) {
  const fd = fs.openSync(log, 'a');
  const p = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', fd, fd] });
  procs.push(p); return p;
}
function cleanup() {
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  procs.length = 0;
  try { fs.unlinkSync(path.join(ROOT, 'data', `state.hammer.${API_PORT}.json`)); } catch {}
}
process.on('exit', cleanup);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rnd = (a, b) => a + Math.floor(Math.random() * (b - a + 1));

function req(port, method, p, { headers = {}, body = null, timeout = 90000 } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const h = { ...headers };
    if (body != null) h['content-length'] = Buffer.byteLength(body);
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, (res) => {
      let d = ''; res.on('data', (c) => (d += c));
      res.on('end', () => resolve({ status: res.statusCode, text: d, ms: Date.now() - t0 }));
    });
    r.on('error', reject);
    r.setTimeout(timeout, () => r.destroy(new Error('timeout')));
    if (body != null) r.write(body);
    r.end();
  });
}
function authHdr() { return { 'content-type': 'application/json', authorization: 'Bearer ' + API_KEY }; }
function chat(conv, content, extra = {}) {
  return req(API_PORT, 'POST', '/v1/chat/completions', {
    headers: authHdr(),
    body: JSON.stringify({ conversation_id: conv, model: 'deepseek-chat', messages: [{ role: 'user', content }], ...extra }),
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
function pct(a, p) { if (!a.length) return 0; const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]; }
function rssMB(pid) {
  try { const m = fs.readFileSync(`/proc/${pid}/status`, 'utf8').match(/VmRSS:\s+(\d+)\s+kB/); return m ? Math.round(Number(m[1]) / 1024) : null; } catch { return null; }
}
function bodyContent(t) { try { return JSON.parse(t).choices[0].message.content; } catch { return ''; } }
function streamContent(t) {
  let out = '';
  for (const block of t.split('\n\n')) {
    if (!block.includes('data:')) continue;
    const d = block.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).join('');
    if (d === '[DONE]') continue;
    try { const j = JSON.parse(d); const dd = j.choices && j.choices[0] && j.choices[0].delta; if (dd && dd.content) out += dd.content; } catch {}
  }
  return out;
}
function parentOf(content) { const m = content.match(/parent=([^\]]+)/); return m ? m[1] : null; }

// ---------------------------------------------------------------------------
async function main() {
  console.log('\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');
  console.log('\x1b[1m  ds_bridge_v2 — REALISTIC HAMMER (agents / automations)\x1b[0m');
  console.log(`\x1b[1m  ${AGENTS} agents · ${DURATION_S}s soak · mixed stream/toggles\x1b[0m`);
  console.log('\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');

  spawnProc('node', ['lib/mockds.js', String(MOCK_PORT)], {}, LOG.mock);
  const sc = spawnProc('./sidecar/ds-sidecar', [], { SIDECAR_LISTEN: `127.0.0.1:${SIDECAR_PORT}` }, LOG.sidecar);
  await waitFor(MOCK_PORT, '/').catch(() => {});
  // The Go sidecar is a separate process: without an explicit readiness probe
  // the first requests hit ECONNREFUSED and the feature/burst checks fail.
  await waitFor(SIDECAR_PORT, '/health', 15000);
  // Isolate the lane registry so the env lane is bootstrapped fresh and the
  // test never mutates the production state file.
  const stateFile = path.join(ROOT, 'data', `state.hammer.${API_PORT}.json`);
  try { fs.unlinkSync(stateFile); } catch {}
  const api = spawnProc('node', ['api_server.js'], {
    PORT: String(API_PORT), DS_BASE: `http://127.0.0.1:${MOCK_PORT}/api/v0`, DS_NO_PROXY: '1',
    TOKENSTORE_FILE: stateFile,
    SIDECAR: `127.0.0.1:${SIDECAR_PORT}`, DEEPSEEK_TOKEN: 'P1_hammer', DEEPSEEK_DEVICE_ID: 'x',
    API_KEY, PROXY_AUTOREFRESH: '0',
    PACER_MIN_GAP_MS: '0', PACER_JITTER_MS: '0', PACER_MAX_CONCURRENT: '4000',
  }, LOG.api);
  await waitFor(API_PORT, '/healthz');
  const rss0 = { api: rssMB(api.pid), sc: rssMB(sc.pid) };
  console.log(`\n  baseline RSS: api ${rss0.api} MB · sidecar ${rss0.sc} MB`);

  // --- feature checks -----------------------------------------------------
  console.log('\n\x1b[1m  FEATURES\x1b[0m');
  const caps = await req(API_PORT, 'GET', '/v1/capabilities');
  let cj = null; try { cj = JSON.parse(caps.text); } catch {}
  console.log(`  capabilities: ${caps.status === 200 && cj && cj.features && cj.features.web_search ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗\x1b[0m'}`);

  const opt = await chat('feat-1', 'options', { search: true, deep_think: true, file_ids: ['f1', 'f2'], model_type: 'expert' });
  const oc = bodyContent(opt.text);
  const optOk = /think=1/.test(oc) && /search=1/.test(oc) && /files=2/.test(oc) && /model=expert/.test(oc);
  console.log(`  search+deepthink+files+model_type: ${optOk ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗\x1b[0m'}  ${JSON.stringify(oc.slice(-64))}`);

  const up = await req(API_PORT, 'POST', '/v1/files', {
    headers: authHdr(),
    body: JSON.stringify({ filename: 'notes.txt', content_type: 'text/plain', content_base64: Buffer.from('hello agents').toString('base64') }),
  });
  let uj = null; try { uj = JSON.parse(up.text); } catch {}
  const uploadOk = up.status === 200 && uj && typeof uj.id === 'string' && uj.id.startsWith('file-');
  console.log(`  file upload -> id: ${uploadOk ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗\x1b[0m'}  ${uj && uj.id}`);

  // multi-turn continuity
  const t1 = await chat('feat-mt', 'turn one');
  const t2 = await chat('feat-mt', 'turn two');
  const p1 = parentOf(bodyContent(t1.text));
  const p2 = parentOf(bodyContent(t2.text));
  const mtOk = p1 === 'null' && p2 === '22';
  console.log(`  multi-turn parent chaining: ${mtOk ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗\x1b[0m'}  turn1 parent=${p1}, turn2 parent=${p2}`);

  // --- peak burst ---------------------------------------------------------
  console.log('\n\x1b[1m  PEAK BURST\x1b[0m');
  for (const n of [100, 300]) {
    const t0 = Date.now();
    const rs = await Promise.allSettled(Array.from({ length: n }, (_, i) => chat(`burst-${n}-${i}`, `burst ${i}`)));
    const wall = Date.now() - t0;
    let ok = 0; const lat = [];
    for (const r of rs) if (r.status === 'fulfilled' && r.value.status === 200 && bodyContent(r.value.text)) { ok++; lat.push(r.value.ms); }
    console.log(`  burst n=${String(n).padStart(3)}  ok=${String(ok).padStart(3)}/${n}  p50=${pct(lat, 50)} p95=${pct(lat, 95)} max=${Math.max(...lat, 0)}ms  wall=${wall}ms  ${(ok / (wall / 1000)).toFixed(1)} rps`);
  }

  // --- sustained agent soak ----------------------------------------------
  console.log(`\n\x1b[1m  SOAK — ${AGENTS} agents × ${DURATION_S}s\x1b[0m`);
  const end = Date.now() + DURATION_S * 1000;
  const lat = []; let ok = 0, fail = 0, streams = 0, streamOk = 0, turns = 0;
  const errs = {}; const parentViolations = [];
  const agentStats = [];

  async function agent(i) {
    const conv = `agent-${i}`;
    let successful = 0; let started = 0;
    while (Date.now() < end) {
      started++;
      turns++;
      const isStream = Math.random() < 0.3;
      const extra = { search: Math.random() < 0.3, deep_think: Math.random() < 0.4, stream: isStream };
      const t0 = Date.now();
      try {
        const r = await chat(conv, `agent ${i} turn ${started}`, extra);
        lat.push(Date.now() - t0);
        if (r.status === 200) {
          if (isStream) {
            streams++;
            if (r.text.includes('[DONE]')) { streamOk++; ok++; } else { fail++; errs['stream-no-done'] = (errs['stream-no-done'] || 0) + 1; }
            const p = parentOf(streamContent(r.text));
            if (started === 1 && successful === 0 && p !== 'null') parentViolations.push(`agent${i} t1 parent=${p}`);
            if (successful >= 1 && p !== '22') parentViolations.push(`agent${i} t${started} parent=${p}`);
          } else {
            const c = bodyContent(r.text);
            if (c) { ok++; } else { fail++; errs['empty'] = (errs['empty'] || 0) + 1; }
            const p = parentOf(c);
            if (successful === 0 && p !== 'null') parentViolations.push(`agent${i} t${started} parent=${p}`);
            if (successful >= 1 && p !== '22') parentViolations.push(`agent${i} t${started} parent=${p}`);
          }
          successful++;
        } else { fail++; errs['http-' + r.status] = (errs['http-' + r.status] || 0) + 1; }
      } catch (e) { fail++; errs['throw'] = (errs['throw'] || 0) + 1; }
      await sleep(rnd(80, 350)); // agent think-time
    }
    agentStats.push({ i, started, successful });
  }

  const soakT0 = Date.now();
  await Promise.all(Array.from({ length: AGENTS }, (_, i) => agent(i)));
  const soakWall = Date.now() - soakT0;

  const total = ok + fail;
  const rss1 = { api: rssMB(api.pid), sc: rssMB(sc.pid) };
  const health = await req(API_PORT, 'GET', '/healthz');
  let hz = null; try { hz = JSON.parse(health.text); } catch {}

  console.log(`  requests: ${total}   ok=${ok}  fail=${fail}   ${((ok / total) * 100).toFixed(1)}% success`);
  console.log(`  sustained: ${(ok / (soakWall / 1000)).toFixed(1)} req/s over ${soakWall}ms`);
  console.log(`  latency: p50=${pct(lat, 50)} p95=${pct(lat, 95)} p99=${pct(lat, 99)} max=${Math.max(...lat)} ms`);
  console.log(`  streams: ${streamOk}/${streams} completed with [DONE]`);
  console.log(`  multi-turn continuity: ${parentViolations.length === 0 ? '\x1b[32m✓ all agents chained\x1b[0m' : '\x1b[31m✗ ' + parentViolations.length + ' violations — ' + parentViolations.slice(0, 3).join('; ') + '\x1b[0m'}`);
  console.log(`  errors: ${JSON.stringify(errs)}`);
  console.log(`  post-load health: ${health.status === 200 && hz && hz.ok ? '\x1b[32mhealthy\x1b[0m' : '\x1b[31mUNHEALTHY\x1b[0m'}`);
  console.log(`  RSS: api ${rss1.api} MB (+${rss1.api - rss0.api}) · sidecar ${rss1.sc} MB (+${rss1.sc - rss0.sc}) · combined ${rss1.api + rss1.sc} MB`);

  const pass = optOk && uploadOk && mtOk && fail === 0 && parentViolations.length === 0 && health.status === 200 && streams === streamOk;
  console.log('\n\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');
  console.log(`  VERDICT: ${pass ? '\x1b[32mPASS — held up under realistic agent load\x1b[0m' : '\x1b[31mFAIL\x1b[0m'}`);
  console.log('\x1b[1m══════════════════════════════════════════════════════════════\x1b[0m');
  return pass;
}

main().then((ok) => { cleanup(); process.exit(ok ? 0 : 1); }).catch((e) => { console.error('CRASH:', e); cleanup(); process.exit(2); });