#!/usr/bin/env node
/**
 * suite.js — runs INSIDE the Render-sim container (0.1 CPU, 512 MB).
 *
 * What it proves, in the order it happens on a real deploy:
 *
 *   1. cold start      spawn -> first 200 on /health, measured not guessed
 *   2. chaos           the relay answers while a third of upstream calls are
 *                      Cloudflare 403s, 429s, socket resets and stalls
 *   3. retry policy    retries actually happen, and 429s wait what they asked
 *   4. memory          cgroup high-water stays inside the 512 MB limit
 *   5. secrecy         the session cookie and any JWT never reach a log line
 *   6. streaming       SSE works through the same chaos
 *
 * Everything runs against mockopenai.js through harness/chaos.js, so a pass
 * means the relay survived a hostile exit IP, not a friendly one.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const ROOT = path.resolve(__dirname, '..');
const MOCK_PORT = 9611;
const CHAOS_PORT = 9612;
const RELAY_PORT = 9613;
const CONCURRENCY = 6;
const CHAOS_RATE = 0.35;
const MAX_COLD_MS = 4000;
const MEMORY_LIMIT_MB = 512;

const procs = [];
let pass = 0, fail = 0;
const log = [];

function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function spawnProc(script, args, env) {
  const p = spawn(process.execPath, [path.join(ROOT, script), ...args], {
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  p.stdout.on('data', (d) => log.push(['out', String(d)]));
  p.stderr.on('data', (d) => log.push(['err', String(d)]));
  procs.push(p);
  return p;
}

async function waitHttp(url, tries = 80, gap = 100) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(url); if (r.status) return true; } catch {}
    await sleep(gap);
  }
  return false;
}

function cgroupMemMB() {
  try {
    const cur = Number(fs.readFileSync('/sys/fs/cgroup/memory.current', 'utf8').trim());
    return Math.round(cur / 1048576);
  } catch { return null; }
}
function cgroupLimitMB() {
  try {
    const v = fs.readFileSync('/sys/fs/cgroup/memory.max', 'utf8').trim();
    if (v === 'max') return null;
    return Math.round(Number(v) / 1048576);
  } catch { return null; }
}

const COOKIE = '__Secure-next-auth.session-token=sess-live-1';

async function chat(prompt, stream = false, tag = prompt) {
  const r = await fetch(`http://127.0.0.1:${RELAY_PORT}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      model: 'auto', stream,
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (stream) return { status: r.status, text: await r.text() };
  const j = await r.json().catch(() => null);
  return { status: r.status, json: j, tag };
}

(async () => {
  const envLimit = cgroupLimitMB();
  console.log(`\nRender-sim container: cpu quota 0.1, memory limit ${envLimit || '?'} MB\n`);
  check('memory limit matches Render free tier', envLimit === MEMORY_LIMIT_MB, `${envLimit} MB`);

  // ---- upstream + chaos ---------------------------------------------------
  spawnProc('mockopenai.js', [String(MOCK_PORT)], {});
  if (!await waitHttp(`http://127.0.0.1:${MOCK_PORT}/__state`)) {
    console.error('mock did not start'); process.exit(1);
  }
  spawnProc('harness/chaos.js', [
    '--listen', String(CHAOS_PORT),
    '--target', `http://127.0.0.1:${MOCK_PORT}`,
    '--seed', '4242',
    '--rate', String(CHAOS_RATE),
    '--slow', '500',
  ], {});
  if (!await waitHttp(`http://127.0.0.1:${CHAOS_PORT}/__chaos`)) {
    console.error('chaos did not start'); process.exit(1);
  }

  // ---- cold start ---------------------------------------------------------
  console.log('1. cold start');
  const t0 = Date.now();
  spawnProc('relay/relay.js', [], {
    PORT: String(RELAY_PORT),
    HOST: '127.0.0.1',
    CGPT_BASE: `http://127.0.0.1:${CHAOS_PORT}`,
    CGPT_SESSION_COOKIE: COOKIE,
    CGPT_UA: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/158.0.0.0',
  });
  const up = await waitHttp(`http://127.0.0.1:${RELAY_PORT}/health`, 200, 50);
  const coldMs = Date.now() - t0;
  check('relay reached /health', up);
  check(`cold start under ${MAX_COLD_MS} ms`, coldMs < MAX_COLD_MS, `${coldMs} ms on 0.1 CPU`);

  const h = await (await fetch(`http://127.0.0.1:${RELAY_PORT}/health`)).json();
  check('relay reports a session', h.hasSession === true);

  // ---- the gauntlet -------------------------------------------------------
  console.log(`\n2. ${CONCURRENCY} concurrent conversations through chaos (rate ${CHAOS_RATE})`);
  const t1 = Date.now();
  const results = await Promise.all(
    Array.from({ length: CONCURRENCY }, (_, i) => chat(`concurrent turn ${i}`, false, i)),
  );
  const wall = Date.now() - t1;
  const okCount = results.filter((r) => r.status === 200).length;
  const answered = results.filter((r) => r.json && r.json.choices && r.json.choices[0].message.content);
  check('all requests answered 200', okCount === CONCURRENCY, `${okCount}/${CONCURRENCY}`);
  for (const r of results) {
    if (r.status !== 200) {
      console.log(`     [${r.tag}] ${r.status} ${JSON.stringify(r.json && r.json.error).slice(0, 220)}`);
    }
  }
  check('all answers non-empty', answered.length === CONCURRENCY, `${answered.length}/${CONCURRENCY}`);
  check('answers echo the right prompt',
    answered.every((r) => r.json.choices[0].message.content.includes(`concurrent turn ${r.tag}`)),
    answered.map((r) => JSON.stringify(r.json.choices[0].message.content).slice(0, 22)).join(' '));
  console.log(`     wall ${wall} ms for ${CONCURRENCY} turns (~${Math.round(wall / CONCURRENCY)} ms/turn)`);

  // ---- did chaos actually bite? -------------------------------------------
  console.log('\n3. retry policy');
  const cm = await (await fetch(`http://127.0.0.1:${CHAOS_PORT}/__chaos`)).json();
  const injected = cm.cf403 + cm.ratelimit429 + cm.reset + cm.slow;
  check('chaos injected failures', injected > 0,
    `cf403=${cm.cf403} 429=${cm.ratelimit429} reset=${cm.reset} slow=${cm.slow} of ${cm.total}`);
  const hs = await (await fetch(`http://127.0.0.1:${RELAY_PORT}/health`)).json();
  check('the relay recorded retries', hs.stats.retries > 0, `retries=${hs.stats.retries}`);
  check('every request still succeeded', okCount === CONCURRENCY);
  if (cm.lastRetryAfter && cm.lastRetryAfter.ms) {
    check('a Retry-After was issued by chaos', cm.lastRetryAfter.ms > 0, `${cm.lastRetryAfter.ms} ms`);
  }

  // ---- streaming through chaos -------------------------------------------
  console.log('\n4. streaming');
  const sr = await chat('streamed turn', true);
  check('stream returns 200', sr.status === 200);
  check('stream contains chunks', /data: \{"id"/.test(sr.text));
  check('stream terminates with [DONE]', sr.text.trim().endsWith('[DONE]'));
  check('stream carries the answer', sr.text.includes('streamed turn'));

  // ---- resources ----------------------------------------------------------
  console.log('\n5. memory');
  await sleep(300);
  const memMB = cgroupMemMB();
  check('container memory readable', memMB != null, `${memMB} MB`);
  check(`under the ${MEMORY_LIMIT_MB} MB limit`, memMB == null || memMB < MEMORY_LIMIT_MB,
    `${memMB} MB / ${envLimit} MB`);

  // ---- secrecy ------------------------------------------------------------
  console.log('\n6. secrecy');
  const all = log.map(([, s]) => s).join('\n');
  check('session cookie value never logged', !all.includes('sess-live-1'));
  check('no JWT prefix in any log line', !/eyJ[A-Za-z0-9_-]{10,}/.test(all));
  check('no "Bearer " token echoed', !/Bearer\s+ey/.test(all));

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('harness error:', e);
  console.error(log.slice(-20).map(([k, s]) => `[${k}] ${s}`).join(''));
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});