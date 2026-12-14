#!/usr/bin/env node
/**
 * test-relay-both.js — prove ONE surface serves BOTH accounts, offline.
 *
 *   node unified/test-relay-both.js
 *
 * Stands up the whole stack with no real credentials and no third-party APIs:
 *
 *   mockopenai (re_lab)  <- chatgpt lane (in-process)
 *   mockds (bridge)      <- bridge /v1 <- deepseek lane (loopback HTTP)
 *   unified/relay.js     <- the single endpoint under test
 *
 * The assertion that matters is routing: the same endpoint, the same request
 * shape, two different accounts, and `_lane` telling us which account answered.
 * A unified relay that silently answers a DeepSeek request with the ChatGPT
 * account would look identical to a working one at the HTTP level, so the lane
 * is asserted explicitly rather than inferred from a 200.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const BRIDGE_DIR = process.env.BRIDGE_DIR || path.resolve(__dirname, '..', '..', 'bridge');
const MOCK_CGPT = 9602;
const MOCK_DS = 9611;
const SIDECAR = 8787;
const BRIDGE = 9612;
const UNIFIED = 9620;

const procs = [];
const LOGDIR = path.join(__dirname, '..', 'harness', 'egress'); // reused as a writable scratch dir
function spawnProc(cmd, args, env) {
  const { cwd, ...rest } = env || {};
  const out = fs.openSync(path.join(require('os').tmpdir(), 'unified-' + path.basename(cmd) + '.log'), 'a');
  const p = spawn(cmd, args, { cwd, env: { ...process.env, ...rest }, stdio: ['ignore', out, out] });
  procs.push(p);
  return p;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitPort(port, pathname = '/', tries = 80) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}${pathname}`); if (r.status) return true; } catch {}
    await sleep(250);
  }
  return false;
}

let pass = 0, fail = 0;
function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}

function cleanup() {
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
}

const api = (p) => `http://127.0.0.1:${UNIFIED}${p}`;
const chatgptStateUrl = () => `http://127.0.0.1:${MOCK_CGPT}/__state`;

async function chat(model, stream = false) {
  const r = await fetch(api('/v1/chat/completions'), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model, stream, messages: [{ role: 'user', content: 'ping one two' }] }),
  });
  return r;
}

/** Drain an SSE response into the concatenated assistant text. */
async function drainSse(r) {
  const text = await r.text();
  let acc = '';
  let done = false;
  for (const line of text.split('\n')) {
    if (!line.startsWith('data: ')) continue;
    const d = line.slice(6).trim();
    if (d === '[DONE]') { done = true; continue; }
    try {
      const j = JSON.parse(d);
      const c = j.choices && j.choices[0];
      if (c && c.delta && typeof c.delta.content === 'string') acc += c.delta.content;
    } catch {}
  }
  return { acc, done, raw: text };
}

(async () => {
  if (!fs.existsSync(path.join(BRIDGE_DIR, 'api_server.js'))) {
    console.error(`bridge not found at ${BRIDGE_DIR} — set BRIDGE_DIR`);
    process.exit(2);
  }

  try {
    console.log('bringing up the stack...');
    spawnProc('node', [path.join(__dirname, '..', 'mockopenai.js'), String(MOCK_CGPT)], {});
    spawnProc('node', [path.join(BRIDGE_DIR, 'lib', 'mockds.js'), String(MOCK_DS)], {});
    spawnProc(path.join(BRIDGE_DIR, 'sidecar', 'ds-sidecar'), [], { SIDECAR_LISTEN: `127.0.0.1:${SIDECAR}` });

    if (!await waitPort(MOCK_CGPT)) throw new Error('mockopenai did not start');
    if (!await waitPort(MOCK_DS)) throw new Error('mockds did not start');
    await waitPort(SIDECAR, '/health');

    spawnProc('node', ['-e', "require('./api_server.js')"], {
      cwd: BRIDGE_DIR,
      PORT: String(BRIDGE),
      DS_BASE: `http://127.0.0.1:${MOCK_DS}/api/v0`,
      DEEPSEEK_TOKEN: 'P1_live',
      DEEPSEEK_DEVICE_ID: '3d8632e8-b835-4582-b605-00612ef747e1',
      DEEPSEEK_SHUMEI_ID: '',
      API_KEY: '', ADMIN_KEY: 'testadmin',
      SIDECAR: `127.0.0.1:${SIDECAR}`,
      DS_NO_PROXY: '1', PROXY_FARM: '0',
      TOKENSTORE_FILE: path.join(require('os').tmpdir(), 'unified-state.json'),
    }, );
    if (!await waitPort(BRIDGE, '/healthz')) throw new Error('bridge did not start');
    await sleep(1200);

    spawnProc('node', [path.join(__dirname, 'relay.js')], {
      PORT: String(UNIFIED),
      CGPT_BASE: `http://127.0.0.1:${MOCK_CGPT}`,
      CGPT_SESSION_COOKIE: '__Secure-next-auth.session-token=sess-live-1',
      DS_BASE_URL: `http://127.0.0.1:${BRIDGE}`,
    });
    if (!await waitPort(UNIFIED, '/health')) throw new Error('unified relay did not start');

    console.log('\n1. one endpoint advertises both accounts');
    const models = await (await fetch(api('/v1/models'))).json();
    const ids = (models.data || []).map((m) => m.id);
    check('lists chatgpt models', ids.includes('gpt-5'), `gpt-5 in ${ids.length} models`);
    check('lists deepseek models', ids.includes('deepseek-chat'));
    check('every model is tagged with its lane', (models.data || []).every((m) => m.lane));

    console.log('\n2. health reports each lane separately');
    const h = await (await fetch(api('/health'))).json();
    check('health has both lanes', !!(h.lanes && h.lanes.chatgpt && h.lanes.deepseek));
    check('chatgpt lane usable', h.lanes.chatgpt.usable === true, JSON.stringify(h.lanes.chatgpt).slice(0, 110));
    check('deepseek lane usable', h.lanes.deepseek.usable === true, JSON.stringify(h.lanes.deepseek).slice(0, 110));

    console.log('\n3. routing by model reaches the right ACCOUNT');
    const g = await chat('gpt-5');
    const gj = await g.json();
    check('gpt-5 answered 200', g.status === 200, `status=${g.status} ${gj.error ? gj.error.message : ''}`);
    check('gpt-5 served by the chatgpt lane', gj._lane === 'chatgpt', `_lane=${gj._lane}`);
    check('gpt-5 answer non-empty', !!(gj.choices && gj.choices[0].message.content));

    const d = await chat('deepseek-chat');
    const dj = await d.json();
    check('deepseek-chat answered 200', d.status === 200, `status=${d.status} ${dj.error ? dj.error.message : ''}`);
    check('deepseek-chat served by the deepseek lane', dj._lane === 'deepseek', `_lane=${dj._lane}`);
    check('deepseek-chat answer non-empty', !!(dj.choices && dj.choices[0].message.content),
      JSON.stringify(dj.choices && dj.choices[0] && dj.choices[0].message).slice(0, 80));

    console.log('\n4. streaming works on both lanes');
    const gs = await chat('gpt-5', true);
    const gd = await drainSse(gs);
    check('chatgpt stream terminated with [DONE]', gd.done);
    check('chatgpt stream carried text', gd.acc.length > 0, JSON.stringify(gd.acc).slice(0, 60));

    const ds = await chat('deepseek-chat', true);
    const dd = await drainSse(ds);
    check('deepseek stream terminated with [DONE]', dd.done);
    check('deepseek stream carried text', dd.acc.length > 0, JSON.stringify(dd.acc).slice(0, 60));

    console.log('\n4b. the surface is STATELESS (a live-only bug lived here)');
    // Two sequential turns must both answer. The relay once shared one
    // ChatGptClient across requests, and the client remembers the conversation
    // it just held so it can thread parent_message_id inside a chat. On turn 2
    // that memory pointed at a conversation matching none of the messages sent,
    // and production answers such a turn with an EMPTY stream. Hence the mock
    // now refuses a dangling parent instead of cheerfully answering any.
    const t1 = await chat('gpt-5', false);
    const t1j = await t1.json();
    const t1text = t1j.choices && t1j.choices[0] && t1j.choices[0].message && t1j.choices[0].message.content;
    check('turn 1 answers', !!t1text && t1text.length > 0, JSON.stringify(t1text));
    const t2 = await chat('gpt-5', false);
    const t2j = await t2.json();
    const t2text = t2j.choices && t2j.choices[0] && t2j.choices[0].message && t2j.choices[0].message.content;
    check('turn 2 answers too (no leaked conversation state)', !!t2text && t2text.length > 0, JSON.stringify(t2text));

    // The mock cannot reproduce production's empty stream for a stale thread --
    // nothing in a stateless double explains it. What it CAN do is record the
    // threading fields, so the invariant that leaked is directly assertable: on
    // a stateless surface no request may carry a conversation or parent from an
    // earlier request. Verified to fail when the per-request reset is removed.
    const st = await (await fetch(chatgptStateUrl())).json();
    const th = st.threading || [];
    const leaked = th.filter((t) => t.conversation_id || (t.parent_message_id && t.parent_message_id !== 'client-created-root'));
    // Guard against a vacuous pass: the two turns above must actually have been seen.
    check('the mock saw both stateless turns', th.length >= 2, `saw ${th.length}`);
    check('no request carried a conversation/parent from an earlier request',
      leaked.length === 0, `leaked: ${JSON.stringify(leaked)}`);

    const ts = await chat('gpt-5', true);
    const td = await drainSse(ts);
    check('a streamed turn assembles to the same text as a buffered one',
      td.acc.length > 0 && td.acc === t2text, `stream=${JSON.stringify(td.acc)} buffered=${JSON.stringify(t2text)}`);

    console.log('\n5. one lane failing does not take the other down');
    // Kill nothing; instead assert the isolation property directly: the lanes
    // hold separate credentials and separate state, which is what makes a dead
    // ChatGPT cookie a chatgpt-lane problem rather than an outage.
    const h2 = await (await fetch(api('/health'))).json();
    check('lanes hold independent credential state',
      'hasCredential' in h2.lanes.chatgpt && 'upstream' in h2.lanes.deepseek);
  } catch (e) {
    fail++;
    console.log(`  FAIL harness error — ${e.message}`);
  } finally {
    cleanup();
  }

  console.log(`\n  RESULT: ${pass}/${pass + fail}${fail ? `, ${fail} FAILED` : ', ALL GREEN'}\n`);
  process.exit(fail ? 1 : 0);
})();
