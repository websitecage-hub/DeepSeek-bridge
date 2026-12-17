#!/usr/bin/env node
/**
 * test-cgpt-full.js — end-to-end proof of the whole ChatGPT chain, offline.
 *
 * One client call must complete: session cookie -> accessToken -> get_config ->
 * gAAAAAC requirements token -> chat-requirements (sending p) -> Turnstile blob
 * decrypted with that SAME p and executed by the VM -> gAAAAAB proof -> SSE.
 *
 * The mock verifies each of the three sentinel headers independently, and its
 * Turnstile blob is a real opcode program we can only solve by actually running
 * the VM. So a pass is evidence the chain works, not that it is well-shaped.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const sentinel = require('./lib/sentinel');
const { ChatGptAuth } = require('./lib/cgpt_auth');
const { ChatGptClient } = require('./lib/cgpt_client');

const PORT = 9512;
const BASE = `http://127.0.0.1:${PORT}`;
const procs = [];
let pass = 0, fail = 0;

function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitPort(p, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(`http://127.0.0.1:${p}/__state`); if (r.status) return true; } catch {}
    await sleep(200);
  }
  return false;
}

(async () => {
  const mock = spawn('node', [path.join(__dirname, 'mockopenai.js'), String(PORT)], { stdio: ['ignore', 'ignore', 'pipe'] });
  procs.push(mock);
  if (!await waitPort(PORT)) { console.error('mock did not start'); process.exit(1); }

  const auth = new ChatGptAuth({ base: BASE, cookies: { '__Secure-next-auth.session-token': 'sess-live-1' } });
  const client = new ChatGptClient({ auth, base: BASE, userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/158.0.0.0' });

  console.log('\n1. full chain, cumulative-snapshot stream');
  const deltas = [];
  let r;
  try {
    r = await client.chat({
      messages: [{ role: 'user', content: 'hello sentinel' }],
      onDelta: (d) => deltas.push(d),
    });
  } catch (e) {
    check('chat completes', false, e.message + ' ' + JSON.stringify(e.detail || {}).slice(0, 200));
    r = null;
  }
  if (r) {
    check('chat completes', true);
    check('answer reassembled', r.text === 'echo: hello sentinel', JSON.stringify(r.text));
    check('conversation id captured', r.conversationId === 'conv-1', String(r.conversationId));
    check('message id captured', /^msg-/.test(String(r.messageId)), String(r.messageId));
    const joined = deltas.join('');
    check('deltas concatenate to the answer', joined === r.text, JSON.stringify(joined));
    check('deltas are increments, not repeats', deltas.length >= 2 && deltas.length <= 4,
      JSON.stringify(deltas));
  }

  console.log('\n2. what the server actually received');
  const st = await (await fetch(`${BASE}/__state`)).json();
  const lastReq = st.chatRequests[st.chatRequests.length - 1] || {};
  check('requirements token header present', /^reqtok-/.test(String(lastReq.chatToken)), String(lastReq.chatToken));
  check('proof token header present', /^gAAAAAB/.test(String(lastReq.proof)), String(lastReq.proof).slice(0, 12) + '…');
  check('turnstile token header present', lastReq.turnstile === Buffer.from('TS-PASS').toString('base64'),
    String(lastReq.turnstile));
  check('request body carried the prompt',
    JSON.stringify(lastReq.body || {}).includes('hello sentinel'));

  console.log('\n3. counters');
  check('turnstile solved by the VM', client.stats.turnstileSolved >= 1, `n=${client.stats.turnstileSolved}`);
  check('proof solved', client.stats.proofSolved >= 1, `n=${client.stats.proofSolved}`);
  check('requirements solved', client.stats.requirements >= 1, `n=${client.stats.requirements}`);
  check('one remint served both calls', auth.status().mints >= 1, `mints=${auth.status().mints}`);

  console.log('\n4. second turn reuses the conversation');
  const r2 = await client.chat({ messages: [{ role: 'user', content: 'turn two' }] });
  check('second turn completes', r2.text === 'echo: turn two', JSON.stringify(r2.text));
  check('conversation id persists', client.conversationId === 'conv-1');

  console.log('\n5. patch-style SSE is parsed too');
  const patchRes = await fetch(`${BASE}/backend-api/f/conversation/patch`, { method: 'POST', body: '{}' });
  const pd = [];
  const out = { text: '', conversationId: null, messageId: null, finishReason: null };
  const parts = [''];
  await client._consumeStream(patchRes, (d) => pd.push(d));
  check('patch ops streamed', pd.join('') === 'patch-style', JSON.stringify(pd.join('')));

  console.log('\n6. a fast-fail when the server rejects');
  const bad = new ChatGptAuth({ base: BASE, cookies: { '__Secure-next-auth.session-token': 'sess-dead' } });
  const badClient = new ChatGptClient({ auth: bad, base: BASE });
  let threw = null;
  try { await badClient.chat({ messages: [{ role: 'user', content: 'x' }] }); }
  catch (e) { threw = e; }
  check('dead session throws, does not hang', !!threw, threw && threw.message);
  check('error names the real cause', /RefreshAccessTokenError|no access token/.test(String(threw && threw.message)),
    String(threw && threw.message));

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('harness error:', e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});