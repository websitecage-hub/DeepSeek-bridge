#!/usr/bin/env node
/**
 * test-cgpt.js — offline proof of the ChatGPT half.
 *
 * Proves, with no real account and no network:
 *   1. a session cookie remints an accessToken
 *   2. the token is cached (no redundant remints)
 *   3. the ROTATED session cookie NextAuth returns is absorbed
 *   4. a dead session answers 200/{error} and is reported as a failure, not
 *      mistaken for success
 *   5. the Sentinel requirements token solves the real challenge
 *   6. the Sentinel proof token is accepted by an INDEPENDENT verifier
 *   7. a tampered proof token is rejected
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const sentinel = require('./lib/sentinel');
const { ChatGptAuth } = require('./lib/cgpt_auth');

const PORT = 9502;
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
  const mock = spawn('node', [path.join(__dirname, 'mockopenai.js'), String(PORT)], { stdio: ['ignore', 'ignore', 'inherit'] });
  procs.push(mock);
  if (!await waitPort(PORT)) { console.error('mock did not start'); process.exit(1); }

  console.log('\n1. remint from a session cookie');
  const auth = new ChatGptAuth({ base: BASE, cookies: { '__Secure-next-auth.session-token': 'sess-live-1' } });
  check('session cookie detected', auth.hasSession);
  const r1 = await auth.token();
  check('minted an accessToken', r1.ok && !!r1.token, r1.ok ? `exp in ${Math.round(r1.expires - Date.now() / 1000)}s` : r1.reason);
  check('token looks like a JWT', (r1.token || '').split('.').length === 3);

  console.log('\n2. cache behaviour');
  const r2 = await auth.token();
  check('second call served from cache', r2.cached === true);
  const st = auth.status();
  check('exactly one remint so far', st.mints === 1, `mints=${st.mints}`);

  console.log('\n3. session cookie rotation');
  check('rotated cookie absorbed', auth.jar['__Secure-next-auth.session-token'] !== 'sess-live-1',
    `now ${auth.jar['__Secure-next-auth.session-token']}`);
  const r3 = await auth.token({ force: true });
  check('a forced remint works with the ROTATED cookie', r3.ok, r3.ok ? 'ok' : r3.reason);

  console.log('\n4. a dead session is not a success');
  const dead = new ChatGptAuth({ base: BASE, cookies: { '__Secure-next-auth.session-token': 'sess-dead' } });
  const rd = await dead.token();
  check('reported as failure', rd.ok === false, `reason=${rd.reason}`);
  check('reason is the real NextAuth error', rd.reason === 'RefreshAccessTokenError', String(rd.reason));
  check('a dead session has no accessToken', !dead.cache);

  console.log('\n5. no session cookie at all');
  const none = new ChatGptAuth({ base: BASE, cookies: {} });
  const rn = await none.token();
  check('refused without a cookie', rn.ok === false && rn.reason === 'no_session_cookie', String(rn.reason));

  console.log('\n6. Sentinel requirements token');
  const reqTok = sentinel.generateRequirementsToken({ userAgent: 'Mozilla/5.0 (test)' });
  check('solved the gAAAAAC challenge', reqTok.ok, `${reqTok.attempts} attempts, prefix ${reqTok.token.slice(0, 8)}`);
  check('verified by an independent check', sentinel.verifyToken(reqTok.token, reqTok.seed, '0fffff'));

  console.log('\n7. live round trip: requirements -> proof -> chat');
  const live = new ChatGptAuth({ base: BASE, cookies: { '__Secure-next-auth.session-token': 'sess-live-1' } });
  const tok = await live.token({ force: true });
  const reqRes = await fetch(`${BASE}/backend-api/sentinel/chat-requirements`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  const chal = await reqRes.json();
  check('got a real challenge from the mock', !!chal.proofofwork && chal.proofofwork.required === true);

  const proof = sentinel.generateProofToken({ ...chal.proofofwork, userAgent: 'Mozilla/5.0 (test)' });
  check('solved the gAAAAAB challenge', proof.ok, `${proof.attempts} attempts, prefix ${proof.token.slice(0, 8)}`);

  const chatRes = await fetch(`${BASE}/backend-api/f/conversation`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${tok.token}`,
      'openai-sentinel-chat-requirements-token': chal.token,
      'openai-sentinel-proof-token': proof.token,
    },
    body: JSON.stringify({ messages: [{ author: { role: 'user' }, content: { content_type: 'text', parts: ['hello sentinel'] } }] }),
  });
  const sse = await chatRes.text();
  check('chat accepted the proof', chatRes.status === 200, `status=${chatRes.status}`);
  // Assemble the deltas the way a real client does; the answer arrives split
  // across several SSE frames, so matching raw text would be the wrong test.
  const parts = [];
  for (const line of sse.split('\n')) {
    if (!line.startsWith('data: ')) continue;
    const d = line.slice(6).trim();
    if (d === '[DONE]') break;
    try {
      const j = JSON.parse(d);
      const c = j && j.v && j.v.message && j.v.message.content && j.v.message.content.parts;
      if (Array.isArray(c)) parts.push(c.join(''));
    } catch {}
  }
  const answer = parts.join('');
  check('streamed an answer', /echo: hello sentinel/.test(answer), JSON.stringify(answer));

  console.log('\n8. a tampered proof is rejected');
  const bad = sentinel.generateProofToken({ ...chal.proofofwork, userAgent: 'Mozilla/5.0 (test)' });
  const badToken = bad.token.slice(0, -4) + 'AAAA';
  const badRes = await fetch(`${BASE}/backend-api/f/conversation`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${tok.token}`,
      'openai-sentinel-chat-requirements-token': chal.token,
      'openai-sentinel-proof-token': badToken,
    },
    body: JSON.stringify({ messages: [] }),
  });
  check('tampered proof -> 400', badRes.status === 400, `status=${badRes.status}`);

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('harness error:', e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});
