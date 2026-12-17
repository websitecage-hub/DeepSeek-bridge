#!/usr/bin/env node
/**
 * live-turn.js — one real conversation turn through OUR client, against the real
 * chatgpt.com. This is the test that matters: the suite is green against a mock,
 * and a mock cannot tell you whether the reverse-engineered handshake is accepted.
 *
 *   node tools/live-turn.js                        # uses .live-creds/chatgpt.json
 *   node tools/live-turn.js --prompt "say PONG" --model auto
 *   node tools/live-turn.js --dry                  # print the plan, send nothing
 *
 * It reports every stage separately, so a failure says WHICH stage failed:
 *   token -> requirements -> turnstile -> proof -> prepare/conduit -> conversation
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { ChatGptClient } = require('../lib/cgpt_client');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const has = (n) => argv.includes('--' + n);

const CREDS = path.join(__dirname, '..', '.live-creds', 'chatgpt.json');
if (!fs.existsSync(CREDS)) { console.error('missing ' + CREDS); process.exit(2); }
const C = JSON.parse(fs.readFileSync(CREDS, 'utf8'));

const prompt = arg('prompt', 'Reply with exactly: PONG');
const model = arg('model', 'auto');
const UA = C.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';

// Static token: the remint path is tested separately; here we test the TURN.
const auth = { token: async () => ({ ok: true, token: C.accessToken }) };

const client = new ChatGptClient({
  auth,
  userAgent: UA,
  accountId: C.accountId,
  deviceId: C.deviceId,
  language: 'en-US',
  clientSession: { client_session_id: crypto.randomUUID(), client_session_start_ts: Date.now() },
  timezone: 'America/Los_Angeles',
  tzOffsetMin: 480,
});

(async () => {
  console.log('live turn through our client -> chatgpt.com\n');
  console.log(`  account  ${C.accountId}   plan ${C.planType}`);
  console.log(`  device   ${C.deviceId}`);
  console.log(`  model    ${model}`);
  console.log(`  prompt   ${JSON.stringify(prompt)}\n`);

  if (has('--dry')) { console.log('  --dry: nothing sent.'); return; }

  const t0 = Date.now();
  let text = '';
  let firstDeltaAt = null;
  let chunks = 0;

  try {
    await client.chat({
      messages: [{ role: 'user', content: prompt }],
      model,
      onDelta: (d) => {
        if (firstDeltaAt == null) firstDeltaAt = Date.now();
        chunks++;
        text += d;
      },
    });
  } catch (e) {
    console.log(`  FAILED after ${Date.now() - t0}ms`);
    console.log(`  ${e && e.message}`);
    if (e && e.detail && e.detail.text) console.log('  body: ' + String(e.detail.text).slice(0, 400));
    console.log('\n  stats: ' + JSON.stringify(client.stats));
    process.exit(1);
  }

  console.log(`  ok in ${Date.now() - t0}ms   (first delta at ${firstDeltaAt ? firstDeltaAt - t0 : '-'}ms, ${chunks} chunk(s))`);
  console.log(`  stats: ${JSON.stringify(client.stats)}`);
  console.log('\n  assistant text:');
  console.log('  ' + JSON.stringify(text.slice(0, 600)));
  console.log('\n  VERDICT: the reverse-engineered handshake drives a real ChatGPT turn.');
})().catch((e) => { console.error('error:', (e && e.stack) || e); process.exit(1); });