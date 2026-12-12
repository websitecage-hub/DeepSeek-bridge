#!/usr/bin/env node
/**
 * probe-token-survival.js — how long does a DeepSeek userToken actually live,
 * and what kills it?
 *
 *   node tools/probe-token-survival.js                     # poll only, every 30s
 *   node tools/probe-token-survival.js --exercise          # also do one real chat first
 *   node tools/probe-token-survival.js --interval 15 --max 240
 *
 * WHY THIS EXISTS
 *
 * The protocol is solved: a live token drives /chat/completion end to end and
 * returns real text (tools/probe-ds-chat.js proves it). What is NOT solved is
 * survival — a token captured at 03:44Z worked, produced "PONG" at ~08:07Z, and
 * was answering `code 40003` by 08:10Z. Three minutes, from this egress.
 *
 * The historical record has the same shape: a token installed at 21:28Z was
 * revoked by 21:32Z. So the failure is not our request chain — that works — it is
 * the account risk engine deciding who appears to be asking.
 *
 * This tool turns that into a measurement instead of an anecdote. Run it with
 * `--exercise` on a fresh token from a given egress, and you get: how long it
 * lived, and whether a real chat is what killed it.
 *
 * Exit codes: 0 it was still alive when the run ended, 3 it died, 2 setup error.
 */
'use strict';

const https = require('https');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const has = (n) => argv.includes('--' + n);

const CREDS = path.join(__dirname, '..', '.live-creds', 'deepseek.json');
const TOKEN = arg('token') || process.env.DEEPSEEK_TOKEN ||
  (fs.existsSync(CREDS) ? JSON.parse(fs.readFileSync(CREDS, 'utf8')).userToken : null);
const INTERVAL = Number(arg('interval', 30)) * 1000;
const MAX_S = Number(arg('max', 600));
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

if (!TOKEN) { console.error('no token: --token, DEEPSEEK_TOKEN, or ' + CREDS); process.exit(2); }

const ts = () => new Date().toISOString().slice(11, 19);
const elapsed = (a, b) => `${Math.round((b - a) / 1000)}s`;

function probe() {
  return new Promise((resolve) => {
    const r = https.request({
      host: 'chat.deepseek.com', path: '/api/v0/users/current', method: 'GET',
      headers: { accept: '*/*', authorization: 'Bearer ' + TOKEN, 'user-agent': UA,
                 referer: 'https://chat.deepseek.com/' },
    }, (s) => {
      const c = [];
      s.on('data', (k) => c.push(k));
      s.on('end', () => {
        let j = null; try { j = JSON.parse(Buffer.concat(c).toString()); } catch {}
        resolve({ status: s.statusCode, code: j && j.code, msg: j && j.msg });
      });
    });
    r.on('error', (e) => resolve({ status: 0, code: null, msg: e.message }));
    r.setTimeout(20000, () => { r.destroy(); resolve({ status: 0, code: null, msg: 'timeout' }); });
    r.end();
  });
}

(async () => {
  const t0 = Date.now();
  console.log('DeepSeek token survival');
  console.log(`  token     ${TOKEN.split('.').length === 3 ? 'JWT' : 'opaque ' + TOKEN.length + ' chars'}`);
  console.log(`  interval  ${INTERVAL / 1000}s   budget ${MAX_S}s`);
  console.log(`  exercise  ${has('--exercise') ? 'yes (one real chat first)' : 'no'}\n`);

  const first = await probe();
  console.log(`  ${ts()}  #0  code=${first.code}  ${first.code === 0 ? 'ALIVE' : 'DEAD — ' + first.msg}`);
  if (first.code !== 0) {
    console.log('\n  The token was already dead before this run started.');
    console.log('  A fresh token is the only fix; see tools/probe-ds-token.js to verify.');
    process.exit(3);
  }

  if (has('--exercise')) {
    console.log(`\n  ${ts()}  exercising the chat lane (session + pow + completion)…`);
    const r = spawnSync(process.execPath, [path.join(__dirname, 'probe-ds-chat.js'), '--prompt', arg('prompt', 'Reply with exactly: PONG')], { stdio: 'inherit' });
    console.log(`  ${ts()}  exercise exited ${r.status}  (elapsed ${elapsed(t0, Date.now())})`);
    const after = await probe();
    console.log(`  ${ts()}  post-exercise  code=${after.code}  ${after.code === 0 ? 'still ALIVE' : 'DEAD'}`);
    if (after.code !== 0) {
      console.log(`\n  VERDICT: a single real chat killed the token after ${elapsed(t0, Date.now())}.`);
      console.log('  That is the risk engine reacting to WHO is asking, not to the request.');
      process.exit(3);
    }
    console.log('\n  A real chat did NOT kill it. Continuing to poll.\n');
  }

  let n = 0;
  while (Date.now() - t0 < MAX_S * 1000) {
    await new Promise((r) => setTimeout(r, INTERVAL));
    n++;
    const p = await probe();
    const died = p.code !== 0;
    console.log(`  ${ts()}  #${n}  code=${p.code}  ${died ? 'DEAD — ' + p.msg : 'alive'}  (t+${elapsed(t0, Date.now())})`);
    if (died) {
      console.log(`\n  VERDICT: token died after ${elapsed(t0, Date.now())} from this egress.`);
      console.log('  Next: run the same test with a matched-region egress (PROXY_LIST) and compare.');
      process.exit(3);
    }
  }
  console.log(`\n  VERDICT: still alive after ${elapsed(t0, Date.now())}. Run longer with --max.`);
  process.exit(0);
})();
