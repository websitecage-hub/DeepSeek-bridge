#!/usr/bin/env node
/**
 * probe-cgpt-live.js — READ-ONLY checks against the real chatgpt.com.
 *
 *   node tools/probe-cgpt-live.js            # /me + /models only
 *   node tools/probe-cgpt-live.js --turn     # ALSO does one real conversation turn
 *
 * The default does not send a message, does not consume quota, and does not
 * touch a conversation. It answers one question: is the captured accessToken
 * still alive, and does the real header set get through?
 *
 * Everything asserted here came out of a browser HAR (2026-12-14):
 *
 *   authorization                     Bearer <2098-char RS256 JWT, iss auth.openai.com>
 *   chatgpt-account-id                uuid, present on every /backend-api call
 *   oai-device-id / oai-did           the same uuid
 *   oai-language                      en-US
 *   oai-client-session                {"client_session_id":uuid,"client_session_start_ts":ms}
 *   x-conduit-token                   ES256 JWT, 60s life, from /f/conversation/prepare
 *
 * The token file is .live-creds/chatgpt.json (0600), written by extracting the
 * HAR. It is never committed.
 */
'use strict';

const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const CREDS = path.join(__dirname, '..', '.live-creds', 'chatgpt.json');
if (!fs.existsSync(CREDS)) {
  console.error('missing ' + CREDS + ' — extract it from a HAR first');
  process.exit(2);
}
const C = JSON.parse(fs.readFileSync(CREDS, 'utf8'));
const doTurn = process.argv.includes('--turn');

const UA = C.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
const SESSION = {
  client_session_id: crypto.randomUUID(),
  client_session_start_ts: Date.now(),
};

function headers(extra = {}) {
  const h = {
    accept: '*/*',
    'accept-language': 'en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7',
    authorization: 'Bearer ' + C.accessToken,
    'oai-device-id': C.deviceId,
    'oai-did': C.deviceId,
    'oai-language': 'en-US',
    'oai-client-session': JSON.stringify(SESSION),
    origin: 'https://chatgpt.com',
    referer: 'https://chatgpt.com/',
    'user-agent': UA,
    'sec-ch-ua': '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'sec-fetch-dest': 'empty',
    'sec-fetch-mode': 'cors',
    'sec-fetch-site': 'same-origin',
  };
  if (C.accountId) h['chatgpt-account-id'] = C.accountId;
  return Object.assign(h, extra);
}

function call(method, p, body, extra) {
  const data = body == null ? null : Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const h = headers(extra);
    if (data) { h['content-type'] = 'application/json'; h['content-length'] = data.length; }
    const r = https.request({ host: 'chatgpt.com', path: p, method, headers: h }, (s) => {
      const c = [];
      s.on('data', (k) => c.push(k));
      s.on('end', () => resolve({ status: s.statusCode, headers: s.headers, text: Buffer.concat(c).toString('utf8') }));
    });
    r.on('error', reject);
    r.setTimeout(30000, () => { r.destroy(new Error('timeout')); });
    r.end(data);
  });
}

(async () => {
  console.log('chatgpt.com, read-only\n');
  console.log(`  token     ${C.accessToken.length} chars, expires ${C.expiresAt}`);
  console.log(`  account   ${C.accountId}   plan ${C.planType || '?'}`);
  console.log(`  device    ${C.deviceId}\n`);

  const me = await call('GET', '/backend-api/me');
  let mj = null; try { mj = JSON.parse(me.text); } catch {}
  console.log(`  GET /backend-api/me      HTTP ${me.status}  ${mj ? (mj.email || mj.name || '') : me.text.slice(0, 120)}`);
  if (me.status === 401) {
    console.log('\n  VERDICT: token dead. Capture a fresh one.');
    process.exit(3);
  }
  if (me.status !== 200) {
    console.log('\n  VERDICT: unexpected status — headers may be wrong.');
    console.log('  body:', me.text.slice(0, 300));
    process.exit(4);
  }

  const models = await call('GET', '/backend-api/models?history_and_training_disabled=false');
  let md = null; try { md = JSON.parse(models.text); } catch {}
  const list = (md && md.models) || [];
  console.log(`  GET /backend-api/models  HTTP ${models.status}  ${list.length} model(s): ${list.slice(0, 6).map((m) => (m.slug || m.id)).join(', ')}`);

  const cat = await call('GET', '/backend-api/conversation/init', null);
  console.log(`  GET init                 HTTP ${cat.status}  ${cat.text.slice(0, 90).replace(/\s+/g, ' ')}`);

  if (!doTurn) {
    console.log('\n  VERDICT: alive, and the full real header set is accepted.');
    console.log('  (no message was sent; run with --turn to exercise one real conversation turn)');
    return;
  }

  console.log('\n  one real turn (this DOES consume quota)…');
  const reqs = await call('POST', '/backend-api/sentinel/chat-requirements', { p: '' });
  console.log(`  POST sentinel/chat-requirements  HTTP ${reqs.status}  ${reqs.text.slice(0, 160)}`);
  console.log('\n  stopping here: the sentinel/solve path needs the full client, not this probe.');
})().catch((e) => { console.error('probe error:', (e && e.stack) || e); process.exit(1); });