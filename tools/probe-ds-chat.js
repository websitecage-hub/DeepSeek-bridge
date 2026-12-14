#!/usr/bin/env node
/**
 * probe-ds-chat.js — the whole DeepSeek chat lane, live, against the real server.
 *
 *   node tools/probe-ds-chat.js                 # uses .live-creds/deepseek.json
 *   node tools/probe-ds-chat.js --token <tok>
 *   node tools/probe-ds-chat.js --prompt "say PONG" --thinking
 *
 * The handshake, in order, and every step is asserted rather than assumed:
 *
 *   1  GET  /api/v0/users/current              -> is the token alive (code 0)?
 *   2  POST /api/v0/chat/create_pow_challenge  -> a DeepSeekHashV1 challenge
 *   3  solve it offline                        -> answer, self-verified
 *   4  POST /api/v0/chat/completion            -> SSE, with X-DS-PoW-Response
 *
 * If this prints real assistant text, the lane works. That is the only thing
 * that proves it; everything else here is a step on the way.
 *
 * Note what is NOT needed: no login, no captcha, no AWS WAF token, no cookies.
 * `smidV2` and `x-device-id` are sent when available because identity
 * consistency is cheap, not because the chat lane demands them (measured: the
 * challenge endpoint answers identically with and without them).
 */
'use strict';

const https = require('https');
const fs = require('fs');
const path = require('path');
const dspow = require('../lib/dspow');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const has = (n) => argv.includes('--' + n);

const CREDS = path.join(__dirname, '..', '.live-creds', 'deepseek.json');

function loadCreds() {
  const c = fs.existsSync(CREDS) ? JSON.parse(fs.readFileSync(CREDS, 'utf8')) : {};
  return {
    tok: arg('token') || process.env.DEEPSEEK_TOKEN || c.userToken,
    deviceId: arg('device-id') || c.device_id || null,
    smidV2: arg('smid') || c.smidV2 || null,
    // The 89-char "B"+88 Shumei device id, which travels in the BODY of a
    // completion. Sending the wrong one says "this device changed".
    shumei: arg('shumei') || c.shumei_device_id || null,
    acceptLanguage: c.acceptLanguage || null,
    // The browser sends a full jar on every API call (smidV2, aws-waf-token,
    // ds_session_id). Sending the body's shumei_device_id while omitting the
    // matching smidV2 cookie is an inconsistency the browser never produces.
    cookies: c.cookies || null,
  };
}

const { tok: TOKEN, deviceId: DEVICE_ID, smidV2: SMID, shumei: SHUMEI, acceptLanguage: ACCEPT_LANG, cookies: COOKIES } = loadCreds();
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const HOST = 'chat.deepseek.com';

if (!TOKEN) { console.error('no token: pass --token or create ' + CREDS); process.exit(2); }

function call(method, p, body, headers = {}) {
  const data = body == null ? null : Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const base = {
      accept: '*/*', origin: 'https://chat.deepseek.com', referer: 'https://chat.deepseek.com/',
      'user-agent': UA,
      // The captured string, verbatim. A plausible-looking but different one is
      // a fingerprint tell, and the browser's is right there in the HAR.
      'accept-language': ACCEPT_LANG || 'en-IN,en-US;q=0.9,en;q=0.8',
      authorization: 'Bearer ' + TOKEN,
    };
    if (DEVICE_ID) base['x-device-id'] = DEVICE_ID;
    if (COOKIES) base.cookie = Object.entries(COOKIES).map(([k, v]) => `${k}=${v}`).join('; ');
    else if (SMID) base.cookie = 'smidV2=' + SMID;
    if (data) { base['content-type'] = 'application/json'; base['content-length'] = data.length; }
    const r = https.request({ host: HOST, path: p, method, headers: Object.assign(base, headers) }, (s) => {
      const chunks = [];
      s.on('data', (c) => chunks.push(c));
      s.on('end', () => resolve({ status: s.statusCode, headers: s.headers, raw: Buffer.concat(chunks) }));
    });
    r.on('error', reject);
    r.setTimeout(120000, () => { r.destroy(new Error('timeout')); });
    r.end(data);
  });
}

/** POST and collect the SSE frames into ordered events, without losing raw bytes. */
async function sse(p, body, headers = {}) {
  const data = Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const base = {
      accept: 'text/event-stream', origin: 'https://chat.deepseek.com',
      referer: 'https://chat.deepseek.com/', 'user-agent': UA,
      authorization: 'Bearer ' + TOKEN, 'content-type': 'application/json',
      'content-length': data.length,
    };
    if (DEVICE_ID) base['x-device-id'] = DEVICE_ID;
    if (COOKIES) base.cookie = Object.entries(COOKIES).map(([k, v]) => `${k}=${v}`).join('; ');
    else if (SMID) base.cookie = 'smidV2=' + SMID;
    const r = https.request({ host: HOST, path: p, method: 'POST', headers: Object.assign(base, headers) }, (s) => {
      let buf = '', text = '', events = [], done = false;
      s.on('data', (c) => {
        buf += c.toString('utf8');
        const lines = buf.split('\n');
        buf = lines.pop();
        for (const line of lines) {
          const t = line.trim();
          if (!t.startsWith('data:')) continue;
          const payload = t.slice(5).trim();
          if (payload === '[DONE]') { done = true; events.push({ kind: 'done' }); continue; }
          try {
            const d = JSON.parse(payload);
            events.push({ kind: 'json', type: d.p || d.type, op: d.o, data: d });
            // The first frame carries the whole response object; every later
            // content frame is a JSON-patch op: {p:"response/fragments/-1/content",
            // o:"APPEND", v:"..."} -- and long strings continue in frames with no
            // `p` at all, which inherit the previous op.
            if (d.v && d.v.response && d.v.response.fragments) {
              for (const f of d.v.response.fragments) if (f && typeof f.content === 'string') text += f.content;
            } else if (typeof d.v === 'string' && (d.o === 'APPEND' || d.o == null) && /content$/.test(String(d.p || 'content'))) {
              text += d.v;
            } else if (typeof d.v === 'string' && d.p == null) {
              text += d.v;
            }
          } catch { events.push({ kind: 'text', payload }); }
        }
      });
      s.on('end', () => resolve({ status: s.statusCode, headers: s.headers, text, events, done }));
    });
    r.on('error', reject);
    r.setTimeout(180000, () => { r.destroy(new Error('timeout')); });
    r.end(data);
  });
}

(async () => {
  const t0 = Date.now();
  console.log('DeepSeek chat lane, live  (no login, no captcha, no WAF token)\n');

  // ---- 1. is the token alive -------------------------------------------------
  const cur = await call('GET', '/api/v0/users/current');
  let cj = null; try { cj = JSON.parse(cur.raw.toString()); } catch {}
  const code = cj && cj.code;
  const user = cj && cj.data && cj.data.biz_data && (cj.data.biz_data.user || cj.data.biz_data);
  console.log(`1. token        HTTP ${cur.status}  code=${code}  ${code === 0 ? 'ALIVE' : (cj && cj.msg) || ''}`);
  if (code !== 0) { console.log('   a dead token cannot be fixed below; stopping.'); process.exit(3); }
  if (user) console.log(`   account      id=${user.id} email=${user.email}`);
  console.log(`   token shape  ${TOKEN.split('.').length === 3 ? 'JWT' : 'opaque ' + TOKEN.length + ' chars'}`);

  // ---- 1b. a session, because chat_session_id must be a UUID ----------------
  const csRes = await call('POST', '/api/v0/chat_session/create', {});
  let csId = null;
  try {
    const csj = JSON.parse(csRes.raw.toString());
    csId = csj.data.biz_data.chat_session.id;
  } catch {}
  if (!csId) { console.log(`1b. session      FAILED  HTTP ${csRes.status}  ${csRes.raw.toString().slice(0, 160)}`); process.exit(4); }
  console.log(`1b. session      ${csId}`);

  // ---- 2. mint the challenge -------------------------------------------------
  const target = '/api/v0/chat/completion';
  const chRes = await call('POST', '/api/v0/chat/create_pow_challenge', { target_path: target });
  let chj = null; try { chj = JSON.parse(chRes.raw.toString()); } catch {}
  let c = null;
  try { c = dspow.challengeFrom(chj, 'chat'); } catch {}
  if (!c) {
    console.log(`2. challenge    FAILED  HTTP ${chRes.status}  ${chRes.raw.toString().slice(0, 200)}`);
    process.exit(4);
  }
  console.log(`2. challenge    difficulty=${c.difficulty} expire_in=${Math.round((c.expire_at - Date.now()) / 1000)}s target=${c.target_path}`);
  console.log(`   salt=${c.salt}`);
  console.log(`   challenge=${c.challenge}`);

  // ---- 3. solve it -----------------------------------------------------------
  const s0 = Date.now();
  const answer = dspow.solve(c);
  const [hname, hval] = dspow.chatHeaders(c, answer);
  const ok = dspow.verify(c, answer);
  console.log(`3. solved       answer=${answer} in ${Date.now() - s0}ms  self-verified=${ok}`);
  if (!ok) { console.log('   refusing to send an answer that does not verify'); process.exit(5); }

  // ---- 4. chat ---------------------------------------------------------------
  const prompt = arg('prompt', 'Reply with exactly: PONG');
  const body = {
    chat_session_id: csId, parent_message_id: null, model_type: null,
    prompt, ref_file_ids: [],
    thinking_enabled: has('thinking'), search_enabled: has('search'),
    action: null, preempt: false,
  };
  // Required-shape identity field. Omit rather than send a malformed one.
  if (SHUMEI) {
    if (/^B[A-Za-z0-9+/]{86}==$/.test(SHUMEI)) body.shumei_device_id = SHUMEI;
    else console.log(`   WARNING: shumei id is ${SHUMEI.length} chars and not "B"+88 base64; omitting it`);
  } else {
    console.log('   WARNING: no shumei_device_id available; omitting it');
  }
  console.log(`4. chat         prompt=${JSON.stringify(prompt)}`);
  const r = await sse(target, body, { [hname]: hval });

  const kinds = {};
  for (const e of r.events) { const k = e.kind === 'json' ? (e.type || 'json') : e.kind; kinds[k] = (kinds[k] || 0) + 1; }

  console.log(`   HTTP ${r.status}  events=${r.events.length}  finished=${r.done}  ${Date.now() - t0}ms total`);
  console.log(`   event kinds: ${JSON.stringify(kinds)}`);
  if (r.text) {
    console.log('\n   assistant text:');
    console.log('   ' + JSON.stringify(r.text.slice(0, 800)));
    console.log('\n   VERDICT: the lane works end to end.');
  } else {
    console.log('\n   no assistant text. First few events:');
    for (const e of r.events.slice(0, 6)) console.log('   ' + JSON.stringify(e).slice(0, 220));
    console.log('\n   VERDICT: handshake reached the model but produced no text.');
    process.exit(6);
  }
})().catch((e) => { console.error('probe error:', (e && e.stack) || e); process.exit(1); });
