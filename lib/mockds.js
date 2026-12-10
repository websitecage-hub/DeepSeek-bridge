#!/usr/bin/env node
/**
 * mockds.js — a fake chat.deepseek.com/api/v0 for offline end-to-end testing.
 * Issues REAL DeepSeekHashV1 challenges (so the client actually solves PoW),
 * validates the x-ds-pow-response header, and streams a JSON-Patch SSE body in
 * the documented format.
 *
 *   node lib/mockds.js [port]
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const { hashV1, verify } = require('./pow');

const PORT = Number(process.argv[2] || 9001);
const issued = new Map(); // challenge -> {salt, target_path, expire_at}
const sessions = new Map();
const trustedDevices = new Set();
const pendingCodes = new Map();
let hifSeq = 0;

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}
function biz(data) { return { code: 0, msg: '', data: { biz_code: 0, biz_msg: '', biz_data: data } }; }
function bizErr(code, msg) { return { code: 0, msg: '', data: { biz_code: code, biz_msg: msg, biz_data: {} } }; }
function issueToken() { return 'P1_' + crypto.randomBytes(9).toString('hex'); }
function stampHif(res) {
  hifSeq += 1;
  res.setHeader('x-hif-leim', 'leim-' + hifSeq);
  res.setHeader('x-hif-dliq', 'dliq-' + hifSeq);
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      // Keep the raw bytes: the encrypted envelope is binary, so a utf-8 string
      // round trip would destroy exactly the thing we want to inspect.
      req.rawBody = Buffer.concat(chunks);
      const d = req.rawBody.toString('utf8');
      try { resolve(d ? JSON.parse(d) : {}); } catch { resolve({}); }
    });
  });
}

// Observations for the test harness.
const REFRESH_OBS = [];
const STRICT_REFRESH = process.env.MOCK_DS_REFRESH_STRICT === '1';

const server = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  const body = await readBody(req);
  const auth = req.headers['authorization'] || '';
  stampHif(res);
  console.error(`[mockds] ${req.method} ${path} auth=${auth ? 'yes' : 'no'} pow=${req.headers['x-ds-pow-response'] ? 'yes' : 'no'}`);

  // ---- auth surface (mirrors the real web-client endpoints) ----------------
  if (path === '/api/v0/users/login') {
    const email = String(body.email || '');
    const password = String(body.password || '');
    const deviceId = String(body.device_id || '');
    if (password === 'wrong') return send(res, 401, bizErr(40002, 'invalid credentials'));
    if (/^hw/.test(email)) return send(res, 200, bizErr(14, 'device trust is hardware-bound'));
    if (/^mfa/.test(email) && !trustedDevices.has(deviceId)) {
      return send(res, 200, bizErr(7, 'verification code required'));
    }
    return send(res, 200, biz({ user_token: issueToken(), user: { email } }));
  }
  if (path === '/api/v0/users/mfa/send_code') {
    pendingCodes.set(String(body.email || ''), '123456');
    return send(res, 200, biz({ sent: true }));
  }
  if (path === '/api/v0/users/mfa/verify') {
    const email = String(body.email || '');
    if (String(body.code || '') !== pendingCodes.get(email)) return send(res, 400, bizErr(40002, 'bad verification code'));
    pendingCodes.delete(email);
    return send(res, 200, biz({ user_token: issueToken(), user: { email } }));
  }
  if (path === '/api/v0/users/mfa/trusted_device/register') {
    const deviceId = String(body.device_id || '');
    if (deviceId) trustedDevices.add(deviceId);
    return send(res, 200, biz({ trusted: !!deviceId }));
  }
  if (path === '/api/v0/auth_token/check_device') {
    return send(res, 200, biz({ trusted: trustedDevices.has(String(body.device_id || '')) }));
  }
  if (path === '/api/v0/users/current') {
    const bearer = auth.replace(/^Bearer\s+/i, '');
    if (!bearer) return send(res, 401, bizErr(40003, 'missing token'));
    if (bearer === 'P1_dead') return send(res, 401, bizErr(40003, 'token expired'));
    return send(res, 200, biz({ user: { email: 'mock@x' } }));
  }
  if (path === '/api/v0/users/refresh_token') {
    const bearer = auth.replace(/^Bearer\s+/i, '');
    if (!bearer) return send(res, 401, bizErr(40003, 'missing token'));
    const encKey = req.headers['x-request-encryption-key'] || null;
    const raw = req.rawBody || Buffer.alloc(0);
    let isJson = false;
    try { JSON.parse(raw.toString('utf8')); isJson = true; } catch {}
    REFRESH_OBS.push({
      hasEncryptionKey: !!encKey,
      encryptionKeyLenB64: encKey ? String(encKey).length : 0,
      bodyBytes: raw.length,
      bodyIsJson: isJson,
    });
    if (STRICT_REFRESH) {
      if (!encKey) {
        // Exactly what production did: 200, code 0, empty body, no token. The
        // call "succeeds" and yields nothing, which is why it went unnoticed.
        return send(res, 200, {});
      }
      if (isJson || raw.length === 0 || raw.length % 16 !== 0) {
        return send(res, 400, bizErr(40006, 'REQUEST_DECRYPT_FAILED'));
      }
      return send(res, 200, biz({ user_token: issueToken() }));
    }
    return send(res, 200, biz({ user_token: issueToken() }));
  }

  if (path === '/__state') {
    return send(res, 200, {
      refreshObservations: REFRESH_OBS,
      strictRefresh: STRICT_REFRESH,
      tokensIssued: sessions.size,
    });
  }

  if (path === '/api/v0/chat/create_pow_challenge') {
    // Mint a REAL DeepSeekHashV1 challenge, exactly like the server does:
    // pick a nonce k, set challenge = H(`${salt}_${expire_at}_${k}`).
    const difficulty = 144000;
    const salt = crypto.randomBytes(10).toString('hex');
    const expire_at = Date.now() + 300000;
    const k = crypto.randomInt(0, difficulty);
    const challenge = hashV1(`${salt}_${expire_at}_${k}`);
    const cfg = {
      algorithm: 'DeepSeekHashV1',
      challenge,
      salt,
      signature: crypto.randomBytes(32).toString('hex'),
      difficulty,
      expire_at,
      expire_after: 300000,
      target_path: body.target_path || '/api/v0/chat/completion',
    };
    issued.set(challenge, cfg);
    return send(res, 200, biz({ challenge: cfg }));
  }

  if (path === '/api/v0/chat_session/create') {
    const id = 'sess-' + crypto.randomBytes(8).toString('hex');
    sessions.set(id, { created: Date.now() });
    return send(res, 200, biz({ chat_session: { id, seq_id: 1, title: 'Mock' } }));
  }

  if (path === '/api/v0/file/upload_file') {
    const id = 'file-' + crypto.randomBytes(8).toString('hex');
    return send(res, 200, biz({ id, file_id: id, name: 'upload', size: Number(req.headers['content-length'] || 0) }));
  }

  if (path === '/api/v0/chat/completion') {
    if (!auth.startsWith('Bearer ')) return send(res, 401, { code: 40003, msg: 'auth', data: {} });
    if (auth.replace(/^Bearer\s+/i, '') === 'P1_dead') return send(res, 401, bizErr(40003, 'token expired'));
    const raw = req.headers['x-ds-pow-response'];
    if (!raw) return send(res, 400, { code: 40001, msg: 'pow required', data: {} });
    let decoded;
    try { decoded = JSON.parse(Buffer.from(raw, 'base64').toString('utf8')); } catch { return send(res, 400, { code: 40002, msg: 'bad pow', data: {} }); }
    const cfg = issued.get(decoded.challenge);
    if (!cfg || decoded.salt !== cfg.salt || decoded.signature !== cfg.signature) {
      return send(res, 400, { code: 40002, msg: 'pow mismatch', data: {} });
    }
    if (!verify({ salt: cfg.salt, expire_at: cfg.expire_at, answer: decoded.answer, challenge: cfg.challenge })) {
      console.error(`[mockds]   pow INVALID  answer=${decoded.answer}`);
      return send(res, 400, { code: 40002, msg: 'pow answer invalid', data: {} });
    }
    issued.delete(decoded.challenge);
    console.error(`[mockds]   pow VERIFIED  answer=${decoded.answer}  H(prefix+answer)=challenge ✅`);

    const prompt = body.prompt || '';
    // Emulates DeepSeek's one-live-generation refusal so the retry path can be
    // exercised offline: MOCK_BUSY_FIRST=<n> refuses the first n completions.
    const busy = global.__mockBusy = (global.__mockBusy == null)
      ? Number(process.env.MOCK_BUSY_FIRST || 0) : global.__mockBusy;
    if (busy > 0) {
      global.__mockBusy = busy - 1;
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'close' });
      res.write('event: error\n');
      res.write('data: ' + JSON.stringify({ type: 'error', content: 'A message is being generated, please try again later.', clear_response: true, finish_reason: 'parallel_chat_limit' }) + '\n\n');
      return res.end();
    }
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'close' });
    const emit = (event, obj) => { if (event) res.write(`event: ${event}\n`); res.write(`data: ${JSON.stringify(obj)}\n\n`); };
    const walk = [
      ['ready', { request_message_id: 11, response_message_id: 22 }],
      [null, { p: 'response/fragments', o: 'APPEND', v: [{ id: 1, type: 'THINK', content: '' }] }],
      [null, { p: 'response/fragments/0/content', o: 'APPEND', v: 'Let me think ' }],
      [null, { p: 'response/fragments/0/content', o: 'APPEND', v: 'about it.' }],
      [null, { p: 'response/fragments', o: 'APPEND', v: [{ id: 2, type: 'RESPONSE', content: '' }] }],
      [null, { p: 'response/fragments/1/content', o: 'APPEND', v: 'Hello' }],
      [null, { p: 'response/fragments/1/content', o: 'APPEND', v: ', you said: ' }],
      [null, { p: 'response/fragments/1/content', o: 'APPEND', v: prompt.slice(0, 40) }],
      [null, { p: 'response/fragments/1/content', o: 'APPEND', v: ` [think=${body.thinking_enabled ? 1 : 0},search=${body.search_enabled ? 1 : 0},model=${body.model_type},files=${(body.ref_file_ids || []).length},parent=${body.parent_message_id == null ? 'null' : body.parent_message_id}]` }],
      [null, { p: 'response/status', o: 'SET', v: 'FINISHED' }],
    ];
    let i = 0;
    const tick = () => {
      if (i >= walk.length) return res.end();
      const [ev, obj] = walk[i++];
      emit(ev, obj);
      setTimeout(tick, 30);
    };
    return tick();
  }

  return send(res, 404, { code: -1, msg: 'not found: ' + path, data: {} });
});

server.listen(PORT, '127.0.0.1', () => console.error(`[mockds] listening on http://127.0.0.1:${PORT}`));
