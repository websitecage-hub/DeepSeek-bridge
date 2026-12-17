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
// One source of truth for the encryption whitelist. The mock must enforce the
// same rule production does, or it validates implementations that cannot work.
const { encryptable } = require('./dsauth');

const PORT = Number(process.argv[2] || 9001);
const issued = new Map(); // challenge -> {salt, target_path, expire_at}
const sessions = new Map();
const trustedDevices = new Set();
const pendingCodes = new Map();
// Requests refused because they encrypted a body for a non-whitelisted path.
// Kept separate from REFRESH_OBS: a refused request never becomes an observation
// of the refresh endpoint, and conflating the two hides which is which.
const WHITELIST_REJECTIONS = [];
let hifSeq = 0;

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}
function biz(data) { return { code: 0, msg: '', data: { biz_code: 0, biz_msg: '', biz_data: data } }; }
function bizErr(code, msg) { return { code: 0, msg: '', data: { biz_code: code, biz_msg: msg, biz_data: {} } }; }
function issueToken() { return 'P1_' + crypto.randomBytes(9).toString('hex'); }

// Guest PoW, enforced the way production enforces it:
//   absent          -> {"code":40300,"msg":"Missing Header"}
//   wrong / replayed-> {"code":40301,"msg":"Invalid PoW Response"}
// `inner_used` in particular is easy to get wrong: a solved challenge is spent,
// and a client that retries with the same header gets 40301 forever.
const GUEST_DIFFICULTY = 2000;
const guestChallenges = new Map();     // salt -> { challenge, answer, expireAt, used }
const registeredEmails = new Set();    // so a second register of the same address is rejected
let LAST_COMPLETION_BODY = null;       // what the client really sent; /__state exposes it
const issuedEmailCodes = new Map();    // email -> code, set by create_email_verification_code

/**
 * Enforce the guest PoW header. Returns null when it is fine, or a
 * `{ status, body }` to send back when it is not.
 */
function checkGuestPow(req) {
  const raw = req.headers['x-ds-guest-pow-response'];
  if (!raw) {
    return { status: 200, body: { code: 40300, msg: 'Missing Header', data: null } };
  }
  let decoded;
  try { decoded = JSON.parse(Buffer.from(String(raw), 'base64').toString('utf8')); } catch {
    return { status: 200, body: { code: 40301, msg: 'Invalid PoW Response', data: null } };
  }
  const rec = decoded && guestChallenges.get(String(decoded.salt));
  if (!rec) return { status: 200, body: { code: 40301, msg: 'Invalid PoW Response', data: null } };
  if (rec.used) return { status: 200, body: { code: 40301, msg: 'Invalid PoW Response', data: null } };
  if (rec.expireAt <= Date.now()) {
    return { status: 200, body: { code: 40301, msg: 'Invalid PoW Response', data: null } };
  }
  if (Number(decoded.answer) !== rec.answer) {
    return { status: 200, body: { code: 40301, msg: 'Invalid PoW Response', data: null } };
  }
  if (Object.keys(decoded).length !== 2) {
    // Production wants exactly {salt, answer}; the bundle builds it that way.
    return { status: 200, body: { code: 40301, msg: 'Invalid PoW Response', data: null } };
  }
  rec.used = true;
  return null;
}

/**
 * Decide what production would say about a bearer token. Production says it in
 * the BODY, with HTTP 200 — never in the status.
 *
 *   40002 Missing Token      no Authorization header at all
 *   40003 Authorization Failed / INVALID_TOKEN   everything else that is not a
 *                            live token, including a well-formed but expired JWT
 *
 * Being permissive here is not harmless: a mock that calls any string a valid
 * session lets a client that trusts the HTTP status pass its tests and then
 * forward a dead token in production. This mock used to be exactly that.
 *
 * The `P1_*` namespace is reserved for test fixtures (real issued tokens are
 * `P1_<hex>` too); everything else must be a JWT with a future `exp`.
 */
function tokenVerdict(bearer) {
  if (!bearer) return 40002;
  if (bearer === 'P1_dead' || bearer === 'P1_expired') return 40003;
  if (/^P1_/.test(bearer)) return 0;                     // test fixture namespace
  const parts = bearer.split('.');
  if (parts.length !== 3) return 40003;                  // not a JWT at all
  try {
    let p = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    p += '='.repeat(-p.length % 4);
    const claims = JSON.parse(Buffer.from(p, 'base64').toString('utf8'));
    if (!claims.exp || Number(claims.exp) * 1000 <= Date.now()) return 40003;
    return 0;                                            // signature not verifiable here
  } catch { return 40003; }
}

function stampHif(res) {
  hifSeq += 1;
  res.setHeader('x-hif-leim', 'leim-' + hifSeq);
  res.setHeader('x-hif-dliq', 'dliq-' + hifSeq);
}

/**
 * Decrypt a request envelope, if the mock has been given a key to do it with.
 *
 * Without this the mock cannot read an encrypted login at all: `readBody` sees
 * binary, JSON.parse fails, and every encrypted login falls through to the
 * success branch. That is why the mock used to wave through bodies it could not
 * understand, and it is why the "B"-prefix rule was untestable offline.
 *
 * A real server decrypts; so does this one now. Set MOCK_DS_RSA_PRIVATE_KEY to a
 * PEM key and MOCK_DS_RSA_PUBLIC_KEY to its base64 SPKI (the client encrypts
 * with whichever key DS_LOGIN_PUBKEY names).
 *
 * The two failure modes stay distinct, as they are in production:
 *   not whitelisted  -> 40007 REQUEST_DECRYPT_NOT_ALLOWED  (never looked at)
 *   whitelisted, bad -> 40006 REQUEST_DECRYPT_FAILED       (tried and failed)
 */
let MOCK_PRIVATE_KEY = null;
if (process.env.MOCK_DS_RSA_PRIVATE_KEY) {
  try { MOCK_PRIVATE_KEY = crypto.createPrivateKey(process.env.MOCK_DS_RSA_PRIVATE_KEY); } catch { MOCK_PRIVATE_KEY = null; }
}

function decryptBody(raw, encKeyB64, priv) {
  const wrapped = Buffer.from(String(encKeyB64), 'base64');
  const keyiv = crypto.privateDecrypt(
    { key: priv, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, wrapped);
  const key = keyiv.subarray(0, 16);
  const iv = keyiv.subarray(16, 32);
  const d = crypto.createDecipheriv('aes-128-cbc', key, iv);
  const plain = Buffer.concat([d.update(raw), d.final()]);
  return JSON.parse(plain.toString('utf8'));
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
  let body = await readBody(req);
  const auth = req.headers['authorization'] || '';
  stampHif(res);
  console.error(`[mockds] ${req.method} ${path} auth=${auth ? 'yes' : 'no'} pow=${req.headers['x-ds-pow-response'] ? 'yes' : 'no'}`);

  // ---- encryption whitelist (the rule the mock used to be blind to) --------
  // Production decrypts a body ONLY for the 12 whitelisted paths and answers
  // 40007 REQUEST_DECRYPT_NOT_ALLOWED for anything else. This mock previously
  // accepted an encrypted body ANYWHERE, so it happily validated an
  // implementation that could never work against the real server: a test that
  // accepts everything tests nothing.
  const encKey = req.headers['x-request-encryption-key'];
  if (encKey && !encryptable(path)) {
    WHITELIST_REJECTIONS.push({ path, hadEncryptionKey: true, bodyBytes: (req.rawBody || Buffer.alloc(0)).length });
    return send(res, 200, bizErr(40007, 'REQUEST_DECRYPT_NOT_ALLOWED'));
  }
  // Whitelisted and encrypted: decrypt it, or say so. 40006 is a DIFFERENT
  // answer from 40007 and conflating them is how a crypto bug hides.
  if (encKey && encryptable(path)) {
    if (!MOCK_PRIVATE_KEY) {
      return send(res, 200, bizErr(40006, 'REQUEST_DECRYPT_FAILED (mock has no private key; set MOCK_DS_RSA_PRIVATE_KEY)'));
    }
    try {
      body = decryptBody(req.rawBody, encKey, MOCK_PRIVATE_KEY);
      body.__decrypted = true;
    } catch (e) {
      return send(res, 200, bizErr(40006, 'REQUEST_DECRYPT_FAILED'));
    }
  }

  // ---- auth surface (mirrors the real web-client endpoints) ----------------
  if (path === '/api/v0/users/login') {
    const email = String(body.email || '');
    const password = String(body.password || '');
    const deviceId = String(body.device_id || '');
    if (password === 'wrong') return send(res, 401, bizErr(40002, 'invalid credentials'));
    // The real rule, and it is one character: an encrypted (web) login must
    // carry device_id = "B" + <shumei id>. Without the prefix the server says
    // biz_code 11 RISK_DEVICE_DETECTED, which reads like a ban.
    if (req.headers['x-request-encryption-key'] && deviceId && !deviceId.startsWith('B')) {
      return send(res, 200, bizErr(11, 'RISK_DEVICE_DETECTED'));
    }
    if (/^hw/.test(email)) return send(res, 200, bizErr(14, 'device trust is hardware-bound'));
    // A registered trusted device answers 13 (signature required) rather than 14.
    if (/^sig/.test(email)) {
      if (trustedDevices.has(deviceId)) {
        return send(res, 200, bizErr(13, 'signature required'));
      }
      return send(res, 200, bizErr(13, 'signature required'));
    }
    if (/^mfa/.test(email) && !trustedDevices.has(deviceId)) {
      return send(res, 200, bizErr(14, 'verification code required'));
    }
    return send(res, 200, biz({ user_token: issueToken(), user: { email } }));
  }
  // Real MFA paths. These are the documented EXCEPTION to body encryption and
  // must be plaintext JSON.
  if (path === '/api/v0/users/mfa/create_verification_code') {
    pendingCodes.set(String(body.email || ''), '123456');
    return send(res, 200, biz({ sent: true }));
  }
  if (path === '/api/v0/users/mfa/check_verification_code') {
    const email = String(body.email || '');
    if (String(body.code || '') !== pendingCodes.get(email)) return send(res, 400, bizErr(40002, 'bad verification code'));
    pendingCodes.delete(email);
    return send(res, 200, biz({ user_token: issueToken(), user: { email } }));
  }
  // Trusted-device signature (biz_code 13 path). A real server verifies against
  // the public key registered with the device; here we assert the SHAPE, which
  // is what our client is responsible for: raw r||s, 64 bytes, base64.
  if (path === '/api/v0/users/mfa/verify_signature') {
    const sig = String(body.signature || '');
    let raw = null;
    try { raw = Buffer.from(sig, 'base64'); } catch {}
    if (!raw || raw.length !== 64) {
      return send(res, 200, bizErr(13, 'signature invalid: expected 64-byte r||s'));
    }
    const deviceId = String(body.device_id || '');
    if (deviceId) trustedDevices.add(deviceId);
    return send(res, 200, biz({ user_token: issueToken(), user: { email: 'signed@x' } }));
  }
  if (path === '/api/v0/users/mfa/trusted_device/register') {
    const deviceId = String(body.device_id || '');
    if (deviceId) trustedDevices.add(deviceId);
    return send(res, 200, biz({ trusted: !!deviceId }));
  }
  if (path === '/api/v0/users/create_guest_challenge') {
    // A REAL solvable challenge, not a random hex string. Generated in O(1) by
    // picking the answer first and hashing it, so the client still has to search
    // for it exactly as it does against production.
    //
    // This used to return random bytes nobody could solve, which meant the guest
    // PoW contract (present? correct? already used?) could not be exercised
    // offline at all. Same lesson as ever: a mock that cannot express the real
    // failure is not testing anything.
    const salt = crypto.randomBytes(10).toString('hex');
    const expireAt = Date.now() + 300000;
    const answer = 1 + Math.floor(Math.random() * (GUEST_DIFFICULTY - 1));
    const challenge = hashV1(`${salt}_${expireAt}_${answer}`);
    guestChallenges.set(salt, { challenge, answer, expireAt, used: false });
    return send(res, 200, biz({
      guest_challenge: {
        algorithm: 'DeepSeekHashV1', challenge, salt, difficulty: GUEST_DIFFICULTY,
        expire_at: expireAt, expire_after: 300000, target_path: body.target_path,
      },
    }));
  }
  if (path === '/api/v0/users/create_email_verification_code') {
    // Measured: production does NOT require the guest PoW header here (identical
    // answers with and without it), and it takes scenario=register or
    // scenario=reset_password but 422s on anything else.
    if (body.scenario !== 'register' && body.scenario !== 'reset_password') {
      return send(res, 422, { detail: [{ loc: 'body.scenario' }] });
    }
    const sv = body.shumei_verification;
    const missing = [];
    if (!sv || typeof sv !== 'object' || Array.isArray(sv)) missing.push({ loc: 'body.shumei_verification' });
    else {
      if (typeof sv.rid !== 'string') missing.push({ loc: 'body.shumei_verification.rid' });
      if (typeof sv.region !== 'string') missing.push({ loc: 'body.shumei_verification.region' });
    }
    if (missing.length) return send(res, 422, { detail: missing });
    if (body.scenario === 'reset_password') {
      return send(res, 200, bizErr(2, 'RECAPTCHA_VERIFY_FAILED'));
    }
    const email = String(body.email || '').toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      return send(res, 200, bizErr(3, 'INVALID_EMAIL_FORMAT'));
    }
    const code = String(crypto.randomInt(100000, 999999));
    issuedEmailCodes.set(email, code);
    return send(res, 200, biz({ send_window_secs: 60 }));
  }
  if (path === '/api/v0/users/register') {
    // The body shape and the failure ladder are both copied from live
    // measurements (docs/DEEPSEEK_AUTH_FLOW.md), so this can be exercised with
    // no network:
    //   no PoW header          -> 40300 Missing Header
    //   wrong/replayed answer  -> 40301 Invalid PoW Response
    //   wrong body             -> 422 listing the missing members
    //   everything right       -> biz_code 7 EMAIL_EXPIRED for a placeholder code
    const powFail = checkGuestPow(req);
    if (powFail) return send(res, powFail.status, powFail.body);

    const missing = [];
    for (const k of ['region', 'locale', 'device_id', 'os', 'payload']) {
      if (body[k] == null) missing.push({ loc: 'body.' + k });
    }
    const pl = body.payload || {};
    for (const k of ['email', 'email_verification_code', 'password']) {
      if (pl[k] == null) missing.push({ loc: 'body.payload.' + k });
    }
    if (missing.length) return send(res, 422, { detail: missing });

    const emails = registeredEmails;
    if (emails.has(String(pl.email).toLowerCase())) {
      return send(res, 200, bizErr(8, 'EMAIL_ALREADY_EXISTS'));
    }
    const want = issuedEmailCodes.get(String(pl.email).toLowerCase());
    if (!want || String(pl.email_verification_code) !== want) {
      // Production answers exactly this for a placeholder code, so the mock must
      // too: a mock that accepts "000000" would let a client that never reads the
      // mailbox look finished.
      return send(res, 200, bizErr(7, 'EMAIL_EXPIRED'));
    }
    emails.add(String(pl.email).toLowerCase());
    return send(res, 200, biz({ user_token: issueToken() }));
  }
  if (path === '/api/v0/auth_token/check_device') {
    return send(res, 200, biz({ trusted: trustedDevices.has(String(body.device_id || '')) }));
  }
  if (path === '/api/v0/users/current') {
    // Production answers HTTP 200 for ALL of these; the verdict is the top-level
    // `code`, never the status. This mock used to send 401, which made a client
    // that checks `res.ok` look correct against a server that would have told it
    // 200-OK-dead-token in the field. Same bug class as a mock that accepts
    // everything: it was teaching the wrong lesson.
    const bearer = auth.replace(/^Bearer\s+/i, '');
    const verdict = tokenVerdict(bearer);
    if (verdict === 40002) return send(res, 200, { code: 40002, msg: 'Missing Token', data: null });
    if (verdict !== 0) return send(res, 200, { code: 40003, msg: 'Authorization Failed', data: null });
    return send(res, 200, biz({ user: { email: 'mock@x', id: 'u_mock', status: 'active' } }));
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
      whitelistRejections: WHITELIST_REJECTIONS,
      strictRefresh: STRICT_REFRESH,
      tokensIssued: sessions.size,
      trustedDevices: [...trustedDevices],
      emailCodes: Object.fromEntries(issuedEmailCodes),
      lastCompletionBody: LAST_COMPLETION_BODY,
      guestPow: { issued: guestChallenges.size, used: [...guestChallenges.values()].filter((c) => c.used).length },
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
    LAST_COMPLETION_BODY = body ? Object.assign({}, body) : null;
    // Production returns HTTP 200 {"code":40003,"msg":"INVALID_TOKEN"} for BOTH a
    // missing and a malformed bearer, and it checks auth before the PoW header.
    const bearerTok = auth.replace(/^Bearer\s+/i, '');
    if (!auth.startsWith('Bearer ') || tokenVerdict(bearerTok) !== 0) {
      return send(res, 200, { code: 40003, msg: 'INVALID_TOKEN', data: null });
    }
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
