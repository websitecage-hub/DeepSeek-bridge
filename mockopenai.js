#!/usr/bin/env node
/**
 * mockopenai.js — a fake chatgpt.com for offline testing.
 *
 * Emulates the parts that actually matter to a relay, including the ones that
 * are easy to get wrong:
 *
 *   GET  /api/auth/session                       cookie -> accessToken
 *                                                ROTATES the session cookie
 *                                                answers 200 {} / {error:...}
 *                                                rather than 401 when dead
 *   POST /backend-api/sentinel/chat-requirements issues a real PoW challenge
 *   POST /backend-api/f/conversation             VERIFIES the PoW independently
 *                                                and streams SSE
 *
 * The PoW check is a genuine recomputation of SHA3-512(seed + body), so a
 * passing test means the client's proof is actually correct -- not merely that
 * it ran.
 *
 *   node mockopenai.js [port]
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const { verifyToken } = require('./lib/sentinel');

const PORT = Number(process.argv[2] || 9501);
const REQUIRE_DIFF = '0fffff';   // ~1/16, same shape as production
const PROOF_DIFF = '0fff';       // kept cheap so the suite stays fast

const SESSION_COOKIE = '__Secure-next-auth.session-token';

const state = {
  sessions: new Set(['sess-live-1']),   // valid session cookies
  rotated: 0,
  mints: 0,
  issued: new Map(),                    // seed -> {difficulty, kind}
  accessTokens: new Set(),
  chatRequests: [],
};

function send(res, code, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function fakeAccessToken() {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const header = b64({ alg: 'RS256', kid: 'mock' });
  const payload = b64({
    sub: 'user-mock', exp: Math.floor(Date.now() / 1000) + 3600,
    'https://api.openai.com/auth': { user_id: 'user-mock', chatgpt_plan_type: 'plus' },
  });
  return `${header}.${payload}.${crypto.randomBytes(32).toString('base64url')}`;
}

function cookiesOf(req) {
  const h = req.headers.cookie || '';
  const out = {};
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve) => {
    let d = '';
    req.on('data', (c) => (d += c));
    req.on('end', () => { try { resolve(d ? JSON.parse(d) : {}); } catch { resolve({}); } });
  });
}

const server = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  const body = req.method === 'POST' ? await readBody(req) : {};
  const jar = cookiesOf(req);
  process.stderr.write(`[mockopenai] ${req.method} ${path} session=${jar[SESSION_COOKIE] ? 'yes' : 'no'}\n`);

  // ---- session / remint ---------------------------------------------------
  if (path === '/api/auth/session') {
    const sess = jar[SESSION_COOKIE];
    if (!sess) return send(res, 200, {});
    if (!state.sessions.has(sess)) {
      // The real behaviour: 200, no token, an error field. NOT a 401.
      return send(res, 200, { error: 'RefreshAccessTokenError' });
    }
    state.mints++;
    const tok = fakeAccessToken();
    state.accessTokens.add(tok);
    // NextAuth rotates the cookie on every session read.
    state.rotated++;
    const next = `sess-live-${state.rotated + 1}`;
    state.sessions.add(next);
    return send(res, 200,
      { user: { id: 'user-mock', email: 'mock@x' }, expires: new Date(Date.now() + 3600e3).toISOString(), accessToken: tok },
      { 'set-cookie': `${SESSION_COOKIE}=${next}; Path=/; HttpOnly; Secure; SameSite=Lax` });
  }

  // ---- sentinel -----------------------------------------------------------
  if (path === '/backend-api/sentinel/chat-requirements') {
    const seed = crypto.randomBytes(16).toString('hex');
    state.issued.set(seed, { difficulty: PROOF_DIFF, kind: 'proof' });
    const reqSeed = crypto.randomBytes(16).toString('hex');
    state.issued.set(reqSeed, { difficulty: REQUIRE_DIFF, kind: 'req' });
    return send(res, 200, {
      token: `reqtok-${reqSeed}`,
      proofofwork: { required: true, seed, difficulty: PROOF_DIFF },
      turnstile: { required: false },
      arkose: { required: false },
      expires_at: new Date(Date.now() + 300e3).toISOString(),
    });
  }

  // ---- chat ---------------------------------------------------------------
  if (path === '/backend-api/f/conversation') {
    state.chatRequests.push({ headers: { ...req.headers } });
    const auth = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!auth || !state.accessTokens.has(auth)) {
      return send(res, 401, { detail: 'Unauthorized' });
    }
    const proof = req.headers['openai-sentinel-proof-token'];
    if (!proof) return send(res, 400, { detail: 'no proof token' });

    // Independent verification against every outstanding proof challenge.
    let seed = null;
    for (const [s, v] of state.issued) {
      if (v.kind !== 'proof' || v.used) continue;
      if (verifyToken(proof, s, v.difficulty)) { seed = s; v.used = true; break; }
    }
    if (!seed) return send(res, 400, { detail: 'invalid proof token' });

    const last = (body.messages || []).slice(-1)[0];
    const c = (last && last.content) || {};
    const parts = Array.isArray(c.parts) ? c.parts : [];
    const prompt = parts.length ? parts.join('') : 'hello';
    const text = `echo: ${prompt}`;

    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'close' });
    res.write('event: delta\ndata: ' + JSON.stringify({ v: { message: { author: { role: 'assistant' }, content: { content_type: 'text', parts: [''] } } } }) + '\n\n');
    for (const piece of [text.slice(0, 5), text.slice(5)]) {
      res.write('data: ' + JSON.stringify({
        v: { message: { author: { role: 'assistant' }, content: { content_type: 'text', parts: [piece] } } },
      }) + '\n\n');
    }
    res.write('data: [DONE]\n\n');
    return res.end();
  }

  // ---- test introspection -------------------------------------------------
  if (path === '/__state') return send(res, 200, {
    mints: state.mints, rotated: state.rotated,
    sessions: [...state.sessions], issued: [...state.issued.entries()],
  });

  return send(res, 404, { detail: 'Not found' });
});

server.listen(PORT, '127.0.0.1', () => {
  process.stderr.write(`[mockopenai] listening on http://127.0.0.1:${PORT}\n`);
});
