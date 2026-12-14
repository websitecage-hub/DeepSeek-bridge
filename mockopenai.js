#!/usr/bin/env node
/**
 * mockopenai.js — a fake chatgpt.com for offline testing of the whole chain.
 *
 * Emulates the parts a relay actually touches, including the ones that are easy
 * to get wrong:
 *
 *   GET  /api/auth/session                      cookie -> accessToken, and
 *                                               ROTATES the session cookie
 *   POST /backend-api/f/conversation/prepare    -> conduit_token
 *   POST /backend-api/sentinel/chat-requirements<- {p};  returns a REAL
 *                                               Turnstile blob locked with that
 *                                               same p, plus a PoW challenge
 *   POST /backend-api/f/conversation            verifies all three sentinel
 *                                               headers INDEPENDENTLY, streams SSE
 *
 * The turnstile blob is a genuine opcode program: we encrypt it with the client's
 * own `p`, and we know what it resolves to. So "accepted" means the client's VM
 * actually executed our program, not that it returned a shape we liked.
 *
 *   node mockopenai.js [port]
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const { verifyToken } = require('./lib/sentinel');
const { xorCipher } = require('./lib/turnstile_vm');

const PORT = Number(process.argv[2] || 9501);
const REQUIRE_DIFF = '0fffff';   // ~1/16, same shape as production
const PROOF_DIFF = '0fff';       // cheap so the suite stays fast

const SESSION_COOKIE = '__Secure-next-auth.session-token';
const TS_ANSWER = 'TS-PASS';
const TS_TOKEN = Buffer.from(TS_ANSWER, 'utf8').toString('base64');

// A program that resolves to TS_ANSWER: plant it in reg 40, then dereference
// through op 7 (calling register 3, which IS the resolve handler).
const TS_PROGRAM = [[2, 40, TS_ANSWER], [7, 3, 40]];

const state = {
  sessions: new Set(['sess-live-1']),
  rotated: 0,
  mints: 0,
  reqTokens: new Map(),          // chat-requirements token -> {p, proofSeed, proofDiff}
  turnstileExpected: new Map(),  // p -> expected token
  accessTokens: new Set(),
  chatRequests: [],
  threading: [],                 // {conversation_id, parent_message_id} per conversation call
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
  const payload = b64({
    sub: 'user-mock', exp: Math.floor(Date.now() / 1000) + 3600,
    'https://api.openai.com/auth': { user_id: 'user-mock', chatgpt_plan_type: 'plus' },
  });
  return `${b64({ alg: 'RS256', kid: 'mock' })}.${payload}.${crypto.randomBytes(16).toString('base64url')}`;
}

function cookiesOf(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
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

function sse(res, frames) {
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'close',
  });
  for (const f of frames) res.write('data: ' + JSON.stringify(f) + '\n\n');
  res.write('data: [DONE]\n\n');
  res.end();
}

const server = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0];
  const body = req.method === 'POST' ? await readBody(req) : {};
  const jar = cookiesOf(req);
  process.stderr.write(`[mock] ${req.method} ${path}\n`);

  // ---- session / remint ---------------------------------------------------
  if (path === '/api/auth/session') {
    const sess = jar[SESSION_COOKIE];
    if (!sess) return send(res, 200, {});
    if (!state.sessions.has(sess)) {
      // The real behaviour: HTTP 200, no token, an error field. NOT a 401.
      return send(res, 200, { error: 'RefreshAccessTokenError' });
    }
    state.mints++;
    const tok = fakeAccessToken();
    state.accessTokens.add(tok);
    state.rotated++;
    const next = `sess-live-${state.rotated + 1}`;
    state.sessions.add(next);
    return send(res, 200,
      { user: { id: 'user-mock', email: 'mock@x' }, accessToken: tok },
      { 'set-cookie': `${SESSION_COOKIE}=${next}; Path=/; HttpOnly; Secure; SameSite=Lax` });
  }

  // ---- prepare ------------------------------------------------------------
  if (path === '/backend-api/f/conversation/prepare') {
    const auth = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!state.accessTokens.has(auth)) return send(res, 401, { detail: 'Unauthorized' });

    // Record the threading fields. This mock CANNOT reproduce production's
    // behaviour here -- a request that references a stale conversation comes
    // back as an EMPTY stream, and nothing in a stateless mock explains why. What
    // it can do is make the INVARIANT observable: on a stateless surface, a
    // request must not carry a conversation id or parent from a previous
    // request. That is exactly what leaked, and it is checkable.
    state.threading.push({
      conversation_id: body.conversation_id == null ? null : String(body.conversation_id),
      parent_message_id: body.parent_message_id == null ? null : String(body.parent_message_id),
    });
    return send(res, 200, { conduit_token: 'conduit-' + crypto.randomBytes(6).toString('hex') });
  }

  // ---- chat requirements --------------------------------------------------
  if (path === '/backend-api/sentinel/chat-requirements') {
    const auth = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!state.accessTokens.has(auth)) return send(res, 401, { detail: 'Unauthorized' });


    const p = body.p;
    if (!p) return send(res, 400, { detail: 'p is required' });
    if (!/^gAAAAAC/.test(p)) return send(res, 400, { detail: 'bad requirements token prefix' });

    // The blob is locked with the client's own p — exactly how the real one works.
    const dx = Buffer.from(xorCipher(JSON.stringify(TS_PROGRAM), p), 'utf8').toString('base64');
    state.turnstileExpected.set(p, TS_TOKEN);

    const chatToken = 'reqtok-' + crypto.randomBytes(8).toString('hex');
    const seed = crypto.randomBytes(16).toString('hex');
    state.reqTokens.set(chatToken, { p, seed, difficulty: PROOF_DIFF });

    return send(res, 200, {
      token: chatToken,
      proofofwork: { required: true, seed, difficulty: PROOF_DIFF },
      turnstile: { required: true, dx },
      arkose: { required: false },
      expires_at: new Date(Date.now() + 300e3).toISOString(),
    });
  }

  // ---- chat ---------------------------------------------------------------
  if (path === '/backend-api/f/conversation') {
    const auth = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const h = req.headers;
    state.chatRequests.push({
      hasAuth: !!auth, keys: Object.keys(h),
      chatToken: h['openai-sentinel-chat-requirements-token'] || null,
      proof: h['openai-sentinel-proof-token'] || null,
      turnstile: h['openai-sentinel-turnstile-token'] || null,
      body,
    });
    if (!state.accessTokens.has(auth)) return send(res, 401, { detail: 'Unauthorized' });


    const chatToken = h['openai-sentinel-chat-requirements-token'];
    const issued = state.reqTokens.get(chatToken);
    if (!issued) return send(res, 400, { detail: 'unknown chat-requirements token' });

    const proof = h['openai-sentinel-proof-token'];
    if (!proof) return send(res, 400, { detail: 'missing proof token' });
    if (!verifyToken(proof, issued.seed, issued.difficulty)) {
      return send(res, 400, { detail: 'invalid proof token' });
    }

    const tsTok = h['openai-sentinel-turnstile-token'];
    if (tsTok !== state.turnstileExpected.get(issued.p)) {
      return send(res, 400, { detail: 'invalid turnstile token' });
    }

    // One-shot replay guard, like the real server.
    state.reqTokens.delete(chatToken);

    const last = (body.messages || []).slice(-1)[0] || {};
    const partsArr = (last.content && last.content.parts) || [];
    const prompt = partsArr.join('') || 'hello';
    const answer = `echo: ${prompt}`;
    const mid = 'msg-' + crypto.randomBytes(4).toString('hex');
    const wrap = (text) => ({
      v: {
        message: {
          id: mid, author: { role: 'assistant' },
          content: { content_type: 'text', parts: [text] },
        },
        conversation_id: 'conv-1',
      },
    });
    // Cumulative snapshots, which is what the real stream sends.
    const frames = [wrap(''), wrap(answer.slice(0, 3)), wrap(answer.slice(0, 6)), wrap(answer)];
    return sse(res, frames);
  }

  // ---- the patch-style stream, to exercise the other SSE shape ------------
  if (path === '/backend-api/f/conversation/patch') {
    return sse(res, [
      { p: '/message/content/parts/0', o: 'append', v: 'patch-' },
      { p: '/message/content/parts/0', o: 'append', v: 'style' },
    ]);
  }

  if (path === '/__state') {
    return send(res, 200, {
      mints: state.mints, rotated: state.rotated,
      chatRequests: state.chatRequests,
      pendingRequirements: state.reqTokens.size,
      threading: state.threading,
    });
  }

  return send(res, 404, { detail: 'Not found' });
});

server.listen(PORT, '127.0.0.1', () => {
  process.stderr.write(`[mock] listening on http://127.0.0.1:${PORT}\n`);
});