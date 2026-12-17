#!/usr/bin/env node
/**
 * relay.js — the account-only relay surface. OpenAI-compatible, no fallbacks.
 *
 * There is no free/third-party provider anywhere in this path and there is no
 * "if the account fails, use someone else" branch. If the account cannot serve
 * the request, the caller is told why. That is the whole design.
 *
 * Endpoints:
 *   GET  /health                  liveness + auth state + stats
 *   GET  /v1/models              what this relay claims to serve
 *   POST /v1/chat/completions    stream and non-stream
 *
 * Auth for the relay itself is a separate, optional API_KEY. The upstream
 * credential (the ChatGPT session cookie) never leaves this process and is
 * never echoed in a response or a log line.
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const { ChatGptAuth } = require('../lib/cgpt_auth');
const { ChatGptClient } = require('../lib/cgpt_client');

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const API_KEY = process.env.RELAY_API_KEY || '';
const BASE_URL = process.env.CGPT_BASE || 'https://chatgpt.com';
const COOKIE = process.env.CGPT_SESSION_COOKIE || '';
const UA = process.env.CGPT_UA || undefined;
const BOOT = Date.now();

const auth = new ChatGptAuth({ base: BASE_URL, cookies: cookieJar(COOKIE), userAgent: UA });
const client = new ChatGptClient({ auth, base: BASE_URL, userAgent: UA });

function cookieJar(s) {
  const out = {};
  for (const part of String(s || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function json(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': body.length });
  res.end(body);
}

function authed(req) {
  if (!API_KEY) return true;
  const h = req.headers.authorization || '';
  return h === `Bearer ${API_KEY}` || h === API_KEY;
}

function readJson(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { resolve(null); }
    });
  });
}

/** OpenAI messages -> the plain role/content list the client wants. */
function toMessages(messages) {
  return (Array.isArray(messages) ? messages : []).map((m) => {
    let content = m.content;
    if (Array.isArray(content)) {
      content = content.map((c) => (typeof c === 'string' ? c : (c && c.text) || '')).join('');
    }
    return { role: m.role || 'user', content: String(content || '') };
  }).filter((m) => m.content);
}

async function handleChat(req, res) {
  if (!authed(req)) return json(res, 401, { error: { message: 'unauthorized' } });
  const body = await readJson(req);
  if (!body) return json(res, 400, { error: { message: 'invalid JSON' } });

  const messages = toMessages(body.messages);
  if (!messages.length) return json(res, 400, { error: { message: 'messages required' } });
  const model = body.model || 'auto';
  const stream = !!body.stream;
  const id = 'chatcmpl-' + crypto.randomBytes(12).toString('hex');
  const created = Math.floor(Date.now() / 1000);

  if (!stream) {
    try {
      const r = await client.chat({ messages, model });
      return json(res, 200, {
        id, object: 'chat.completion', created, model,
        choices: [{ index: 0, message: { role: 'assistant', content: r.text }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
      });
    } catch (e) {
      return json(res, statusFor(e), { error: { message: e.message, type: typeFor(e), detail: safeDetail(e) } });
    }
  }

  // Streaming: headers go out before the first token, so any failure after this
  // point has to be reported inside the stream rather than as an HTTP status.
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'close',
  });
  const send = (obj) => res.write('data: ' + JSON.stringify(obj) + '\n\n');
  const chunk = (delta) => send({ id, object: 'chat.completion.chunk', created, model,
    choices: [{ index: 0, delta, finish_reason: null }] });

  chunk({ role: 'assistant', content: '' });
  try {
    const r = await client.chat({ messages, model, onDelta: (d) => chunk({ content: d }) });
    send({ id, object: 'chat.completion.chunk', created, model,
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] });
    void r;
  } catch (e) {
    send({ error: { message: e.message, type: typeFor(e) } });
  }
  res.write('data: [DONE]\n\n');
  res.end();
}

function statusFor(e) {
  const s = e && e.status;
  if (s === 429) return 429;
  if (s === 401 || /access token/i.test(String(e && e.message))) return 502;
  return 502;
}
function typeFor(e) {
  if (e && e.status === 429) return 'rate_limit_error';
  if (/access token/i.test(String(e && e.message))) return 'auth_error';
  return 'upstream_error';
}
/** Never leak the cookie or the token through an error payload. */
function safeDetail(e) {
  const d = (e && e.detail) || null;
  if (!d) return null;
  const copy = { ...d };
  delete copy.text;
  if (typeof copy.dxPrefix === 'string') copy.dxPrefix = copy.dxPrefix.slice(0, 8);
  return copy;
}

const server = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0].replace(/\/$/, '') || '/';
  if (path === '/health') {
    const st = auth.status();
    return json(res, 200, {
      ok: true,
      hasSession: st.hasSession,
      mints: st.mints,
      expiresInS: st.expiresInS,
      stats: client.stats,
      uptimeS: Math.round((Date.now() - BOOT) / 1000),
      coldStartMs: Number(process.env.__COLD_START_MS || 0) || null,
    });
  }
  if (path === '/v1/models') {
    return json(res, 200, {
      object: 'list',
      data: ['auto', 'gpt-4o', 'gpt-4.1', 'gpt-5', 'o3', 'o4-mini']
        .map((m) => ({ id: m, object: 'model', created: 0, owned_by: 'openai' })),
    });
  }
  if (path === '/v1/chat/completions' && req.method === 'POST') return handleChat(req, res);
  return json(res, 404, { error: { message: 'not found' } });
});

server.listen(PORT, HOST, () => {
  process.stderr.write(`[relay] listening on ${HOST}:${PORT} session=${auth.hasSession ? 'yes' : 'no'}\n`);
});

module.exports = { server, client, auth };