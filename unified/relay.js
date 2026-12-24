#!/usr/bin/env node
/**
 * unified/relay.js — ONE OpenAI-compatible surface over BOTH accounts.
 *
 * The point of this file is the thing the whole project is for: a single place
 * where you inject a ChatGPT session cookie and a DeepSeek userToken, and then
 * talk to either model through one endpoint, with no third-party provider
 * anywhere in the path.
 *
 *   POST /v1/chat/completions   route by model name
 *   GET  /v1/models             the union of both lanes
 *   GET  /health                per-lane status, so a dead lane is visible
 *
 * ROUTING IS BY MODEL, AND IT IS DELIBERATELY DUMB.
 *   gpt / o3 / o4 families   -> chatgpt lane
 *   deepseek / ds- families  -> deepseek lane
 *   anything else            -> the first lane that reports itself usable
 * There is no retry-across-lanes and no fallback to another provider. If a lane
 * cannot serve the request, the caller is told which lane failed and why. A
 * cross-lane retry would mean answering a DeepSeek question with a ChatGPT
 * model without saying so, which is worse than an error.
 *
 * WHY THE DEEPSEEK LANE IS HTTP AND THE CHATGPT LANE IS IN-PROCESS.
 * The ChatGPT client (lib/cgpt_*) is small, dependency-free and speaks a plain
 * request/response API, so it mounts directly and one process is enough. The
 * DeepSeek client is a session-oriented async generator with its own retry,
 * pacing, registry and lane machinery, and the bridge already exposes a
 * verified OpenAI-compatible surface over it (bridge/api_server.js). Calling
 * that over loopback reuses the verified code instead of re-deriving it, which
 * is the difference between one working relay and two half-working ones.
 * Point DS_BASE_URL at the bridge; if it is absent the lane reports unavailable
 * and the ChatGPT lane keeps serving.
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// The minimal chat UI at /app. Read once at boot; the image ships it next to
// this file.
const APP_HTML = (() => {
  try { return fs.readFileSync(path.join(__dirname, 'app.html'), 'utf8'); }
  catch { return '<!doctype html><meta charset=utf-8><h1>Unified Relay</h1><p>/app is unavailable (app.html missing)</p>'; }
})();

const PORT = Number(process.env.PORT || 8090);
const HOST = process.env.HOST || '0.0.0.0';
const API_KEY = process.env.RELAY_API_KEY || '';

// --- chatgpt lane (in-process) ---------------------------------------------
const CGPT_BASE = process.env.CGPT_BASE || 'https://chatgpt.com';
const CGPT_COOKIE = process.env.CGPT_SESSION_COOKIE || '';
const CGPT_UA = process.env.CGPT_UA || undefined;

// --- deepseek lane (the bridge, over loopback) -----------------------------
const DS_BASE_URL = process.env.DS_BASE_URL || 'http://127.0.0.1:8080';
const DS_API_KEY = process.env.DS_API_KEY || '';

const BOOT = Date.now();

const CGPT_MODELS = ['auto', 'gpt-4o', 'gpt-4.1', 'gpt-5', 'o3', 'o4-mini'];
const DS_MODELS = ['deepseek-chat', 'deepseek-reasoner'];

function cookieJar(s) {
  const out = {};
  for (const part of String(s || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  // NextAuth splits cookies over ~4 KB into NAME.0 / NAME.1 and they must be
  // rejoined with no separator; ChatGptAuth does that, and doing it here too
  // keeps `status()` honest about what it is holding.
  const { joinChunkedCookies } = require('../lib/cgpt_auth');
  return joinChunkedCookies(out);
}

let cgpt = null;
function chatgptContext() {
  if (cgpt) return cgpt;
  // Lazy so the relay still boots and reports honestly when no cookie is set.
  const { ChatGptAuth } = require('../lib/cgpt_auth');
  const { ChatGptClient } = require('../lib/cgpt_client');
  const auth = new ChatGptAuth({ base: CGPT_BASE, cookies: cookieJar(CGPT_COOKIE), userAgent: CGPT_UA });
  cgpt = {
    auth,
    client: new ChatGptClient({
      auth, base: CGPT_BASE, userAgent: CGPT_UA,
      // Identity from the capture. A mock cannot tell you these are missing.
      accountId: process.env.CGPT_ACCOUNT_ID || null,
      deviceId: process.env.CGPT_DEVICE_ID || null,
      language: process.env.CGPT_LANGUAGE || 'en-US',
    }),
  };
  return cgpt;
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
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { resolve(null); }
    });
  });
}

function toMessages(messages) {
  return (Array.isArray(messages) ? messages : []).map((m) => {
    let content = m.content;
    if (Array.isArray(content)) content = content.map((c) => (typeof c === 'string' ? c : (c && c.text) || '')).join('');
    return { role: m.role || 'user', content: String(content || '') };
  }).filter((m) => m.content);
}

// ---------------------------------------------------------------------------
// lanes
// ---------------------------------------------------------------------------
const LANES = {
  chatgpt: {
    name: 'chatgpt',
    models: CGPT_MODELS,
    matches: (m) => /^(gpt-|gpt\d|o[34])/i.test(m),
    /** in-process: the client already takes {messages, model, onDelta}. */
    async chat({ messages, model, onDelta }) {
      const { client } = chatgptContext();
      if (this._lastError) this._lastError = null;
      // /v1/chat/completions is STATELESS: the caller sends the whole history
      // every time. The client, however, remembers the conversation it just held
      // so it can thread `parent_message_id` within one chat. Left alone, that
      // memory leaks across requests: the second call threads onto a conversation
      // that no longer matches the messages it was sent, and the model answers
      // with an empty stream. Measured live, not theorised -- the first turn
      // worked and every turn after it came back empty.
      client.conversationId = null;
      client.parentMessageId = null;
      try {
        const r = await client.chat({ messages, model, onDelta });
        // If the caller wanted deltas, say so, and the stream loop must NOT also
        // emit the whole text at the end -- doing both repeats the answer. (Seen
        // live: the same string arrived as a delta and again as a final chunk.)
        this._lastError = null;
        return onDelta ? { streamed: true } : r.text;
      } catch (e) {
        // Health used to say usable:true forever because it only checked that a
        // cookie existed -- a revoked OAuth grant still mints a valid-looking JWT.
        // Record the real error so /health tells the truth.
        this._lastError = { at: Date.now(), message: String((e && e.message) || e).slice(0, 160) };
        throw e;
      }
    },
    status() {
      try {
        const { auth, client } = chatgptContext();
        const s = auth.status();
        const err = this._lastError;
        const recent = err && Date.now() - err.at < 5 * 60 * 1000;
        return { lane: 'chatgpt', usable: !!s.hasSession && !recent, hasCredential: !!s.hasSession,
          mints: s.mints, expiresInS: s.expiresInS, stats: client.stats,
          ...(err ? { lastError: err.message, lastErrorAt: new Date(err.at).toISOString() } : {}) };
      } catch (e) { return { lane: 'chatgpt', usable: false, error: String(e.message || e).slice(0, 120) }; }
    },
  },

  deepseek: {
    name: 'deepseek',
    models: DS_MODELS,
    matches: (m) => /^(deepseek|ds-)/i.test(m),
    /** HTTP: forward to the bridge, which already implements this surface. */
    async chat({ messages, model, stream, res }) {
      const upstream = await fetch(`${DS_BASE_URL}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(DS_API_KEY ? { authorization: `Bearer ${DS_API_KEY}` } : {}) },
        body: JSON.stringify({ model: model === 'auto' ? 'deepseek-chat' : model, messages, stream: !!stream }),
      });
      if (stream && upstream.ok && upstream.body) return { passthrough: upstream };
      const text = await upstream.text();
      if (!upstream.ok) {
        const err = new Error(`deepseek lane HTTP ${upstream.status}`);
        err.status = upstream.status;
        err.detail = text.slice(0, 300);
        throw err;
      }
      let parsed = null;
      try { parsed = JSON.parse(text); } catch {}
      return (parsed && parsed.choices && parsed.choices[0] && parsed.choices[0].message.content) || '';
    },
    async status() {
      try {
        const r = await fetch(`${DS_BASE_URL}/healthz`, { signal: AbortSignal.timeout(2500) });
        const j = await r.json().catch(() => null);
        return { lane: 'deepseek', usable: r.ok && !!(j && (j.status ? j.status.healthy : (j.lanes || j.ok))), upstream: DS_BASE_URL, detail: j || null };
      } catch (e) {
        return { lane: 'deepseek', usable: false, upstream: DS_BASE_URL, error: String(e.message || e).slice(0, 120) };
      }
    },
  },
};

function pickLane(model) {
  const m = String(model || 'auto');
  if (m !== 'auto') {
    for (const lane of Object.values(LANES)) if (lane.matches(m)) return lane;
  }
  // auto, or an unknown model: prefer a lane that says it has a credential.
  // Only the chatgpt lane can answer synchronously, so it is asked first.
  try {
    const cg = LANES.chatgpt.status();
    if (cg.usable) return LANES.chatgpt;
  } catch {}
  return LANES.deepseek;
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------
async function handleChat(req, res) {
  if (!authed(req)) return json(res, 401, { error: { message: 'unauthorized' } });
  const body = await readJson(req);
  if (!body) return json(res, 400, { error: { message: 'invalid JSON' } });

  const messages = toMessages(body.messages);
  if (!messages.length) return json(res, 400, { error: { message: 'messages required' } });

  const model = body.model || 'auto';
  const stream = !!body.stream;
  const lane = pickLane(model);
  const id = 'chatcmpl-' + crypto.randomBytes(12).toString('hex');
  const created = Math.floor(Date.now() / 1000);

  if (!stream) {
    try {
      const text = await lane.chat({ messages, model, stream: false });
      return json(res, 200, {
        id, object: 'chat.completion', created, model,
        choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
        // which account actually answered — useful, and it makes a mis-route visible
        _lane: lane.name,
      });
    } catch (e) {
      return json(res, e.status === 429 ? 429 : 502, { error: { message: e.message, lane: lane.name, detail: safeDetail(e) } });
    }
  }

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'close',
  });
  const send = (obj) => res.write('data: ' + JSON.stringify(obj) + '\n\n');
  const chunk = (delta) => send({ id, object: 'chat.completion.chunk', created, model, choices: [{ index: 0, delta, finish_reason: null }] });

  chunk({ role: 'assistant', content: '' });
  try {
    // For an in-process lane, stream the deltas as they arrive instead of
    // buffering the turn and emitting one lump at the end. The previous version
    // passed no onDelta at all, so a streaming caller saw an empty stream even
    // when the model answered -- the text existed and was thrown away.
    const out = await lane.chat({
      messages, model, stream: true, res,
      onDelta: (d) => { if (d) chunk({ content: d }); },
    });
    if (out && out.passthrough) {
      // The upstream already emits OpenAI chunks; forward them untouched rather
      // than re-framing, which would risk doubling or dropping deltas.
      for await (const buf of out.passthrough.body) res.write(buf);
      return res.end();
    }
    if (out && out.streamed) { /* deltas already sent */ }
    else if (out) chunk({ content: out });
    send({ id, object: 'chat.completion.chunk', created, model, choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] });
  } catch (e) {
    send({ error: { message: e.message, lane: lane.name } });
  }
  res.write('data: [DONE]\n\n');
  res.end();
}

/** Never leak a cookie or token through an error payload. */
function safeDetail(e) {
  const d = (e && e.detail) || null;
  if (!d) return null;
  return typeof d === 'string' ? d.slice(0, 200).replace(/Bearer\s+\S+/gi, 'Bearer <redacted>') : null;
}

const server = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0].replace(/\/$/, '') || '/';

  // The minimal chat UI.
  if (path === '/' || path === '/app') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' });
    return res.end(APP_HTML);
  }

  if (path === '/health') {
    const lanes = {};
    for (const [k, lane] of Object.entries(LANES)) {
      try { lanes[k] = await lane.status(); } catch (e) { lanes[k] = { lane: k, usable: false, error: String(e.message || e).slice(0, 120) }; }
    }
    return json(res, 200, {
      ok: true,
      lanes,
      usable: Object.values(lanes).filter((l) => l.usable).map((l) => l.lane),
      uptimeS: Math.round((Date.now() - BOOT) / 1000),
    });
  }

  if (path === '/v1/models') {
    const data = [];
    for (const lane of Object.values(LANES)) {
      if (lane.name === 'chatgpt') for (const m of lane.models) data.push({ id: m, object: 'model', created: 0, owned_by: 'openai', lane: lane.name });
      else for (const m of lane.models) data.push({ id: m, object: 'model', created: 0, owned_by: 'deepseek', lane: lane.name });
    }
    return json(res, 200, { object: 'list', data });
  }

  // /admin/* — pass-through to the DeepSeek bridge control plane. The bridge
  // enforces ADMIN_KEY itself; the relay forwards method, auth header and body.
  if (path.startsWith('/admin/')) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    try {
      const r = await fetch(`${DS_BASE_URL}${req.url}`, {
        method: req.method,
        headers: {
          'content-type': req.headers['content-type'] || 'application/json',
          ...(req.headers['authorization'] ? { authorization: req.headers['authorization'] } : {}),
          ...(req.headers['x-admin-key'] ? { 'x-admin-key': req.headers['x-admin-key'] } : {}),
        },
        body: (req.method === 'GET' || req.method === 'HEAD') ? undefined : body,
        signal: AbortSignal.timeout(120000),
      });
      const text = await r.text();
      res.writeHead(r.status, { 'content-type': r.headers.get('content-type') || 'application/json' });
      return res.end(text);
    } catch (e) {
      return json(res, 502, { error: { message: 'admin proxy failed: ' + String((e && e.message) || e).slice(0, 120) } });
    }
  }

  // /diag/hif — is DeepSeek's anti-abuse poller reachable FROM THIS EGRESS?
  //
  // The hif header is necessary to stay out of the 40303 hCaptcha gate, and it
  // is fetched from hif-leim.deepseek.com at turn time. If a host cannot reach
  // that domain, every turn goes out without the header and is gated. That is a
  // different fault from "the exit's IP is scored badly", and the two need
  // different fixes, so this reports the poller's reachability directly.
  // Fixed URLs only: this is a probe, not a proxy.
  if (path === '/diag/hif') {
    const out = {};
    for (const [name, url] of [
      ['leim', 'https://hif-leim.deepseek.com/query'],
      ['dliq', 'https://hif-dliq.deepseek.com/query'],
    ]) {
      const t0 = Date.now();
      try {
        const r = await fetch(url, { signal: AbortSignal.timeout(8000) });
        const text = await r.text();
        let hasValue = false;
        try {
          const j = JSON.parse(text);
          hasValue = !!(j && j.data && Number(j.data.biz_code) === 0 && j.data.biz_data && j.data.biz_data.value);
        } catch { /* not JSON — report it as-is */ }
        out[name] = { status: r.status, ms: Date.now() - t0, hasValue, sample: text.slice(0, 120) };
      } catch (e) {
        out[name] = { error: String((e && e.message) || e).slice(0, 160), ms: Date.now() - t0 };
      }
    }
    return json(res, 200, out);
  }

  if (path === '/v1/chat/completions' && req.method === 'POST') return handleChat(req, res);
  return json(res, 404, { error: { message: 'not found' } });
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    process.stderr.write(`[unified] listening on ${HOST}:${PORT}  chatgpt=${CGPT_COOKIE ? 'cookie set' : 'NO COOKIE'}  deepseek=${DS_BASE_URL}\n`);
  });
}

module.exports = { server, LANES, pickLane };
