#!/usr/bin/env node
/**
 * cgpt_client.js — the complete authenticated chatgpt.com chain, one client.
 *
 *   session cookie ──► accessToken            (cgpt_auth.js, re-minted on demand)
 *                          │
 *   get_config() ──► p ────┤  POST /backend-api/sentinel/chat-requirements
 *        (gAAAAAC)         │        ▲  we SEND p
 *                          │        └─ server returns the turnstile blob locked
 *                          │           with that same p, plus a PoW challenge
 *                          ├─► turnstile token   (turnstile_vm.js, XOR key = p)
 *                          ├─► proof token       (gAAAAAB, sha3-512 grind)
 *                          ▼
 *                     POST /backend-api/f/conversation  ──► SSE
 *
 * Every header below is required; the server rejects the request if the
 * requirements token, the proof token or a demanded turnstile token is missing.
 *
 *   openai-sentinel-chat-requirements-token: <chat_requirements.token>
 *   openai-sentinel-proof-token:             gAAAAAB...
 *   openai-sentinel-turnstile-token:         <only when turnstile.required>
 *
 * The single most delicate part is `p`: it is opaque to the server (nobody can
 * verify a hash without the seed) and its ONLY job is to be the XOR key for the
 * turnstile blob. So the exact string we sent must be the exact string we
 * decrypt with — one reuse of `p`, never regenerated in between.
 */
'use strict';

const sentinel = require('./sentinel');
const { processTurnstileNew } = require('./turnstile_vm');
const { withRetry, parseRetryAfter, isCfChallenge } = require('./retry');

const DEFAULT_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
  + '(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';

class ChatGptError extends Error {
  constructor(message, detail) {
    super(message);
    this.name = 'ChatGptError';
    this.detail = detail || null;
    if (detail && detail.status) this.status = detail.status;
    if (detail && detail.retryAfterMs != null) this.retryAfterMs = detail.retryAfterMs;
  }
}

class ChatGptClient {
  /**
   * @param {object} o
   * @param {import('./cgpt_auth').ChatGptAuth} o.auth
   * @param {string} [o.base]     https://chatgpt.com
   * @param {function} [o.fetch]  injectable for offline tests
   * @param {string} [o.userAgent]
   * @param {number} [o.tzOffsetMin]  minutes east of UTC, default -120 (upstream)
   * @param {string} [o.timezone]     default 'Europe/Berlin' (upstream)
   */
  constructor(o = {}) {
    this.auth = o.auth;
    this.base = (o.base || 'https://chatgpt.com').replace(/\/$/, '');
    this.fetchImpl = o.fetch || ((...a) => globalThis.fetch(...a));
    this.userAgent = o.userAgent || DEFAULT_UA;
    this.tzOffsetMin = o.tzOffsetMin != null ? o.tzOffsetMin : -120;
    this.timezone = o.timezone || 'Europe/Berlin';
    this.scriptSrcs = o.scriptSrcs || [];
    this.conversationId = o.conversationId || null;
    this.parentMessageId = o.parentMessageId || null;
    this.stats = { chats: 0, turnstileSolved: 0, proofSolved: 0, requirements: 0, retries: 0 };
    // Identity, from the capture. The browser sends these on every API call.
    this.accountId = o.accountId || null;
    this.deviceId = o.deviceId || null;
    this.language = o.language || 'en-US';
    this.clientSession = o.clientSession || null;
    this.retry = o.retry || { attempts: 4, baseMs: 300, maxMs: 8000, budgetMs: 60000 };
    this.onRetry = o.onRetry || null;
  }

  /**
   * Headers a real chatgpt.com browser sends. Measured from a HAR (2026-12-14):
   * every /backend-api call carries the account id and the device id, and the
   * web app also sends a client-session object and a language. None of these are
   * strictly required by the API, which is exactly why leaving them out is a
   * cheap way to look like a script rather than a browser.
   */
  _headers(token, extra = {}) {
    const h = {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: '*/*',
      'user-agent': this.userAgent,
      origin: this.base,
      referer: this.base + '/',
    };
    if (this.accountId) h['chatgpt-account-id'] = this.accountId;
    if (this.deviceId) {
      h['oai-device-id'] = this.deviceId;
      h['oai-did'] = this.deviceId;
    }
    if (this.language) h['oai-language'] = this.language;
    if (this.clientSession) h['oai-client-session'] = JSON.stringify(this.clientSession);
    return { ...h, ...extra };
  }

  async _post(path, body, token, extra = {}) {
    return withRetry(async () => {
      const res = await this.fetchImpl(this.base + path, {
        method: 'POST',
        headers: this._headers(token, extra),
        body: JSON.stringify(body),
      });
      const text = await res.text();
      const retryAfterMs = parseRetryAfter(res.headers && res.headers.get ? res.headers.get('retry-after') : null);
      const cf = isCfChallenge(res.status, res.headers, text);
      const retryable = cf || res.status === 429 || res.status === 408 || (res.status >= 500 && res.status < 600);
      if (retryable) {
        throw new ChatGptError(`HTTP ${res.status} on ${path}${cf ? ' (cloudflare challenge)' : ''}`,
          { status: res.status, retryAfterMs, cf, text: text.slice(0, 300) });
      }
      let json = null;
      try { json = JSON.parse(text); } catch {}
      return { status: res.status, json, text, headers: res.headers, retryAfterMs };
    }, {
      ...this.retry,
      onRetry: (info) => { this.stats.retries++; if (this.onRetry) this.onRetry({ ...info, path }); },
    });
  }

  /**
   * One full turn. Returns {text, conversationId, messageId, finishReason}.
   * `onDelta(chunk)` is called for every streamed piece when streaming.
   */
  async chat({
    messages = [], model = 'auto', temporary = false, systemHints = [],
    onDelta = null, signal = null, conversationMode = null,
  } = {}) {
    // 1. access token (re-minted if needed)
    const t = await this.auth.token();
    if (!t.ok) throw new ChatGptError(`no access token: ${t.reason}`, t);
    const token = t.token;

    // 2. browser config, then the requirements token. These two are a pair:
    //    the config is ground twice (once for p, once for the proof).
    const config = sentinel.buildConfig({ userAgent: this.userAgent });
    const req = sentinel.generateRequirementsToken({ config, userAgent: this.userAgent });
    if (!req.ok) throw new ChatGptError('could not solve the requirements challenge', req);
    const p = req.token;                       // MUST be reused verbatim below
    this.stats.requirements++;

    // 3. prepare -> conduit_token (required by the current surface)
    let conduitToken = null;
    const prompt = this._lastUserText(messages);
    try {
      const prep = await this._post('/backend-api/f/conversation/prepare', {
        action: 'next',
        fork_from_shared_post: false,
        parent_message_id: this.parentMessageId || 'client-created-root',
        model,
        timezone_offset_min: this.tzOffsetMin,
        timezone: this.timezone,
        conversation_mode: conversationMode || { kind: 'primary_assistant' },
        system_hints: systemHints,
        supports_buffering: true,
        supported_encodings: ['v1'],
        ...(temporary ? { history_and_training_disabled: true } : {}),
        ...(this.conversationId && !temporary ? { conversation_id: this.conversationId } : {}),
      }, token);
      conduitToken = prep.json && prep.json.conduit_token;
    } catch { /* prepare is best-effort; the chat call still carries the prompt */ }

    // 4. chat-requirements — we send p, we get back the challenge set.
    const reqRes = await this._post('/backend-api/sentinel/chat-requirements', { p }, token);
    if (reqRes.status === 401 || reqRes.status === 403) {
      throw new ChatGptError(`access token rejected (${reqRes.status})`, reqRes);
    }
    if (!reqRes.json) throw new ChatGptError(`bad requirements response (${reqRes.status})`, reqRes);
    const chatReq = reqRes.json;

    const headers = {
      'openai-sentinel-chat-requirements-token': chatReq.token || '',
    };

    // 5. turnstile, when demanded. The XOR key is the p we just sent.
    const ts = chatReq.turnstile || {};
    if (ts.required && ts.dx) {
      const solved = processTurnstileNew(ts.dx, p, this.userAgent, this.scriptSrcs);
      if (!solved) throw new ChatGptError('turnstile required and the VM produced nothing',
        { dxPrefix: String(ts.dx).slice(0, 24) });
      headers['openai-sentinel-turnstile-token'] = solved;
      this.stats.turnstileSolved++;
    }

    // 6. proof of work.
    if (chatReq.proofofwork && chatReq.proofofwork.required !== false) {
      const proof = sentinel.generateProofToken({
        ...chatReq.proofofwork, userAgent: this.userAgent, config,
      });
      if (proof.token) headers['openai-sentinel-proof-token'] = proof.token;
      if (proof.ok) this.stats.proofSolved++;
      else if (chatReq.proofofwork.required) {
        throw new ChatGptError('proof of work required but not solved', proof);
      }
    }

    // 7. the conversation call.
    const body = {
      action: 'next',
      messages: messages.map((m) => this._wireMessage(m)),
      parent_message_id: this.parentMessageId || 'client-created-root',
      model,
      timezone_offset_min: this.tzOffsetMin,
      timezone: this.timezone,
      conversation_mode: conversationMode || { kind: 'primary_assistant' },
      system_hints: systemHints,
      supports_buffering: true,
      supported_encodings: ['v1'],
      // The browser puts the conduit token in the BODY and, per the HAR, ALSO
      // sends it as `x-conduit-token`. Sending both is what the capture shows.
      ...(conduitToken ? { conduit_token: conduitToken } : {}),
      ...(temporary ? { history_and_training_disabled: true } : {}),
      ...(this.conversationId && !temporary ? { conversation_id: this.conversationId } : {}),
    };

    const res = await withRetry(async () => {
      const r = await this.fetchImpl(this.base + '/backend-api/f/conversation', {
        method: 'POST',
        headers: { ...this._headers(token), ...(conduitToken ? { 'x-conduit-token': conduitToken } : {}), ...headers },
        body: JSON.stringify(body),
        signal,
      });
      if (!r.ok) {
        const text = await r.text().catch(() => '');
        const retryAfterMs = parseRetryAfter(r.headers && r.headers.get ? r.headers.get('retry-after') : null);
        const cf = isCfChallenge(r.status, r.headers, text);
        throw new ChatGptError(`chat failed (${r.status})${cf ? ' (cloudflare challenge)' : ''}`,
          { status: r.status, retryAfterMs, cf, text: text.slice(0, 400) });
      }
      return r;
    }, {
      ...this.retry,
      onRetry: (info) => { this.stats.retries++; if (this.onRetry) this.onRetry({ ...info, path: '/backend-api/f/conversation' }); },
    });
    this.stats.chats++;
    const parsed = await this._consumeStream(res, onDelta);
    if (parsed.conversationId) this.conversationId = parsed.conversationId;
    if (parsed.messageId) this.parentMessageId = parsed.messageId;
    return { ...parsed, prompt };
  }

  _lastUserText(messages) {
    for (let i = messages.length - 1; i >= 0; i--) {
      if ((messages[i].role || 'user') === 'user') return messages[i].content || '';
    }
    return '';
  }

  _wireMessage(m) {
    const role = m.role || 'user';
    return {
      id: m.id || crypto.randomUUID(),
      author: { role },
      content: { content_type: 'text', parts: [String(m.content || '')] },
      ...(m.metadata ? { metadata: m.metadata } : {}),
    };
  }

  /**
   * Consume the SSE stream.
   *
   * ChatGPT sends a mixture of full snapshots (`v.message.content.parts`) and
   * JSON-patch style ops (`p: "/message/content/parts/0", o: "append", v: "…"`).
   * Both are handled, and the caller gets only deltas, so text is neither
   * duplicated nor lost.
   */
  async _consumeStream(res, onDelta) {
    const out = { text: '', conversationId: null, messageId: null, finishReason: null };
    const parts = [''];

    if (!res.body || !res.body.getReader) {
      // Non-streaming fetch (offline mocks, or a buffered response).
      const raw = await res.text();
      this._feedLines(raw.split('\n'), parts, out, onDelta);
      out.text = parts.join('');
      return out;
    }

    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const cut = buf.lastIndexOf('\n');
      if (cut < 0) continue;
      const chunkText = buf.slice(0, cut + 1);
      buf = buf.slice(cut + 1);
      this._feedLines(chunkText.split('\n'), parts, out, onDelta);
    }
    if (buf) this._feedLines(buf.split('\n'), parts, out, onDelta);
    out.text = parts.join('');
    return out;
  }

  _feedLines(lines, parts, out, onDelta) {
    for (const raw of lines) {
      const line = raw.replace(/\r$/, '');
      if (!line.startsWith('data:')) continue;
      const payload = line.slice(5).trim();
      if (!payload) continue;
      if (payload === '[DONE]') { out.done = true; continue; }
      let j;
      try { j = JSON.parse(payload); } catch { continue; }

      if (j.conversation_id) out.conversationId = j.conversation_id;
      if (j.message && j.message.id) out.messageId = j.message.id;
      if (j.v && j.v.conversation_id) out.conversationId = j.v.conversation_id;

      // Patch form: append/replace at /message/content/parts/0
      if (typeof j.p === 'string' && /\/content\/parts\/0$/.test(j.p)) {
        if (j.o === 'append' && typeof j.v === 'string') { parts[0] += j.v; if (onDelta) onDelta(j.v); continue; }
        if (j.o === 'replace' && typeof j.v === 'string') { parts[0] = j.v; if (onDelta) onDelta(j.v); continue; }
      }

      // Snapshot form
      const msg = (j.v && j.v.message) || j.message;
      if (!msg) continue;
      if (msg.id) out.messageId = msg.id;
      if (msg.metadata && msg.metadata.finish_details && msg.metadata.finish_details.type) {
        out.finishReason = msg.metadata.finish_details.type;
      }
      const c = msg.content;
      if (!c || !Array.isArray(c.parts)) continue;
      for (let i = 0; i < c.parts.length; i++) {
        const piece = c.parts[i];
        if (typeof piece !== 'string') continue;
        const prev = parts[i] || '';
        // Snapshots are cumulative: emit only the new suffix.
        if (piece.length >= prev.length && piece.startsWith(prev)) {
          const delta = piece.slice(prev.length);
          parts[i] = piece;
          if (delta && onDelta) onDelta(delta);
        } else if (piece !== prev) {
          parts[i] = piece;
          if (onDelta) onDelta(piece);
        }
      }
    }
  }
}

module.exports = { ChatGptClient, ChatGptError, DEFAULT_UA };