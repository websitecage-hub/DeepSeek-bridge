#!/usr/bin/env node
/**
 * dsclient.js — requests-only DeepSeek web client (the "DS lane" runtime).
 *
 * Everything about the outbound request is coherent with a Chrome-on-Android
 * browser: headers, header order (lib/stealth.js) and, when the Go sidecar is
 * configured, the TLS + HTTP/2 fingerprint too. PoW uses the site's own wasm.
 */
'use strict';

const { request, stream } = require('./dshttp');
const { solveChallenge } = require('./pow');
const stealth = require('./stealth');
const captcha = require('./captcha');

const DEFAULT_BASE = 'https://chat.deepseek.com/api/v0';

/** DeepSeek answered 40303 CHALLENGE_REQUIRED instead of an SSE stream. */
class ChallengeRequired extends Error {
  constructor(json) {
    const data = (json && json.data) || {};
    const extras = data.extras || {};
    super(`hCaptcha challenge required (${data.provider || 'hcaptcha'} ${data.challenge_id || '?'})`);
    this.name = 'ChallengeRequired';
    this.code = json && json.code;
    this.provider = data.provider || 'hcaptcha';
    this.challengeId = data.challenge_id || null;
    this.rqdata = extras.rqdata || null;
  }
}

/** DeepSeek rejected the account token (40003): it is expired/revoked. */
class TokenInvalid extends Error {
  constructor(json) {
    const msg = (json && json.msg) || 'Authorization Failed';
    super(`DeepSeek token is invalid or revoked (40003 ${msg})`);
    this.name = 'TokenInvalid';
    this.code = 40003;
    this.data = json || null;
  }
}

async function readAll(body) {
  const chunks = [];
  for await (const c of body) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
  return Buffer.concat(chunks).toString('utf8');
}

// ---------------------------------------------------------------------------
// JSON-Patch document (tolerant subset used by DeepSeek's stream)
// ---------------------------------------------------------------------------
function splitPath(p) {
  if (!p || p === '/') return [];
  return String(p).replace(/^\//, '').split('/').filter((s) => s.length > 0)
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
}
function arrayIndex(key, len) {
  if (key === '-') return len;
  if (String(key).startsWith('-')) return Math.max(0, len + Number(key));
  const n = Number(key);
  return Number.isFinite(n) ? n : 0;
}
function nodeFor(next) { return /^\d+$/.test(next || '') ? [] : {}; }
function resolveParent(doc, segs) {
  let cur = doc;
  for (let i = 0; i < segs.length - 1; i++) {
    const key = segs[i]; const next = segs[i + 1];
    if (cur == null) return null;
    if (Array.isArray(cur)) { const idx = arrayIndex(key, cur.length); if (cur[idx] == null) cur[idx] = nodeFor(next); cur = cur[idx]; }
    else { if (cur[key] == null) cur[key] = nodeFor(next); cur = cur[key]; }
  }
  return cur;
}
function setLeaf(parent, key, value) {
  if (Array.isArray(parent)) parent[arrayIndex(key, parent.length)] = value;
  else parent[key] = value;
}
function appendLeaf(parent, key, value) {
  let cur;
  if (Array.isArray(parent)) { const idx = key === '-' ? parent.length - 1 : arrayIndex(key, parent.length); cur = idx >= 0 ? parent[idx] : undefined; }
  else cur = parent[key];
  if (typeof cur === 'string' && typeof value === 'string') {
    if (Array.isArray(parent)) parent[arrayIndex(key, parent.length)] = cur + value;
    else parent[key] = cur + value;
    return;
  }
  if (Array.isArray(cur) && Array.isArray(value)) { cur.push(...value); return; }
  setLeaf(parent, key, value);
}
function applyOp(doc, op, ctx) {
  ctx = ctx || {};
  if (Array.isArray(op)) { for (const o of op) applyOp(doc, o, ctx); return; }
  if (!op || typeof op !== 'object') return;
  let { p, o, v } = op;

  // BATCH: the inner ops are *relative* to this op's path (DeepSeek nests them
  // under e.g. "response"), so prefix the base path onto each child.
  if (o === 'BATCH' && Array.isArray(v)) {
    const base = p ? String(p).replace(/\/+$/, '') : '';
    for (const x of v) {
      if (!x || typeof x !== 'object') continue;
      let xp = x.p;
      if (xp == null) xp = p;
      else if (!String(xp).startsWith('/') && base) xp = base + '/' + xp;
      applyOp(doc, { ...x, p: xp }, ctx);
    }
    return;
  }

  // Continuation: an op with no path continues the previous op's target, using
  // the previous op type (default APPEND). DeepSeek streams long strings as one
  // {"p":...,"o":"APPEND"} followed by many pathless {"v":"..."} chunks.
  if (p == null) {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      for (const k of Object.keys(v)) doc[k] = v[k];  // root merge (full response)
      return;
    }
    if (ctx.lastPath == null) return;
    p = ctx.lastPath;
    if (o == null) o = ctx.lastOp || 'APPEND';
  } else {
    ctx.lastPath = p;
    ctx.lastOp = o || 'SET';
  }

  const segs = splitPath(p);
  if (segs.length === 0) { if (v && typeof v === 'object' && !Array.isArray(v)) for (const k of Object.keys(v)) doc[k] = v[k]; return; }
  const parent = resolveParent(doc, segs);
  if (!parent) return;
  const last = segs[segs.length - 1];
  if (o === 'APPEND') appendLeaf(parent, last, v); else setLeaf(parent, last, v);
}
function extractText(doc) {
  const frags = doc && doc.response && doc.response.fragments;
  let text = ''; let think = '';
  if (Array.isArray(frags)) {
    for (const f of frags) {
      if (!f) continue;
      const t = String(f.type || '').toUpperCase();
      if (t.includes('THINK')) think += (f.content || '');
      else if (f.content) text += f.content;
    }
  }
  return { text, think, status: (doc.response && doc.response.status) || null };
}

// ---------------------------------------------------------------------------
// SSE over an async iterable of Buffers (already dechunked/decompressed)
// ---------------------------------------------------------------------------
async function* sseEvents(bodyIterable) {
  let buf = '';
  for await (const chunk of bodyIterable) {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n\n')) >= 0) {
      const block = buf.slice(0, idx);
      buf = buf.slice(idx + 2);
      let event = null; const data = [];
      for (const line of block.split('\n')) {
        const l = line.replace(/\r$/, '');
        if (l.startsWith('event:')) event = l.slice(6).trim();
        else if (l.startsWith('data:')) data.push(l.slice(5).replace(/^ /, ''));
      }
      if (data.length) yield { event, data: data.join('\n') };
    }
  }
}

// ---------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------
class DeepSeekClient {
  constructor(opts = {}) {
    this.token = opts.token || '';
    this.deviceId = opts.deviceId || '';
    this.timezoneOffset = opts.timezoneOffset != null ? opts.timezoneOffset : 19800;
    this.locale = opts.locale || 'en_US';
    this.clientVersion = opts.clientVersion || process.env.DEEPSEEK_CLIENT_VERSION || '2.10.2';
    this.bundleId = opts.bundleId || 'com.deepseek.chat';
    // The browser that signs accounts up is desktop Windows Chrome 159. Sending
    // an Android UA / other Chrome version for that same account is a device
    // change the risk engine can act on. Desktop is now the default profile.
    const DESKTOP = (process.env.DEEPSEEK_DESKTOP || '1') !== '0';
    this.chromeVersion = opts.chromeVersion || process.env.DEEPSEEK_CHROME_VERSION || (DESKTOP ? '159.0.0.0' : '158.0.8127.92');
    this.device = opts.device || (DESKTOP ? { mobile: false } : {
      model: process.env.DEEPSEEK_DEVICE_MODEL || 'TECNO KE5',
      os: process.env.DEEPSEEK_DEVICE_OS || '10',
      build: process.env.DEEPSEEK_DEVICE_BUILD || 'Build/QP1A.190711.020',
      mobile: true,
    });
    this.cookies = opts.cookies || null;
    this.acceptLanguage = opts.acceptLanguage || process.env.DEEPSEEK_ACCEPT_LANGUAGE || null;
    this.shumeiId = opts.shumeiId || '';   // shumei_device_id, sent in the completion body
    this.upstream = opts.upstream || null;      // {host, port} residential proxy
    this.sidecar = opts.sidecar || null;        // {host, port, profile}
    this.base = opts.base || DEFAULT_BASE;
    this.referer = opts.referer || 'https://chat.deepseek.com/';
    this.hif = opts.hif || null;                // plain object or HifManager
    this.wasmPath = opts.wasmPath;
    // One turn must finish fast: a stalled residential tunnel otherwise holds
    // the account's single generation slot for the whole 90s default.
    this.timeout = opts.timeout || Number(process.env.DS_HTTP_TIMEOUT_MS || 25000);
  }

  _hif() {
    if (!this.hif) return null;
    return typeof this.hif.headers === 'function' ? this.hif.headers() : this.hif;
  }

  _capture(headers) {
    if (this.hif && typeof this.hif.capture === 'function') this.hif.capture(headers);
  }

  _headers(extra = {}) {
    if (extra.referer == null && this.referer) {
      extra = { ...extra, referer: this.referer };
    }
    const { headers, order } = stealth.apiHeaders({
      device: this.device,
      token: this.token,
      deviceId: this.deviceId,
      timezoneOffset: this.timezoneOffset,
      locale: this.locale,
      clientVersion: this.clientVersion,
      bundleId: this.bundleId,
      chromeVersion: this.chromeVersion,
      referer: this.referer,
      cookies: this.cookies,
      acceptLanguage: this.acceptLanguage,
      hif: this._hif(),
      ...extra,
    });
    return { headers, order };
  }

  async _json(path, body, { pow = null } = {}) {
    const { headers, order } = this._headers(pow ? { pow } : {});
    const res = await request({
      method: 'POST', url: this.base + path, headers, headerOrder: order,
      body: body != null ? JSON.stringify(body) : null,
      upstream: this.upstream, sidecar: this.sidecar, timeout: this.timeout,
    });
    this._capture(res.headers);
    let json = null;
    try { json = JSON.parse(res.text); } catch {}
    if (json && json.code === 40003) throw new TokenInvalid(json);
    return { status: res.status, headers: res.headers, json, text: res.text };
  }

  /** GET /users/current — the cheapest way to prove the token is still alive. */
  async whoami() {
    const { headers, order } = this._headers();
    const res = await request({
      method: 'GET', url: this.base + '/users/current', headers, headerOrder: order,
      body: null, upstream: this.upstream, sidecar: this.sidecar, timeout: this.timeout,
    });
    this._capture(res.headers);
    let json = null;
    try { json = JSON.parse(res.text); } catch {}
    return { status: res.status, headers: res.headers, json, text: res.text };
  }

  async getPowChallenge(targetPath = '/api/v0/chat/completion') {
    const r = await this._json('/chat/create_pow_challenge', { target_path: targetPath });
    const ch = r.json && r.json.data && r.json.data.biz_data && r.json.data.biz_data.challenge;
    if (!ch) throw new Error(`no challenge (HTTP ${r.status}): ${r.text.slice(0, 200)}`);
    return ch;
  }

  async createSession(characterId = null) {
    const r = await this._json('/chat_session/create', { character_id: characterId });
    const id = r.json && r.json.data && r.json.data.biz_data &&
      r.json.data.biz_data.chat_session && r.json.data.biz_data.chat_session.id;
    if (!id) throw new Error(`no session (HTTP ${r.status}): ${r.text.slice(0, 200)}`);
    return id;
  }

  /**
   * Upload a file to DeepSeek's parser and return the upstream result.
   * The caller gets a DS file id to pass as `ref_file_ids` on chat turns.
   */
  async uploadFile({ filename = 'upload.bin', contentType = 'application/octet-stream', data }) {
    const boundary = '----dsbridge' + Date.now().toString(16) + Math.random().toString(16).slice(2);
    const head = `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${contentType}\r\n\r\n`;
    const tail = `\r\n--${boundary}--\r\n`;
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data || '');
    const payload = Buffer.concat([Buffer.from(head, 'utf8'), bytes, Buffer.from(tail, 'utf8')]);
    const { headers, order } = this._headers();
    const h = { ...headers, 'content-type': `multipart/form-data; boundary=${boundary}` };
    const res = await request({
      method: 'POST', url: this.base + (process.env.DS_UPLOAD_PATH || '/file/upload_file'),
      headers: h, headerOrder: order, body: payload,
      upstream: this.upstream, sidecar: this.sidecar, timeout: this.timeout,
    });
    this._capture(res.headers);
    let json = null; try { json = JSON.parse(res.text); } catch {}
    return { status: res.status, headers: res.headers, json, text: res.text };
  }

  async *completion({ sessionId, prompt, parentMessageId = null, modelType = 'default', thinking = true, search = false, refFileIds = [], onReady = null }) {
    const body = { chat_session_id: sessionId };
    // DeepSeek treats an explicit null parent_message_id as a branch from a
    // non-existent message and answers with an empty stream; omit it on turn 1.
    if (parentMessageId != null) body.parent_message_id = parentMessageId;
    Object.assign(body, {
      model_type: modelType,
      prompt,
      ref_file_ids: Array.isArray(refFileIds) ? refFileIds : [],
      thinking_enabled: !!thinking,
      search_enabled: !!search,
      action: null,
      preempt: false,
    });
    // The browser always sends its Shumei (device-risk) id with a completion:
    // 89 chars, "B" + 88 base64. Measured from a real HAR — and shape matters.
    // Sending a 63-char `smidV2` cookie value here (a different Shumei product)
    // is worse than sending nothing: it says the device changed, which is the
    // signal a risk engine revokes on. So validate, and omit rather than lie.
    if (this.shumeiId) {
      if (stealth.isValidShumeiDeviceId(this.shumeiId)) {
        body.shumei_device_id = this.shumeiId;
      } else if (!this._shumeiWarned) {
        this._shumeiWarned = true;
        console.warn(`[dsclient] shumeiId is ${String(this.shumeiId).length} chars and not "B"+88 base64; omitting shumei_device_id. ` +
          'Get the real one from the browser (POST fp-it-acc.portal101.cn/deviceprofile/v4 returns deviceId).');
      }
    }

    // Fetch x-hif-leim / x-hif-dliq for this device and egress. The official
    // client polls these endpoints itself; omitting them is the clearest
    // "not a browser" signal and lands the account in the hCaptcha gate.
    if (this.hif && typeof this.hif.ensure === 'function') {
      try {
        const { headers: identity } = this._headers();
        await this.hif.ensure({
          deviceId: this.deviceId, upstream: this.upstream, sidecar: this.sidecar,
          headers: identity, request,
        });
      } catch { /* the turn proceeds without them, like the real poller would */ }
    }

    // DeepSeek gates some completions behind an hCaptcha. It answers HTTP 200
    // with a JSON body (not SSE), so the challenge has to be detected from the
    // content-type before any delta is read.
    const open = async (extraHeaders = {}) => {
      const challenge = await this.getPowChallenge();
      const powResponse = solveChallenge(challenge, this.wasmPath);
      const convoReferer = this.referer && sessionId
        ? this.referer.replace(/\/$/, '') + '/a/chat/s/' + sessionId
        : this.referer;
      const { headers, order } = this._headers({ pow: powResponse, referer: convoReferer });
      Object.assign(headers, extraHeaders);
      const s = await stream({
        method: 'POST', url: this.base + '/chat/completion',
        headers, headerOrder: [...order, ...Object.keys(extraHeaders)], body: JSON.stringify(body),
        upstream: this.upstream, sidecar: this.sidecar, timeout: this.timeout,
      });
      this._capture(s.headers);
      const ct = String(s.headers['content-type'] || '');
      if (!/event-stream/i.test(ct)) {
        const raw = await readAll(s.body);
        try { s.socket && s.socket.destroy(); } catch {}
        let json = null;
        try { json = JSON.parse(raw); } catch {}
        if (json && json.code === 40003) throw new TokenInvalid(json);
        if (json && (json.code === 40303 || json.code === 40304)) throw new ChallengeRequired(json);
        const err = new Error(`unexpected completion response (HTTP ${s.status}): ${raw.slice(0, 200)}`);
        err.body = raw;
        throw err;
      }
      return s;
    };

    let s;
    try {
      s = await open();
    } catch (e) {
      if (!(e instanceof ChallengeRequired) || process.env.DS_NO_CAPTCHA === '1') throw e;
      const { token } = await captcha.solve({
        provider: e.provider, challengeId: e.challengeId, rqdata: e.rqdata,
      });
      s = await open({
        'x-ds-challenge-response': captcha.buildChallengeResponse({
          provider: e.provider, challengeId: e.challengeId, token,
        }),
      });
    }

    const doc = {};
    const patch = { lastPath: null, lastOp: null };
    let prev = { text: '', think: '' };
    let finished = false;
    try {
      for await (const ev of sseEvents(s.body)) {
        if (ev.data === '[DONE]') break;
        let parsed;
        try { parsed = JSON.parse(ev.data); } catch { if (ev.event === 'error') break; continue; }
        // DeepSeek reports the one-live-generation limit as `event: hint` with
        // {type:"error", finish_reason:"parallel_chat_limit"}, not as an `error`
        // event. Both shapes are handled here; otherwise the frame looks like a
        // no-op patch and the turn ends with an empty answer.
        if (ev.event === 'error' || ev.event === 'hint') {
          const fr = parsed && parsed.finish_reason;
          const isErr = ev.event === 'error' || (parsed && parsed.type === 'error') || fr;
          if (!isErr) { continue; }
          const msg = String((parsed && parsed.content) || '');
          // The reason code is stable English; the human message is localized
          // (the same limit comes back as "Messages too frequent" or
          // "Messages zyada aa rahe hain"), so only the code may be matched.
          if (fr === 'parallel_chat_limit' || /being generated/i.test(msg)) {
            const err = new Error('deepseek busy: ' + (msg || fr));
            err.code = 'parallel_chat_limit';
            err.body = parsed;
            throw err;
          }
          // Transient server-side load, again localized ("Server busy hai,
          // baad mein try karna"). Nothing is wrong with the account or the
          // exit, so it is a short in-place retry, never a proxy rotation.
          if (fr === 'server_busy' || /server busy|busy hai/i.test(msg)) {
            const err = new Error('deepseek server busy: ' + (msg || fr));
            err.code = 'server_busy';
            err.body = parsed;
            err.status = 503;
            throw err;
          }
          if (fr === 'rate_limit_reached' || /too frequent|zyada aa rah/i.test(msg)) {
            const err = new Error('deepseek rate limit: ' + (msg || fr));
            err.code = 'rate_limit_frequent';
            err.body = parsed;
            err.status = 429;
            throw err;
          }
          // Any other in-stream error must not look like an empty answer: the
          // caller needs the code/message to decide whether to retry, rotate an
          // exit, or stop.
          const detail = JSON.stringify(parsed).slice(0, 300);
          const err = new Error('deepseek stream error: ' + detail);
          err.code = 'stream_error';
          err.body = parsed;
          err.status = 502;
          throw err;
        }
        if (ev.event === 'ready') {
          if (onReady) { try { onReady(parsed); } catch {} }
          continue;
        }
        if (process.env.DS_DEBUG_SSE) console.error('[sse]', ev.event || '-', String(ev.data).slice(0, 500));
        applyOp(doc, parsed, patch);
        const cur = extractText(doc);
        const out = {};
        if (cur.text.length > prev.text.length) out.content = cur.text.slice(prev.text.length);
        if (cur.think.length > prev.think.length) out.reasoning = cur.think.slice(prev.think.length);
        prev = cur;
        if (cur.status === 'FINISHED') { out.finished = true; finished = true; }
        if (Object.keys(out).length) yield out;
        if (finished) break;
      }
    } finally {
      try { s.socket && s.socket.destroy(); } catch {}
    }
  }
}

module.exports = { DeepSeekClient, ChallengeRequired, TokenInvalid, applyOp, extractText, splitPath };
