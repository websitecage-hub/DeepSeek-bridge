#!/usr/bin/env node
/**
 * dshttp.js — HTTPS client with two egress modes.
 *
 *  Mode A — "direct": Node's own TLS. Fast, but the TLS+HTTP/1.1 fingerprint is
 *           Node's, not Chrome's. Used for free-provider calls.
 *  Mode B — "sidecar": hand the request to the Go uTLS sidecar, which speaks the
 *           real Chrome ClientHello + HTTP/2 and can egress through a residential
 *           proxy. ALL DeepSeek traffic uses this.
 *
 * request() is buffered; stream() returns {status, headers, body} where body is
 * an async iterable of Buffers, already de-chunked and de-compressed.
 */
'use strict';

const net = require('net');
const tls = require('tls');
const zlib = require('zlib');
const { Readable } = require('stream');
const { URL } = require('url');

const DEFAULT_HEADERS = {
  'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36',
  accept: '*/*',
  'accept-language': 'en-US,en;q=0.9',
};

// ---------------------------------------------------------------------------
// sockets
// ---------------------------------------------------------------------------
function connectPlain(host, port, timeout) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port }, () => { sock.setTimeout(0); resolve(sock); });
    sock.setTimeout(timeout, () => { try { sock.destroy(); } catch {} reject(new Error('connect timeout')); });
    sock.on('error', reject);
  });
}
function connectDirect(host, port, timeout) {
  return new Promise((resolve, reject) => {
    const t = tls.connect({ host, port, servername: host, ALPNProtocols: ['http/1.1'] }, () => { t.setTimeout(0); resolve(t); });
    t.setTimeout(timeout, () => { try { t.destroy(); } catch {} reject(new Error('tls timeout')); });
    t.on('error', reject);
  });
}
function openTunnel(upstream, host, port, timeout, secure = true) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(upstream.port, upstream.host);
    let settled = false;
    // Socket timeouts are idle timers: a proxy that dribbles bytes keeps one
    // alive forever. Free exits must be abandoned on wall-clock time instead.
    const hard = setTimeout(() => fail(new Error('proxy connect deadline')), timeout);
    hard.unref?.();
    const fail = (e) => { if (settled) return; settled = true; clearTimeout(hard); try { sock.destroy(); } catch {} reject(e); };
    sock.setTimeout(timeout, () => fail(new Error('proxy connect timeout')));
    sock.on('error', fail);
    sock.on('connect', () => sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\nProxy-Connection: keep-alive\r\n\r\n`));
    let buf = '';
    const onData = (c) => {
      buf += c.toString('latin1');
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return;
      sock.removeListener('data', onData);
      const m = buf.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      if (!m || m[1] !== '200') return fail(new Error('proxy CONNECT ' + (m ? m[1] : '?')));
      if (!secure) { if (settled) return; settled = true; clearTimeout(hard); sock.setTimeout(0); return resolve(sock); }
      const t = tls.connect({ socket: sock, servername: host, ALPNProtocols: ['http/1.1'] }, () => { if (settled) return; settled = true; clearTimeout(hard); t.setTimeout(0); resolve(t); });
      t.on('error', fail);
      t.setTimeout(timeout, () => fail(new Error('tls timeout')));
    };
    sock.on('data', onData);
  });
}
function dial(u, upstream, timeout) {
  const secure = u.protocol !== 'http:';
  const port = u.port ? Number(u.port) : secure ? 443 : 80;
  if (upstream) return openTunnel(upstream, u.hostname, port, timeout, secure);
  return secure ? connectDirect(u.hostname, port, timeout) : connectPlain(u.hostname, port, timeout);
}

// ---------------------------------------------------------------------------
// request building / response parsing
// ---------------------------------------------------------------------------
function buildHead({ method = 'GET', url, headers = {}, body = null }) {
  const u = new URL(url);
  const h = { ...DEFAULT_HEADERS, ...headers };
  h.host = u.host;
  if (body != null && h['content-length'] == null && h['transfer-encoding'] == null) h['content-length'] = Buffer.byteLength(body);
  h.connection = h.connection || 'close';
  const lines = [`${method} ${u.pathname}${u.search || ''} HTTP/1.1`];
  for (const [k, v] of Object.entries(h)) if (v != null) lines.push(`${k}: ${Array.isArray(v) ? v.join(', ') : v}`);
  return { head: lines.join('\r\n') + '\r\n\r\n', u };
}
function parseHead(head) {
  const lines = head.split('\r\n');
  const m = lines[0].match(/^HTTP\/1\.[01]\s+(\d{3})\s*(.*)$/);
  if (!m) return null;
  const headers = {};
  for (const ln of lines.slice(1)) { const c = ln.indexOf(':'); if (c > 0) headers[ln.slice(0, c).trim().toLowerCase()] = ln.slice(c + 1).trim(); }
  return { status: Number(m[1]), statusText: m[2] || '', headers };
}
function decodeChunked(buf) {
  const out = []; let i = 0;
  while (i < buf.length) {
    const nl = buf.indexOf('\r\n', i);
    if (nl < 0) break;
    const size = parseInt(buf.slice(i, nl).toString('latin1').split(';')[0], 16);
    if (!size || Number.isNaN(size)) break;
    const start = nl + 2;
    out.push(buf.slice(start, start + size));
    i = start + size + 2;
  }
  return Buffer.concat(out);
}
function decompressBody(buf, ce) {
  if (!ce) return buf;
  const c = ce.toLowerCase();
  try {
    if (c.includes('gzip')) return zlib.gunzipSync(buf);
    if (c.includes('deflate')) { try { return zlib.inflateSync(buf); } catch { return zlib.inflateRawSync(buf); } }
    if (c.includes('br')) return zlib.brotliDecompressSync(buf);
    if (c.includes('zstd') && zlib.zstdDecompressSync) return zlib.zstdDecompressSync(buf);
  } catch {}
  return buf;
}
function parseResponse(buf) {
  const i = buf.indexOf('\r\n\r\n');
  if (i < 0) return null;
  const meta = parseHead(buf.slice(0, i).toString('latin1'));
  if (!meta) return null;
  let body = buf.slice(i + 4);
  if (/chunked/i.test(meta.headers['transfer-encoding'] || '')) body = decodeChunked(body);
  body = decompressBody(body, meta.headers['content-encoding']);
  return { ...meta, body, text: body.toString('utf8') };
}

// ---------------------------------------------------------------------------
// open a response: promise(head) + a live body async-iterable (no race)
// ---------------------------------------------------------------------------
function openResponse(socket, timeout) {
  let buf = Buffer.alloc(0);
  let headDone = false;
  let ended = false;
  const queue = [];
  const waiters = [];
  let resolveHead; let rejectHead;
  const headPromise = new Promise((res, rej) => { resolveHead = res; rejectHead = rej; });
  const to = setTimeout(() => { if (!headDone) rejectHead(new Error('header timeout')); }, timeout);

  const push = (d) => { waiters.length ? waiters.shift()(d) : queue.push(d); };
  const onData = (d) => {
    if (headDone) { push(d); return; }
    buf = Buffer.concat([buf, d]);
    const i = buf.indexOf('\r\n\r\n');
    if (i < 0) return;
    headDone = true;
    clearTimeout(to);
    const head = buf.slice(0, i).toString('latin1');
    const rest = buf.slice(i + 4);
    buf = null;
    if (rest.length) push(rest);
    resolveHead({ head, body: bodyIter() });
  };
  const onEnd = () => { ended = true; while (waiters.length) waiters.shift()(null); };
  socket.on('data', onData);
  socket.on('end', onEnd);
  socket.on('close', onEnd);
  socket.on('error', (e) => { if (!headDone) rejectHead(e); onEnd(); });

  async function* bodyIter() {
    for (;;) {
      let c;
      if (queue.length) c = queue.shift();
      else if (ended) return;
      else c = await new Promise((r) => waiters.push(r));
      if (c == null) return;
      yield c;
    }
  }
  return headPromise;
}

async function* dechunkStream(src) {
  let buf = Buffer.alloc(0);
  for await (const chunk of src) {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      const nl = buf.indexOf('\r\n');
      if (nl < 0) break;
      const size = parseInt(buf.slice(0, nl).toString('latin1').split(';')[0], 16);
      if (!Number.isFinite(size)) break;
      if (size === 0) return;
      if (buf.length < nl + 2 + size + 2) break;
      yield buf.slice(nl + 2, nl + 2 + size);
      buf = buf.slice(nl + 2 + size + 2);
    }
  }
}
async function* decodeStream(src, ce) {
  const c = (ce || '').toLowerCase();
  let z = null;
  if (c.includes('gzip')) z = zlib.createGunzip();
  else if (c.includes('deflate')) z = zlib.createInflate();
  else if (c.includes('br')) z = zlib.createBrotliDecompress();
  if (!z) { yield* src; return; }
  Readable.from(src).pipe(z);
  for await (const d of z) yield d;
}
function decodeBody(headers, src) {
  let s = src;
  if (/chunked/i.test(headers['transfer-encoding'] || '')) s = dechunkStream(s);
  return decodeStream(s, headers['content-encoding']);
}

// ---------------------------------------------------------------------------
// sidecar
// ---------------------------------------------------------------------------
function buildEnvelope({ method = 'GET', url, headers = {}, headerOrder, body = null, proxy = '', profile, timeoutMs }) {
  const seen = new Set();
  const ordered = [];
  for (const k of headerOrder || []) if (headers[k] != null && !seen.has(k)) { ordered.push([k, headers[k]]); seen.add(k); }
  for (const [k, v] of Object.entries(headers)) if (v != null && !seen.has(k)) { ordered.push([k, v]); seen.add(k); }
  const filtered = ordered.filter(([k]) => !['host', 'connection', 'content-length', 'transfer-encoding'].includes(k.toLowerCase()));
  return JSON.stringify({
    method, url, proxy: proxy || '', profile: profile || 'chrome_android',
    headers: filtered.map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : String(v)]),
    header_order: filtered.map(([k]) => k),
    body_b64: body != null ? Buffer.from(body).toString('base64') : '',
    timeout_ms: timeoutMs || 90000,
  });
}
async function sidecarConnect(sidecar, payload, timeout) {
  const sock = await connectPlain(sidecar.host, sidecar.port, timeout || 15000);
  sock.write(`POST /fetch HTTP/1.1\r\nHost: ${sidecar.host}:${sidecar.port}\r\ncontent-type: application/json\r\ncontent-length: ${Buffer.byteLength(payload)}\r\nconnection: close\r\n\r\n`);
  sock.write(payload);
  return sock;
}

// ---------------------------------------------------------------------------
// public
// ---------------------------------------------------------------------------
async function request(opts) {
  const { url, upstream = null, timeout = 90000, sidecar = null } = opts;
  // Separate, shorter budget for reaching the exit. Free proxies churn: a dead
  // one must be abandoned in ~2 s, not after the whole response deadline.
  const connectTimeout = Math.max(500, Math.min(opts.connectTimeout || timeout, timeout));
  let sock;
  if (sidecar) {
    const payload = buildEnvelope({
      method: opts.method, url, headers: opts.headers || {}, headerOrder: opts.headerOrder,
      body: opts.body, proxy: upstream ? `${upstream.host}:${upstream.port}` : '', profile: sidecar.profile, timeoutMs: timeout,
    });
    sock = await sidecarConnect(sidecar, payload, 15000);
  } else {
    sock = await dial(new URL(url), upstream, connectTimeout);
    const { head } = buildHead(opts);
    sock.write(head);
    if (opts.body != null) sock.write(opts.body);
  }
  const chunks = [];
  await new Promise((resolve, reject) => {
    sock.on('data', (d) => chunks.push(d));
    sock.on('end', resolve);
    sock.on('error', reject);
    sock.setTimeout(timeout, () => { try { sock.destroy(); } catch {} reject(new Error('request timeout')); });
  });
  const res = parseResponse(Buffer.concat(chunks));
  if (!res) throw new Error('unparseable response');
  return res;
}

async function stream(opts) {
  const { url, upstream = null, timeout = 90000, sidecar = null } = opts;
  const connectTimeout = Math.max(500, Math.min(opts.connectTimeout || timeout, timeout));
  let sock;
  if (sidecar) {
    const payload = buildEnvelope({
      method: opts.method, url, headers: opts.headers || {}, headerOrder: opts.headerOrder,
      body: opts.body, proxy: upstream ? `${upstream.host}:${upstream.port}` : '', profile: sidecar.profile, timeoutMs: timeout,
    });
    sock = await sidecarConnect(sidecar, payload, 15000);
  } else {
    sock = await dial(new URL(url), upstream, connectTimeout);
    const { head } = buildHead(opts);
    sock.write(head);
    if (opts.body != null) sock.write(opts.body);
  }

  const { head, body } = await openResponse(sock, Math.min(timeout, 30000));
  const meta = parseHead(head);
  if (!meta) { try { sock.destroy(); } catch {} throw new Error('unparseable stream head'); }
  if (meta.status >= 400) {
    const chunks = [];
    for await (const c of body) { chunks.push(c); if (Buffer.concat(chunks).length > 65536) break; }
    try { sock.destroy(); } catch {}
    const raw = Buffer.concat(chunks);
    const decoded = decompressBody(/chunked/i.test(meta.headers['transfer-encoding'] || '') ? decodeChunked(raw) : raw, meta.headers['content-encoding']);
    const err = new Error(`HTTP ${meta.status}`);
    err.status = meta.status; err.body = decoded.toString('utf8'); err.headers = meta.headers;
    try { err.json = JSON.parse(err.body); } catch {}
    if (err.json) err.biz_code = (err.json.data && err.json.data.biz_code) || err.json.biz_code || err.json.code;
    throw err;
  }
  return { status: meta.status, headers: meta.headers, body: decodeBody(meta.headers, body), socket: sock };
}

module.exports = { request, stream, DEFAULT_HEADERS, parseResponse, buildEnvelope };
