#!/usr/bin/env node
/**
 * cgpt_auth.js — chatgpt.com access-token reminting.
 *
 * THE POINT: nobody should ever have to paste a ChatGPT accessToken again.
 * The access token is a short-lived JWT, but it is *derivable on demand* from
 * the long-lived NextAuth session cookie:
 *
 *     __Secure-next-auth.session-token        (JWE, self-renewing, ~90d)
 *                    |
 *                    |  GET /api/auth/session        <- cookie only, no bearer
 *                    v
 *     { accessToken: "eyJ...", expires: "..." }
 *
 * /api/auth/session runs the Auth0 refresh server-side (the refresh token lives
 * inside the JWE), so every call hands back a fresh accessToken. That turns
 * "paste a token every few days" into "paste one cookie".
 *
 * Two details that make or break this:
 *
 *  1. NextAuth ROTATES the session cookie and returns the replacement in
 *     Set-Cookie. Miss that and the session silently dies on the next call.
 *     Every response is therefore run through absorbSetCookie().
 *  2. An expired or revoked session does NOT 401. It answers HTTP 200 with
 *     `{"error":"RefreshAccessTokenError"}` or a bare `{}`. Status code alone
 *     is useless here; the body is the signal.
 */
'use strict';

const SESSION_PATH = '/api/auth/session';

/** Parse a Set-Cookie header list into {name: value}, honouring deletion. */
function parseSetCookie(header) {
  const out = {};
  if (!header) return out;
  const list = Array.isArray(header) ? header : String(header).split(/,(?=[^;=]+=)/);
  for (const c of list) {
    const pair = String(c).split(';')[0];
    const i = pair.indexOf('=');
    if (i <= 0) continue;
    const name = pair.slice(0, i).trim();
    const value = pair.slice(i + 1).trim();
    out[name] = value;
  }
  return out;
}

function cookieHeader(jar) {
  return Object.entries(jar).filter(([, v]) => v != null && v !== '')
    .map(([k, v]) => `${k}=${v}`).join('; ');
}

function decodeJwtExp(token) {
  try {
    const p = String(token).split('.');
    if (p.length !== 3) return null;
    const payload = JSON.parse(Buffer.from(p[1], 'base64url').toString('utf8'));
    return typeof payload.exp === 'number' ? payload.exp : null;
  } catch { return null; }
}

class ChatGptAuth {
  /**
   * @param {object} o
   * @param {object} o.cookies     cookie jar; must include the session token
   * @param {string} [o.base]      default https://chatgpt.com
   * @param {function} [o.fetch]   injectable for offline testing
   * @param {function} [o.onRotate] called when the session cookie changes
   */
  constructor(o = {}) {
    this.base = (o.base || 'https://chatgpt.com').replace(/\/$/, '');
    this.jar = { ...(o.cookies || {}) };
    this.fetchImpl = o.fetch || globalThis.fetch;
    this.onRotate = o.onRotate || null;
    this.proxyUrl = o.proxyUrl || null;
    this.userAgent = o.userAgent || null;
    this.cache = null;            // { token, expires, mintedAt }
    this.mints = 0;
    this.failures = [];
  }

  get sessionCookieName() {
    return Object.keys(this.jar).find((k) => /next-auth\.session-token$/.test(k)) || null;
  }

  get hasSession() { return !!this.sessionCookieName; }

  absorbSetCookie(headers) {
    const raw = headers && (headers.get ? headers.get('set-cookie') : headers['set-cookie']);
    if (!raw) return false;
    const next = parseSetCookie(raw);
    let changed = false;
    for (const [k, v] of Object.entries(next)) {
      if (v === '' || /Expires=Thu, 01 Jan 1970/i.test(String(v))) { delete this.jar[k]; changed = true; }
      else if (this.jar[k] !== v) { this.jar[k] = v; changed = true; }
    }
    if (changed && this.onRotate) this.onRotate(this.jar);
    return changed;
  }

  /** One remint. Returns {ok, token, expires, reason}. Never throws for auth. */
  async mint() {
    if (!this.hasSession) return { ok: false, reason: 'no_session_cookie' };
    const headers = {
      accept: 'application/json',
      cookie: cookieHeader(this.jar),
      referer: this.base + '/',
    };
    if (this.userAgent) headers['user-agent'] = this.userAgent;

    let res;
    try {
      res = await this.fetchImpl(this.base + SESSION_PATH, {
        method: 'GET', headers, redirect: 'manual',
        ...(this.proxyUrl ? { dispatcher: this.proxyUrl } : {}),
      });
    } catch (e) {
      const reason = `transport: ${String((e && e.message) || e).slice(0, 120)}`;
      this.failures.push(reason);
      return { ok: false, reason };
    }

    // Rotate before anything else: a throw below must not lose a new cookie.
    this.absorbSetCookie(res.headers);

    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}

    this.mints++;
    if (json && json.accessToken) {
      const exp = decodeJwtExp(json.accessToken);
      this.cache = { token: json.accessToken, expires: exp, mintedAt: Date.now() };
      return { ok: true, token: json.accessToken, expires: exp, user: json.user || null, raw: json };
    }
    // 200 + no token is the normal "session died" answer, not an HTTP error.
    const reason = (json && json.error) || `no accessToken in response (${res.status})`;
    this.failures.push(reason);
    return { ok: false, reason, status: res.status, raw: json };
  }

  /**
   * Cached access token. Re-mints 10 minutes before the JWT expires, and at
   * worst every 50 minutes, so a long-lived process never serves a dead token.
   */
  async token({ force = false } = {}) {
    if (!force && this.cache) {
      const age = Date.now() - this.cache.mintedAt;
      const jwtLeftMs = this.cache.expires ? this.cache.expires * 1000 - Date.now() : Infinity;
      if (age < 50 * 60 * 1000 && jwtLeftMs > 10 * 60 * 1000) {
        return { ok: true, token: this.cache.token, expires: this.cache.expires, cached: true };
      }
    }
    return this.mint();
  }

  headers(token) {
    const h = { authorization: `Bearer ${token}` };
    if (this.userAgent) h['user-agent'] = this.userAgent;
    return h;
  }

  status() {
    return {
      hasSession: this.hasSession,
      cookieNames: Object.keys(this.jar),
      mints: this.mints,
      cachedToken: !!this.cache,
      expiresInS: this.cache && this.cache.expires
        ? Math.max(0, Math.round(this.cache.expires - Date.now() / 1000)) : null,
      lastFailures: this.failures.slice(-5),
    };
  }
}

module.exports = { ChatGptAuth, parseSetCookie, cookieHeader, decodeJwtExp };
