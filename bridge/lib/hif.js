#!/usr/bin/env node
/**
 * hif.js — DeepSeek's per-request anti-abuse headers (x-hif-leim / x-hif-dliq).
 *
 * The official web client polls two unauthenticated endpoints at startup and
 * attaches whatever it got to every completion SSE request:
 *
 *   GET https://hif-leim.deepseek.com/query   -> {"code":0,"data":{"biz_code":0,
 *                                                 "biz_data":{"value":"…"}}}
 *   GET https://hif-dliq.deepseek.com/query   (often NXDOMAIN; skipped when down)
 *
 * The token is bound to device id + egress IP and carries its lifetime in the
 * `x-hif-ttl` response header (~600 s). A completion without it is the single
 * clearest "not the official client" signal, and it is what pushes an account
 * into the hCaptcha (40303) state.
 *
 * So this module does both halves: fetch the tokens the way the client does,
 * and keep accepting captures from real responses.
 */
'use strict';

const HEADER_NAMES = ['x-hif-leim', 'x-hif-dliq'];
const DEFAULT_TTL_MS = 10 * 60 * 1000; // 600 s, matching x-hif-ttl
const REFRESH_MARGIN_MS = 30 * 1000;
const LEIM_URL = process.env.DS_HIF_LEIM_URL || 'https://hif-leim.deepseek.com/query';
const DLIQ_URL = process.env.DS_HIF_DLIQ_URL || 'https://hif-dliq.deepseek.com/query';
const FETCH_TIMEOUT_MS = Number(process.env.DS_HIF_TIMEOUT_MS || 5000);
const FAIL_BACKOFF_MS = Number(process.env.DS_HIF_BACKOFF_MS || 30 * 1000);

function pickHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const lk = String(k).toLowerCase();
    if (HEADER_NAMES.includes(lk) && v != null) {
      out[lk] = Array.isArray(v) ? v[0] : String(v);
    }
  }
  return out;
}

function parseHif(text) {
  let j = null;
  try { j = JSON.parse(text); } catch { return null; }
  const d = j && j.data;
  if (!d || Number(d.biz_code) !== 0) return null;
  const v = d.biz_data && d.biz_data.value;
  return typeof v === 'string' && v.length ? v : null;
}

class HifManager {
  constructor({ ttlMs = Number(process.env.DS_HIF_TTL_MS || DEFAULT_TTL_MS), initial = {} } = {}) {
    this.ttlMs = ttlMs;
    this.values = pickHeaders(initial);
    this.at = Object.keys(this.values).length ? Date.now() : 0;
    this.key = null;        // device+egress the tokens belong to
    this.failUntil = 0;     // fetch backoff
    this.lastError = null;
  }

  /** Merge hif headers captured from any real DeepSeek response. */
  capture(headers = {}) {
    const h = pickHeaders(headers);
    if (!Object.keys(h).length) return false;
    this.values = { ...this.values, ...h };
    this.at = Date.now();
    return true;
  }

  fresh() { return !!this.at && Date.now() - this.at < this.ttlMs - REFRESH_MARGIN_MS; }
  stale() { return !this.fresh(); }

  /** Headers to send on the next call (empty when stale/never seen). */
  /**
   * The anti-abuse headers to attach, or {} when we have none fresh.
   *
   * DS_NO_HIF=1 suppresses them unconditionally. That exists to make the
   * decisive egress experiment runnable: DeepSeek's 40303 hCaptcha gate is
   * either driven by the exit IP's ASN or by fingerprint/behaviour coherence,
   * and the only way to tell is to hold one constant and vary the other. With
   * this knob the same token can be probed with and without the headers from
   * the same exit, so the difference is attributable.
   *
   * It is a diagnostic, never a production setting: sending no hif headers is
   * the single clearest "not the official client" signal we can emit.
   */
  headers() {
    if (process.env.DS_NO_HIF === '1') return {};
    return this.fresh() ? { ...this.values } : {};
  }

  snapshot() {
    return {
      values: Object.keys(this.values),
      at: this.at,
      fresh: this.fresh(),
      error: this.lastError,
    };
  }

  /**
   * Ensure tokens for this device + egress. Called on the request path, so it
   * never throws: a failed fetch means the request simply goes out without the
   * header, exactly like the official client when its poller is failing.
   *
   * ctx: { deviceId, upstream, sidecar, headers, request }
   */
  async ensure(ctx) {
    const key = [ctx.deviceId || '', ctx.upstream ? ctx.upstream.host + ':' + ctx.upstream.port : 'direct'].join('|');
    if (this.fresh() && this.key === key) return this.headers();
    if (Date.now() < this.failUntil) return this.headers();

    const base = { ...(ctx.headers || {}) };
    // The pollers are cross-origin XHR from the chat page: no Authorization,
    // but the same client identity headers and referer.
    delete base.authorization;
    base.accept = '*/*';
    base['sec-fetch-dest'] = 'empty';
    base['sec-fetch-mode'] = 'cors';
    base['sec-fetch-site'] = 'cross-site';
    delete base['x-hif-leim'];
    delete base['x-hif-dliq'];

    let got = false;
    for (const url of [LEIM_URL, DLIQ_URL]) {
      try {
        const r = await ctx.request({
          method: 'GET', url, headers: base,
          upstream: ctx.upstream || null, sidecar: ctx.sidecar, timeout: FETCH_TIMEOUT_MS,
        });
        const value = parseHif(r.text);
        if (!value) continue;
        const name = url === LEIM_URL ? 'x-hif-leim' : 'x-hif-dliq';
        this.values = { ...this.values, [name]: value };
        const ttl = Number(r.headers && r.headers['x-hif-ttl']);
        this.at = Date.now();
        if (Number.isFinite(ttl) && ttl > 0) this.ttlMs = ttl * 1000;
        got = true;
      } catch (e) {
        // dliq is frequently unreachable; that is expected and not an error.
        // leim is NOT: without it every completion goes out with no anti-abuse
        // header and lands in the 40303 hCaptcha gate, which reads exactly like
        // "the exit IP is bad". Log it once per backoff window so the two
        // faults can be told apart from the service log.
        if (url === LEIM_URL) {
          this.lastError = String((e && e.message) || e).slice(0, 120);
          if (!this._loggedLeimError) {
            this._loggedLeimError = true;
            console.error(`[hif] leim poller unreachable: ${this.lastError}`);
          }
        }
      }
    }
    if (got) {
      this.key = key;
      this.lastError = null;
      return this.headers();
    }
    this.failUntil = Date.now() + FAIL_BACKOFF_MS;
    return this.headers();
  }

  /** Run a refresh call whose response headers carry fresh hif values. */
  async refresh(fn) {
    const headers = await fn();
    return this.capture(headers);
  }
}

module.exports = { HifManager, pickHeaders, parseHif, HEADER_NAMES, DEFAULT_TTL_MS, LEIM_URL, DLIQ_URL };
