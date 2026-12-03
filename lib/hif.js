#!/usr/bin/env node
/**
 * hif.js — DeepSeek's per-request anti-abuse headers (x-hif-leim / x-hif-dliq).
 *
 * The web client receives these from DeepSeek and echoes them on subsequent
 * calls. They are short-lived (~10 min), so a long-running lane must capture
 * them from real responses and refresh before they age out. This module does
 * exactly that: capture from any response, expose them while fresh, and report
 * staleness so the caller can trigger a refresh.
 *
 * Nothing here invents a value — it only stores what DeepSeek actually sent.
 */
'use strict';

const HEADER_NAMES = ['x-hif-leim', 'x-hif-dliq'];
const DEFAULT_TTL_MS = 10 * 60 * 1000; // ~600 s, matching the observed TTL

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

class HifManager {
  constructor({ ttlMs = Number(process.env.DS_HIF_TTL_MS || DEFAULT_TTL_MS), initial = {} } = {}) {
    this.ttlMs = ttlMs;
    this.values = pickHeaders(initial);
    this.at = Object.keys(this.values).length ? Date.now() : 0;
  }

  /** Merge hif headers from a response. Returns true if anything was captured. */
  capture(headers) {
    const h = pickHeaders(headers);
    if (!Object.keys(h).length) return false;
    this.values = { ...this.values, ...h };
    this.at = Date.now();
    return true;
  }

  fresh() { return !!this.at && Date.now() - this.at < this.ttlMs; }
  stale() { return !this.fresh(); }

  /** Headers to send on the next call (empty when stale/never seen). */
  headers() { return this.fresh() ? { ...this.values } : {}; }

  snapshot() { return { values: { ...this.values }, at: this.at, fresh: this.fresh() }; }

  /** Run a refresh call whose response headers carry fresh hif values. */
  async refresh(fn) {
    const headers = await fn();
    return this.capture(headers);
  }
}

module.exports = { HifManager, pickHeaders, HEADER_NAMES, DEFAULT_TTL_MS };
