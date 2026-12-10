#!/usr/bin/env node
/**
 * retry.js — the retry policy a relay needs to survive a datacenter exit IP.
 *
 * On a shared host IP the upstream will, at random: answer 429 with a
 * Retry-After, serve a Cloudflare challenge, reset a connection mid-flight, or
 * simply stall. None of that is the protocol being wrong, it is the ISP being
 * a datacenter, so the correct response is to wait exactly as long as the
 * server asked and try again — not to hammer, and not to give up.
 *
 * Rules encoded here:
 *  - Retry-After, when present, is obeyed literally and NOT undercut by
 *    backoff. Undercutting it is what turns a soft throttle into a ban.
 *  - Exponential backoff with full jitter otherwise, so concurrent workers
 *    de-synchronise instead of arriving as a thundering herd.
 *  - A wall-clock budget caps the whole retry sequence; a request that cannot
 *    succeed inside it must fail fast rather than occupy a slot.
 *  - Only classified failures are retried. A 400/401 is a decision, not a
 *    hiccup, and retrying it is how you burn an account.
 */
'use strict';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A retryable outcome, or null when the error is final. */
function classify(e) {
  if (!e) return null;
  const status = e.status || (e.detail && e.detail.status) || null;
  const retryAfter = e.retryAfterMs != null ? e.retryAfterMs
    : (e.detail && e.detail.retryAfterMs != null ? e.detail.retryAfterMs : null);

  // Transport-level: connection reset, DNS, TLS, socket timeouts.
  const msg = String(e.message || '');
  if (/ECONNRESET|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|socket hang up|network|fetch failed|timeout/i.test(msg)) {
    return { retryAfterMs: retryAfter, kind: 'transport' };
  }
  if (status === 429) return { retryAfterMs: retryAfter, kind: 'rate_limited' };
  if (status === 403 || status === 503) return { retryAfterMs: retryAfter, kind: 'challenge' };
  if (status === 408 || (status >= 500 && status < 600)) return { retryAfterMs: retryAfter, kind: 'server' };
  return null;   // 400/401/404 and everything else are final
}

/**
 * A Cloudflare interstitial is a 403/503 with an HTML body or `cf-` server
 * header. An auth rejection is also a 403 but answers JSON. Telling them apart
 * matters: one is worth retrying, the other burns the account if repeated.
 */
function isCfChallenge(status, headers, text) {
  if (status !== 403 && status !== 503) return false;
  const get = (k) => (headers && headers.get ? String(headers.get(k) || '') : '');
  const ctype = get('content-type');
  const server = get('server');
  const html = /text\/html/i.test(ctype) || /^\s*</.test(String(text || ''));
  return html || /cloudflare|cf-/i.test(server);
}

/** Parse a Retry-After header (seconds or HTTP-date) into ms. */
function parseRetryAfter(v) {
  if (v == null) return null;
  const s = String(v).trim();
  if (/^\d+(\.\d+)?$/.test(s)) return Math.max(0, Math.round(Number(s) * 1000));
  const t = Date.parse(s);
  if (!Number.isNaN(t)) return Math.max(0, t - Date.now());
  return null;
}

async function withRetry(fn, opts = {}) {
  const {
    attempts = 4,
    baseMs = 300,
    maxMs = 8000,
    budgetMs = 60000,
    jitter = 0.3,
    onRetry = null,
    now = Date.now,
    sleepImpl = sleep,
  } = opts;

  const started = now();
  let lastErr = null;

  for (let i = 1; i <= attempts; i++) {
    try {
      return await fn(i);
    } catch (e) {
      lastErr = e;
      const verdict = classify(e);
      if (!verdict || i === attempts) break;

      const backoff = Math.min(maxMs, baseMs * Math.pow(2, i - 1));
      // Obey the server verbatim; only jitter when we are guessing.
      const wait = verdict.retryAfterMs != null
        ? verdict.retryAfterMs
        : Math.round(backoff * (1 + (Math.random() * 2 - 1) * jitter));

      if (now() - started + wait > budgetMs) break;
      if (onRetry) onRetry({ attempt: i, kind: verdict.kind, waitMs: wait, error: e });
      await sleepImpl(wait);
    }
  }
  throw lastErr;
}

module.exports = { withRetry, classify, parseRetryAfter, isCfChallenge, sleep };