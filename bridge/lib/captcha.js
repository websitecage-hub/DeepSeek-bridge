#!/usr/bin/env node
/**
 * captcha.js — hCaptcha solving for DeepSeek's 40303 CHALLENGE_REQUIRED gate.
 *
 * DeepSeek answers a gated `/chat/completion` with HTTP 200 and a JSON body
 * `{"code":40303,"msg":"CHALLENGE_REQUIRED","data":{provider,challenge_id,extras}}`.
 * The client must solve the provider's challenge and replay the *same* request
 * with `x-ds-challenge-response: {"provider","challenge_id","hcaptcha_token"}`.
 *
 * This module only obtains the token. Two backends, in priority order:
 *
 *   1. CAPTCHA_SOLVER_URL   — a self-hosted HTTP solver. POSTs
 *      {provider, sitekey, host, challenge_id, rqdata} and expects {token}
 *      (or {solution}). This is the seam for our own browser/ONNX solver, and
 *      it is the intended production path: it costs nothing and depends on
 *      nobody.
 *   2. CAPTCHA_TOKEN        — a token minted out-of-band, for testing only.
 *
 * Deliberately REMOVED: a 2captcha-compatible paid backend used to live here.
 * It cost money per solve and put a third party inside the critical path of an
 * account-only bridge, which is the one thing this project cannot contain.
 * If a commercial solver is ever genuinely wanted, it is an HTTP endpoint, so
 * it belongs behind CAPTCHA_SOLVER_URL like any other.
 *
 * A token is single-use and short-lived; never cache one across requests.
 */
'use strict';

const DEEPSEEK_SITEKEY = process.env.HCAPTCHA_SITEKEY || '352e5376-f2cc-43fe-a744-e51640449610';
const DEEPSEEK_HOST = process.env.HCAPTCHA_HOST || 'chat.deepseek.com';

class CaptchaError extends Error {
  constructor(message, detail) {
    super(message);
    this.name = 'CaptchaError';
    this.detail = detail || null;
  }
}

function buildChallengeResponse({ provider, challengeId, token, extra }) {
  const out = { provider: provider || 'hcaptcha', challenge_id: challengeId };
  if ((provider || 'hcaptcha') === 'hcaptcha') out.hcaptcha_token = token;
  else if (provider === 'shumei') out.shumei_verification = extra || {};
  return JSON.stringify(out);
}

function timeoutSignal(ms) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), ms);
  t.unref?.();
  return { signal: ac.signal, clear: () => clearTimeout(t) };
}

async function postJson(url, payload, ms) {
  const { signal, clear } = timeoutSignal(ms);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: res.status, json, text };
  } finally { clear(); }
}

async function viaSolverUrl(url, ctx) {
  const r = await postJson(url, ctx, Number(process.env.CAPTCHA_TIMEOUT_MS || 180000));
  if (r.status >= 400) throw new CaptchaError(`solver HTTP ${r.status}`, r.text.slice(0, 300));
  const token = r.json && (r.json.token || r.json.solution || r.json.gRecaptchaResponse);
  if (!token) throw new CaptchaError('solver returned no token', r.text.slice(0, 300));
  return { token, backend: 'solver-url' };
}

/** Is any solver backend configured? */
function available() {
  return !!(process.env.CAPTCHA_SOLVER_URL || process.env.CAPTCHA_TOKEN);
}

async function solve({ provider = 'hcaptcha', challengeId, rqdata = null } = {}) {
  if (provider !== 'hcaptcha') throw new CaptchaError(`unsupported provider: ${provider}`);
  const ctx = {
    provider,
    sitekey: DEEPSEEK_SITEKEY,
    host: DEEPSEEK_HOST,
    pageurl: `https://${DEEPSEEK_HOST}/`,
    challenge_id: challengeId,
    rqdata,
  };
  if (process.env.CAPTCHA_SOLVER_URL) return viaSolverUrl(process.env.CAPTCHA_SOLVER_URL, ctx);
  if (process.env.CAPTCHA_TOKEN) return { token: process.env.CAPTCHA_TOKEN, backend: 'static' };
  throw new CaptchaError(
    'DeepSeek requires an hCaptcha (40303) and no solver is configured. ' +
    'Set CAPTCHA_SOLVER_URL (self-hosted solver) or CAPTCHA_TOKEN (out-of-band token).'
  );
}

module.exports = {
  solve, available, buildChallengeResponse, CaptchaError,
  DEEPSEEK_SITEKEY, DEEPSEEK_HOST,
};
