#!/usr/bin/env node
/**
 * captcha.js — hCaptcha solving for DeepSeek's 40303 CHALLENGE_REQUIRED gate.
 *
 * DeepSeek answers a gated `/chat/completion` with HTTP 200 and a JSON body
 * `{"code":40303,"msg":"CHALLENGE_REQUIRED","data":{provider,challenge_id,extras}}`.
 * The client must solve the provider's challenge and replay the *same* request
 * with `x-ds-challenge-response: {"provider","challenge_id","hcaptcha_token"}`.
 *
 * This module only obtains the token. Three backends, in priority order:
 *
 *   1. CAPTCHA_SOLVER_URL   — any local/remote HTTP solver. POSTs
 *      {provider, sitekey, host, challenge_id, rqdata} and expects {token}
 *      (or {solution}). This is the seam for a self-hosted browser/ONNX solver.
 *   2. CAPTCHA_SERVICE_KEY  — 2captcha-compatible API (in.php / res.php).
 *   3. CAPTCHA_TOKEN        — a token minted out-of-band, for testing only.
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

async function via2captcha(key, ctx) {
  const base = process.env.CAPTCHA_SERVICE_URL || 'https://2captcha.com';
  const form = new URLSearchParams({
    key,
    method: 'hcaptcha',
    sitekey: ctx.sitekey,
    pageurl: ctx.pageurl,
    json: '1',
  });
  const submit = await fetch(`${base}/in.php`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form,
  });
  const sub = await submit.json().catch(() => null);
  if (!sub || sub.status !== 1) throw new CaptchaError('2captcha submit failed', sub && sub.request);
  const id = sub.request;
  const deadline = Date.now() + Number(process.env.CAPTCHA_TIMEOUT_MS || 180000);
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 5000));
    const q = new URLSearchParams({ key, action: 'get', id, json: '1' });
    const res = await fetch(`${base}/res.php?${q}`);
    const out = await res.json().catch(() => null);
    if (out && out.status === 1) return { token: out.request, backend: '2captcha' };
    if (out && out.request && out.request !== 'CAPCHA_NOT_READY') throw new CaptchaError('2captcha error', out.request);
  }
  throw new CaptchaError('2captcha timed out');
}

/** Is any solver backend configured? */
function available() {
  return !!(process.env.CAPTCHA_SOLVER_URL || process.env.CAPTCHA_SERVICE_KEY || process.env.CAPTCHA_TOKEN);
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
  if (process.env.CAPTCHA_SERVICE_KEY) return via2captcha(process.env.CAPTCHA_SERVICE_KEY, ctx);
  if (process.env.CAPTCHA_TOKEN) return { token: process.env.CAPTCHA_TOKEN, backend: 'static' };
  throw new CaptchaError(
    'DeepSeek requires an hCaptcha (40303) and no solver is configured. ' +
    'Set CAPTCHA_SOLVER_URL (local solver), CAPTCHA_SERVICE_KEY (2captcha-compatible), or CAPTCHA_TOKEN.'
  );
}

module.exports = {
  solve, available, buildChallengeResponse, CaptchaError,
  DEEPSEEK_SITEKEY, DEEPSEEK_HOST,
};
