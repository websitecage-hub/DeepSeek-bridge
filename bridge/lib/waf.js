'use strict';
/**
 * waf.js — mint an `aws-waf-token` for DeepSeek's login gate.
 *
 * `POST /api/v0/users/login` is the ONE endpoint behind AWS WAF Bot Control; it
 * answers `202 x-amzn-waf-action: challenge` with a challenge page containing
 * `window.gokuProps` and a `challenge.js` on an `*.token.awswaf.com` host. A
 * captured `aws-waf-token` cookie expires, and password login therefore cannot
 * be automated without a way to mint a fresh one.
 *
 * `awswaf-solver.js` does that without a browser: it executes AWS's own
 * obfuscated challenge.js inside `vm.createContext` with a synthetic DOM and
 * harvests the token from document.cookie. It is vendored from
 * https://github.com/Lauri-Nomme/awswafsolve (no licence declared upstream -
 * treat it as all-rights-reserved; ask the author before redistributing).
 *
 * Measured on this account: with a solver-minted token the login returns
 * HTTP 200 `biz_code 2 PASSWORD_OR_USER_NAME_IS_WRONG` for a wrong password
 * (i.e. it reached business logic) instead of 202 + challenge. That is the
 * proof the gate is passed.
 */

const { solveFromHtml } = require('./awswaf-solver');

/** Navigation headers: the WAF only serves the challenge HTML to a navigation. */
const NAV_HEADERS = {
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'sec-fetch-dest': 'document',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-site': 'same-origin',
  'upgrade-insecure-requests': '1',
};

function isChallenge(res) {
  const h = (res && res.headers) || {};
  return (
    (res && res.status === 202) ||
    /challenge/i.test(String(h['x-amzn-waf-action'] || '')) ||
    /gokuProps/.test(String((res && res.text) || ''))
  );
}

function hasChallengeBody(res) {
  return /gokuProps/.test(String((res && res.text) || ''));
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

/**
 * Solve the challenge in a WAF response. Returns { token, cookies } or null when
 * there is no challenge HTML to work with.
 */
async function solveFromResponse(res, url) {
  if (!hasChallengeBody(res)) return null;
  const out = await solveFromHtml(res.text, url, {});
  if (!out || !out.cookieHeader) return null;
  return { token: out.token || null, cookies: parseCookies(out.cookieHeader) };
}

module.exports = { NAV_HEADERS, isChallenge, hasChallengeBody, solveFromResponse, parseCookies };
