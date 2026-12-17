#!/usr/bin/env node
/**
 * probe-ds-token.js — is a DeepSeek userToken alive, and how long has it got?
 *
 *   node tools/probe-ds-token.js                 # prove the contract with no/bad tokens
 *   node tools/probe-ds-token.js --token <jwt>   # a real one
 *   DEEPSEEK_TOKEN=<jwt> node tools/probe-ds-token.js
 *
 * The contract, measured from a datacenter IP with no cookies:
 *
 *   no Authorization header -> HTTP 200 {"code":40002,"msg":"Missing Token"}
 *   Bearer <garbage>        -> HTTP 200 {"code":40003,"msg":"Authorization Failed"}
 *   a live token            -> HTTP 200 {"code":0, data.biz_data = {...user}}
 *
 * Read that twice: **it never returns 401.** Anything that decides liveness by
 * `res.ok` or by `status === 401` will call a dead token healthy and hand the
 * caller a 200 built out of nothing. The verdict lives in `code`.
 *
 * This is a GET and costs nothing: no PoW, no challenge, no cookies, no WAF.
 */
'use strict';

const https = require('https');
const dsauth = require('../lib/dsauth');

const argv = process.argv.slice(2);
const arg = (name) => {
  const i = argv.indexOf('--' + name);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : null;
};
const token = arg('token') || process.env.DEEPSEEK_TOKEN || null;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function get(path, headers) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: 'chat.deepseek.com', path, method: 'GET',
      headers: Object.assign({
        accept: '*/*',
        referer: 'https://chat.deepseek.com/',
        'user-agent': UA,
        'accept-language': 'en-US,en;q=0.9',
      }, headers || {}),
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.setTimeout(20000, () => { req.destroy(new Error('timeout')); });
    req.end();
  });
}

/** Decode a JWT payload without verifying it. We only want `exp`/`iat`. */
function decodeJwt(t) {
  const parts = String(t).split('.');
  if (parts.length < 2) return null;
  try {
    let p = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    p += '='.repeat(-p.length % 4);
    return JSON.parse(Buffer.from(p, 'base64').toString('utf8'));
  } catch { return null; }
}

function describeToken(t) {
  const p = decodeJwt(t);
  if (!p) return '  not a JWT (no decodable payload)';
  const out = ['  claims: ' + Object.keys(p).join(', ')];
  const now = Math.floor(Date.now() / 1000);
  if (p.exp) {
    const left = p.exp - now;
    const when = new Date(p.exp * 1000).toISOString();
    out.push(`  exp:    ${p.exp} (${when})  -> ${left > 0 ? left + 's / ' + (left / 3600).toFixed(1) + 'h remaining' : 'EXPIRED ' + (-left) + 's ago'}`);
  } else out.push('  exp:    absent (no expiry claim)');
  if (p.iat) out.push(`  iat:    ${p.iat} (${new Date(p.iat * 1000).toISOString()})`);
  return out.join('\n');
}

async function probe(label, tok) {
  const res = await get('/api/v0/users/current', tok ? { authorization: 'Bearer ' + tok } : {});
  let json = null;
  try { json = JSON.parse(res.body); } catch {}
  const verdict = dsauth.classifyToken(json);
  console.log(`\n${label}`);
  console.log(`  HTTP ${res.status}  code=${json ? json.code : '?'}  verdict=${verdict}  msg=${json ? JSON.stringify(json.msg) : ''}`);
  if (json && json.code === 0) {
    const bd = dsauth.bizData(json) || {};
    const u = bd.user || bd;
    console.log('  user: ' + JSON.stringify({ id: u.id, email: u.email, status: u.status, name: u.name }));
  }
  return { res, json, verdict };
}

(async () => {
  console.log('DeepSeek token contract  (probe: GET /api/v0/users/current)');
  const a = await probe('no Authorization header', null);
  const b = await probe('Authorization: Bearer <garbage>', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjF9.x');

  const ok =
    a.verdict === 'missing_token' && a.res.status === 200 &&
    b.verdict === 'authorization_failed' && b.res.status === 200;

  console.log('\ncontract');
  console.log(`  never 401, always 200 ............ ${a.res.status === 200 && b.res.status === 200 ? 'ok' : 'VIOLATED'}`);
  console.log(`  40002 = Missing Token ............ ${a.verdict === 'missing_token' ? 'ok' : a.verdict}`);
  console.log(`  40003 = Authorization Failed ..... ${b.verdict === 'authorization_failed' ? 'ok' : b.verdict}`);
  console.log(`  => trusting HTTP status is unsafe . ${ok ? 'yes, demonstrated' : 'INCONCLUSIVE'}`);

  if (token) {
    console.log('\n--- supplied token ---');
    console.log(describeToken(token));
    const c = await probe('Authorization: Bearer <supplied>', token);
    console.log(c.verdict === 'ok' ? '  ALIVE' : `  NOT USABLE (${c.verdict})`);
  } else {
    console.log('\n(no --token supplied; the two negative cases above are the whole contract proof)');
  }
  process.exit(ok ? 0 : 1);
})().catch((e) => { console.error('probe error:', e && e.stack || e); process.exit(2); });
