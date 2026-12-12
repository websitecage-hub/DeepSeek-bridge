#!/usr/bin/env node
/**
 * probe-ds-guestpow.js — does production actually ACCEPT the guest PoW we
 * compute? Offline vectors prove arithmetic; only the server proves protocol.
 *
 *   node tools/probe-ds-guestpow.js                 # default: register
 *   node tools/probe-ds-guestpow.js --target /v0/users/create_email_verification_code
 *   node tools/probe-ds-guestpow.js --matrix        # every target_path, see which mint
 *   node tools/probe-ds-guestpow.js --no-net        # vectors only
 *
 * The measurement is a differential, because a bare 200 means nothing here:
 *
 *   without the header  ->  {"code":40300,"msg":"Missing Header"}
 *   with    the header  ->  the request moves PAST the PoW check and fails on
 *                           body schema instead (e.g. 422 listing the missing
 *                           fields), or on credentials.
 *
 * That transition is the proof. It is exactly how the guest prefix was pinned:
 * `${salt}_${expire_at}_` was the only template out of four that produced a
 * nonce the server stopped complaining about.
 *
 * Network: chat.deepseek.com/api/v0, no credentials, no cookies. Note the one
 * lane that is NOT reachable this way — /api/v0/users/login sits behind the AWS
 * WAF challenge and refuses to mint a guest challenge at all.
 */
'use strict';

const https = require('https');
const crypto = require('crypto');
const dspow = require('../lib/dspow');

const HOST = 'chat.deepseek.com';
const BASE = '/api/v0';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const argv = process.argv.slice(2);
const has = (f) => argv.includes(f);
const arg = (name, def) => {
  const i = argv.indexOf('--' + name);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : def;
};

function post(path, body, headers = {}) {
  const data = Buffer.from(JSON.stringify(body), 'utf8');
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: HOST, path, method: 'POST',
      headers: Object.assign({
        'content-type': 'application/json',
        accept: '*/*',
        origin: 'https://chat.deepseek.com',
        referer: 'https://chat.deepseek.com/',
        'user-agent': UA,
        'accept-language': 'en-US,en;q=0.9',
        'content-length': data.length,
      }, headers),
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
    req.setTimeout(25000, () => { req.destroy(new Error('timeout')); });
    req.end(data);
  });
}

const parse = (s) => { try { return JSON.parse(s); } catch { return null; } };

/** A short, honest label for whatever the server said. */
function describe(res) {
  const waf = res.headers['x-amzn-waf-action'];
  if (waf) return `WAF-CHALLENGE (${waf}) HTTP ${res.status}`;
  const j = parse(res.body);
  if (!j) return `HTTP ${res.status} non-JSON: ${res.body.slice(0, 80)}`;
  if (j.code === 40300 && /missing header/i.test(j.msg || '')) return 'PoW-MISSING (40300 Missing Header)';
  if (j.detail) return `SCHEMA (HTTP ${res.status}): ${j.detail.map((d) => d.loc).join(', ')}`;
  const d = j.data || {};
  if (d.biz_code != null) return `biz_code=${d.biz_code} ${d.biz_msg || ''}`.trim();
  if (j.code != null) return `code=${j.code} ${j.msg || ''}`.trim();
  return `HTTP ${res.status}`;
}

/** Ask for a guest challenge for one target_path. */
async function getChallenge(targetPath) {
  const r = await post(`${BASE}/users/create_guest_challenge`, { target_path: targetPath });
  const j = parse(r.body);
  const bd = j && j.data && j.data.biz_data;
  if (!bd) return { ok: false, r, why: describe(r) };
  if (!bd.guest_challenge) return { ok: false, r, why: describe(r) };
  return { ok: true, r, challenge: bd.guest_challenge };
}

async function matrix() {
  const targets = [
    '/v0/users/register', '/v0/users/register_by_mobile', '/v0/users/login_by_mobile_sms',
    '/v0/users/oauth/apple/login', '/v0/users/create_sms_verification_code',
    '/v0/users/create_email_verification_code', '/v0/users/login', '/v0/users/check_email_code',
    '/v0/users/check_sms_code', '/v0/users/email_reset_password', '/v0/users/mobile_reset_password',
    '/v0/users/oauth/wechat/mobile_verification',
  ];
  console.log('which target_path values actually mint a guest challenge\n');
  console.log('  ' + 'target_path'.padEnd(46) + 'result');
  console.log('  ' + '-'.repeat(46) + '------');
  const accepted = [];
  for (const t of targets) {
    let line;
    try {
      const { ok, challenge, why } = await getChallenge(t);
      if (ok) {
        accepted.push(t);
        line = `MINTED  difficulty=${challenge.difficulty} expire_at=${challenge.expire_at} target=${challenge.target_path}`;
      } else line = why;
    } catch (e) { line = 'THREW ' + e.message; }
    console.log('  ' + t.padEnd(46) + line);
  }
  console.log(`\n${accepted.length}/${targets.length} accepted`);
  const declared = require('../lib/dsauth').GUEST_POW_TARGETS_ACCEPTED;
  const missing = accepted.filter((t) => !declared.has(t));
  const extra = [...declared].filter((t) => !accepted.includes(t));
  if (missing.length) console.log('  NOTE server now accepts (not in GUEST_POW_TARGETS_ACCEPTED): ' + missing.join(', '));
  if (extra.length) console.log('  NOTE declared but server refused: ' + extra.join(', '));
  return accepted.length > 0;
}

async function acceptance(targetPath) {
  console.log('guest PoW acceptance, differential\n');
  console.log('  target_path: ' + targetPath + '\n');

  let ch;
  try {
    const g = await getChallenge(targetPath);
    if (!g.ok) {
      console.log('  could not mint a challenge: ' + g.why);
      console.log('  (this target is either WAF-challenged or simply not offered to guests)');
      return false;
    }
    ch = g.challenge;
  } catch (e) {
    console.log('  challenge request failed: ' + e.message);
    return false;
  }

  console.log(`  challenge difficulty=${ch.difficulty} expire_at=${ch.expire_at}`);
  const t0 = Date.now();
  let answer;
  try { answer = dspow.solve(ch); } catch (e) { console.log('  solve failed: ' + e.message); return false; }
  const ms = Date.now() - t0;
  const [, headerValue] = dspow.guestHeaders(ch, answer);
  const ok = dspow.verify(ch, answer);
  console.log(`  solved: answer=${answer} in ${ms}ms, self-verified=${ok}`);
  if (!ok) { console.log('  refusing to send an answer that does not verify'); return false; }

  // A register attempt is the natural carrier: it is accepted as a target and
  // it has a body schema we can deliberately under-fill.
  const body = {
    email: 'probe-not-real@example.invalid',
    password: crypto.randomBytes(12).toString('base64url'),
    device_id: crypto.randomUUID(),
    os: 'web',
    credential_id: '',
  };
  const path = `${BASE}/users/register`;

  console.log('\n  ' + 'attempt'.padEnd(22) + 'response');
  console.log('  ' + '-'.repeat(22) + '--------');
  const withHdr = await post(path, body, { 'X-DS-Guest-PoW-Response': headerValue });
  const withoutHdr = await post(path, body);
  console.log('  ' + 'WITHOUT guest-pow'.padEnd(22) + describe(withoutHdr));
  console.log('  ' + 'WITH    guest-pow'.padEnd(22) + describe(withHdr));

  const bare = describe(withoutHdr);
  const sent = describe(withHdr);
  const bareNeedsPow = /40300|Missing Header/i.test(bare);
  const sentPassed = !/40300|Missing Header/i.test(sent);
  const different = bare !== sent;

  console.log('\n  verdict');
  if (bareNeedsPow && sentPassed && different) {
    console.log('    ACCEPTED — the header is required, and ours satisfies it.');
    console.log('    The request advanced past the PoW gate onto body validation.');
    return true;
  }
  if (!bareNeedsPow && !sentPassed) {
    console.log('    NOT EXERCISED — the bare request was not rejected for a missing');
    console.log('    header, so this run cannot show the header doing anything.');
    return false;
  }
  console.log('    INCONCLUSIVE — see the two rows above.');
  return false;
}

/**
 * Walk the auth chain gate by gate and report which gate stops us.
 *
 * No credentials, no cookies, and explicitly no real mailbox: every email used
 * is on a reserved, undeliverable domain (`example.invalid`), so nothing can be
 * dispatched to a third party even if the server accepts the request.
 */
async function flow() {
  const crypto = require('crypto');
  const steps = [
    {
      name: 'create_email_verification_code / scenario=register',
      target: '/v0/users/create_email_verification_code',
      url: `${BASE}/users/create_email_verification_code`,
      body: {
        email: 'probe@example.invalid', locale: 'en_US', scenario: 'register',
        device_id: crypto.randomUUID(), turnstile_token: '', hcaptcha_token: '',
        shumei_verification: { rid: 'probe-rid', region: 'in' },
      },
      expect: 'reaches business logic (complains about the email, not the captcha)',
    },
    {
      name: 'create_email_verification_code / scenario=reset_password',
      target: '/v0/users/create_email_verification_code',
      url: `${BASE}/users/create_email_verification_code`,
      body: {
        email: 'probe@example.invalid', locale: 'en_US', scenario: 'reset_password',
        device_id: crypto.randomUUID(), turnstile_token: '', hcaptcha_token: '',
        shumei_verification: { rid: 'probe-rid', region: 'in' },
      },
      expect: 'stopped by the captcha (RECAPTCHA_VERIFY_FAILED)',
    },
    {
      name: 'create_email_verification_code / scenario=normal (invalid enum)',
      target: '/v0/users/create_email_verification_code',
      url: `${BASE}/users/create_email_verification_code`,
      body: {
        email: 'probe@example.invalid', locale: 'en_US', scenario: 'normal',
        device_id: crypto.randomUUID(), turnstile_token: '', hcaptcha_token: '',
        shumei_verification: { rid: 'probe-rid', region: 'in' },
      },
      expect: 'schema rejection: normal is not a valid scenario',
    },
    {
      name: 'register (nested payload)',
      target: '/v0/users/register',
      url: `${BASE}/users/register`,
      body: {
        region: 'US', locale: 'en_US',
        payload: { email: 'probe@example.invalid', email_verification_code: '000000', password: 'Zx9probePassw0rd' },
      },
      expect: 'the validator now names the INNER payload fields, not the outer ones',
    },
  ];

  console.log('the auth ladder, gate by gate  (no credentials, no real mailbox)\n');
  let reached = 0;
  for (const s of steps) {
    let challenge;
    try {
      const g = await getChallenge(s.target);
      if (!g.ok) { console.log(`  ${s.name}\n    no challenge: ${g.why}\n`); continue; }
      challenge = g.challenge;
    } catch (e) { console.log(`  ${s.name}\n    challenge error: ${e.message}\n`); continue; }

    const ans = dspow.solve(challenge);
    const [, hval] = dspow.guestHeaders(challenge, ans);

    const bare = await post(s.url, s.body);
    const withPow = await post(s.url, s.body, { 'X-DS-Guest-PoW-Response': hval });

    const advanced = !/40300|Missing Header/i.test(describe(withPow));
    if (advanced) reached++;

    console.log(`  ${s.name}`);
    console.log(`    difficulty ${String(challenge.difficulty).padStart(6)}   answer ${ans}   self-verified ${dspow.verify(challenge, ans)}`);
    console.log(`    without PoW : ${describe(bare)}`);
    console.log(`    with    PoW : ${describe(withPow)}`);
    console.log(`    expected    : ${s.expect}`);
    console.log('');
  }
  console.log(`  ${reached}/${steps.length} requests passed the PoW gate`);
  return reached === steps.length;
}

(async () => {
  if (has('--no-net')) {
    for (const r of dspow.selftest()) {
      console.log(`  ${r.ok ? 'ok  ' : 'FAIL'} ${r.name} answer=${r.answer} want=${r.expected}`);
    }
    process.exit(0);
  }
  let ok;
  if (has('--flow')) ok = await flow();
  else if (has('--matrix')) ok = await matrix();
  else ok = await acceptance(arg('target', '/v0/users/register'));
  process.exit(ok ? 0 : 1);
})().catch((e) => { console.error('probe error:', e && e.stack || e); process.exit(2); });
