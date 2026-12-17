#!/usr/bin/env node
/**
 * extract-har-profile.js — turn a DeepSeek HAR into the device/header profile the
 * bridge needs, without taking the account's token with it.
 *
 *   node tools/extract-har-profile.js <file.har> [--out path.json]
 *
 * What it recovers, all of it measured rather than guessed:
 *
 *   x-client-version           the real bundle version (2.10.2, not my 2.10.0)
 *   x-client-locale, tz offset  the identity the token was minted under
 *   x-device-id                UUID, sent as a header on every API call
 *   shumei_device_id           89 chars = "B" + 88-char base64, and it is a BODY
 *                              field on /chat/completion, not a header
 *   x-hif-leim / x-hif-dliq    the two identity tokens from the hif hosts
 *   accept-language            the real string, which is a fingerprint detail
 *
 * It deliberately does NOT copy `authorization` or cookie values unless you pass
 * `--with-token`. A HAR holds a live credential; a profile file that also holds
 * it becomes a loaded gun that something will eventually fire by accident. The
 * default is therefore the identity only, and the credential is opt-in.
 *
 * Where shumei_device_id comes from (this is the interesting part, and the HAR
 * spells it out):
 *
 *   POST https://fp-it-acc.portal101.cn/deviceprofile/v4
 *   {"appId":"default","organization":"P9usCUBauxft8eAmUXaZ","ep":"…","data":"…"}
 *   -> {"code":1100,"detail":{"deviceId":"JK2+HcGo5lhqlh+x8rViEpnY/…"}}
 *
 * and DeepSeek prefixes it with "B". So the 89-char value in the completion body
 * is `"B" + deviceId` from Shumei's device-profile endpoint.
 */
'use strict';

const fs = require('fs');

const argv = process.argv.slice(2);
const file = argv[0];
if (!file || !fs.existsSync(file)) {
  console.error('usage: node tools/extract-har-profile.js <file.har> [--out path.json]');
  process.exit(2);
}
const outIdx = argv.indexOf('--out');
const outPath = outIdx >= 0 ? argv[outIdx + 1] : null;
// Opt in to the credential. Off by default on purpose: a profile file that also
// holds the token becomes a loaded gun that something eventually fires.
const withToken = argv.includes('--with-token');

const har = JSON.parse(fs.readFileSync(file, 'utf8'));
const entries = (har.log && har.log.entries) || [];
const bodyText = (b) => {
  if (!b || b.text == null) return '';
  if (b.encoding === 'base64') { try { return Buffer.from(b.text, 'base64').toString('utf8'); } catch { return ''; } }
  return b.text;
};
const hdrOf = (e, n) => {
  const h = (e.request.headers || []).find((x) => x.name.toLowerCase() === n.toLowerCase());
  return h ? h.value : null;
};
/** Most common value of a request header across the whole capture. */
function mode(values) {
  const m = new Map();
  for (const v of values) if (v != null && v !== '') m.set(v, (m.get(v) || 0) + 1);
  let best = null, bestN = 0;
  for (const [v, n] of m) if (n > bestN) { best = v; bestN = n; }
  return best;
}

const api = entries.filter((e) => /chat\.deepseek\.com\/api\//.test(e.request.url));
const comp = entries.filter((e) => e.request.url.includes('/api/v0/chat/completion'));

let shumei = null;
for (const e of comp) {
  try { const b = JSON.parse(bodyText(e.request.postData)); if (b.shumei_device_id) { shumei = b.shumei_device_id; break; } } catch {}
}
// Fall back to the Shumei endpoint's own answer if the body did not have it.
let shumeiRaw = null;
for (const e of entries.filter((x) => /portal101\.cn\/deviceprofile/.test(x.request.url))) {
  try {
    const j = JSON.parse(bodyText(e.response && e.response.content));
    if (j && j.detail && j.detail.deviceId) { shumeiRaw = j.detail.deviceId; break; }
  } catch {}
}

let accessToken = null;
if (withToken) {
  for (const e of entries) {
    const a = hdrOf(e, 'authorization');
    if (a && /^Bearer\s+\S/.test(a)) { accessToken = a.replace(/^Bearer\s+/i, ''); break; }
  }
}

const profile = {
  _source: file,
  _capturedAt: (entries[0] || {}).startedDateTime || null,
  _note: 'device/header identity only. The token and cookies stay in the HAR.',
  clientVersion: mode(api.map((e) => hdrOf(e, 'x-client-version'))),
  bundleId: mode(api.map((e) => hdrOf(e, 'x-client-bundle-id'))),
  platform: mode(api.map((e) => hdrOf(e, 'x-client-platform'))),
  locale: mode(api.map((e) => hdrOf(e, 'x-client-locale'))),
  timezoneOffset: Number(mode(api.map((e) => hdrOf(e, 'x-client-timezone-offset'))) || 0),
  acceptLanguage: mode(api.map((e) => hdrOf(e, 'accept-language'))),
  userAgent: mode(api.map((e) => hdrOf(e, 'user-agent'))),
  secChUa: mode(api.map((e) => hdrOf(e, 'sec-ch-ua'))),
  secChUaMobile: mode(api.map((e) => hdrOf(e, 'sec-ch-ua-mobile'))),
  secChUaPlatform: mode(api.map((e) => hdrOf(e, 'sec-ch-ua-platform'))),
  deviceId: mode(api.map((e) => hdrOf(e, 'x-device-id'))),
  deviceModel: mode(api.map((e) => hdrOf(e, 'x-device-model'))),
  shumeiDeviceId: shumei,
  shumeiRawDeviceId: shumeiRaw,
  hifLeim: mode(api.map((e) => hdrOf(e, 'x-hif-leim'))),
  hifDliq: mode(api.map((e) => hdrOf(e, 'x-hif-dliq'))),
  shumeiOrganization: (() => {
    for (const e of entries.filter((x) => /portal101\.cn\/deviceprofile/.test(x.request.url))) {
      try { return JSON.parse(bodyText(e.request.postData)).organization || null; } catch {}
    }
    return null;
  })(),
  cookiesPresent: (() => {
    const names = new Set();
    for (const e of api) for (const p of String(hdrOf(e, 'cookie') || '').split(';')) {
      const k = p.trim().split('=')[0];
      if (k) names.add(k);
    }
    return [...names];
  })(),
  ...(withToken ? { userToken: accessToken } : {}),
  observed: {
    apiCalls: api.length,
    completions: comp.length,
    challenges: entries.filter((e) => e.request.url.includes('create_pow_challenge')).length,
  },
};

// ---- self-check: the shapes we depend on --------------------------------
const problems = [];
if (!profile.shumeiDeviceId) problems.push('no shumei_device_id found on any completion');
else {
  if (profile.shumeiDeviceId.length !== 89) problems.push(`shumei_device_id is ${profile.shumeiDeviceId.length} chars, expected 89`);
  if (!profile.shumeiDeviceId.startsWith('B')) problems.push('shumei_device_id does not start with "B"');
}
if (profile.shumeiRawDeviceId && profile.shumeiDeviceId &&
    profile.shumeiDeviceId !== 'B' + profile.shumeiRawDeviceId) {
  problems.push('shumei_device_id is not "B" + the deviceId Shumei returned');
}
if (!/^[0-9a-f-]{36}$/i.test(profile.deviceId || '')) problems.push('x-device-id is not a UUID');
if (withToken) {
  if (!accessToken) problems.push('--with-token was asked for but no authorization header was found');
  else if (accessToken.length < 40) problems.push(`userToken looks short (${accessToken.length} chars)`);
}

const pretty = JSON.stringify(profile, null, 2);
if (outPath) {
  fs.writeFileSync(outPath, pretty + '\n');
  try { fs.chmodSync(outPath, 0o600); } catch {}
  console.log('wrote ' + outPath);
}
console.log(pretty);
if (problems.length) {
  console.log('\nproblems:');
  for (const p of problems) console.log('  - ' + p);
  process.exit(1);
}
console.log('\nprofile is coherent: "B" + 88-char Shumei id, UUID device id, real bundle version');