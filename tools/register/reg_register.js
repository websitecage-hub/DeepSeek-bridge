// reg_register.js — finish a DeepSeek signup over plain HTTP.
// Reads .reg_pending.json {email,password,code} written by pw_reg_send.py and
// creates the account. THE RECIPE THAT WORKS (proven 2026-12-21):
//   - guest challenge for target_path "/api/v0/users/register" (with /api prefix)
//   - header x-ds-guest-pow-response = b64 of ALL SIX fields
//   - header x-rangers-id = random 19-digit
//   - body {region:"IN", locale:"en_IN", device_id:"B"+88 shumei, os:"web", payload:{...}}
//   - plain fetch, NOT the uTLS sidecar (the sidecar path answered 40300)
const fs = require('fs');
const dspow = require('/home/codespace/Dshtest/bridge/lib/dspow');
const { solveChallenge } = require('/home/codespace/Dshtest/bridge/lib/pow');
const ds = require('/home/codespace/Dshtest/bridge/.live-creds/deepseek.json');
let dispatcher = undefined;
try {
  const { ProxyAgent } = require('/home/codespace/Dshtest/.proxy_deps/node_modules/undici');
  const px = process.env.SIGNUP_PROXY || '';
  if (px) { dispatcher = new ProxyAgent(px); console.log('PROXY:', px.replace(/:[^:@/]+@/, ':…@')); }
} catch (e) { if (process.env.SIGNUP_PROXY) console.log('proxy agent unavailable:', String(e.message).slice(0,60)); }
const pending = process.argv[2] || '/home/codespace/Dshtest/.reg_pending.json';
const p = JSON.parse(fs.readFileSync(pending, 'utf8'));
const SMID = p.shumei || ds.shumei_device_id;             // FRESH per-account Shumei id
// derive a per-account x-device-id UUID from the shumei id (docs: derive it so
// each account looks like a separate device)
const hex = require('crypto').createHash('sha1').update(SMID).digest('hex').slice(0,32);
const DEVUUID = [hex.slice(0,8),hex.slice(8,12),'4'+hex.slice(13,16),'8'+hex.slice(17,20),hex.slice(20,32)].join('-');
const BASE = 'https://chat.deepseek.com/api/v0', T = '/api/v0/users/register';
const H = (extra = {}) => ({
  'content-type': 'application/json', accept: '*/*',
  origin: 'https://chat.deepseek.com', referer: 'https://chat.deepseek.com/sign_up',
  'user-agent': ds.userAgent, 'accept-language': ds.acceptLanguage,
  'x-client-bundle-id': 'com.deepseek.chat', 'x-client-platform': 'web',
  'x-client-version': '2.10.2', 'x-client-locale': 'en_IN',
  'x-client-timezone-offset': '19800', 'x-device-id': ds.device_id,
  'x-device-model': '', ...extra,
});
(async () => {
  const g = await fetch(BASE + '/users/create_guest_challenge', { method: 'POST', headers: H(), body: JSON.stringify({ target_path: T }), ...(dispatcher ? { dispatcher } : {}) });
  const ch = dspow.challengeFrom(await g.json(), 'guest');
  const dec = JSON.parse(Buffer.from(solveChallenge(ch), 'base64').toString('utf8'));
  const header = Buffer.from(JSON.stringify({
    algorithm: dec.algorithm, challenge: dec.challenge, salt: dec.salt,
    signature: dec.signature, answer: dec.answer, target_path: T,
  })).toString('base64');
  const rangers = String(Math.floor(1e18 + Math.random() * 9e18));
  const body = {
    region: 'IN', locale: 'en_IN', device_id: SMID, os: 'web',
    payload: { email: p.email, email_verification_code: String(p.code), password: p.password },
  };
  const r = await fetch(BASE + '/users/register', {
    method: 'POST', headers: H({ 'x-ds-guest-pow-response': header, 'x-rangers-id': rangers }),
    body: JSON.stringify(body), ...(dispatcher ? { dispatcher } : {}),
  });
  const j = await r.json();
  const bd = (j.data || {}).biz_data || {};
  if (bizIdOk(j)) {
    const tok = bd.token || (bd.user && bd.user.token);
    console.log('CREATED', p.email, '| shumei fresh:', !!(p.shumei), '| x-device-id:', DEVUUID, '| token', tok ? tok.length + ' chars' : 'MISSING', '| mfa_ticket', bd.mfa_ticket ? 'YES' : 'no');
    fs.writeFileSync('/home/codespace/Dshtest/.last_created.json', JSON.stringify({ email: p.email, password: p.password, token: tok, mfa_ticket: bd.mfa_ticket || null }), { mode: 0o600 });
  } else {
    console.log('FAILED', p.email, JSON.stringify(j).slice(0, 220));
  }
})().catch(e => console.log('THREW', String(e && e.message).slice(0, 160)));
function bizIdOk(j) { const d = (j.data || {}); return d.biz_code === 0; }
