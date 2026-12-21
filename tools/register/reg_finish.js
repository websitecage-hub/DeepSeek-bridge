const fs = require('fs');
const dsauth = require('/home/codespace/Dshtest/bridge/lib/dsauth');
const { DeepSeekAuth } = dsauth;
const dspow = require('/home/codespace/Dshtest/bridge/lib/dspow');
const { solveChallenge } = require('/home/codespace/Dshtest/bridge/lib/pow');
const ds = require('/home/codespace/Dshtest/bridge/.live-creds/deepseek.json');
const p = JSON.parse(fs.readFileSync('/home/codespace/Dshtest/.reg_pending.json','utf8'));
(async () => {
  const auth = new DeepSeekAuth({ base:'https://chat.deepseek.com/api/v0', sidecar:{host:'127.0.0.1',port:8787,profile:'chrome_android'}, deviceId:ds.device_id, shumeiId:ds.shumei_device_id, cookies:ds.cookies, locale:'en_US', timezoneOffset:19800 });
  const g = await auth._post('/users/create_guest_challenge', { target_path: '/v0/users/register' }, {});
  const ch = dspow.challengeFrom(g.json, 'guest');
  const dec = JSON.parse(Buffer.from(solveChallenge(ch), 'base64').toString('utf8'));
  const [, powVal] = dspow.guestHeaders(ch, dec.answer);
  console.log('pow answer:', dec.answer);
  const body = { region:'US', locale:'en_US', device_id: ds.shumei_device_id, os:'web',
    payload: { email: p.email, email_verification_code: String(p.code), password: p.password } };
  const r = await auth._post('/users/register', body, { extra: { 'X-DS-Guest-PoW-Response': powVal, 'X-DS-Guest-Pow-Response': powVal } });
  console.log('REGISTER ->', r.status, (r.text||'').slice(0,260));
  const bd = r.json && r.json.data && r.json.data.biz_data;
  const tok = bd && (bd.token || (bd.user && bd.user.token) || bd.auth_token);
  if (tok) { console.log('✅ ACCOUNT CREATED token len', tok.length); fs.writeFileSync('/home/codespace/Dshtest/.new_token', tok, {mode:0o600}); }
  else console.log('no token in response');
})().catch(e => console.log('THREW:', String(e && e.message).slice(0,200)));
