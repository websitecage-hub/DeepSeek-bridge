const { execFileSync } = require('child_process');
const path = require('path');
const dsauth = require('/home/codespace/Dshtest/bridge/lib/dsauth');
const { DeepSeekAuth } = dsauth;
const dspow = require('/home/codespace/Dshtest/bridge/lib/dspow');
const { solveChallenge } = require('/home/codespace/Dshtest/bridge/lib/pow');
const ds = require('/home/codespace/Dshtest/bridge/.live-creds/deepseek.json');

const EMAIL = process.argv[2] || 'wap58130+ds1@gmail.com';
const PASSWORD = 'Anshusingh99x';
const SEND_TARGET = '/v0/users/create_email_verification_code';
const REG_TARGET = '/v0/users/register';

const solveShumei = () => {
  const out = execFileSync('/home/codespace/Dshtest/.venv/bin/python', ['/home/codespace/Dshtest/.shumei/run_solver.py'], { encoding:'utf8', timeout: 240000 });
  const m = out.match(/RESULT: (\{.*\})/); return m ? JSON.parse(m[1]) : {};
};
const guestPow = async (auth, target) => {
  const g = await auth._post('/users/create_guest_challenge', { target_path: target }, {});
  const ch = dspow.challengeFrom(g.json, 'guest');
  const decoded = JSON.parse(Buffer.from(solveChallenge(ch), 'base64').toString('utf8'));
  const [, val] = dspow.guestHeaders(ch, decoded.answer);
  return val;
};
(async () => {
  const auth = new DeepSeekAuth({ base:'https://chat.deepseek.com/api/v0', sidecar:{host:'127.0.0.1',port:8787,profile:'chrome_android'}, deviceId:ds.device_id, shumeiId:ds.shumei_device_id, cookies:ds.cookies, locale:'en_US', timezoneOffset:19800 });
  const sm = solveShumei();
  console.log('shumei ok:', sm.ok, '| rid:', sm.rid ? 'YES' : 'NO');
  if (!sm.ok) return;
  const pow1 = await guestPow(auth, SEND_TARGET);
  const body1 = { email: EMAIL, turnstile_token:'', locale:'en_US', shumei_verification:{rid: sm.rid, region:'CN'}, hcaptcha_token:'', device_id: ds.shumei_device_id, scenario:'register' };
  const r1 = await auth._post('/users/create_email_verification_code', body1, { extra: { 'x-ds-guest-pow-response': pow1 } });
  console.log('SEND CODE ->', r1.status, (r1.text||'').slice(0,240));
})().catch(e => console.log('THREW:', String(e && e.message).slice(0,200)));
