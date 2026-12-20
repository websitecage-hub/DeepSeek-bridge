const { execFileSync } = require('child_process');
const dsauth = require('/home/codespace/Dshtest/bridge/lib/dsauth');
const { DeepSeekAuth } = dsauth;
const dspow = require('/home/codespace/Dshtest/bridge/lib/dspow');
const { solveChallenge } = require('/home/codespace/Dshtest/bridge/lib/pow');
const ds = require('/home/codespace/Dshtest/bridge/.live-creds/deepseek.json');
const TARGET = '/api/v0/users/mfa/create_verification_code';
const solveShumei = () => {
  const out = execFileSync('/home/codespace/Dshtest/.venv/bin/python', ['/home/codespace/Dshtest/.shumei/run_solver.py'], { encoding:'utf8', timeout: 240000 });
  const m = out.match(/RESULT: (\{.*\})/); return m ? JSON.parse(m[1]) : {};
};
(async () => {
  const auth = new DeepSeekAuth({ base:'https://chat.deepseek.com/api/v0', sidecar:{host:'127.0.0.1',port:8787,profile:'chrome_android'}, deviceId:ds.device_id, shumeiId:ds.shumei_device_id, cookies:ds.cookies, locale:ds.locale, timezoneOffset:ds.timezoneOffset });
  const login = await auth.login({ email:'wap58130@gmail.com', password:'Anshusingh99' });
  const sid = login.raw.data.biz_data.mfa_session_id;
  console.log('1) login:', login.code, '| sid ok:', !!sid);

  const g = await auth._post('/users/create_guest_challenge', { target_path: TARGET }, {});
  const ch = dspow.challengeFrom(g.json, 'guest');
  console.log('2) guest challenge difficulty:', ch.difficulty, '| expire_at:', ch.expire_at);
  const t0 = Date.now();
  const b64 = solveChallenge(ch);
  const decoded = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
  const [, powVal] = dspow.guestHeaders(ch, decoded.answer);
  console.log('   solved answer:', decoded.answer, 'in', Date.now() - t0, 'ms | header len:', powVal.length);

  const sm = solveShumei();
  console.log('3) shumei ok:', sm.ok, '| rid:', sm.rid ? 'YES' : 'NO', '|', sm.elapsed + 's');
  if (!sm.ok) return;

  const smid88 = ds.shumei_device_id.replace(/^B/, '');
  const r = await auth._post('/users/mfa/create_verification_code', {
    mfa_session_id: sid,
    shumei_verification: { region: 'CN', rid: sm.rid },
    hcaptcha_token: '', shumei_device_id: smid88, turnstile_token: '',
  }, { extra: { 'x-ds-guest-pow-response': powVal } });
  const d = (r.json && r.json.data) || {};
  console.log('4) SEND -> HTTP', r.status, '| biz', d.biz_code, String(d.biz_msg || '').slice(0, 40), '|', JSON.stringify(r.json).slice(0, 200));
})().catch(e => console.log('THREW:', String(e && e.message).slice(0,250)));
