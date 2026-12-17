#!/usr/bin/env node
/**
 * test-ds-protocol.js — prove the protocol rules we got WRONG, and the headless
 * re-mint path we did not know existed.
 *
 *   node test-ds-protocol.js
 *
 * Everything here comes from the reverse-engineering writeup in
 * ../research/deepseek/ and was previously unknown to this codebase:
 *
 *   1. login `device_id` = "B" + <shumei id>, 89 chars. Without the prefix the
 *      server answers biz_code 11 RISK_DEVICE_DETECTED, which reads exactly like
 *      a ban and is a one-character bug. Upstream needed 13 experiments.
 *   2. biz_code 13 = signature required, 14 = MFA required. Collapsing them (as
 *      we did) turns the headless path into an apparent dead end.
 *   3. The trusted-device signature is what makes re-minting possible with no
 *      human: sign the challenge, get a token.
 *
 * The mock enforces the same rules production does, which is the only reason
 * any of this is checkable offline.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const crypto = require('crypto');

// The mock has to be able to DECRYPT what the client ENCRYPTS, or it cannot read
// an encrypted login at all and waves everything through - which is precisely
// how the "B"-prefix bug stayed invisible. One throwaway keypair, both sides.
// This must run BEFORE lib/dsauth is required: it reads DS_LOGIN_PUBKEY at load.
const TEST_KEYS = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'der' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.DS_LOGIN_PUBKEY = TEST_KEYS.publicKey.toString('base64');

const { DeepSeekAuth, encryptLoginBody } = require('./lib/dsauth');

const MOCK_PORT = 9455;
const procs = [];
let pass = 0, fail = 0;

function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}
async function waitPort(port, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/`); if (r.status) return true; } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

// A plausible Shumei fingerprint id: 88 chars of base64, as the real one is.
const SHUMEI = 'A'.repeat(86) + '==';

function mk(opts = {}) {
  return new DeepSeekAuth({
    base: `http://127.0.0.1:${MOCK_PORT}/api/v0`,
    deviceId: '3d8632e8-b835-4582-b605-00612ef747e1',
    shumeiId: opts.shumeiId !== undefined ? opts.shumeiId : SHUMEI,
    timezoneOffset: 19800, locale: 'en_IN', chromeVersion: '158.0.8127.92',
    device: { model: 'TECNO KE5', os: '10', build: 'Build/QP1A.190711.020', mobile: true },
  });
}

(async () => {
  const mock = spawn('node', [path.join(__dirname, 'lib', 'mockds.js'), String(MOCK_PORT)], {
    stdio: ['ignore', 'ignore', 'pipe'],
    env: { ...process.env, DISABLE_SIDECAR: '1', MOCK_DS_RSA_PRIVATE_KEY: TEST_KEYS.privateKey },
  });
  procs.push(mock);
  if (!await waitPort(MOCK_PORT)) { console.error('mockds did not start'); process.exit(1); }

  // ---- 1. the "B" prefix ---------------------------------------------------
  console.log('\n1. device_id must be "B" + <shumei id>');
  // (a) A whitelisted path with an UNDECRYPTABLE key must answer 40006, never
  //     40007. Keeping the two apart is the difference between "wrong endpoint"
  //     and "wrong crypto", which cost us a wrong diagnosis once already.
  const bad = await fetch(`http://127.0.0.1:${MOCK_PORT}/api/v0/users/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-request-encryption-key': 'ZmFrZQ==' },
    body: 'x',
  });
  const badJ = await bad.json();
  check('undecryptable body on a WHITELISTED path -> 40006 (not 40007)',
    badJ && badJ.data && badJ.data.biz_code === 40006, `biz_code=${badJ && badJ.data && badJ.data.biz_code}`);

  // (b) A properly encrypted login whose device_id LACKS the "B" prefix must be
  //     rejected as a risk device. This is the rule we were violating.
  const noB = encryptLoginBody({ email: 'user@x', mobile: '', area_code: '', password: 'pw', device_id: 'android-uuid-1234', os: 'web', credential_id: '' });
  const noBRes = await fetch(`http://127.0.0.1:${MOCK_PORT}/api/v0/users/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-request-encryption-key': noB.key },
    body: noB.body,
  });
  const noBJ = await noBRes.json();
  check('encrypted login WITHOUT the B prefix -> biz_code 11 RISK_DEVICE_DETECTED',
    noBJ && noBJ.data && noBJ.data.biz_code === 11, `biz_code=${noBJ && noBJ.data && noBJ.data.biz_code} ${noBJ && noBJ.data && noBJ.data.biz_msg}`);

  // (c) ...and with it, the same request succeeds.
  const withB = encryptLoginBody({ email: 'user@x', mobile: '', area_code: '', password: 'pw', device_id: 'B' + SHUMEI, os: 'web', credential_id: '' });
  const withBRes = await fetch(`http://127.0.0.1:${MOCK_PORT}/api/v0/users/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-request-encryption-key': withB.key },
    body: withB.body,
  });
  const withBJ = await withBRes.json();
  check('the SAME request with the B prefix is accepted',
    withBJ && withBJ.data && withBJ.data.biz_code === 0, `biz_code=${withBJ && withBJ.data && withBJ.data.biz_code}`);

  const withPrefix = await mk({ shumeiId: SHUMEI }).login({ email: 'user@x', password: 'pw' });
  check('our client sends the B prefix and is NOT rejected as a risk device',
    withPrefix.code !== 11, `code=${withPrefix.code} ${withPrefix.msg}`);
  check('...and gets a token', !!withPrefix.token, JSON.stringify(withPrefix.token));
  check('login was encrypted', withPrefix.encrypted === true);
  check('sendMfaCode path is the real one', mk().paths.sendCode === '/users/mfa/create_verification_code', mk().paths.sendCode);
  check('verifyMfa path is the real one', mk().paths.verifyCode === '/users/mfa/check_verification_code', mk().paths.verifyCode);
  check('verifySignature path is the real one', mk().paths.verifySignature === '/users/mfa/verify_signature', mk().paths.verifySignature);

  // ---- 2. biz_code 13 vs 14 ------------------------------------------------
  console.log('\n2. biz_code 13 (signature) must NOT be read as MFA or hardware binding');
  const sig = await mk().loginAndDecide({ email: 'sig@x', password: 'pw' });
  check('codes 13 and 14 are distinguished', sig.code === 13, `code=${sig.code} (${sig.codeName})`);
  check('13 is reported as mode=signature, not mfa', sig.mode === 'signature', `mode=${sig.mode}`);
  check('13 is not reported as hardware-bound', sig.hardwareBound === false);

  const mfa = await mk().loginAndDecide({ email: 'mfa@x', password: 'pw' });
  check('14 is reported as mode=mfa', mfa.mode === 'mfa', `mode=${mfa.mode} code=${mfa.code}`);
  check('14 is NOT reported as hardware-bound', mfa.hardwareBound === false);

  const hw = await mk().loginAndDecide({ email: 'hw@x', password: 'pw' });
  check('a message that really says hardware-bound still wins', hw.mode === 'hardware_bound', `mode=${hw.mode}`);

  // ---- 3. the headless signature path -------------------------------------
  console.log('\n3. trusted-device signature -> token with no human step');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const challenge = crypto.randomBytes(32).toString('hex');
  const signed = DeepSeekAuth.signChallenge({
    privateKey, challenge, sessionId: 'sess-1', credentialId: 'cred-1', action: 'login',
  });
  const sigBytes = Buffer.from(signed, 'base64');
  check('signature is raw r||s, 64 bytes (not DER)', sigBytes.length === 64, `${sigBytes.length} bytes`);

  // Prove it is a real ECDSA signature over the documented input, not just 64
  // bytes of noise: verify it locally against the public key.
  const expectedInput = [challenge, 'sess-1', 'cred-1', 'login'].join('\n');
  const verifies = crypto.verify('sha256', Buffer.from(expectedInput, 'utf8'),
    { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBytes);
  check('signature verifies over the documented input string', verifies === true);

  const verified = await mk().verifySignature({ signature: signed, challenge, sessionId: 'sess-1' });
  check('server accepts the signature and returns a token', !!verified.token, JSON.stringify(verified.token));
  check('the signature request went out PLAINTEXT (mfa/* is the exception)', verified.plaintext === true);

  const shortSig = await mk().verifySignature({ signature: Buffer.from('short').toString('base64'), challenge });
  check('a malformed signature is rejected', !shortSig.token, `code=${shortSig.code} ${shortSig.msg}`);

  // ---- 4. the registered device now skips the human ------------------------
  console.log('\n4. after signing, the device is trusted');
  const st = await (await fetch(`http://127.0.0.1:${MOCK_PORT}/__state`)).json();
  check('the mock recorded a trusted device', Array.isArray(st.trustedDevices) && st.trustedDevices.length >= 1,
    JSON.stringify(st.trustedDevices).slice(0, 60));
  const after = await mk().loginAndDecide({ email: 'mfa@x', password: 'pw' });
  check('an mfa account with a trusted device no longer demands a code',
    after.mode === 'token', `mode=${after.mode}`);

  console.log(`\n${pass} passed, ${fail} failed`);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error('suite error:', e && e.stack || e);
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(1);
});
