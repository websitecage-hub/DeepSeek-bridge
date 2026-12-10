#!/usr/bin/env node
/**
 * dsauth.js — requests-only DeepSeek authentication (no browser).
 *
 * This is the "identity bootstrap" lane: it speaks the same endpoints the web
 * client speaks, over the same stealth transport (Chrome headers/order, and the
 * Go uTLS sidecar when configured). It does NOT fake the server — every method
 * is a real request to chat.deepseek.com's API; only the test harness points
 * `base` at the offline mock.
 *
 * Endpoint map (captured web-client shapes; every path is env-overridable so a
 * HAR can correct one without touching code):
 *   POST /users/login                         password -> user_token (or MFA)
 *   POST /users/mfa/send_code                 request the email OTP
 *   POST /users/mfa/verify                    submit the OTP -> user_token
 *   POST /users/mfa/trusted_device/register   WebAuthn trusted-device register
 *   POST /auth_token/check_device             is this device_id trusted?
 *   GET  /users/current                       validate a token, refresh hif
 *   POST /users/refresh_token                 rotate a live token
 *
 * The decisive question (README experiment) is whether a password login with a
 * trusted `device_id` returns a token from another machine, or `biz_code=14`
 * (hardware-bound). `loginAndDecide()` reports which happened.
 */
'use strict';

const crypto = require('crypto');
const { request } = require('./dshttp');
const stealth = require('./stealth');

// The web client encrypts every /api/v0/users/* body: AES-128-CBC with a random
// key+IV, and the key+IV wrapped with RSA-OAEP-SHA256 under this production key.
// A plaintext body answers 422 (FastAPI) or 40006 REQUEST_DECRYPT_FAILED.
const LOGIN_PUBKEY = process.env.DS_LOGIN_PUBKEY ||
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0RLAhx1TOJhAQBHS1LHXlnkfOg86O+uhsmKWNNkmugVrRqO6cl13SnjBs2otRYZGJd50xpBG4We2i6/oCJCwxA/49YZfIwaeDmTx+WBIN7qrwhwP7vGCi6Osesmn/Ddgdye6mifYkRpRMonQjGY6VPaUMTw1jjOAIKph5YZn0bDVmGLvs5eH6CoQYHM5/Z1Nfhj36VL28eZi3elJHoz/L6Tzi2wY1rCYqYHfepq3Ysy8y5Y5BeFJXN60RYLlbs+MRC+2kyJqcfApUnn1O/W2om9dhxc6Rc5dqas1YB4X4CWCttrKk/suhpIx9zpQY9kqtotbe5zweYaKv0rCVeqx8wIDAQAB';
let loginPubKey = null;

function encryptLoginBody(obj) {
  if (!loginPubKey) {
    loginPubKey = crypto.createPublicKey({ key: Buffer.from(LOGIN_PUBKEY, 'base64'), format: 'der', type: 'spki' });
  }
  const key = crypto.randomBytes(16);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
  const body = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(obj), 'utf8')), cipher.final()]);
  const wrapped = crypto.publicEncrypt(
    { key: loginPubKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    Buffer.concat([key, iv]),
  );
  return { body, key: wrapped.toString('base64') };
}

const DEFAULT_PATHS = {
  login: '/users/login',
  sendCode: '/users/mfa/send_code',
  verifyCode: '/users/mfa/verify',
  trustedDeviceRegister: '/users/mfa/trusted_device/register',
  checkDevice: '/auth_token/check_device',
  current: '/users/current',
  refresh: '/users/refresh_token',
};

function envPath(name) {
  return process.env['DS_AUTH_PATH_' + name.replace(/[A-Z]/g, (m) => '_' + m).toUpperCase()];
}

function resolvePaths(overrides = {}) {
  const out = { ...DEFAULT_PATHS, ...overrides };
  for (const k of Object.keys(DEFAULT_PATHS)) {
    const e = envPath(k);
    if (e) out[k] = e;
  }
  return out;
}

function bizData(j) {
  const d = (j && j.data) || {};
  return d.biz_data || d.bizData || {};
}

function deepFindToken(obj) {
  const seen = new Set();
  const stack = [obj];
  while (stack.length) {
    const x = stack.pop();
    if (!x || typeof x !== 'object' || seen.has(x)) continue;
    seen.add(x);
    for (const [k, v] of Object.entries(x)) {
      if (typeof v === 'string' && v.length > 8 && /(^|_)token$/i.test(k)) return v;
      if (v && typeof v === 'object') stack.push(v);
    }
  }
  return null;
}

function extractToken(j) {
  const b = bizData(j);
  for (const k of ['user_token', 'userToken', 'token', 'access_token', 'accessToken']) {
    if (b && typeof b[k] === 'string' && b[k].length > 8) return b[k];
  }
  return deepFindToken(j);
}

function extractCookies(headers = {}) {
  const sc = headers['set-cookie'] || headers['Set-Cookie'];
  if (!sc) return {};
  const arr = Array.isArray(sc) ? sc : String(sc).split(/,(?=[^;]+=)/);
  const out = {};
  for (const c of arr) {
    const pair = String(c).split(';')[0];
    const i = pair.indexOf('=');
    if (i > 0) out[pair.slice(0, i).trim()] = pair.slice(i + 1).trim();
  }
  return out;
}

/**
 * Turn a raw auth response into a decision. Never guesses a token: if the
 * server did not send one, `token` stays null.
 */
function classifyAuth(res) {
  const j = (res && res.json) || {};
  const d = j.data || {};
  const bd = bizData(j);
  const code = Number(d.biz_code != null ? d.biz_code : (j.code != null ? j.code : 0)) || 0;
  const msg = String(d.biz_msg || d.bizMsg || j.msg || j.message || '');
  const token = extractToken(j);
  const needCode = /code|otp|mfa|verif/i.test(msg) ||
    bd.need_code === true || bd.needCode === true || bd.mfa_required === true;
  const hardwareBound = code === 14 || (/device|trusted|hardware/i.test(msg) && /bound|mismatch|invalid/i.test(msg));
  return {
    status: res ? res.status : 0,
    code,
    msg,
    token,
    mfaRequired: !token && needCode,
    hardwareBound: !token && hardwareBound,
    cookies: extractCookies(res && res.headers),
    raw: j,
  };
}

class DeepSeekAuth {
  constructor(opts = {}) {
    this.base = opts.base || process.env.DS_BASE || 'https://chat.deepseek.com/api/v0';
    this.sidecar = opts.sidecar || null;
    this.upstream = opts.upstream || null;
    this.deviceId = opts.deviceId || '';
    // Shumei fingerprint id (the "B..." blob the web client sends as device_id
    // in the login body; distinct from the UUID in x-device-id).
    this.shumeiId = opts.shumeiId || process.env.DEEPSEEK_SHUMEI_ID || '';
    this.timezoneOffset = opts.timezoneOffset != null ? opts.timezoneOffset : 19800;
    this.locale = opts.locale || 'en_US';
    this.clientVersion = opts.clientVersion || '2.10.0';
    this.bundleId = opts.bundleId || 'com.deepseek.chat';
    this.chromeVersion = opts.chromeVersion || '157';
    this.device = opts.device || { model: 'TECNO KE5', os: '10' };
    this.cookies = opts.cookies || null;
    this.paths = resolvePaths(opts.paths || {});
  }

  _headers({ token, hif, extra } = {}) {
    const { headers, order } = stealth.apiHeaders({
      device: this.device,
      token: token || '',
      deviceId: this.deviceId,
      timezoneOffset: this.timezoneOffset,
      locale: this.locale,
      clientVersion: this.clientVersion,
      bundleId: this.bundleId,
      chromeVersion: this.chromeVersion,
      cookies: this.cookies,
      hif: hif || null,
      ...(extra || {}),
    });
    return { headers, order };
  }

  async _call(method, path, body, { token, hif, extra, rawBody, extraHeaders } = {}) {
    const { headers, order } = this._headers({ token, hif, extra });
    if (extraHeaders) Object.assign(headers, extraHeaders);
    const res = await request({
      method,
      url: this.base + path,
      headers,
      headerOrder: order,
      body: rawBody != null ? rawBody : (body != null ? JSON.stringify(body) : null),
      upstream: this.upstream,
      sidecar: this.sidecar,
    });
    let json = null;
    try { json = JSON.parse(res.text); } catch {}
    return { status: res.status, headers: res.headers, json, text: res.text };
  }

  _post(path, body, opts) { return this._call('POST', path, body, opts); }
  _get(path, opts) { return this._call('GET', path, null, opts); }

  /** Password login. Returns a classified decision; does not throw on 4xx. */
  async login({ email, password, deviceId = this.deviceId, hif = null, extra = {} } = {}) {
    if (!email || !password) throw new Error('login requires email + password');
    if (this.shumeiId) {
      // Current web shape: encrypted body, `device_id` is the Shumei id, and
      // credential_id must be present (the server 422s on either omission).
      const plain = {
        email, mobile: '', area_code: '', password,
        device_id: this.shumeiId, os: 'web', credential_id: '',
        ...extra,
      };
      const { body, key } = encryptLoginBody(plain);
      const res = await this._post(this.paths.login, null, {
        hif,
        rawBody: body,
        extraHeaders: { 'x-request-encryption-key': key },
      });
      const out = classifyAuth(res);
      out.deviceId = deviceId;
      out.encrypted = true;
      return out;
    }
    // Legacy/mobile shape: plaintext body, accepted by os=android clients.
    const body = { email, mobile: '', area_code: '', password, device_id: deviceId, os: 'android', ...extra };
    const res = await this._post(this.paths.login, body, { hif });
    const out = classifyAuth(res);
    out.deviceId = deviceId;
    return out;
  }

  /** The decision the README experiment is about. */
  async loginAndDecide(creds = {}) {
    const r = await this.login(creds);
    let mode = 'failed';
    if (r.token) mode = 'token';
    else if (r.hardwareBound) mode = 'hardware_bound';
    else if (r.mfaRequired) mode = 'mfa';
    return { ...r, mode };
  }

  async sendMfaCode({ email, deviceId = this.deviceId, hif = null, extra = {} } = {}) {
    const res = await this._post(this.paths.sendCode, { email, device_id: deviceId, ...extra }, { hif });
    return { ...classifyAuth(res), deviceId, raw: res.json };
  }

  async verifyMfa({ code, email, deviceId = this.deviceId, hif = null, extra = {} } = {}) {
    const res = await this._post(this.paths.verifyCode, { code, email, device_id: deviceId, ...extra }, { hif });
    return { ...classifyAuth(res), deviceId };
  }

  /** Register a trusted device. `payload` is the WebAuthn attestation the
   *  browser produced; a headless client cannot mint it, but can forward one. */
  async registerTrustedDevice({ payload, deviceId = this.deviceId, token, hif = null } = {}) {
    const res = await this._post(this.paths.trustedDeviceRegister, { device_id: deviceId, ...(payload || {}) }, { token, hif });
    return { ...classifyAuth(res), deviceId, raw: res.json };
  }

  async checkDevice({ deviceId = this.deviceId, token, hif = null } = {}) {
    const res = await this._post(this.paths.checkDevice, { device_id: deviceId }, { token, hif });
    const j = res.json || {};
    const bd = bizData(j);
    return { ...classifyAuth(res), deviceId, trusted: !!(bd.trusted || bd.is_trusted || bd.trusted_device), raw: j };
  }

  async current({ token, hif = null } = {}) {
    const res = await this._get(this.paths.current, { token, hif });
    return { ...classifyAuth(res), raw: res.json, headers: res.headers };
  }

  async refresh({ token, deviceId = this.deviceId, hif = null } = {}) {
    const res = await this._post(this.paths.refresh, { device_id: deviceId }, { token, hif });
    return { ...classifyAuth(res), deviceId };
  }

  /**
   * Refresh using the SAME encrypted envelope /users/login uses.
   *
   * Why this exists: measured against production, the plaintext refresh above
   * answers `HTTP 200 {"code":0}` with an EMPTY body even for a token DeepSeek
   * had already revoked -- it proves nothing and returns nothing. The web
   * client encrypts every /api/v0/users/* body (AES-128-CBC, key+iv wrapped
   * RSA-OAEP-SHA256, delivered in x-request-encryption-key), so the plaintext
   * call may simply not be the call the server honours. This is that call.
   *
   * Unverified against a live account as of 2026-12-10 (account suspended);
   * bridge/test-ds-refresh.js proves the mechanics against mockds.js.
   */
  async refreshEncrypted({ token, deviceId = this.deviceId, hif = null, extra = {} } = {}) {
    const plain = {
      device_id: this.shumeiId || deviceId,
      os: 'web',
      credential_id: '',
      ...extra,
    };
    const { body, key } = encryptLoginBody(plain);
    const res = await this._post(this.paths.refresh, null, {
      token, hif, rawBody: body,
      extraHeaders: { 'x-request-encryption-key': key },
    });
    const out = classifyAuth(res);
    out.deviceId = deviceId;
    out.encrypted = true;
    return out;
  }
}

module.exports = {
  DeepSeekAuth,
  classifyAuth,
  extractToken,
  extractCookies,
  bizData,
  DEFAULT_PATHS,
  // Exported so the envelope can be built in isolation and tested against the
  // real server (tools/probe-ds-envelope.js). Proving the format is accepted is
  // not something a mock can do: a mock accepts whatever we taught it.
  encryptLoginBody,
  resolvePaths,
};
