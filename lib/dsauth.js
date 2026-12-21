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
const waf = require('./waf');

// The web client encrypts every /api/v0/users/* body: AES-128-CBC with a random
// key+IV, and the key+IV wrapped with RSA-OAEP-SHA256 under this production key.
// A plaintext body answers 422 (FastAPI) or 40006 REQUEST_DECRYPT_FAILED.
const LOGIN_PUBKEY = process.env.DS_LOGIN_PUBKEY ||
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0RLAhx1TOJhAQBHS1LHXlnkfOg86O+uhsmKWNNkmugVrRqO6cl13SnjBs2otRYZGJd50xpBG4We2i6/oCJCwxA/49YZfIwaeDmTx+WBIN7qrwhwP7vGCi6Osesmn/Ddgdye6mifYkRpRMonQjGY6VPaUMTw1jjOAIKph5YZn0bDVmGLvs5eH6CoQYHM5/Z1Nfhj36VL28eZi3elJHoz/L6Tzi2wY1rCYqYHfepq3Ysy8y5Y5BeFJXN60RYLlbs+MRC+2kyJqcfApUnn1O/W2om9dhxc6Rc5dqas1YB4X4CWCttrKk/suhpIx9zpQY9kqtotbe5zweYaKv0rCVeqx8wIDAQAB';
let loginPubKey = null;

/**
 * THE ENCRYPT WHITELIST — 12 endpoints, from the Android APK (`defpackage/r69.java`).
 *
 * The server decrypts a request body ONLY for these paths. Send ciphertext
 * anywhere else and it answers:
 *
 *     40007 REQUEST_DECRYPT_NOT_ALLOWED
 *
 * which is a statement about the ENDPOINT, not about our crypto and not about
 * the exit IP. We learned that the expensive way: refreshEncrypted() used to
 * encrypt a body for `/users/refresh_token`, which is not on this list, so every
 * call returned 40007 and it was briefly misdiagnosed as DeepSeek refusing
 * decryption from a datacenter IP.
 *
 * Non-whitelisted paths must be sent as PLAINTEXT. Note the two MFA endpoints
 * are deliberately absent: they are the documented exception.
 *
 * Related, and NOT the same thing:
 *   40006 REQUEST_DECRYPT_FAILED     - whitelisted, but our crypto was wrong
 *   40007 REQUEST_DECRYPT_NOT_ALLOWED - not whitelisted; never looked at
 */
const ENCRYPT_WHITELIST = new Set([
  '/api/v0/users/create_sms_verification_code',
  '/api/v0/users/create_email_verification_code',
  '/api/v0/users/login_by_mobile_sms',
  '/api/v0/users/login',
  '/api/v0/users/register_by_mobile',
  '/api/v0/users/register',
  '/api/v0/users/check_sms_code',
  '/api/v0/users/check_email_code',
  '/api/v0/users/mobile_reset_password',
  '/api/v0/users/email_reset_password',
  '/api/v0/users/rebind_mobile/finish',
  '/api/v0/users/oauth/wechat/mobile_verification',
]);

/**
 * GUEST-PoW WHITELIST — the client's own list, read verbatim out of
 * `main.7fa3602dac.js` (`eN.chat`, built from `eR` with the prefix
 * `/api/v0/users/`). Only these endpoints carry `X-DS-Guest-PoW-Response`.
 *
 * Header contract, also from the bundle (module 84212, export `fg`):
 *
 *     fg = (challenge, encoder) =>
 *         ['X-DS-Guest-PoW-Response', encoder(JSON.stringify({
 *              salt: challenge.salt, answer: challenge.answer }))]
 *
 * i.e. base64 of `{salt, answer}` — nothing else, no algorithm/signature.
 * `answer` is the same integer the chat PoW produces, from the same hash and
 * the same message format: `H(`${salt}_${expire_at}_${answer}`) === challenge`.
 *
 * The SERVER's `target_path` whitelist is a strict subset of the client's: live
 * probing (2026-12-12) accepts register / create_email_verification_code /
 * oauth/apple/login / login_by_mobile_sms, but answers `biz_code 1
 * INVALID_TARGET_PATH` for `login` and `check_email_code` even though the client
 * lists them. See GUEST_POW_TARGETS_ACCEPTED.
 */
const GUEST_POW_WHITELIST = new Set([
  '/api/v0/users/create_sms_verification_code',
  '/api/v0/users/create_email_verification_code',
  '/api/v0/users/login_by_mobile_sms',
  '/api/v0/users/login',
  '/api/v0/users/register_by_mobile',
  '/api/v0/users/register',
  '/api/v0/users/check_sms_code',
  '/api/v0/users/check_email_code',
  '/api/v0/users/mobile_reset_password',
  '/api/v0/users/email_reset_password',
  '/api/v0/users/rebind_mobile/finish',
  '/api/v0/users/rebind_mobile/verify_disabled_old_mobile',
  '/api/v0/users/oauth/wechat/mobile_verification',
  '/api/v0/users/oauth/apple/mobile_verification',
  '/api/v0/users/miniprogram/mobile_verification',
  // Added by the request interceptor as an extra case, not via `eR`:
  '/api/v0/users/mfa/create_verification_code',
]);

/**
 * `target_path` values the guest-challenge endpoint ACTUALLY mints a challenge
 * for. Measured against production with `tools/probe-ds-guestpow.js --matrix`:
 * 6 of 12 candidates are accepted, and the rest answer `biz_code 1
 * INVALID_TARGET_PATH` — including `login`, both `check_*_code` and both
 * `*_reset_password`, all of which the client still lists.
 *
 * `difficulty` is per target and worth knowing, because it is an iteration CAP,
 * not a work factor floor:
 *
 *   register, register_by_mobile   160000
 *   login_by_mobile_sms             80000
 *   oauth/apple/login                  20   <- 20 hashes. A formality.
 *   create_sms_verification_code        20
 *   create_email_verification_code      20
 */
const GUEST_POW_TARGETS_ACCEPTED = new Set([
  '/v0/users/register',
  '/v0/users/register_by_mobile',
  '/v0/users/login_by_mobile_sms',
  '/v0/users/oauth/apple/login',
  '/v0/users/create_sms_verification_code',
  '/v0/users/create_email_verification_code',
]);

/**
 * ONLY `/api/v0/users/login` sits behind the AWS WAF challenge. Measured
 * 2026-12-12 from a datacenter IP, every other lane answers normally:
 *
 *   /api/v0/users/login                    202 + x-amzn-waf-action: challenge
 *   /api/v0/users/register                 200
 *   /api/v0/users/refresh_token            200 (serves the SPA; no such API)
 *   /api/v0/users/create_guest_challenge   422 (app-level body validation)
 *   /api/v0/chat/create_pow_challenge      200
 *
 * The login lane additionally refuses to mint a guest challenge
 * (`INVALID_TARGET_PATH`), so password login is the ONE thing that needs a
 * captured `aws-waf-token` cookie; token re-mint and every chat lane do not.
 */
const WAF_CHALLENGED_PATHS = new Set(['/api/v0/users/login']);

/** Normalise whatever base is configured so the whitelist can match on path. */
function whitelistPath(path) {
  const p = String(path || '');
  const i = p.indexOf('/api/v0/');
  if (i >= 0) return p.slice(i);
  return p.startsWith('/') ? '/api/v0' + p : '/api/v0/' + p;
}

const encryptable = (path) => ENCRYPT_WHITELIST.has(whitelistPath(path));
const needsGuestPow = (path) => GUEST_POW_WHITELIST.has(whitelistPath(path));
const wafChallenged = (path) => WAF_CHALLENGED_PATHS.has(whitelistPath(path));

/**
 * Business codes that carry meaning and are easy to misread. `code 0` from a
 * non-whitelisted-encryption path is NOT success — see refreshEncrypted.
 */
const BIZ_CODE = {
  0: 'ok', 2: 'bad_credentials_or_captcha', 4: 'email_domain_unsupported',
  10: 'account_banned', 11: 'risk_device_detected', 12: 'mobile_restricted',
  13: 'signature_required', 14: 'mfa_required',
};

/**
 * TOP-LEVEL `code` values — a different field with a different meaning from
 * `biz_code`, and the one that decides whether a token is alive.
 *
 * `GET /api/v0/users/current` is the token probe, and it is a trap for anything
 * that trusts HTTP status:
 *
 *   no Authorization header -> HTTP 200 {"code":40002,"msg":"Missing Token"}
 *   Authorization: Bearer x -> HTTP 200 {"code":40003,"msg":"Authorization Failed"}
 *   a live token            -> HTTP 200 {"code":0, data.biz_data = {...user}}
 *
 * It never returns 401. A bridge that checks `res.ok` will happily forward a
 * dead token and report a 200 to its caller — the same failure shape as
 * ChatGPT's `RefreshAccessTokenError` served as HTTP 200. Always read `code`.
 */
const TOKEN_CODE = {
  0: 'ok',
  40001: 'invalid_param',
  40002: 'missing_token',
  40003: 'authorization_failed',
  40004: 'not_found',
  40029: 'too_many_requests',
  40100: 'rate_limited',
  40300: 'missing_header',
  40301: 'invalid_pow_response',
};

/**
 * The registration body, exactly as the validator wants it. Discovered by
 * walking the FastAPI validator until it stopped complaining, which is why the
 * nesting is known rather than guessed: it reports the OUTER shape
 * (`body.region, body.payload, body.locale`) until that is right, and only then
 * the INNER one (`body.payload.email, payload.email_verification_code,
 * payload.password`), and finally `body.device_id, body.os`.
 *
 * With all of these present the server answers `biz_code 7 EMAIL_EXPIRED` for a
 * placeholder code — i.e. it is satisfied and has moved on to business logic.
 */
function registerBody({ email, code, password, region = 'US', locale = 'en_US', deviceId, os = 'web' }) {
  return {
    region,
    locale,
    device_id: deviceId || crypto.randomUUID(),
    os,
    payload: { email, email_verification_code: code, password },
  };
}

/**
 * The guest PoW is SINGLE USE. Replaying a header — same body, same second —
 * answers `40301 Invalid PoW Response`, while a fresh challenge for the same
 * request answers `biz_code 7 EMAIL_EXPIRED`. So a client must never cache or
 * retry a solved challenge; a retry needs a new one. Measured, see
 * docs/DEEPSEEK_AUTH_FLOW.md.
 */
const GUEST_POW_SINGLE_USE = true;

/** Classify the top-level `code` of a DeepSeek response. */
function classifyToken(json) {
  if (!json || typeof json !== 'object') return 'unparseable';
  if (json.code === 0) return 'ok';
  return TOKEN_CODE[json.code] || ('code_' + json.code);
}

/** Raised when a caller tries to encrypt a body for a non-whitelisted path. */
class EncryptNotAllowed extends Error {
  constructor(path) {
    const p = whitelistPath(path);
    super(`body encryption is not allowed for ${p}: the server answers 40007 `
      + 'REQUEST_DECRYPT_NOT_ALLOWED for anything outside the 12-endpoint whitelist. '
      + 'Send this path as plaintext JSON.');
    this.name = 'EncryptNotAllowed';
    this.path = p;
    this.code = 40007;
  }
}

/**
 * The login body's `device_id` is `"B" + <88-char Shumei deviceId>`, 89 chars.
 * Omitting the `B`, or using a UUIDv4 / 32-hex value, answers
 * `biz_code 11 RISK_DEVICE_DETECTED`. This cost the upstream researchers 13
 * experiments to isolate, and it is a prefix.
 */
function loginDeviceId(shumeiId) {
  const s = String(shumeiId || '').trim();
  if (!s) return '';
  return s.startsWith('B') ? s : 'B' + s;
}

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

/**
 * Endpoint paths.
 *
 * Corrected against the Android/Web reverse-engineering writeup. The MFA paths
 * previously read `/users/mfa/send_code` and `/users/mfa/verify`, which are not
 * the real endpoints; the client uses create_/check_verification_code. Both are
 * ALSO the documented exception to body encryption, so they must go out as
 * plaintext JSON.
 */
const DEFAULT_PATHS = {
  login: '/users/login',
  sendCode: '/users/mfa/create_verification_code',
  verifyCode: '/users/mfa/check_verification_code',
  verifySignature: '/users/mfa/verify_signature',
  trustedDeviceRegister: '/users/mfa/trusted_device/register',
  checkDevice: '/auth_token/check_device',
  current: '/users/current',
  refresh: '/users/refresh_token',
  guestChallenge: '/users/create_guest_challenge',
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
 *
 * `biz_code` semantics are from the reverse-engineering writeup and they are
 * NOT interchangeable:
 *   13 = a trusted-device SIGNATURE is required (sign it, get a token with no
 *        human step - this is the headless path)
 *   14 = email MFA is required (needs a human, or a registered trusted device)
 *   11 = device risk, i.e. the device_id is wrong (classically a missing "B")
 *
 * An earlier revision collapsed 14 into "hardware bound", which meant a
 * perfectly ordinary MFA challenge was reported as an untouchable hardware
 * binding - the opposite conclusion, from the same byte.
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
  // A message that says the *device* is bound/mismatched is hardware binding,
  // which is distinct from "we emailed you a code".
  const hardwareMsg = /device|trusted|hardware/i.test(msg) && /bound|mismatch|invalid/i.test(msg);
  const signatureRequired = !token && code === 13;
  const mfaRequired = !token && !hardwareMsg && (code === 14 || needCode);
  const hardwareBound = !token && !signatureRequired && hardwareMsg;
  return {
    status: res ? res.status : 0,
    code,
    codeName: BIZ_CODE[code] || null,
    msg,
    token,
    mfaRequired,
    signatureRequired,
    hardwareBound,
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
    // Optional; when absent the header builder derives a realistic string.
    this.acceptLanguage = opts.acceptLanguage || process.env.DEEPSEEK_ACCEPT_LANGUAGE || null;
    this.clientVersion = opts.clientVersion || process.env.DEEPSEEK_CLIENT_VERSION || '2.10.2';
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
      // The browser's own Accept-Language, taken from the capture. A
      // plausible-looking substitute is a fingerprint tell, and the real one is
      // sitting right there in the HAR.
      acceptLanguage: this.acceptLanguage,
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
    // The uTLS sidecar emits ONLY the headers named in headerOrder. Extra
    // headers used to be merged into `headers` but never into the order, so
    // they were silently dropped on the wire -- the guest PoW header in
    // particular, which made register/MFA look like they ignored it.
    const fullOrder = [
      ...order,
      ...(extraHeaders ? Object.keys(extraHeaders) : []),
      ...(extra ? Object.keys(extra) : []),
    ].filter((k, i, a) => a.indexOf(k) === i);
    const res = await request({
      method,
      url: this.base + path,
      headers,
      headerOrder: fullOrder,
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

  /**
   * Is this token still good? One GET, no PoW, no cookies, no WAF.
   *
   * Returns { alive, verdict, code, user, status, raw }. `alive` is true only
   * for `code 0`; a 200 with code 40003 is a DEAD token and must never be
   * treated as success. This is the DeepSeek lane's keepalive probe.
   */
  async checkToken(token, { hif = null } = {}) {
    if (!token) return { alive: false, verdict: 'missing_token', code: 40002, user: null };
    const res = await this._get('/users/current', { token, hif });
    const verdict = classifyToken(res.json);
    const bd = bizData(res.json);
    return {
      alive: verdict === 'ok',
      verdict,
      code: res.json ? res.json.code : null,
      user: verdict === 'ok' ? (bd.user || bd) : null,
      status: res.status,
      raw: res.json,
    };
  }

  /** Password login. Returns a classified decision; does not throw on 4xx. */
  async login({ email, password, deviceId = this.deviceId, hif = null, extra = {} } = {}) {
    if (!email || !password) throw new Error('login requires email + password');
    if (this.shumeiId) {
      // Current web shape: encrypted body, and `device_id` is the Shumei id
      // WITH the mandatory "B" prefix (89 chars). Subscribe the prefix and the
      // server answers `biz_code 11 RISK_DEVICE_DETECTED` — a device-risk
      // rejection that reads like a ban and is actually a one-character bug.
      // `credential_id` must also be present; the server 422s on its omission.
      const plain = {
        email, mobile: '', area_code: '', password,
        device_id: loginDeviceId(this.shumeiId), os: 'web', credential_id: '',
        ...extra,
      };
      const { body, key } = encryptLoginBody(plain);
      const send = (extraHeaders = {}) => this._post(this.paths.login, null, {
        hif,
        rawBody: body,
        extraHeaders: { 'x-request-encryption-key': key, ...waf.NAV_HEADERS, ...extraHeaders },
      });
      let res = await send();
      // The login endpoint is the one path behind AWS WAF Bot Control. It
      // answers 202 + a challenge page (window.gokuProps + challenge.js) unless
      // a fresh aws-waf-token rides along. A captured token expires, so without
      // solving it here password login - and therefore automatic token re-mint -
      // is impossible. Solve, merge the minted cookie, retry once.
      if (waf.isChallenge(res)) {
        try {
          const solved = await waf.solveFromResponse(res, this.base + this.paths.login);
          if (solved && solved.cookies && Object.keys(solved.cookies).length) {
            this.cookies = { ...(this.cookies || {}), ...solved.cookies };
            res = await send();
          }
        } catch (e) {
          // Fall through: return the challenge as-is so the caller sees the mode.
        }
      }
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
    // Order matters: `signature` is the headless path and must not be reported
    // as an MFA dead end. Both leave token null, so only the code separates them.
    else if (r.signatureRequired) mode = 'signature';
    else if (r.mfaRequired) mode = 'mfa';
    else if (r.hardwareBound) mode = 'hardware_bound';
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
  /**
   * Encrypt and POST, but ONLY where the server is willing to decrypt.
   *
   * This guard exists so the 40007 mistake cannot repeat. Sending ciphertext to
   * a non-whitelisted path is a programming error, and it should fail here, with
   * the path named, instead of as an opaque business code twenty seconds later.
   */
  async postEncrypted(path, plain, { token, hif = null, extraHeaders = {} } = {}) {
    if (!encryptable(path)) {
      throw new EncryptNotAllowed(path);
    }
    const { body, key } = encryptLoginBody(plain);
    return this._post(path, null, {
      token, hif, rawBody: body,
      extraHeaders: { ...extraHeaders, 'x-request-encryption-key': key },
    });
  }

  /**
   * REFUSED BY DESIGN — deliberately not implemented.
   *
   * `/users/refresh_token` is not on the encrypt whitelist, so the previous
   * implementation of this method (encrypt the body, POST it to refresh) could
   * only ever return 40007 REQUEST_DECRYPT_NOT_ALLOWED. It never worked against
   * production; it passed a mock that accepted whatever we sent it, which is the
   * whole hazard of proving a protocol against your own fixture.
   *
   * Refresh is a PLAINTEXT call — use `refresh()`. Encryption belongs on
   * `/users/login`, which is whitelisted, and `login()` already applies it.
   */
  async refreshEncrypted() {
    throw new EncryptNotAllowed(this.paths.refresh);
  }

  /**
   * Trusted-device login signature (the MFA bypass).
   *
   * When login answers `biz_code 13` the account wants a signature rather than
   * an emailed code. Signing the server's challenge with a previously registered
   * device key yields a token with NO human step, which is what makes headless
   * re-minting possible at all.
   *
   * Exactly as the client does it:
   *   input  = challenge \n (sessionId|registerTicket) \n credentialId \n action
   *   output = ECDSA P-256 SHA-256, raw r||s (64 bytes), standard base64
   *
   * `dsaEncoding: 'ieee-p1363'` is load-bearing: Node's default DER encoding
   * would produce a variable-length blob the server rejects.
   */
  static signChallenge({ privateKey, challenge, credentialId = '', action = '', sessionId = null, registerTicket = null }) {
    const second = sessionId != null ? sessionId : (registerTicket != null ? registerTicket : '');
    const input = [challenge, second, credentialId, action].join('\n');
    const sig = crypto.sign('sha256', Buffer.from(input, 'utf8'), {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    });
    return sig.toString('base64');
  }

  /** Submit a trusted-device signature and get a token back. */
  async verifySignature({ signature, deviceId = this.deviceId, challenge, credentialId = null, action = null, sessionId = null, hif = null, extra = {} } = {}) {
    // Plaintext: mfa/* endpoints are the documented encryption exception.
    const body = {
      device_id: loginDeviceId(this.shumeiId) || deviceId,
      signature,
      ...(challenge != null ? { challenge } : {}),
      ...(credentialId != null ? { credential_id: credentialId } : {}),
      ...(action != null ? { action } : {}),
      ...(sessionId != null ? { session_id: sessionId } : {}),
      ...extra,
    };
    const res = await this._post(this.paths.verifySignature, body, { hif });
    return { ...classifyAuth(res), deviceId, plaintext: true };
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
  // Protocol facts, exported so callers and tests can assert against the real
  // rules instead of re-typing them (and drifting).
  ENCRYPT_WHITELIST,
  GUEST_POW_WHITELIST,
  GUEST_POW_TARGETS_ACCEPTED,
  WAF_CHALLENGED_PATHS,
  BIZ_CODE,
  TOKEN_CODE,
  classifyToken,
  registerBody,
  GUEST_POW_SINGLE_USE,
  EncryptNotAllowed,
  encryptable,
  needsGuestPow,
  wafChallenged,
  loginDeviceId,
};
