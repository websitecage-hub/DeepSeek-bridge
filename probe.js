#!/usr/bin/env node
/**
 * probe.js — ask DeepSeek directly what it thinks of a token.
 *
 *   node probe.js current          GET  /users/current       (read-only)
 *   node probe.js refresh          POST /users/refresh_token (ROTATES the token)
 *   node probe.js login            POST /users/login
 *
 * Reads DEEPSEEK_TOKEN / DEEPSEEK_DEVICE_ID / DEEPSEEK_SHUMEI_ID from the
 * environment. Add --sidecar to route through the local Go uTLS sidecar
 * (Chrome JA3) instead of Node's own TLS.
 */
'use strict';

const { DeepSeekAuth } = require('./lib/dsauth');

const TOKEN = process.env.DEEPSEEK_TOKEN || '';
const DEVICE_ID = process.env.DEEPSEEK_DEVICE_ID || '';
const SHUMEI = process.env.DEEPSEEK_SHUMEI_ID || '';
const useSidecar = process.argv.includes('--sidecar');
const mode = process.argv[2] || 'current';

function mk() {
  return new DeepSeekAuth({
    base: process.env.DS_BASE || 'https://chat.deepseek.com/api/v0',
    sidecar: useSidecar ? { host: '127.0.0.1', port: 8787, profile: 'chrome_android' } : null,
    deviceId: DEVICE_ID,
    shumeiId: SHUMEI,
    timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
    locale: process.env.DEEPSEEK_LOCALE || 'en_US',
    chromeVersion: process.env.DEEPSEEK_CHROME_VERSION || '158.0.8127.92',
    device: {
      model: process.env.DEEPSEEK_DEVICE_MODEL || 'TECNO KE5',
      os: process.env.DEEPSEEK_DEVICE_OS || '10',
      build: process.env.DEEPSEEK_DEVICE_BUILD || 'Build/QP1A.190711.020',
      mobile: true,
    },
  });
}

(async () => {
  const auth = mk();
  let out;
  if (mode === 'refresh') out = await auth.refresh({ token: TOKEN });
  else if (mode === 'login') {
    out = await auth.loginAndDecide({
      email: process.env.DEEPSEEK_EMAIL,
      password: process.env.DEEPSEEK_PASSWORD,
      deviceId: DEVICE_ID,
    });
  } else out = await auth.current({ token: TOKEN });

  const { raw, headers, ...rest } = out;
  console.log('--- decision ---');
  console.log(JSON.stringify(rest, null, 2));
  console.log('--- raw body ---');
  console.log(JSON.stringify(raw || null, null, 2));
  if (headers) {
    const pick = ['set-cookie', 'x-ds-request-id', 'x-request-id', 'server'];
    console.log('--- headers ---');
    for (const k of pick) if (headers[k] != null) console.log('  ' + k + ': ' + String(headers[k]).slice(0, 400));
  }
})().catch((e) => {
  console.error('probe failed:', e && e.message);
  process.exitCode = 1;
});
