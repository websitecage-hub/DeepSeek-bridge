#!/usr/bin/env node
/**
 * lane-cli.js — manage the multi-lane identity registry and perform real
 * DeepSeek logins from the command line (no browser).
 *
 *   node lane-cli.js status
 *   node lane-cli.js list
 *   node lane-cli.js add   --id a1 --token P1_... --device-id <uuid> [--tz 19800] [--weight 1]
 *   node lane-cli.js remove --id a1
 *   node lane-cli.js mute   --id a1 [--ms 60000]
 *   node lane-cli.js unmute --id a1
 *   node lane-cli.js login  --id a1 --email you@x --password '...' [--device-id <uuid>] [--save-password]
 *   node lane-cli.js verify --id a1 --email you@x --code 123456 [--device-id <uuid>]
 *   node lane-cli.js check  --id a1
 *   node lane-cli.js refresh --id a1
 *
 * `login` is the decisive test: mode=token means password re-login works;
 * mode=hardware_bound (biz_code 14) means trust is bound to the phone and the
 * only autonomous path left is IMAP OTP.
 */
'use strict';

const registry = require('./lib/registry');
const { DeepSeekAuth } = require('./lib/dsauth');
const { HifManager } = require('./lib/hif');

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : def;
}
function flag(name) { return process.argv.includes('--' + name); }
function parseHostPort(s) {
  if (!s) return null;
  const [host, port] = String(s).replace(/^https?:\/\//, '').split(':');
  return { host, port: Number(port || 0) };
}
function authFor(lane = {}) {
  return new DeepSeekAuth({
    base: arg('base', process.env.DS_BASE),
    sidecar: parseHostPort(arg('sidecar', process.env.SIDECAR)),
    upstream: parseHostPort(arg('proxy', process.env.DS_PROXY)),
    deviceId: arg('device-id', lane.deviceId || process.env.DEEPSEEK_DEVICE_ID || ''),
    timezoneOffset: Number(arg('tz', lane.timezoneOffset || process.env.DEEPSEEK_TZ_OFFSET || 19800)),
    cookies: lane.cookies || null,
  });
}
function printLane(l) {
  const h = l.health || {};
  console.log(`${String(l.id).padEnd(14)} token=${l.hasToken ? 'yes' : 'no '} creds=${l.hasCredentials ? 'yes' : 'no '} ` +
    `device=${(l.deviceId || '-').slice(0, 18).padEnd(18)} hif=${(l.hif || []).join(',') || '-'} ` +
    `state=${h.state || '?'} mute=${h.muteUntil > Date.now() ? Math.ceil((h.muteUntil - Date.now()) / 1000) + 's' : '0'}`);
}

async function main() {
  const cmd = process.argv[2] || 'status';
  await registry.init();

  if (cmd === 'status') {
    const s = registry.status();
    console.log(`lanes: ${s.available}/${s.total} available`);
    for (const l of registry.listLanes()) printLane(l);
    return;
  }
  if (cmd === 'list') { for (const l of registry.listLanes()) printLane(l); return; }
  if (cmd === 'add') {
    const lane = registry.addLane({
      id: arg('id'), token: arg('token'),
      deviceId: arg('device-id', process.env.DEEPSEEK_DEVICE_ID || ''),
      timezoneOffset: Number(arg('tz', 19800)),
      weight: Number(arg('weight', 1)),
    });
    await registry.flush();
    console.log('added lane:', lane.id);
    return;
  }
  if (cmd === 'remove') { console.log(registry.removeLane(arg('id')) ? 'removed' : 'not found'); await registry.flush(); return; }
  if (cmd === 'mute') { console.log(registry.mute(arg('id'), Number(arg('ms', 0)) || undefined) ? 'muted' : 'not found'); await registry.flush(); return; }
  if (cmd === 'unmute') { console.log(registry.unmute(arg('id')) ? 'unmuted' : 'not found'); await registry.flush(); return; }

  if (cmd === 'login') {
    const id = arg('id', 'default');
    const email = arg('email');
    const password = arg('password');
    if (!email || !password) throw new Error('login needs --email and --password');
    const auth = authFor();
    const r = await auth.loginAndDecide({ email, password, deviceId: auth.deviceId });
    console.log(`mode=${r.mode} code=${r.code} msg=${r.msg || ''}`);
    if (r.token) {
      registry.addLane({
        id, token: r.token, deviceId: auth.deviceId,
        timezoneOffset: auth.timezoneOffset, cookies: r.cookies,
        credentials: flag('save-password') ? { email, password } : null,
      });
      await registry.flush();
      console.log(`lane ${id} saved (token set${flag('save-password') ? ', credentials stored for auto-relogin' : ''})`);
    } else if (r.mode === 'mfa') {
      console.log(`MFA required. Run: node lane-cli.js verify --id ${id} --email ${email} --code <6-digit>`);
    } else if (r.mode === 'hardware_bound') {
      console.log('Trust is hardware-bound to the phone (biz_code 14). Headless password re-login will not work; use IMAP OTP.');
    }
    return;
  }
  if (cmd === 'verify') {
    const id = arg('id', 'default');
    const email = arg('email');
    const code = arg('code');
    if (!email || !code) throw new Error('verify needs --email and --code');
    const auth = authFor();
    const r = await auth.verifyMfa({ code, email, deviceId: auth.deviceId });
    console.log(`code=${r.code} msg=${r.msg || ''} token=${r.token ? 'set' : 'none'}`);
    if (r.token) {
      registry.addLane({ id, token: r.token, deviceId: auth.deviceId, timezoneOffset: auth.timezoneOffset, cookies: r.cookies });
      await registry.flush();
      console.log(`lane ${id} saved`);
    }
    return;
  }
  if (cmd === 'check') {
    const lane = registry.getLane(arg('id'));
    if (!lane) throw new Error('lane not found');
    const auth = authFor(lane);
    const r = await auth.checkDevice({ deviceId: lane.deviceId, token: lane.token });
    console.log(`trusted=${r.trusted} code=${r.code} msg=${r.msg || ''}`);
    return;
  }
  if (cmd === 'refresh') {
    const lane = registry.getLane(arg('id'));
    if (!lane) throw new Error('lane not found');
    const auth = authFor(lane);
    const r = await auth.current({ token: lane.token });
    const h = new HifManager({ initial: lane.hif || {} });
    h.capture(r.headers);
    const snap = h.snapshot();
    if (r.token) registry.updateLane(lane.id, { token: r.token });
    if (Object.keys(snap.values).length) registry.updateLane(lane.id, { hif: snap.values });
    if (r.status === 401 || r.code === 40003) registry.reportFailure(lane, { code: 40003, message: 'token dead' });
    await registry.flush();
    console.log(`status=${r.status} code=${r.code} hif=${Object.keys(snap.values).join(',') || '-'} fresh=${snap.fresh}`);
    return;
  }
  console.log('usage: lane-cli.js <status|list|add|remove|mute|unmute|login|verify|check|refresh> [options]');
}

main().catch((e) => { console.error('ERROR:', e.message); process.exit(1); });
