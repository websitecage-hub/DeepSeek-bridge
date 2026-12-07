#!/usr/bin/env node
/**
 * Offline unit test for the multi-lane registry / circuit breakers.
 *   node test-registry.js
 * Exit 0 = all checks passed. Uses a throwaway state file; never touches data/state.json.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');

const FILE = path.join(os.tmpdir(), `ds-registry-test-${process.pid}.json`);
process.env.TOKENSTORE_FILE = FILE;

let pass = 0; let fail = 0;
function check(name, fn) {
  try { fn(); console.log('  \x1b[32m✓\x1b[0m ' + name); pass++; }
  catch (e) { console.log('  \x1b[31m✗\x1b[0m ' + name + '  — ' + e.message); fail++; }
}

function fresh(seed) {
  delete require.cache[require.resolve('./lib/tokenstore')];
  delete require.cache[require.resolve('./lib/registry')];
  try { fs.unlinkSync(FILE); } catch {}
  if (seed !== undefined) fs.writeFileSync(FILE, JSON.stringify(seed));
  return require('./lib/registry');
}

const OLD = { accounts: [
  { id: 'a1', token: 'P1_a1', device_id: 'dev-a1', mute_until: null },
  { id: 'a2', token: 'P1_a2', device_id: 'dev-a2', mute_until: Date.now() + 60000 },
], ts: 1 };

(async () => {
  console.log('\n  registry.js — offline circuit-breaker checks\n');

  let r = fresh(OLD);
  await r.init();
  check('migrates v1 state (device_id, mute_until) to v2 health', () => {
    const s = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    assert.strictEqual(s.version, 2);
    assert.strictEqual(s.accounts[0].deviceId, 'dev-a1');
    assert.ok(s.accounts[1].health.muteUntil > Date.now());
    assert.strictEqual(s.accounts[1].health.state, 'muted');
  });
  check('pickLane skips a lane that is still muted', () => {
    const lane = r.pickLane();
    assert.ok(lane);
    assert.strictEqual(lane.id, 'a1');
  });
  check('status() reports per-lane health', () => {
    const s = r.status();
    assert.strictEqual(s.total, 2);
    assert.strictEqual(s.available, 1);
    assert.ok(s.lanes.find((l) => l.id === 'a2').mute_for_s > 0);
  });

  r = fresh({ accounts: [{ id: 'x', token: 'P1_x' }], ts: 1 });
  await r.init();
  const lane = r.pickLane();
  const c = r.classify({ status: 429, headers: { 'retry-after': '7' }, message: 'Too Many Requests' });
  check('classify(): 429 is a per-account quota, not lane failure', () => {
    assert.strictEqual(c.kind, 'quota');
    assert.strictEqual(c.reason, 'rate_limited');
  });
  check('classify(): localized message counter is still a quota', () => {
    const q = r.classify({ code: 'stream_error', message: 'deepseek stream error: {"finish_reason":"rate_limit_reached","content":"Messages zyada aa rahe hain."}' });
    assert.strictEqual(q.kind, 'quota');
  });
  r.reportFailure(lane, { status: 429, headers: { 'retry-after': '7' }, message: 'Too Many Requests' });
  check('reportFailure() keeps the lane healthy through a quota hit', () => {
    assert.strictEqual(lane.health.state, 'healthy');
    assert.strictEqual(lane.health.consecutiveFailures, 0);
    assert.ok(r.pickLane());
  });
  await r.flush();
  r.reportSuccess(lane);
  check('reportSuccess() clears the breaker and makes the lane available again', () => {
    assert.strictEqual(lane.health.state, 'healthy');
    assert.strictEqual(lane.health.muteUntil, 0);
    assert.strictEqual(lane.health.consecutiveFailures, 0);
    assert.ok(r.pickLane());
  });

  r = fresh({ accounts: [{ id: 'd', token: 'P1_d' }], ts: 1 });
  await r.init();
  const dead = r.pickLane();
  const d = r.classify({ code: 40003, message: 'token invalid' });
  check('classify(): 40003 retires the token (needs re-login)', () => {
    assert.strictEqual(d.kind, 'dead');
  });
  r.reportFailure(dead, { code: 40003, message: 'token invalid' });
  check('dead lane is never selected again', () => {
    assert.strictEqual(dead.health.state, 'dead');
    assert.strictEqual(r.pickLane(), null);
  });

  r = fresh({ accounts: [{ id: 't', token: 'P1_t' }], ts: 1 });
  await r.init();
  const flaky = r.pickLane();
  r.reportFailure(flaky, { message: 'ECONNRESET' });
  check('a single transport failure does not trip the breaker', () => {
    assert.strictEqual(flaky.health.state, 'healthy');
    assert.strictEqual(flaky.health.consecutiveFailures, 1);
  });
  for (let i = 0; i < 4; i++) r.reportFailure(flaky, { message: 'ECONNRESET' });
  check('repeated transport failures park the lane briefly', () => {
    assert.strictEqual(flaky.health.state, 'muted');
    assert.ok(flaky.health.backoffMs >= 10000 && flaky.health.backoffMs <= 60000);
  });

  r = fresh({ accounts: [], ts: 1 });
  await r.init({ bootstrap: [{ id: 'env', token: 'P1_env', deviceId: 'd' }] });
  check('env lane bootstraps an empty registry and persists it', () => {
    assert.strictEqual(r.pickLane().id, 'env');
    const s = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    assert.strictEqual(s.accounts[0].token, 'P1_env');
  });

  r = fresh({ accounts: [{ id: 'a', token: 't1', weight: 2 }, { id: 'b', token: 't2', weight: 1 }], ts: 1 });
  await r.init();
  check('weighted round-robin distributes across healthy lanes', () => {
    const a = [];
    for (let i = 0; i < 6; i++) a.push(r.pickLane().id);
    assert.ok(a.includes('a') && a.includes('b'));
  });

  await r.flush();
  try { fs.unlinkSync(FILE); } catch {}
  console.log(`\n  RESULT: ${pass}/${pass + fail} checks passed${fail ? `, ${fail} failed` : ', ALL GREEN'}\n`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('CRASHED:', e); process.exit(2); });
