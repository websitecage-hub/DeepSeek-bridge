#!/usr/bin/env node
/**
 * e2e-test.js — drive the full DS pipeline against the mock server, once direct
 * and once through the Go sidecar. Proves PoW + session + JSON-Patch SSE.
 */
const { DeepSeekClient } = require('./lib/dsclient');

async function run(label, opts) {
  const client = new DeepSeekClient(Object.assign({
    token: 'P1_test_token',
    deviceId: '3d8632e8-b835-4582-b605-00612ef747e1',
    base: 'http://127.0.0.1:9001/api/v0',
    timezoneOffset: 19800,
  }, opts));

  console.log(`\n===== ${label} =====`);
  const t0 = Date.now();
  const sid = await client.createSession();
  console.log('session:', sid);

  let text = ''; let think = ''; let finished = false;
  for await (const d of client.completion({ sessionId: sid, prompt: 'Yo greeting', thinking: true })) {
    if (d.reasoning) { think += d.reasoning; process.stdout.write(`\x1b[2m${d.reasoning}\x1b[0m`); }
    if (d.content) { text += d.content; process.stdout.write(d.content); }
    if (d.finished) finished = true;
  }
  console.log('');
  console.log('reasoning  :', JSON.stringify(think));
  console.log('content    :', JSON.stringify(text));
  console.log('finished   :', finished);
  console.log('elapsed    :', Date.now() - t0, 'ms');
  return { think, text, finished };
}

(async () => {
  const mode = process.argv[2] || 'both';
  const results = [];
  if (mode === 'direct' || mode === 'both') {
    results.push(await run('MODE: direct (Node TLS)', { sidecar: null }));
  }
  if (mode === 'sidecar' || mode === 'both') {
    results.push(await run('MODE: sidecar (Chrome TLS/H2)', { sidecar: { host: '127.0.0.1', port: 8787, profile: 'chrome_android' } }));
  }
  const ok = results.every((r) => r.finished && r.text.length > 0 && r.think.length > 0);
  console.log('\nRESULT:', ok ? 'PASS ✅' : 'FAIL ❌');
  process.exit(ok ? 0 : 1);
})().catch((e) => { console.error('ERROR:', e); process.exit(1); });
