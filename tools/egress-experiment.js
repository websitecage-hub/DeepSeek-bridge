#!/usr/bin/env node
/**
 * egress-experiment.js — the decisive test for whether DeepSeek's risk gate is
 * an IP signal or a fingerprint signal.
 *
 *   DEEPSEEK_TOKEN=<live> node tools/egress-experiment.js
 *   DEEPSEEK_TOKEN=<live> DS_PROXY=1.2.3.4:8080 node tools/egress-experiment.js
 *
 * WHY. `harness/egress/egress-probe.js` settled the TRANSPORT question: both
 * targets confine their bot-management challenge to document navigation, so a
 * datacenter IP reaches every JSON API lane we use. What it could NOT settle is
 * the ACCOUNT question — whether `40303 CHALLENGE_REQUIRED` (hCaptcha) is
 * triggered by the exit IP's ASN, or by fingerprint/behaviour incoherence.
 *
 * STEALTH.md asserts the IP is the dominant signal. That was never measured
 * with the fingerprint held constant. This script measures it.
 *
 * The design is a 2x2 over the two things we can actually control from one
 * process, with the token, device id, locale and pacing held identical:
 *
 *                     hif headers sent      hif headers suppressed
 *   Chrome transport  full stealth          transport-only
 *   Node transport    headers-only          bare
 *
 * Reading the result:
 *
 *   - If the hif-suppressed column passes: the gate is not the IP and not the
 *     headers; our stealth layer is already sufficient.
 *   - If only the "full stealth" cell passes, the gate is coherence, and the
 *     fix costs nothing.
 *   - If NOTHING passes while the same token works from a real browser, the
 *     gate is the exit ASN, no $0 exit exists, and the only honest answer is
 *     the user's own device as the egress.
 *
 * The probe calls are deliberately cheap and read-only: `/users/current` to
 * validate the token, and `/chat/create_pow_challenge` because it is the
 * nearest authenticated endpoint to the generation gate and does not consume a
 * generation slot.
 */
'use strict';

const { DeepSeekAuth } = require('../lib/dsauth');
const { DeepSeekClient } = require('../lib/dsclient');
const { HifManager } = require('../lib/hif');

const TOKEN = process.env.DEEPSEEK_TOKEN || '';
const DEVICE_ID = process.env.DEEPSEEK_DEVICE_ID || '';
const SHUMEI = process.env.DEEPSEEK_SHUMEI_ID || '';
const BASE = process.env.DS_BASE || 'https://chat.deepseek.com/api/v0';
const PROXY = process.env.DS_PROXY || '';

function parseHostPort(s) {
  const m = String(s || '').match(/^([^:]+):(\d+)$/);
  return m ? { host: m[1], port: Number(m[2]) } : null;
}

function mkAuth({ sidecar, hif }) {
  return new DeepSeekAuth({
    base: BASE,
    sidecar,
    deviceId: DEVICE_ID,
    shumeiId: SHUMEI,
    hif: hif || null,
    timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
    locale: process.env.DEEPSEEK_LOCALE || 'en_IN',
    chromeVersion: process.env.DEEPSEEK_CHROME_VERSION || '158.0.8127.92',
    device: {
      model: process.env.DEEPSEEK_DEVICE_MODEL || 'TECNO KE5',
      os: process.env.DEEPSEEK_DEVICE_OS || '10',
      build: process.env.DEEPSEEK_DEVICE_BUILD || 'Build/QP1A.190711.020',
      mobile: true,
    },
  });
}

function mkClient({ sidecar, hif, upstream }) {
  return new DeepSeekClient({
    token: TOKEN,
    deviceId: DEVICE_ID,
    shumeiId: SHUMEI,
    hif: hif || null,
    upstream,
    sidecar,
    base: BASE,
    timezoneOffset: Number(process.env.DEEPSEEK_TZ_OFFSET || 19800),
    locale: process.env.DEEPSEEK_LOCALE || 'en_IN',
    cookies: process.env.DEEPSEEK_COOKIES || null,
  });
}

/** Summarise whatever shape came back into one comparable line. */
function verdictOf(out) {
  if (!out) return { code: null, note: 'no result' };
  if (out.error) return { code: null, note: String(out.error).slice(0, 90) };
  const j = out.json || out;
  const code = j && typeof j.code !== 'undefined' ? j.code : (out.status != null ? `http${out.status}` : null);
  const msg = (j && (j.msg || (j.data && j.data.biz_msg))) || '';
  return { code, note: String(msg).slice(0, 60) || 'ok' };
}

/**
 * Bucket an outcome so the summary can never blame the egress for something the
 * token or the local sidecar did. Getting this wrong is not cosmetic: on the day
 * a real token is pasted, a misread verdict sends the whole investigation down
 * the exit-ASN path when the actual cause was a dead token or a sidecar that was
 * never started.
 */
const OUTCOME = {
  tokenDead: (code, note) => code === 40003 || /invalid|revoked|expired|signed out/i.test(note),
  challenge: (code, note) => code === 40303 || code === 40304 || /challenge required/i.test(note),
  infra: (code, note) => /ECONNREFUSED|ENOTFOUND|EAI_AGAIN|socket hang up|deadline|timeout/i.test(note),
};

function bucketOf(cellResult) {
  const rs = Object.values(cellResult.results || {});
  if (rs.some((r) => OUTCOME.challenge(r.code, r.note))) return 'challenge';
  if (rs.some((r) => OUTCOME.infra(r.code, r.note))) return 'infra';
  if (rs.every((r) => OUTCOME.tokenDead(r.code, r.note))) return 'tokenDead';
  if (rs.some((r) => OUTCOME.tokenDead(r.code, r.note))) return 'mixed';
  if (rs.some((r) => r.code === 0 || r.code === 40002)) return 'ok';
  return 'other';
}

/** Can we even reach the sidecar? Without it the Chrome column is meaningless. */
async function sidecarReachable() {
  return new Promise((resolve) => {
    const net = require('net');
    const s = net.connect({ host: '127.0.0.1', port: 8787 });
    s.setTimeout(1200);
    const done = (v) => { try { s.destroy(); } catch {} resolve(v); };
    s.on('connect', () => done(true));
    s.on('error', () => done(false));
    s.on('timeout', () => done(false));
  });
}

async function probeCell(label, { sidecar, hifOn, upstream }) {
  const sidecarCfg = sidecar ? { host: '127.0.0.1', port: 8787, profile: 'chrome_android' } : null;
  const hif = hifOn ? new HifManager({}) : null;
  const row = { label, sidecar: !!sidecar, hif: !!hifOn, upstream: !!upstream, results: {} };

  // 1. token validity — the cheapest authenticated call
  try {
    const auth = mkAuth({ sidecar: sidecarCfg, hif });
    const out = await auth.current({ token: TOKEN });
    row.results.current = verdictOf(out);
  } catch (e) { row.results.current = { code: null, note: String(e.message || e).slice(0, 90) }; }

  // 2. nearest thing to the generation gate that costs nothing
  try {
    const client = mkClient({ sidecar: sidecarCfg, hif, upstream });
    const out = await client.getPowChallenge();
    row.results.pow_challenge = out ? { code: 0, note: 'challenge issued' } : { code: null, note: 'no challenge' };
  } catch (e) {
    const m = String(e.message || e);
    // ChallengeRequired is the interesting outcome and must not look like a crash
    row.results.pow_challenge = /40303|40304|challenge required/i.test(m)
      ? { code: 40303, note: 'CHALLENGE_REQUIRED' }
      : { code: null, note: m.slice(0, 90) };
  }
  return row;
}

async function main() {
  if (!TOKEN) {
    console.error('usage: DEEPSEEK_TOKEN=<live> [DS_PROXY=host:port] node tools/egress-experiment.js');
    console.error('\nNeeds a live userToken. Until the account is back (and a token is pasted),');
    console.error('the four cells cannot be measured — this script is the harness, waiting.');
    process.exit(2);
  }
  const upstream = parseHostPort(PROXY);
  const pad = (s, n) => String(s == null ? '-' : s).padEnd(n).slice(0, n);
  console.log(`egress-experiment  base=${BASE}  exit=${upstream ? PROXY : 'direct'}  device=${DEVICE_ID || '(unset)'}\n`);

  // --- preflight: is the token alive at all? ---------------------------------
  // Without this, every cell failing for token reasons reads identically to
  // every cell failing for egress reasons, and the conclusion is backwards.
  process.stderr.write('  preflight: is the token valid ...\n');
  let pre;
  try {
    pre = verdictOf(await mkAuth({ sidecar: null, hif: null }).current({ token: TOKEN }));
  } catch (e) { pre = { code: null, note: String(e.message || e).slice(0, 90) }; }

  if (OUTCOME.tokenDead(pre.code, pre.note)) {
    console.log(`PREFLIGHT FAILED: the token itself is rejected (${pre.code} ${pre.note}).`);
    console.log('\nEvery cell below would fail for this reason and NONE of it says anything');
    console.log('about egress. Install a live token and re-run. Until then the egress');
    console.log('question stays open — deliberately, rather than being answered wrongly.');
    process.exit(3);
  }
  if (OUTCOME.infra(pre.code, pre.note)) {
    console.log(`PREFLIGHT INCONCLUSIVE: could not reach DeepSeek (${pre.note}).`);
    process.exit(4);
  }
  console.log(`  token looks alive: code=${pre.code} ${pre.note}\n`);

  const sidecarUp = await sidecarReachable();
  if (!sidecarUp) {
    console.log('WARNING: no uTLS sidecar on 127.0.0.1:8787, so the two "chrome" cells');
    console.log('         would fail with ECONNREFUSED and prove nothing about egress.');
    console.log('         Start it first:  ./sidecar/ds-sidecar -listen 127.0.0.1:8787');
    console.log('         Running the node-transport cells only.\n');
  }

  const allCells = [
    { label: 'full stealth   ', sidecar: true, hifOn: true },
    { label: 'transport-only ', sidecar: true, hifOn: false },
    { label: 'headers-only   ', sidecar: false, hifOn: true },
    { label: 'bare           ', sidecar: false, hifOn: false },
  ];
  const cells = sidecarUp ? allCells : allCells.filter((c) => !c.sidecar);

  const rows = [];
  for (const c of cells) {
    process.stderr.write(`  running ${c.label.trim()} ...\n`);
    rows.push(await probeCell(c.label, { ...c, upstream }));
  }

  console.log(pad('cell', 18) + pad('hif', 6) + pad('transport', 11) + pad('/users/current', 32) + 'create_pow_challenge');
  console.log('-'.repeat(94));
  for (const r of rows) {
    const cur = r.results.current || {};
    const pow = r.results.pow_challenge || {};
    console.log(
      pad(r.label, 18) + pad(r.hif ? 'yes' : 'no', 6) + pad(r.sidecar ? 'chrome' : 'node', 11) +
      pad(`${cur.code === null ? 'ERR' : cur.code} ${cur.note}`, 32) +
      `${pow.code === null ? 'ERR' : pow.code} ${pow.note}`
    );
  }

  // --- reading ---------------------------------------------------------------
  console.log('\nreading:');
  for (const r of rows) r.bucket = bucketOf(r);
  const anyChallenge = rows.filter((r) => r.bucket === 'challenge');
  const okCells = rows.filter((r) => r.bucket === 'ok');
  const bare = rows.find((r) => !r.hif && !r.sidecar);
  const full = rows.find((r) => r.hif && r.sidecar);

  if (anyChallenge.length) {
    console.log(`  CHALLENGE_REQUIRED seen in: ${anyChallenge.map((r) => r.label.trim()).join(', ')}`);
    if (full && full.bucket === 'ok') {
      console.log('  full stealth passes while others are challenged -> the gate is COHERENCE.');
      console.log('  The fix is the layer we already built; cost $0; no egress change needed.');
    } else if (okCells.length === 0) {
      console.log('  nothing passed -> the gate is likely the exit ASN. Cross-check the SAME');
      console.log('  token from a real browser; if it works there, no $0 datacenter exit can');
      console.log('  serve this account and the user\'s own device is the only honest answer.');
    }
  } else if (okCells.length) {
    console.log(`  no challenge at all (${okCells.length}/${rows.length} cells clean) -> at these`);
    console.log('  endpoints the gate is neither IP nor headers. The transport finding holds:');
    console.log('  direct datacenter egress is sufficient and free residential is pointless.');
    if (bare && bare.bucket === 'ok') console.log('  notably the BARE cell passed too — fingerprint coherence was not required here.');
  } else {
    console.log('  inconclusive: no cell produced a clean or challenged answer.');
    console.log(`  buckets: ${rows.map((r) => `${r.label.trim()}=${r.bucket}`).join(' ')}`);
  }
}

if (require.main === module) main().catch((e) => { console.error('experiment failed:', e && e.message); process.exit(1); });
module.exports = { probeCell, verdictOf };
