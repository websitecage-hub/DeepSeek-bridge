#!/usr/bin/env node
/**
 * probe-transport.js — does our PRODUCTION transport get through the real
 * bot management, or only through the mocks?
 *
 *   node tools/probe-transport.js
 *
 * Everything measured so far separates into two halves that never met:
 *
 *   - harness/egress/egress-probe.js hit the REAL targets, but with curl and
 *     Node's own TLS.
 *   - every suite hit the MOCKS, but through the real client and the Go uTLS
 *     sidecar.
 *
 * Neither proves the thing we are about to deploy: the sidecar's Chrome
 * ClientHello + HTTP/2, with the stealth header set, against chatgpt.com's
 * Cloudflare and chat.deepseek.com's AWS WAF, from a datacenter IP.
 *
 * That matters because a stale or wrong uTLS profile is exactly the kind of
 * thing that works against a mock forever and fails on first contact with a real
 * edge. This closes that gap. No credentials are needed: every endpoint below
 * answers unauthenticated with a real application-level 401/40002, which is all
 * we are asking - did the edge let us reach the application.
 *
 * Results are compared ACROSS transports, so the answer to "does the fingerprint
 * help, hurt, or not matter" is a difference rather than a claim.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const http = require('http');
const https = require('https');
const { request } = require('../lib/dshttp');
const stealth = require('../lib/stealth');

const SIDECAR_PORT = Number(process.env.PROBE_SIDECAR_PORT || 9799);
const SIDECAR_BIN = process.env.SIDECAR_BIN || path.join(__dirname, '..', 'sidecar', 'ds-sidecar-static');
const TIMEOUT = Number(process.env.PROBE_TIMEOUT_MS || 20000);

const ENDPOINTS = [
  { id: 'cgpt:session',  url: 'https://chatgpt.com/api/auth/session',              expect: '200 json' },
  { id: 'cgpt:models',   url: 'https://chatgpt.com/backend-api/models',            expect: '401 json' },
  { id: 'cgpt:doc',      url: 'https://chatgpt.com/',                              expect: 'document (may challenge)' },
  { id: 'ds:current',    url: 'https://chat.deepseek.com/api/v0/users/current',    expect: '200 json 40002' },
  { id: 'ds:doc',        url: 'https://chat.deepseek.com/',                        expect: 'document (may challenge)' },
];

let sidecarProc = null;

function startSidecar() {
  return new Promise((resolve, reject) => {
    sidecarProc = spawn(SIDECAR_BIN, [], { env: { ...process.env, SIDECAR_LISTEN: `127.0.0.1:${SIDECAR_PORT}` }, stdio: ['ignore', 'pipe', 'pipe'] });
    sidecarProc.stderr.on('data', (d) => { if (/listening/.test(String(d))) resolve(true); });
    sidecarProc.on('error', reject);
    setTimeout(() => resolve(true), 2500);
  });
}

/** Node's own TLS: HTTP/1.1, Node fingerprint. The "before" case. */
function directGet(url) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const req = https.request({
      host: u.hostname, port: 443, path: u.pathname + u.search, method: 'GET',
      headers: { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36', accept: '*/*' },
      timeout: TIMEOUT,
    }, (res) => {
      const c = [];
      res.on('data', (d) => c.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(c).toString('utf8') }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: null, error: 'timeout' }); });
    req.on('error', (e) => resolve({ status: null, error: String(e.message || e) }));
    req.end();
  });
}

/** The Go sidecar: Chrome ClientHello + HTTP/2 + the stealth header set. */
async function sidecarGet(url) {
  try {
    const { headers, order } = stealth.apiHeaders({
      device: { model: 'TECNO KE5', os: '10', build: 'Build/QP1A.190711.020', mobile: true },
      timezoneOffset: 19800, locale: 'en_IN', chromeVersion: '158.0.8127.92',
    });
    const res = await request({
      method: 'GET', url, headers, headerOrder: order,
      sidecar: { host: '127.0.0.1', port: SIDECAR_PORT, profile: 'chrome_android' },
      timeout: TIMEOUT,
    });
    return { status: res.status, headers: res.headers, body: String(res.text || '') };
  } catch (e) {
    return { status: null, error: String(e.message || e).slice(0, 80) };
  }
}

function classify(r) {
  if (!r || r.status == null) return { tag: 'ERR', note: (r && r.error) || 'no response' };
  const h = r.headers || {};
  const b = r.body || '';
  const waf = h['x-amzn-waf-action'];
  const cf = h['cf-mitigated'];
  const ct = String(h['content-type'] || '');
  const challenged = !!(waf || cf || /awsWafCookie|Just a moment|cf-chl/i.test(b));
  if (challenged) return { tag: 'CHALLENGE', note: waf ? `waf=${waf}` : cf ? `cf=${cf}` : 'interstitial' };
  const json = /json/.test(ct);
  // a real application answer, which is what we need: the app heard us
  if (json) return { tag: 'APP-JSON', note: b.replace(/\s+/g, ' ').slice(0, 54) };
  return { tag: 'HTML/other', note: ct.slice(0, 34) };
}

(async () => {
  await startSidecar();
  const pad = (s, n) => String(s == null ? '-' : s).padEnd(n).slice(0, n);

  console.log('\n=== PRODUCTION TRANSPORT vs THE REAL EDGES ===');
  console.log('endpoint            expected                 node-tls                     go-sidecar (chrome uTLS+h2)');
  console.log('-'.repeat(118));

  const rows = [];
  for (const ep of ENDPOINTS) {
    const d = await directGet(ep.url);
    const s = await sidecarGet(ep.url);
    const dc = classify(d), sc = classify(s);
    rows.push({ ep, d, s, dc, sc });
    console.log(
      pad(ep.id, 20) + pad(ep.expect, 25) +
      pad(`${dc.tag}${d.status != null ? ' ' + d.status : ''}`, 29) +
      `${sc.tag}${s.status != null ? ' ' + s.status : ''}`
    );
    console.log(pad('', 20) + pad('', 25) + pad(dc.note, 29) + sc.note);
  }

  // The question we came to ask: are the API lanes open through the real stack?
  const apiRows = rows.filter((r) => r.ep.id.endsWith('session') || r.ep.id.endsWith('models') || r.ep.id.endsWith('current'));
  const apiOk = apiRows.filter((r) => r.sc.tag === 'APP-JSON').length;
  const docRows = rows.filter((r) => r.ep.id.endsWith('doc'));
  const docsChallenged = docRows.filter((r) => r.sc.tag === 'CHALLENGE').length;

  console.log('\nverdict');
  console.log(`  API lanes reachable through the production stack: ${apiOk}/${apiRows.length}`);
  console.log(`  document navigations challenged by the edge:     ${docsChallenged}/${docRows.length}`);
  if (apiOk === apiRows.length && docsChallenged === docRows.length) {
    console.log('  => the deployed transport matches the measurement: the edge challenges documents,');
    console.log('     the JSON APIs we actually use are open, and the Chrome fingerprint is accepted.');
  } else if (apiOk === apiRows.length) {
    console.log('  => all API lanes open. Documents were not challenged this time (edges vary);');
    console.log('     it does not matter, since the bridge never loads a document.');
  } else {
    console.log('  => an API lane did NOT reach the application. Before deploying, compare the');
    console.log('     node-tls and sidecar columns above: if sidecar is worse, the uTLS profile is');
    console.log('     the problem; if both fail, the exit IP is.');
  }

  process.exit(0);
})().catch((e) => { console.error('probe failed:', e && e.message); process.exit(1); })
  .finally(() => { try { sidecarProc && sidecarProc.kill('SIGKILL'); } catch {} });
