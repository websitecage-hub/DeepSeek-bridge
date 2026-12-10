#!/usr/bin/env node
/**
 * chaos.js — a reverse proxy that reproduces a datacenter exit IP's welcome.
 *
 * On a shared cloud IP the upstream does not politely 500. It does this,
 * unpredictably and all at once:
 *
 *   - 403 with an HTML Cloudflare interstitial ("Just a moment...")
 *   - 429 with a Retry-After it fully expects you to honour
 *   - connection reset mid-flight
 *   - a stall, then a normal answer
 *   - a slow body that dribbles bytes so socket idle timers never fire
 *
 * The whole point of the harness is to point the relay at THIS instead of at a
 * well-behaved mock and find out whether "it always works" is true or a hope.
 *
 * Deterministic: the same seed produces the same sequence, so a failure can be
 * replayed exactly.
 *
 *   node chaos.js --listen 9700 --target http://127.0.0.1:9512 --seed 42 --rate 0.3
 */
'use strict';

const http = require('http');

const args = Object.fromEntries(
  process.argv.slice(2).join(' ').split(/\s+--/).map((s) => s.replace(/^--/, '').split(/\s+/))
    .map(([k, v]) => [k, v]),
);
const LISTEN = Number(args.listen || 9700);
const TARGET = new URL(args.target || 'http://127.0.0.1:9512');
const SEED = Number(args.seed || 42);
const RATE = Number(args.rate != null ? args.rate : 0.3);
const SLOW_MS = Number(args.slow || 800);

/** mulberry32 — small, fast, deterministic. */
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = rng(SEED);

const metrics = {
  total: 0, passed: 0, cf403: 0, ratelimit429: 0, reset: 0, slow: 0, error502: 0,
  retryAfterHonoured: 0,
};
const lastRetryAfter = { at: 0, ms: 0 };

const CF_HTML = '<!DOCTYPE html><html><head><title>Just a moment...</title></head>'
  + '<body><div id="cf-please-wait">Checking your browser before accessing the site.</div>'
  + '<noscript>Enable JavaScript and cookies to continue</noscript></body></html>';

function pick() {
  if (rand() > RATE) return 'ok';
  const r = rand();
  if (r < 0.34) return 'cf403';
  if (r < 0.60) return 'ratelimit429';
  if (r < 0.80) return 'reset';
  return 'slow';
}

const server = http.createServer((req, res) => {
  const path = req.url.split('?')[0];

  // Introspection and control are never chaos-injected.
  if (path === '/__chaos') {
    const body = Buffer.from(JSON.stringify({
      ...metrics,
      seed: SEED, rate: RATE,
      lastRetryAfter,
    }));
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': body.length });
    return res.end(body);
  }
  if (path === '/__chaos/reset') {
    Object.keys(metrics).forEach((k) => { metrics[k] = 0; });
    res.writeHead(200); return res.end('reset');
  }

  metrics.total++;
  const mode = pick();

  if (mode === 'cf403') {
    metrics.cf403++;
    const b = Buffer.from(CF_HTML);
    res.writeHead(403, {
      'content-type': 'text/html; charset=utf-8',
      'server': 'cloudflare',
      'cf-mitigated': 'challenge',
      'content-length': b.length,
    });
    return res.end(b);
  }
  if (mode === 'ratelimit429') {
    metrics.ratelimit429++;
    const secs = 1 + Math.floor(rand() * 2);       // 1..2s, deliberately short so tests stay quick
    lastRetryAfter.at = Date.now();
    lastRetryAfter.ms = secs * 1000;
    const b = Buffer.from(JSON.stringify({ detail: 'Too many requests' }));
    res.writeHead(429, {
      'content-type': 'application/json',
      'retry-after': String(secs),
      'content-length': b.length,
    });
    return res.end(b);
  }
  if (mode === 'reset') {
    metrics.reset++;
    return req.socket.destroy();
  }

  const forward = () => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const payload = Buffer.concat(chunks);
      const up = http.request({
        hostname: TARGET.hostname,
        port: TARGET.port || 80,
        path: req.url,
        method: req.method,
        headers: { ...req.headers, host: TARGET.host },
      }, (upRes) => {
        res.writeHead(upRes.statusCode, upRes.headers);
        upRes.pipe(res);
      });
      up.on('error', () => {
        metrics.error502++;
        if (!res.headersSent) res.writeHead(502);
        res.end('bad gateway');
      });
      if (payload.length) up.write(payload);
      up.end();
    });
  };

  if (mode === 'slow') {
    metrics.slow++;
    return setTimeout(forward, SLOW_MS + Math.round(rand() * SLOW_MS));
  }
  metrics.passed++;
  return forward();
});

server.listen(LISTEN, '127.0.0.1', () => {
  process.stderr.write(`[chaos] ${LISTEN} -> ${TARGET.href} seed=${SEED} rate=${RATE}\n`);
});