#!/usr/bin/env node
/**
 * start.js — Render entrypoint. Boots the Go sidecar (Chrome TLS/H2 fingerprint),
 * keeps the residential proxy pool fresh, and then the Node API server, in one
 * container.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');

const sidecarBin = process.env.SIDECAR_BIN || path.join(__dirname, 'sidecar', 'ds-sidecar');
let sidecar = null;

if (process.env.DISABLE_SIDECAR !== '1') {
  sidecar = spawn(sidecarBin, { stdio: 'inherit', env: process.env });
  sidecar.on('error', (e) => console.error('[start] sidecar spawn failed:', e.message));
  sidecar.on('exit', (code) => console.error('[start] sidecar exited with', code));
}

// ---------------------------------------------------------------------------
// proxy pool self-refresh
// ---------------------------------------------------------------------------
// Render's filesystem is ephemeral and the free tier sleeps; free proxies also
// die constantly. So refresh on boot (after a short delay) and then on an
// interval. PROXY_AUTOREFRESH=0 disables it (e.g. when using a static DS_PROXY).
if (process.env.PROXY_AUTOREFRESH !== '0') {
  const { refresh } = require('./lib/proxypool');
  const country = process.env.DS_PROXY_COUNTRY || 'in';
  const everyMin = Number(process.env.PROXY_REFRESH_MIN || 20);
  let running = false;
  const tick = async () => {
    if (running) return;
    running = true;
    const t0 = Date.now();
    try {
      console.log(`[proxies] refreshing (country=${country}, residential-only)...`);
      const d = await refresh({
        countries: [country],
        residentialOnly: true,
        timeout: Number(process.env.PROXY_TIMEOUT_MS || 6000),
        concurrency: Number(process.env.PROXY_CONCURRENCY || 40),
      });
      console.log(`[proxies] done in ${Date.now() - t0}ms: alive=${d.alive} clean=${d.clean} mobile=${d.mobile}`);
    } catch (e) {
      console.error('[proxies] refresh failed:', e.message);
    } finally {
      running = false;
    }
  };
  setTimeout(tick, 6000).unref?.();
  setInterval(tick, Math.max(5, everyMin) * 60 * 1000).unref?.();
}

// ---------------------------------------------------------------------------
// shutdown
// ---------------------------------------------------------------------------
const shutdown = (sig) => {
  try { sidecar && sidecar.kill(sig); } catch {}
  process.exit(0);
};
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

require('./api_server.js');