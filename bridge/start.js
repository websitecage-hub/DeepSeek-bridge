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
// proxy pool
// ---------------------------------------------------------------------------
// lib/proxyfarm.js owns scraping, verification and rotation now. Its refreshes
// are the only writers of data/proxies.json: the old loop here wrote an
// unverified pool and raced the farm, so it is only used when the farm is off.
if (process.env.PROXY_FARM === '0' && process.env.PROXY_AUTOREFRESH !== '0') {
  const { refresh } = require('./lib/proxypool');
  const everyMin = Number(process.env.PROXY_REFRESH_MIN || 20);
  let busy = false;
  const tick = async () => {
    if (busy) return;
    busy = true;
    try { await refresh({ residentialOnly: true, timeout: 6000, concurrency: 40 }); }
    catch (e) { console.error('[proxies] refresh failed:', e.message); }
    finally { busy = false; }
  };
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