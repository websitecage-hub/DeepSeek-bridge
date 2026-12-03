#!/usr/bin/env node
/**
 * proxygateway.js — a local HTTP CONNECT proxy that chains each connection
 * through a proxy picked from proxypool. Sticky per account.
 *
 * Point the DS client at http://127.0.0.1:8899 (or set HTTPS_PROXY) and tag the
 * request with `x-account: <id>`; each account deterministically maps to one
 * clean proxy (so identity stays stable per account), rotating only when that
 * proxy dies.
 *
 * By default only residential/mobile (non-hosting) proxies are eligible. Set
 * GATEWAY_ALLOW_DATACENTER=1 to allow datacenter ones (for provider-fallback
 * traffic where IP doesn't matter, or for testing).
 *
 * CLI: node lib/proxygateway.js [--port 8899] [--account default]
 */
'use strict';

const http = require('http');
const net = require('net');
const { pick } = require('./proxypool');

const ALLOW_DC = process.env.GATEWAY_ALLOW_DATACENTER === '1';

function choose(req, fallbackAccount) {
  const acc = (req.headers && req.headers['x-account']) || fallbackAccount || 'default';
  return pick(acc, { allowDatacenter: ALLOW_DC });
}

function createGateway({ port = 8899, account = 'default', host = '127.0.0.1' } = {}) {
  const server = http.createServer((req, res) => {
    // plain HTTP through an upstream HTTP proxy: absolute-form request
    const up = choose(req, account);
    if (!up) { res.writeHead(502); return res.end('no eligible proxy'); }
    let u;
    try { u = new URL(req.url); } catch { res.writeHead(400); return res.end('bad url'); }
    const sock = net.connect(up.port, up.host, () => {
      const hdrs = Object.entries(req.headers)
        .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join('\r\n');
      sock.write(`${req.method} ${req.url} HTTP/1.1\r\nHost: ${u.host}\r\n${hdrs}\r\n\r\n`);
      req.pipe(sock);
      sock.pipe(res);
    });
    sock.setTimeout(15000, () => sock.destroy());
    sock.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
  });

  server.on('connect', (req, clientSocket, head) => {
    const up = choose(req, account);
    if (!up) { clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); return clientSocket.end(); }
    const [h, p] = req.url.split(':');
    const sock = net.connect(up.port, up.host, () => {
      sock.write(`CONNECT ${h}:${p} HTTP/1.1\r\nHost: ${h}:${p}\r\nProxy-Connection: keep-alive\r\n\r\n`);
    });
    let buf = '';
    let ready = false;
    const onData = (d) => {
      buf += d.toString('latin1');
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return;
      sock.removeListener('data', onData);
      const st = buf.slice(0, i);
      if (!/^HTTP\/1\.[01]\s+200/.test(st)) {
        clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
        clientSocket.end();
        sock.destroy();
        return;
      }
      ready = true;
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length) sock.write(head);
      sock.pipe(clientSocket);
      clientSocket.pipe(sock);
    };
    sock.on('data', onData);
    sock.setTimeout(20000, () => sock.destroy());
    sock.on('error', () => { try { clientSocket.end(); } catch {} });
    clientSocket.on('error', () => { try { sock.destroy(); } catch {} });
    clientSocket.on('close', () => { if (!ready) try { sock.destroy(); } catch {} });
  });

  server.listen(port, host);
  return server;
}

if (require.main === module) {
  const arg = (n, d) => {
    const i = process.argv.indexOf('--' + n);
    return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : d;
  };
  const port = Number(arg('port', 8899));
  const account = arg('account', 'default');
  createGateway({ port, account });
  console.log(`proxygateway listening on http://127.0.0.1:${port}  (default account: ${account})`);
  console.log(`  allowDatacenter=${ALLOW_DC}  -> curl -x http://127.0.0.1:${port} https://api.ipify.org?format=json`);
}

module.exports = { createGateway };