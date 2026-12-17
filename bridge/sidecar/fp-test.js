#!/usr/bin/env node
// fp-test.js — send a request through the Go sidecar and print the TLS/H2
// fingerprint the target actually observes.
const http = require('http');

const SIDECAR = process.env.SIDECAR || '127.0.0.1:8787';
const URL_ = process.argv[2] || 'https://tls.peet.ws/api/all';
const PROFILE = process.argv[3] || 'chrome_android';

const CHROME_HEADERS = [
  ['sec-ch-ua', '"Chromium";v="157", "Not;A=Brand";v="24"'],
  ['sec-ch-ua-mobile', '?1'],
  ['sec-ch-ua-platform', '"Android"'],
  ['upgrade-insecure-requests', '1'],
  ['user-agent', 'Mozilla/5.0 (Linux; Android 10; TECNO KE5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.8103.50 Mobile Safari/537.36'],
  ['accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8'],
  ['sec-fetch-site', 'none'],
  ['sec-fetch-mode', 'navigate'],
  ['sec-fetch-user', '?1'],
  ['sec-fetch-dest', 'document'],
  ['accept-encoding', 'gzip, deflate, br, zstd'],
  ['accept-language', 'en-US,en;q=0.9'],
];

const headersJson = []; // transport headers to sidecar
const envelope = {
  method: 'GET',
  url: URL_,
  profile: PROFILE,
  headers: CHROME_HEADERS,
  header_order: CHROME_HEADERS.map((h) => h[0]),
};

const payload = JSON.stringify(envelope);
const req = http.request(
  { host: SIDECAR.split(':')[0], port: Number(SIDECAR.split(':')[1] || 8787), path: '/fetch', method: 'POST',
    headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } },
  (res) => {
    let d = '';
    res.on('data', (c) => (d += c));
    res.on('end', () => {
      console.log('sidecar status:', res.statusCode);
      try {
        const j = JSON.parse(d);
        console.log('ja3       =', j.tls && j.tls.ja3_hash);
        console.log('ja4       =', j.tls && j.tls.ja4);
        console.log('http_ver  =', j.http_version);
        console.log('h2_akamai =', j.http2 && j.http2.akamai_fingerprint_hash);
        console.log('peetprint =', j.tls && j.tls.peetprint_hash);
        if (j.http2 && j.http2.sent_frames) {
          const s = j.http2.sent_frames.find((f) => f.frame_type === 'SETTINGS');
          if (s) console.log('h2 settings=', JSON.stringify(s.settings));
        }
        console.log('ciphers[0..3]=', j.tls && j.tls.ciphers && j.tls.ciphers.slice(0, 4).join(', '));
      } catch (e) {
        console.log('raw:', d.slice(0, 600));
      }
    });
  }
);
req.on('error', (e) => console.log('ERR', e.message));
req.end(payload);
