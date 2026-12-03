#!/usr/bin/env node
/**
 * tokenstore.js — persistence that survives Render's ephemeral filesystem.
 *
 * Render wipes local files on every redeploy, restart, and spin-down. So the
 * account registry (userToken, device_id, cookies, hif tokens, mute_until) must
 * live outside. Adapters, chosen by env:
 *
 *   TOKENSTORE=local   -> data/state.json          (dev / non-Render)
 *   TOKENSTORE=gist    -> a private GitHub Gist     (free, durable, on Render)
 *        GITHUB_TOKEN=ghp_...   (gist scope)
 *        GIST_ID=<id>           (create one empty gist; put id here)
 *        GIST_FILE=ds_state.json
 *
 * Interface:  await load() -> object|null ;  await save(obj) -> obj
 */
'use strict';

const fs = require('fs');
const path = require('path');

// TOKENSTORE_FILE lets tests and alternate deployments point at another state
// file without touching the production registry.
const FILE = process.env.TOKENSTORE_FILE
  ? path.resolve(process.env.TOKENSTORE_FILE)
  : path.join(__dirname, '..', 'data', 'state.json');
const GIST_ID = process.env.GIST_ID || '';
const GIST_FILE = process.env.GIST_FILE || 'ds_state.json';
const GH_TOKEN = process.env.GITHUB_TOKEN || '';
const adapter = process.env.TOKENSTORE || (GH_TOKEN && GIST_ID ? 'gist' : 'local');

function readLocal() {
  try { return JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { return null; }
}
function writeLocal(o) {
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify(o, null, 2));
  return o;
}

async function readGist() {
  if (!GH_TOKEN || !GIST_ID) throw new Error('gist: GITHUB_TOKEN + GIST_ID required');
  const r = await fetch(`https://api.github.com/gists/${GIST_ID}`, {
    headers: { Authorization: `token ${GH_TOKEN}`, Accept: 'application/vnd.github+json', 'User-Agent': 'ds-bridge' },
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw new Error('gist read ' + r.status);
  const j = await r.json();
  const f = j.files && j.files[GIST_FILE];
  return f ? JSON.parse(f.content) : null;
}

async function writeGist(o) {
  if (!GH_TOKEN || !GIST_ID) throw new Error('gist: GITHUB_TOKEN + GIST_ID required');
  const r = await fetch(`https://api.github.com/gists/${GIST_ID}`, {
    method: 'PATCH',
    headers: {
      Authorization: `token ${GH_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'ds-bridge',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ files: { [GIST_FILE]: { content: JSON.stringify(o, null, 2) } } }),
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw new Error('gist write ' + r.status + ' ' + (await r.text()).slice(0, 120));
  return o;
}

async function load() {
  try {
    const v = adapter === 'gist' ? await readGist() : readLocal();
    return v;
  } catch (e) {
    console.error('state load:', e.message);
    return null;
  }
}

async function save(o) {
  return adapter === 'gist' ? writeGist(o) : writeLocal(o);
}

module.exports = { load, save, adapter };