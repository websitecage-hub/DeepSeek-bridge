#!/usr/bin/env node
/**
 * sanitise-har.js — strip credentials out of a HAR before it leaves your machine.
 *
 *   node tools/sanitise-har.js deepseek.har            # writes deepseek.sanitised.har
 *   node tools/sanitise-har.js deepseek.har --stdout   # print instead of writing
 *
 * WHY THIS EXISTS. A HAR of a DeepSeek login carries your account password and a
 * live session token. The obvious "delete the password field" scrub does NOT
 * work, because in a HAR those values are not stored under the key `password`:
 *
 *   1. Header credentials live under `headers[].value`, where the key that names
 *      them is a *sibling field* (`{name:"Cookie", value:"..."}`). Key-based
 *      redaction never sees them.
 *   2. Request bodies are stored as opaque strings in `postData.text`, so
 *      `{"password":"..."}` is the *contents of a string*, not an object.
 *      Key-based redaction never sees that either.
 *
 * A version of this guidance that only did (1) was tested against a synthetic
 * HAR and leaked both the password and the session cookie. This tool fixes both
 * and reports what it removed, so you can see it worked instead of trusting it.
 */
'use strict';

const fs = require('fs');

// keys whose VALUES are secret, wherever they appear as real object keys
const SECRET_KEY = /^(password|passwd|pwd|userToken|access_?token|refresh_?token|token|authorization|auth|api_?key|cookie|set-?cookie|rqdata|hcaptcha_?token|signature|x-ds-pow-response)$/i;
// header names whose value must be replaced wholesale
const SECRET_HEADER = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-?key|x-auth-token|x-ds-pow-response|x-request-encryption-key|x-hif-[\w-]+)$/i;
// secrets embedded INSIDE a string (request/response bodies)
const SECRET_IN_TEXT = /("(?:password|userToken|accessToken|access_token|refreshToken|refresh_token|token|hcaptcha_token|apiKey|api_key)"\s*:\s*")[^"]*(")/gi;
// session-ish cookies inside a Cookie header or a bare string
const COOKIE_PAIR = /((?:ds_session_id|smidV2|aws-waf-token|cf_clearance|__Secure-next-auth\.session-token)=)[^;\s"']+/gi;

const counters = { keys: 0, headers: 0, inText: 0, cookies: 0 };
// every literal value we replaced, so the caller can PROVE none survived
const removed = [];
function note(v) { if (typeof v === 'string' && v.length >= 3 && v !== '<redacted>') removed.push(v); }

function scrubString(s) {
  if (typeof s !== 'string') return s;
  let out = s;
  out = out.replace(SECRET_IN_TEXT, (m, a, b) => { counters.inText++; note(m); return a + '<redacted>' + b; });
  out = out.replace(COOKIE_PAIR, (m, a) => { counters.cookies++; note(m); return a + '<redacted>'; });
  // a string that is itself JSON (postData.text, content.text) must be scrubbed
  // structurally too, since the regexes above only catch known key names
  const t = out.trim();
  if (/^[[{]/.test(t)) {
    try { out = JSON.stringify(scrub(JSON.parse(out))); } catch { /* not JSON, keep textual result */ }
  }
  return out;
}

function scrub(node) {
  if (Array.isArray(node)) return node.map(scrub);
  if (node && typeof node === 'object') {
    // HAR header shape: {name, value} -> the name decides whether value is secret
    if (typeof node.name === 'string' && 'value' in node && SECRET_HEADER.test(node.name)) {
      counters.headers++;
      note(String(node.value));
      return { ...node, value: '<redacted>' };
    }
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      if (SECRET_KEY.test(k)) { counters.keys++; note(String(v)); out[k] = '<redacted>'; }
      else out[k] = scrub(v);
    }
    return out;
  }
  return scrubString(node);
}

function main() {
  const args = process.argv.slice(2);
  const file = args.find((a) => !a.startsWith('--'));
  if (!file) { console.error('usage: node tools/sanitise-har.js <file.har> [--stdout]'); process.exit(2); }
  const har = JSON.parse(fs.readFileSync(file, 'utf8'));
  const clean = scrub(har);
  const text = JSON.stringify(clean, null, 1);

  // Prove it. Pattern-based checks alone are not enough — they only catch the
  // shapes we thought to write, which is how the first version of this tool let
  // `x-hif-leim` through. So verify BY VALUE: every literal we replaced must be
  // absent from the output. That is a property of what we actually did.
  const leftovers = [];
  for (const v of removed) if (text.includes(v)) leftovers.push(v.slice(0, 60));
  // second net: any secret-looking inline pattern that survived
  if (/"(?:password|userToken|token|accessToken|refreshToken)"\s*:\s*"(?!<redacted>)[^"]{3,}"/i.test(text)) {
    leftovers.push('inline secret pattern still present');
  }
  for (const [name, re] of Object.entries({ cookiePattern: COOKIE_PAIR, textPattern: SECRET_IN_TEXT })) {
    const g = new RegExp(re.source, 'gi');
    if (g.test(text)) leftovers.push(`${name} still matches in output`);
  }

  const total = counters.keys + counters.headers + counters.inText + counters.cookies;
  console.error(`[sanitise-har] redacted ${total} value(s): keys=${counters.keys} headers=${counters.headers} in-body=${counters.inText} cookies=${counters.cookies}`);
  if (leftovers.length) {
    console.error(`[sanitise-har] REFUSING to write: ${leftovers.length} secret(s) survived the scrub`);
    for (const l of leftovers.slice(0, 5)) console.error(`    ${l}`);
    process.exit(1);
  }
  console.error('[sanitise-har] verified: no redacted secret survives in the output');

  if (args.includes('--stdout')) process.stdout.write(text);
  else {
    const out = file.replace(/\.har$/i, '') + '.sanitised.har';
    fs.writeFileSync(out, text);
    console.error(`[sanitise-har] wrote ${out}`);
  }
}

if (require.main === module) main();
module.exports = { scrub, scrubString };
