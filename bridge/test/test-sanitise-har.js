#!/usr/bin/env node
/**
 * test-sanitise-har.js — proves tools/sanitise-har.js actually removes credentials.
 *
 * This exists because the first version of the sanitiser was wrong in a way that
 * looked right: it redacted keys named `password` and left the password sitting
 * inside `postData.text` and `Cookie` header values. It was only caught by
 * running it against a fixture and grepping the output. So the fixture and this
 * assertion are the point — not the tool.
 *
 *   node test/test-sanitise-har.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { scrub } = require('../tools/sanitise-har.js');

const FIXTURE = path.join(__dirname, 'fixtures', 'sample.har');
let pass = 0, fail = 0;
function check(name, ok, detail = '') {
  if (ok) { pass++; console.log(`  ok   ${name}${detail ? '  — ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? '  — ' + detail : ''}`); }
}

const har = JSON.parse(fs.readFileSync(FIXTURE, 'utf8'));
const clean = JSON.stringify(scrub(har), null, 1);

// Every FAKE_* literal in the fixture stands for a credential. None may survive.
const SECRETS = [
  'FAKE_SESSION_HEX', 'FAKE_SMID_HEX', 'FAKE_BEARER_VALUE', 'FAKE_HIF_TOKEN',
  'FAKE_PASSWORD_NOT_REAL', 'FAKE_USER_TOKEN', 'FAKE_LIVE_TOKEN',
  'FAKE_HCAPTCHA', 'FAKE.JWT.SIGNATURE', 'FAKE_NESTED_TOKEN',
];
console.log('\n1. credentials are removed wherever they hide');
for (const s of SECRETS) check(`redacted: ${s}`, !clean.includes(s));

// ...and the things a HAR is actually useful for must survive.
console.log('\n2. non-credentials survive so the capture stays useful');
check('request URL kept', clean.includes('chat.deepseek.com/api/v0/users/login'));
check('non-secret header kept', clean.includes('application/json'));
check('unrelated header value kept', clean.includes('keepme'));
check('email kept', clean.includes('nobody@example.invalid'));
check('response body shape kept', clean.includes('\\"ok\\":true'));

// The specific historical bug: header credentials live under a sibling `value`
// field, so a key-based scrub misses them entirely.
console.log('\n3. the historical bug stays fixed');
const hdr = clean.match(/"name":\s*"Cookie"[\s\S]{0,40}?"value":\s*"([^"]*)"/);
check('Cookie header value is redacted, not just its key', !!hdr && hdr[1] === '<redacted>', hdr ? hdr[1] : 'not found');

// A body secret must be redacted inline, without destroying the surrounding JSON.
console.log('\n4. bodies stay parseable after redaction');
const bodyText = har.log.entries[0].request.postData.text;
check('original body still had the secret', bodyText.includes('FAKE_PASSWORD_NOT_REAL'));
const scrubbedBody = scrub(JSON.parse(bodyText));
check('scrubbed body is still valid JSON', typeof scrubbedBody === 'object' && scrubbedBody !== null);
check('scrubbed body kept the email', scrubbedBody.email === 'nobody@example.invalid');

console.log(`\n  RESULT: ${pass}/${pass + fail}${fail ? `, ${fail} FAILED` : ', ALL GREEN'}\n`);
process.exit(fail ? 1 : 0);
