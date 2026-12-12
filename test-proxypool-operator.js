#!/usr/bin/env node
/**
 * test-proxypool-operator.js — operator-supplied exits.
 *
 *   node test-proxypool-operator.js
 *
 * Covers the formats a provider actually hands you, including Webshare's free
 * plan, which publishes `host:port:user:pass` lines:
 *
 *   host:port
 *   host:port:user:pass
 *   user:pass@host:port
 *   http://user:pass@host:port
 *
 * and the behaviours that matter: operator entries outrank scraped ones, they
 * survive the residential filter (a datacenter proxy the operator chose on
 * purpose is not a mistake to correct), a malformed line is dropped rather than
 * crashing the picker, and with nothing supplied the scraped pool is used.
 */
'use strict';

const path = require('path');
const fs = require('fs');
const os = require('os');

let pass = 0, fail = 0;
const check = (n, ok, d = '') => {
  if (ok) { pass++; console.log(`  ok   ${n}${d ? '  — ' + d : ''}`); }
  else { fail++; console.log(`  FAIL ${n}${d ? '  — ' + d : ''}`); }
};

// Require fresh so env changes are read at call time anyway (they are), but keep
// the module path stable.
const pp = require('./lib/proxypool');

console.log('1. line formats a provider actually publishes');
{
  const cases = [
    ['p.webshare.io:80', 'p.webshare.io:80', 'plain host:port'],
    ['p.webshare.io:80:us1:secret', 'p.webshare.io:80:us1:secret', 'Webshare free format'],
    ['user:pass@5.6.7.8:3128', '5.6.7.8:3128:user:pass', 'userinfo@ form'],
    ['http://user:pass@5.6.7.8:3128', '5.6.7.8:3128:user:pass', 'with scheme'],
    ['  10.0.0.1:1080  ', '10.0.0.1:1080', 'whitespace trimmed'],
  ];
  for (const [input, expect, label] of cases) {
    const p = pp.parseProxyLine(input);
    check(label, p && p.proxy === expect, p ? p.proxy : 'null');
  }
}

console.log('\n2. junk is dropped, not thrown');
{
  for (const bad of ['', '   ', '# a comment', 'nonsense', 'host:', 'host:notaport', 'host:99999']) {
    const p = pp.parseProxyLine(bad);
    check(`rejects ${JSON.stringify(bad)}`, p === null, p ? JSON.stringify(p) : 'null');
  }
}

console.log('\n3. PROXY_LIST is honoured and outranks the scraped pool');
{
  process.env.PROXY_LIST = 'aaa.example:80:u:p, bbb.example:8080';
  const e = pp.userEntries();
  check('parses both entries', e.length === 2, String(e.length));
  check('operator entries are scored above anything scraped', e.every((x) => x.score >= 1e6));
  check('they are marked as operator-sourced', e.every((x) => x.source === 'operator'));
  check('they are not subject to the hosting filter', e.every((x) => x.hosting === false));
  const picked = pp.pick('acct-1');
  check('pick() returns an operator proxy', picked && picked.source === 'operator', picked && picked.proxy);
  const again = pp.pick('acct-1');
  check('pick() is sticky for the same account', picked.proxy === again.proxy);
}

console.log('\n4. PROXY_LIST_FILE, with comments and blank lines');
{
  delete process.env.PROXY_LIST;
  const f = path.join(os.tmpdir(), 'pp-test-' + process.pid + '.txt');
  fs.writeFileSync(f, '# my proxies\n\nccc.example:3128:user:pass\n\nddd.example:80\n');
  process.env.PROXY_LIST_FILE = f;
  const e = pp.userEntries();
  check('reads the file and skips comments/blanks', e.length === 2, String(e.length));
  check('picks from the file', !!pp.pick('acct-2'));
  fs.unlinkSync(f);
  delete process.env.PROXY_LIST_FILE;
}

console.log('\n5. an unreadable file is reported, not fatal');
{
  process.env.PROXY_LIST_FILE = path.join(os.tmpdir(), 'does-not-exist-' + process.pid);
  const e = pp.userEntries();
  check('no entries, no throw', e.length === 0, String(e.length));
  delete process.env.PROXY_LIST_FILE;
}

console.log('\n6. with nothing supplied, the scraped pool is used');
{
  const picked = pp.pick('acct-3');
  check('pick() still answers (pool may legitimately be empty)',
    picked === null || picked.source !== 'operator',
    picked ? picked.proxy : 'null');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
