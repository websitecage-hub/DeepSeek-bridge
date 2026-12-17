#!/usr/bin/env node
/**
 * test-vm-diff.js — differential test: Python reference VM vs the Node port.
 *
 * Vectors are produced by tools/gen_vm_vectors.py, which RUNS the reference
 * implementation and records what it resolves to. This replays the identical
 * `dx` blobs through lib/turnstile_vm.js. Agreement across the corpus is real
 * evidence of a faithful port; a divergence is a porting bug with the exact
 * offending program attached.
 *
 *   python3 tools/gen_vm_vectors.py 150 > vm_vectors.json
 *   node test-vm-diff.js vm_vectors.json
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { processTurnstileNew, TurnstileVM, xorCipher } = require('./lib/turnstile_vm');

const file = process.argv[2] || path.join(__dirname, 'vm_vectors.json');
if (!fs.existsSync(file)) {
  console.error(`no vectors at ${file} — run: python3 tools/gen_vm_vectors.py 150 > vm_vectors.json`);
  process.exit(2);
}
const data = JSON.parse(fs.readFileSync(file, 'utf8'));

let pass = 0, fail = 0;
const failures = [];

async function main() {
  for (const v of data.vectors) {
    const got = processTurnstileNew(v.dx, v.key, v.ua, v.scriptSrcs || []);
    if (got === v.expected) { pass++; continue; }
    fail++;
    if (failures.length < 8) failures.push({ program: v.program, expected: v.expected, got });
  }

  console.log(`vectors: ${data.vectors.length}`);
  console.log(`match:   ${pass}`);
  console.log(`differ:  ${fail}`);
  if (failures.length) {
    console.log('\nfirst divergences:');
    for (const f of failures) {
      console.log('  program  ', JSON.stringify(f.program));
      console.log('  python   ', JSON.stringify(f.expected));
      console.log('  node     ', JSON.stringify(f.got));
      console.log('');
    }
  }

  // Persona probes: these read the fabricated window/navigator objects, so they
  // verify the environment we present, not just the interpreter.
  console.log('\npersona / environment probes');
  // NOTE on register choice: the register map IS the dispatch table, so writing
  // data into register N destroys opcode N for the rest of the run. Data
  // therefore lives in the 40s, clear of every opcode in play (2, 3, 6, 11, 12).
  const probe = (program) => {
    const key = 'k'.repeat(16);
    const dx = Buffer.from(xorCipher(JSON.stringify(program), key), 'utf8').toString('base64');
    const vm = new TurnstileVM(
      JSON.parse(xorCipher(Buffer.from(dx, 'base64').toString('utf8'), key)), key, data.ua);
    vm.run();
    return vm;
  };
  // reg40 = register map; then window -> <obj> -> <leaf>, two registers per hop.
  const walk = (objKey, leafKey) => ([
    [12, 40], [2, 41, '10'], [6, 42, 40, 41],      // reg42 = window
    [2, 43, objKey], [6, 44, 42, 43],              // reg44 = window[objKey]
    [2, 45, leafKey], [6, 46, 44, 45],             // reg46 = that[leafKey]
    [7, 3, 46],                                    // resolve the CONTENTS of reg46
  ]);

  const uaVm = probe(walk('navigator', 'userAgent'));
  console.log('  navigator.userAgent ->', JSON.stringify(uaVm.resolved).slice(0, 52));
  if (uaVm.resolved === data.ua) pass++; else fail++;

  const locVm = probe(walk('document', 'location'));
  console.log('  document.location   ->', JSON.stringify(locVm.resolved).slice(0, 62));
  if (/sentinel\/frame\.html/.test(String(locVm.resolved))) pass++; else fail++;

  const screenVm = probe(walk('screen', 'width'));
  console.log('  screen.width        ->', JSON.stringify(screenVm.resolved));
  if (String(screenVm.resolved) === '1600') pass++; else fail++;

  const langVm = probe(walk('navigator', 'language'));
  console.log('  navigator.language  ->', JSON.stringify(langVm.resolved));
  if (String(langVm.resolved) === 'en-US') pass++; else fail++;

  // op 11 with no script srcs must resolve to a null-ish value, not throw.
  const scriptVm = probe([[11, 41, 40], [7, 3, 41]]);
  console.log('  op11, no script srcs ->', JSON.stringify(scriptVm.resolved), '(expected "undefined")');
  if (String(scriptVm.resolved) === 'undefined') pass++; else fail++;

  // Explicit proof of the clobber semantics that broke the first probe:
  // writing into reg 2 turns opcode 2 into data, so every later [2,...] is a
  // silent no-op and reg 40 is never set.
  const clobberVm = probe([[2, 2, 'gone'], [2, 40, 'never-set'], [7, 3, 40]]);
  console.log('  opcode 2 clobbered  ->', JSON.stringify(clobberVm.resolved), '(expected "undefined")');
  if (String(clobberVm.resolved) === 'undefined') pass++; else fail++;

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
