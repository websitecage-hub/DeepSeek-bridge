#!/usr/bin/env node
/**
 * turnstile_vm.js — the ChatGPT sentinel Turnstile VM, in pure Node.
 *
 * Faithful port of re_lab/upstream/turnstile_vm.py, which is itself the
 * transcription of the VM (`Et`) inside https://chatgpt.com/sentinel/<v>/sdk.js
 * as loaded through /backend-api/sentinel/frame.html. No browser, no JS
 * engine, no headless Chrome.
 *
 * Contract: the server hands the client a base64 blob `dx`; the client
 * XOR-decodes it with the SAME `p` token it sent to sentinel/req, parses it as
 * a JSON opcode program, runs it, and returns base64 of the resolved value.
 *
 *   token = b64( run( JSON.parse( xor( b64decode(dx), p ) ) ) )
 *
 * THE REGISTER MAP IS THE DISPATCH TABLE. `[code, ...args]` executes
 * `regs[code](...args)`, and handlers/data share one namespace — so programs
 * deliberately rebind opcodes into randomised float slots, and can call a
 * handler through a call op. That indirection is the obfuscation, and it is
 * why this has to be a real VM rather than pattern matching.
 *
 * Opcode table (register : handler)
 *    0  re-enter: decode a new dx with reg[16], replace the program queue
 *    1  reg[n] = xor(str(reg[n]), str(reg[e]))
 *    2  reg[n] = raw value
 *    3  resolve(result)   -> final token
 *    4  reject(reason)    -> abort
 *    5  append: array push, else JS `+`
 *    6  reg[n] = reg[e][reg[r]]
 *    7  reg[n](*[reg[a] for a in args])          (args evaluated)
 *    8  reg[n] = reg[e]
 *    9  program queue (data)
 *   10  window object (data)
 *   11  reg[n] = first script src matching regex reg[e], else null
 *   12  reg[n] = the register map itself
 *   13  reg[n] = reg[e](*RAW args) or str(error)
 *   14  reg[n] = JSON.parse(str(reg[e]))
 *   15  reg[n] = JSON.stringify(reg[e])
 *   16  requirements token (the XOR key)
 *   17  reg[n] = reg[e](*[reg[a] ...]) or str(error)   (args evaluated)
 *   18  reg[n] = atob(str(reg[n]))
 *   19  reg[n] = btoa(str(reg[n]))
 *   20  if reg[n] === reg[e]: reg[r](*RAW args)
 *   21  if |num(reg[n]) - num(reg[e])| > num(reg[r]): reg[o](*RAW args)
 *   22  run an inline sub-program (swap reg[9], drain, restore)
 *   23  if reg[n] is not undefined: reg[e](*RAW args)
 *   24  reg[n] = reg[e][reg[r]] bound to reg[e]
 *   25/26/28  noop
 *   27  remove: array splice, else numeric subtract
 *   29  reg[n] = reg[e] < reg[r]                (JS `<`)
 *   30  define an async closure in reg[n]
 *   33  reg[n] = Number(reg[e]) * Number(reg[r])
 *   34  reg[n] = await reg[e]
 *   35  reg[n] = Number(reg[e]) / Number(reg[r])  (0 on divide-by-zero)
 *
 * TWO DELIBERATE DIVERGENCES, both switchable, both in `opts`:
 *
 *  1. op 15 (JSON.stringify). The Python reference uses `json.dumps`, which
 *     emits `{"a": 1}` with spaces and escapes non-ASCII. Real JS emits
 *     `{"a":1}` compact with raw UTF-8. `pyJson: true` (default) reproduces the
 *     reference because that is the only implementation known to be accepted;
 *     `pyJson: false` is the theoretically-correct JS behaviour. **A/B this
 *     first against a live challenge** — it is the single most likely thing to
 *     need flipping once we have real traffic.
 *
 *  2. Numbers that are integral floats stringify as "2.0" under Python's
 *     json.dumps and "2" under JS. Only reachable through computed values.
 */
'use strict';

// JS null and undefined already carry the right meaning; only the explicit
// "this is null, not missing" sentinel needs a marker of its own.
const JSNULL = Symbol('JS_NULL');

const b64decode = (s) => Buffer.from(String(s), 'base64');
const b64encode = (s) => Buffer.from(String(s), 'utf8').toString('base64');
const b64decodeStr = (s) => b64decode(s).toString('utf8');

/**
 * XOR a string against a repeating key.
 *
 * CODE POINT wise, not byte wise. The first version of this wrote into a Buffer,
 * which truncates each result to 8 bits, so any character above U+00FF came back
 * corrupted after the second XOR and the round trip was not an identity. Python's
 * `chr(ord(c) ^ ord(k[i]))` is the semantics being matched: the key advances one
 * step per CHARACTER, and the result stays a string.
 */
function xorCipher(data, key) {
  const d = String(data);
  const k = String(key);
  if (!k) return d;
  const out = new Array(d.length);
  for (let i = 0; i < d.length; i++) {
    out[i] = String.fromCharCode(d.charCodeAt(i) ^ k.charCodeAt(i % k.length));
  }
  return out.join('');
}

/** JS `"" + v`. Note: null and undefined BOTH become "undefined" here, matching
 *  the reference's treatment of Python None. JSNULL is the only "null". */
function toStr(v, pyJson = true) {
  if (v === undefined || v === null) return 'undefined';
  if (v === JSNULL) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') return Number.isInteger(v) ? String(v) : String(v);
  if (Array.isArray(v) || (typeof v === 'object' && v.constructor === Object)) {
    // Python's json.dumps has spaces and escapes non-ASCII; JSON.stringify does
    // neither. This is the same fork as op 15 and must follow the same switch.
    try { return pyJson ? jsonDumpsPy(v) : JSON.stringify(v); } catch { return String(v); }
  }
  return String(v);
}

/** JS `Number(v)`, with the reference's NaN -> 0 and object -> 0. */
function toNum(v) {
  if (v === undefined || v === null || v === JSNULL) return 0;
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (typeof v === 'object') return 0;
  const n = Number(v);
  return Number.isNaN(n) ? 0 : n;
}

/** JS `===` as the reference models it (nullish values compare equal). */
function jsStrictEq(a, b) {
  const aNullish = a === undefined || a === null;
  const bNullish = b === undefined || b === null;
  if (aNullish) return bNullish;
  if (bNullish) return false;
  if (a === JSNULL || b === JSNULL) return a === b;
  if (typeof a === 'boolean' || typeof b === 'boolean') return a === b;
  if (typeof a === 'number' && typeof b === 'number') return a === b;
  if (typeof a === 'string' && typeof b === 'string') return a === b;
  if (typeof a !== typeof b) return false;
  return a === b;
}

/** JS `+`. */
function jsAdd(a, b, pyJson = true) {
  if (typeof a === 'number' && typeof b === 'number') return a + b;
  return toStr(a, pyJson) + toStr(b, pyJson);
}

/** JS `<`. */
function jsLt(a, b) {
  if (typeof a === 'string' && typeof b === 'string') return a < b;
  const num = (x) => {
    if (typeof x === 'string') {
      const n = Number(x);
      return Number.isNaN(n) ? null : n;
    }
    return toNum(x);
  };
  const an = num(a); const bn = num(b);
  if (an === null || bn === null) return false;
  return an < bn;
}

/** Python `json.dumps(v, default=toStr)` — spaces, ensure_ascii. */
function jsonDumpsPy(v, seen = new Set()) {
  if (v === undefined) return JSON.stringify(toStr(v));
  if (v === null || v === JSNULL) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) return 'NaN';
    return Number.isInteger(v) ? String(v) : String(v);
  }
  if (typeof v === 'string') {
    let out = '"';
    for (const ch of v) {
      const c = ch.codePointAt(0);
      if (ch === '"') out += '\\"';
      else if (ch === '\\') out += '\\\\';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (c < 0x20 || c > 0x7e) {
        if (c > 0xffff) {
          const h = c - 0x10000;
          out += '\\u' + (0xd800 + (h >> 10)).toString(16).padStart(4, '0');
          out += '\\u' + (0xdc00 + (h & 0x3ff)).toString(16).padStart(4, '0');
        } else out += '\\u' + c.toString(16).padStart(4, '0');
      } else out += ch;
    }
    return out + '"';
  }
  if (typeof v === 'function' || typeof v === 'symbol') return JSON.stringify(toStr(v));
  if (seen.has(v)) return 'null';
  seen.add(v);
  let out;
  if (Array.isArray(v)) out = '[' + v.map((e) => jsonDumpsPy(e, seen)).join(', ') + ']';
  else {
    out = '{' + Object.entries(v)
      .map(([k, val]) => jsonDumpsPy(k, seen) + ': ' + jsonDumpsPy(val, seen)).join(', ') + '}';
  }
  seen.delete(v);
  return out;
}

function jsonStringify(v, pyJson) {
  if (pyJson) return jsonDumpsPy(v);
  try { return JSON.stringify(v === JSNULL ? null : v) ?? 'undefined'; } catch { return undefined; }
}

class TurnstileVM {
  /**
   * @param {Array} program            decoded opcode program
   * @param {string} requirementsToken the `p` sent to sentinel/req (XOR key)
   * @param {string} [userAgent]
   * @param {string[]} [scriptSrcs]    document script srcs for op 11
   * @param {object} [opts]            { pyJson, maxOps }
   */
  constructor(program, requirementsToken, userAgent = '', scriptSrcs = [], opts = {}) {
    this.regs = {};
    this.resolved = null;
    this.rejected = null;
    this.opCount = 0;
    this.start = Date.now();
    this.scriptSrcs = scriptSrcs || [];
    this.pyJson = opts.pyJson !== false;   // default: match the Python reference
    this.maxOps = opts.maxOps || 200000;
    this._setup(program, requirementsToken, userAgent);
  }

  _setup(program, requirementsToken, userAgent) {
    const r = this.regs;
    r[0] = (dx) => this._op0Reenter(dx);
    r[1] = (n, e) => this._op1Xor(n, e);
    r[2] = (n, v) => { this.regs[n] = v; };
    r[3] = (t) => { if (this.resolved === null && this.rejected === null) this.resolved = toStr(t, this.pyJson); };
    r[4] = (t) => { if (this.resolved === null && this.rejected === null) this.rejected = toStr(t, this.pyJson); };
    r[5] = (n, e) => this._op5Append(n, e);
    r[6] = (n, e, k) => this._op6Index(n, e, k);
    r[7] = (n, ...a) => this._call(this._get(n), a.map((x) => this._get(x)));
    r[8] = (n, e) => { this.regs[n] = this._get(e); };
    r[10] = this._makeWindow(userAgent);
    r[11] = (n, e) => this._op11FindScript(n, e);
    r[12] = (n) => { this.regs[n] = this.regs; };
    r[13] = (n, e, ...a) => this._op13CallCatch(n, e, a);
    r[14] = (n, e) => this._op14JsonParse(n, e);
    r[15] = (n, e) => { this.regs[n] = jsonStringify(this._get(e), this.pyJson); };
    r[16] = requirementsToken;
    r[17] = (n, e, ...a) => this._op17AsyncCall(n, e, a);
    r[18] = (n) => this._op18B64Decode(n);
    r[19] = (n) => { this.regs[n] = b64encode(toStr(this._get(n), this.pyJson)); };
    r[20] = (n, e, k, ...a) => { if (jsStrictEq(this._get(n), this._get(e))) this._call(this._get(k), a); };
    r[21] = (n, e, k, o, ...a) => {
      if (Math.abs(toNum(this._get(n)) - toNum(this._get(e))) > toNum(this._get(k))) this._call(this._get(o), a);
    };
    r[22] = (n, sub) => this._op22Subprogram(n, sub);
    r[23] = (n, e, ...a) => { if (this._get(n) !== undefined) this._call(this._get(e), a); };
    r[24] = (n, e, k) => this._op24Bind(n, e, k);
    r[25] = () => {};
    r[26] = () => {};
    r[27] = (n, e) => this._op27Remove(n, e);
    r[28] = () => {};
    r[29] = (n, e, k) => { this.regs[n] = jsLt(this._get(e), this._get(k)); };
    r[30] = (n, e, k, ...rest) => this._op30Closure(n, e, k, rest);
    r[33] = (n, e, k) => { this.regs[n] = toNum(this._get(e)) * toNum(this._get(k)); };
    r[34] = (n, e) => { this.regs[n] = this._get(e); };
    r[35] = (n, e, k) => {
      const d = toNum(this._get(k));
      this.regs[n] = d === 0 ? 0 : toNum(this._get(e)) / d;
    };
    r[9] = Array.isArray(program) ? program.slice() : [];
  }

  _makeWindow(userAgent) {
    const vm = this;
    const Element = class Element {
      constructor(tag = 'div') { this.tag = tag; this.style = {}; this._innerText = ''; }
      setAttribute() {}
      appendChild() {}
      removeChild() {}
      // Deterministic Arial 12px metrics for the sentinel probe glyph,
      // captured from real desktop Chrome. A len()-based estimate overstates
      // the width ~3.5x because combining marks are zero-width.
      getBoundingClientRect() {
        const [width, height] = this.style._rect || [24.6875, 18.0];
        return { width, height, x: 0, y: 0, top: 0, left: 0, right: width, bottom: height };
      }
      get innerText() { return this._innerText; }
      set innerText(v) { this._innerText = v; }
    };

    return {
      // The VM runs inside the sentinel iframe, so document.location must be
      // the frame URL, not the host page.
      document: {
        location: 'https://chatgpt.com/backend-api/sentinel/frame.html?sv=20260810913b',
        visibilityState: 'visible',
        body: { appendChild: () => {}, removeChild: () => {} },
        createElement: (tag = 'div') => new Element(tag),
      },
      navigator: {
        userAgent, language: 'en-US', languages: ['en-US'],
        vendor: 'Google Inc.', platform: 'Linux x86_64',
        deviceMemory: 16, maxTouchPoints: 0, hardwareConcurrency: 8, cookieEnabled: true,
      },
      localStorage: {
        STATSIG_LOCAL_STORAGE_INTERNAL_STORE_V4: '{}',
        STATSIG_LOCAL_STORAGE_STABLE_ID: '',
        'client-correlated-secret': '',
        'oai/apps/capExpiresAt': '',
        'oai-did': '',
        STATSIG_LOCAL_STORAGE_LOGGING_REQUEST: '',
        'UiState.isNavigationCollapsed.1': '',
        setItem: () => {},
      },
      screen: {
        width: 1600, height: 900, availWidth: 1600, availHeight: 900,
        availLeft: 0, availTop: 0, colorDepth: 24, pixelDepth: 24,
      },
      history: { length: 2 },
      performance: { now: () => (Date.now() - vm.start) + Math.random() },
      Math: { random: () => Math.random() },
      Object: {
        create: () => ({}),
        keys: (obj) => (obj && typeof obj === 'object' ? Object.keys(obj) : []),
      },
      Reflect: {
        set: (obj, k, v) => { if (obj && typeof obj === 'object') obj[k] = v; },
      },
    };
  }

  _get(k) { return Object.prototype.hasOwnProperty.call(this.regs, k) ? this.regs[k] : undefined; }
  _set(k, v) { this.regs[k] = v; }

  _call(handler, args) {
    if (typeof handler === 'function') return handler(...args);
    return undefined;
  }

  _op0Reenter(dx) {
    // Nested continuation: decode a new blob with the current reg[16] key.
    const raw = b64decode(toStr(dx, this.pyJson)).toString('utf8');
    const key = toStr(this._get(16), this.pyJson);
    try {
      const program = JSON.parse(xorCipher(raw, key));
      if (Array.isArray(program)) this.regs[9] = program;
    } catch { /* a bad nested blob leaves the queue alone, as in JS */ }
  }

  _op1Xor(n, e) {
    const key = toStr(this._get(e), this.pyJson);
    this._set(n, xorCipher(toStr(this._get(n), this.pyJson), key));
  }

  _op5Append(n, e) {
    const cur = this._get(n);
    const val = this._get(e);
    if (Array.isArray(cur)) cur.push(val);
    else this._set(n, jsAdd(cur, val, this.pyJson));
  }

  _op6Index(n, e, k) {
    const obj = this._get(e);
    const key = this._get(k);
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      const kk = toStr(key, this.pyJson);
      this._set(n, Object.prototype.hasOwnProperty.call(obj, kk) ? obj[kk] : undefined);
    } else if (Array.isArray(obj) || typeof obj === 'string') {
      const i = Math.trunc(toNum(key));
      // .at() matches Python's negative indexing; out of range -> undefined.
      this._set(n, typeof obj.at === 'function' ? obj.at(i) : obj[i]);
    } else {
      this._set(n, undefined);
    }
  }

  _op11FindScript(n, e) {
    const pattern = this._get(e);
    if (typeof pattern === 'string') {
      for (const src of this.scriptSrcs) {
        try {
          const m = new RegExp(pattern).exec(src);
          if (m) { this._set(n, m[0]); return; }
        } catch { /* an invalid regex simply does not match */ }
      }
    }
    this._set(n, null);
  }

  _op13CallCatch(n, e, rawArgs) {
    const fn = this._get(e);
    try { this._set(n, this._call(fn, rawArgs)); }
    catch (err) { this._set(n, String((err && err.message) || err)); }
  }

  _op14JsonParse(n, e) {
    try { this._set(n, JSON.parse(toStr(this._get(e), this.pyJson))); }
    catch { this._set(n, undefined); }
  }

  _op17AsyncCall(n, e, args) {
    const fn = this._get(e);
    try { this._set(n, this._call(fn, args.map((a) => this._get(a)))); }
    catch (err) { this._set(n, String((err && err.message) || err)); }
  }

  _op18B64Decode(n) {
    try { this._set(n, b64decodeStr(toStr(this._get(n), this.pyJson))); }
    catch { this._set(n, ''); }
  }

  _op22Subprogram(n, sub) {
    const saved = this.regs[9];
    this.regs[9] = Array.isArray(sub) ? sub.slice() : [];
    this.run();
    this._set(n, 'undefined');   // the literal string, exactly as the reference
    this.regs[9] = Array.isArray(saved) ? saved : [];
  }

  _op24Bind(n, e, k) {
    const obj = this._get(e);
    const key = this._get(k);
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
      const kk = toStr(key, this.pyJson);
      this._set(n, Object.prototype.hasOwnProperty.call(obj, kk) ? obj[kk] : undefined);
    } else {
      this._set(n, `${toStr(obj, this.pyJson)}.${toStr(key, this.pyJson)}`);
    }
  }

  _op27Remove(n, e) {
    const cur = this._get(n);
    const val = this._get(e);
    if (Array.isArray(cur)) {
      const i = cur.indexOf(val);
      if (i >= 0) cur.splice(i, 1);
    } else {
      this._set(n, toNum(cur) - toNum(val));
    }
  }

  _op30Closure(n, e, k, rest) {
    const hasBind = Array.isArray(rest[0]);
    const bindSlots = hasBind ? rest[0] : [];
    const body = hasBind ? rest.slice(1) : rest;
    const closure = (...callArgs) => {
      const saved = this.regs[9];
      bindSlots.forEach((slot, i) => { if (i < callArgs.length) this._set(slot, callArgs[i]); });
      this.regs[9] = Array.isArray(body) ? body.slice() : [];
      this.run();
      const result = this._get(e);
      this.regs[9] = Array.isArray(saved) ? saved : [];
      return result;
    };
    this._set(n, closure);
  }

  /** Drain the program queue (reg[9]). Ops may replace it mid-run. */
  run() {
    while (this.resolved === null && this.rejected === null) {
      const queue = this.regs[9];
      if (!Array.isArray(queue) || queue.length === 0) break;
      const op = queue.shift();
      if (!Array.isArray(op) || op.length === 0) continue;
      if (++this.opCount > this.maxOps) { this.rejected = 'op budget exceeded'; return; }
      const code = op[0];
      const args = op.slice(1);
      const handler = this._get(code);
      if (typeof handler !== 'function') continue;
      try { handler(...args); }
      catch (err) {
        // In JS a throwing op rejects the whole VM.
        this.rejected = this.rejected || `op ${code} failed: ${(err && err.message) || err}`;
        return;
      }
    }
  }
}

/**
 * Solve a sentinel Turnstile challenge.
 * @returns {string} base64 token, or '' on failure.
 */
function processTurnstileNew(dx, requirementsToken, userAgent = '', scriptSrcs = [], opts = {}) {
  try {
    // Reference: b64decode -> utf-8 decode (errors replaced) -> xor by code point.
    const raw = b64decode(dx).toString('utf8');
    const xored = xorCipher(raw, requirementsToken);
    const program = JSON.parse(xored);
    if (!Array.isArray(program)) return '';
    const vm = new TurnstileVM(program, requirementsToken, userAgent, scriptSrcs, opts);
    vm.run();
    if (vm.resolved) return b64encode(vm.resolved);
    return '';
  } catch { return ''; }
}

module.exports = {
  TurnstileVM, processTurnstileNew, xorCipher, toStr, toNum,
  jsStrictEq, jsAdd, jsLt, jsonDumpsPy, b64decode: b64decodeStr, b64encode, JSNULL,
};
