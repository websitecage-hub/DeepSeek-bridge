'use strict';

const https = require('https');
const http = require('http');
const vm = require('vm');
const { URL } = require('url');
const crypto = require('crypto');
const { webcrypto } = require('crypto');

const PNG_DATA_URL =
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';

const nativeLooking = new WeakSet();
const origFnToString = Function.prototype.toString;
Function.prototype.toString = function () {
  if (nativeLooking.has(this)) {
    return `function ${this.name || ''}() { [native code] }`;
  }
  return origFnToString.call(this);
};
function markNative(fn, name) {
  if (typeof fn === 'function') {
    if (name) Object.defineProperty(fn, 'name', { value: name, configurable: true });
    nativeLooking.add(fn);
  }
  return fn;
}
function markClassNative(cls) {
  markNative(cls, cls.name);
  for (const k of Object.getOwnPropertyNames(cls.prototype)) {
    if (k === 'constructor') continue;
    const d = Object.getOwnPropertyDescriptor(cls.prototype, k);
    if (d && typeof d.value === 'function') markNative(d.value, k);
    if (d && d.get) markNative(d.get, 'get ' + k);
    if (d && d.set) markNative(d.set, 'set ' + k);
  }
}

function httpRequest(urlStr, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === 'http:' ? http : https;
    const req = mod.request(
      {
        method,
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        headers,
      },
      res => {
        const chunks = [];
        res.on('data', d => chunks.push(d));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: Buffer.concat(chunks).toString('utf8'),
            buffer: Buffer.concat(chunks),
          })
        );
      }
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function extractChallenge(html) {
  const scripts = [...html.matchAll(/<script[^>]*src=["']([^"']+)["'][^>]*>/gi)].map(m => m[1]);
  const chal = scripts.find(s => /challenge\.js/i.test(s));
  let goku = null;
  const gokuMatch =
    html.match(/window\.gokuProps\s*=\s*(\{[\s\S]*?\});/) ||
    html.match(/gokuProps\s*=\s*(\{[\s\S]*?\});/);
  if (gokuMatch) {
    try { goku = JSON.parse(gokuMatch[1]); } catch {}
  }
  return { scriptUrl: chal || null, gokuProps: goku, allScripts: scripts };
}

function makeLogger(debug) {
  return (...a) => { if (debug) console.error('[solver]', ...a); };
}

function buildEnvironment(pageUrl, ua, log) {
  const u = new URL(pageUrl);
  const origin = u.origin;
  const cookies = [];
  const netLog = [];

  function makeElement(tag) {
    tag = String(tag || 'div').toLowerCase();
    const el = {
      tagName: tag.toUpperCase(),
      style: new Proxy({ setProperty() {} }, {
        get(t, p) { if (!(p in t)) t[p] = ''; return t[p]; },
        set(t, p, v) { t[p] = v; return true; },
      }),
      children: [],
      attributes: {},
      dataset: {},
      classList: {
        _s: new Set(),
        add(...c) { c.forEach(x => this._s.add(x)); },
        remove(...c) { c.forEach(x => this._s.delete(x)); },
        contains(c) { return this._s.has(c); },
        toggle(c) { this._s.has(c) ? this._s.delete(c) : this._s.add(c); },
      },
      innerHTML: '',
      outerHTML: '',
      textContent: '',
      value: '',
      src: '',
      href: '',
      id: '',
      name: '',
      type: '',
      disabled: false,
      parentNode: null,
      firstChild: null,
      lastChild: null,
      nextSibling: null,
      previousSibling: null,
      offsetWidth: 100,
      offsetHeight: 30,
      offsetLeft: 0,
      offsetTop: 0,
      clientWidth: 100,
      clientHeight: 30,
      scrollWidth: 100,
      scrollHeight: 30,
      getBoundingClientRect: () => ({
        x: 0, y: 0, top: 0, left: 0, right: 100, bottom: 30, width: 100, height: 30,
      }),
      appendChild(child) {
        el.children.push(child);
        child.parentNode = el;
        if (/^script$/i.test(String(child.tagName)) && child.src && !child.__loaded) {
          child.__loaded = true;
          log('dynamic script append (not fetched):', String(child.src).slice(0, 90));
        }
        return child;
      },
      removeChild(c) {
        const i = el.children.indexOf(c);
        if (i >= 0) el.children.splice(i, 1);
        return c;
      },
      insertBefore(c) { el.children.push(c); return c; },
      setAttribute(k, v) { el.attributes[k] = String(v); },
      getAttribute(k) { return k in el.attributes ? el.attributes[k] : null; },
      removeAttribute(k) { delete el.attributes[k]; },
      addEventListener() {},
      removeEventListener() {},
      attachShadow() { return makeElement('#shadow'); },
      querySelector: () => null,
      querySelectorAll: () => [],
      contains: () => false,
      focus() {}, blur() {}, click() {}, remove() {},
      getContext(kind) {
        kind = String(kind || '');
        if (/webgl/i.test(kind)) return glStub;
        return ctx2dStub;
      },
      toDataURL: () => PNG_DATA_URL,
      width: 300,
      height: 150,
    };
    return el;
  }

  const fnProxy = name => new Proxy(function () {}, {
    get: (t, p) => (p === Symbol.toPrimitive ? () => 0 : fnProxy(name + '.' + String(p))),
    apply: () => 0,
  });

  const ctx2dStub = new Proxy({}, {
    get: (t, p) => {
      if (p === 'canvas') return makeElement('canvas');
      if (p === 'measureText') return () => ({ width: 10 });
      if (p === 'getImageData') return (x, y, w, h) => ({
        data: new Uint8ClampedArray((w || 1) * (h || 1) * 4), width: w, height: h,
      });
      if (p === 'createLinearGradient' || p === 'createRadialGradient')
        return () => ({ addColorStop() {} });
      if (p === 'createPattern') return () => ({});
      if (typeof p === 'string') {
        if (!(p in t)) t[p] = (...args) => undefined;
        return t[p];
      }
      return undefined;
    },
    set: () => true,
  });

  const glStub = new Proxy({}, {
    get: (t, p) => {
      if (p === 'getParameter') return (x) => {
        if (typeof x === 'number') return x === 37445 ? 'Intel Inc.' : x === 37446 ? 'Intel Iris OpenGL Engine' : '';
        return null;
      };
      if (p === 'getExtension') return () => ({ UNMASKED_VENDOR_WEBGL: 37445, UNMASKED_RENDERER_WEBGL: 37446 });
      if (p === 'getShaderPrecisionFormat') return () => ({ rangeMin: 127, rangeMax: 127, precision: 23 });
      if (p === 'createShader' || p === 'createProgram' || p === 'createBuffer' || p === 'createTexture')
        return () => ({});
      if (p === 'getShaderParameter' || p === 'getProgramParameter') return () => true;
      if (p === 'readPixels') return (x, y, w, h, f, t2, buf) => { if (buf) buf.fill(128); };
      if (typeof p === 'number') return 0;
      if (!(p in t)) t[p] = () => undefined;
      return t[p];
    },
    set: () => true,
  });

  const storage = () => {
    const m = new Map();
    return {
      getItem: k => (m.has(k) ? m.get(k) : null),
      setItem: (k, v) => m.set(k, String(v)),
      removeItem: k => m.delete(k),
      clear: () => m.clear(),
      key: i => [...m.keys()][i] ?? null,
      get length() { return m.size; },
    };
  };

  const idElements = new Map();
  const docListeners = {};
  const winListeners = {};
  const bodyListeners = {};

  function addListener(map) {
    return (type, fn) => {
      (map[String(type)] = map[String(type)] || []).push(fn);
      log('listener added:', String(type));
    };
  }
  function removeListener(map) {
    return (type, fn) => {
      const arr = map[String(type)];
      if (!arr) return;
      const i = arr.indexOf(fn);
      if (i >= 0) arr.splice(i, 1);
    };
  }
  function fireListeners(map, type, extra = {}) {
    const arr = map[String(type)] || [];
    log('firing', type, 'to', arr.length, 'listener(s)');
    for (const fn of [...arr]) {
      try { fn({ type: String(type), target: document, ...extra }); } catch (e) { log('listener error:', e.message); }
    }
  }

  const document = {
    nodeType: 9,
    doctype: makeElement('#doctype'),
    documentElement: makeElement('html'),
    head: makeElement('head'),
    body: makeElement('body'),    title: '',
    readyState: 'complete',
    visibilityState: 'visible',
    hidden: false,
    referrer: '',
    domain: u.hostname,
    URL: pageUrl,
    baseURI: pageUrl,
    cookie: '',
    characterSet: 'UTF-8',
    charset: 'UTF-8',
    contentType: 'text/html',
    currentScript: null,
    activeElement: null,
    fullscreenElement: null,
    scripts: [],
    forms: [],
    images: [],
    links: [],
    anchors: [],
    embeds: [],
    plugins: [],
    styleSheets: [],
    documentURI: pageUrl,

    createElement(tag) { return makeElement(tag); },
    createTextNode(t) { return { nodeType: 3, textContent: String(t), data: String(t) }; },
    createComment(t) { return { nodeType: 8, textContent: String(t) }; },
    createDocumentFragment() { return makeElement('#fragment'); },
    createEvent(type) {
      return { initEvent(t) { this.type = t; }, type: '' };
    },
    createRange() {
      return {
        setStart() {}, setEnd() {}, collapse() {},
        selectNodeContents() {},
        getBoundingClientRect: () => ({ width: 0, height: 0, top: 0, left: 0 }),
        createContextualFragment: h => { const d = makeElement('div'); d.innerHTML = h; return d; },
      };
    },
    createTreeWalker: () => ({ nextNode: () => null }),
    createNodeIterator: () => ({ nextNode: () => null }),

    getElementById(id) {
      const key = String(id);
      if (!idElements.has(key)) {
        const el = makeElement('div');
        el.id = key;
        el.style.visibility = 'hidden';
        idElements.set(key, el);
      }
      return idElements.get(key);
    },
    getElementsByClassName: () => [],
    getElementsByTagName: tag =>
      String(tag).toLowerCase() === 'head' ? [document.head] :
      String(tag).toLowerCase() === 'body' ? [document.body] :
      String(tag).toLowerCase() === 'script' ? document.scripts : [],
    getElementsByName: () => [],
    querySelector: sel => {
      const s = String(sel);
      if (s === 'head') return document.head;
      if (s === 'body') return document.body;
      const idMatch = s.match(/^#([A-Za-z0-9_-]+)$/);
      if (idMatch) return document.getElementById(idMatch[1]);
      return null;
    },
    querySelectorAll: sel => (String(sel) === 'script' ? document.scripts : []),
    hasFocus: () => true,
    execCommand: () => true,
    addEventListener: addListener(docListeners),
    removeEventListener: removeListener(docListeners),
    dispatchEvent: () => true,
    adoptNode: n => n,
    importNode: n => n,
    open() {}, close() {}, write() {}, writeln() {},
  };

  Object.defineProperty(document, 'cookie', {
    get() {
      log('document.cookie READ');
      return cookies.map(c => `${c.name}=${c.value}`).join('; ');
    },
    set(str) {
      const s = String(str);
      const [pair, ...attrs] = s.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1).trim();
      const lower = attrs.map(a => a.trim().toLowerCase());
      const expired = lower.some(a => a.startsWith('expires=') && /1970|1969/.test(a)) ||
        lower.some(a => a.startsWith('max-age=') && /-\d/.test(a));
      const idx = cookies.findIndex(c => c.name === name);
      if (expired) { if (idx >= 0) cookies.splice(idx, 1); }
      else if (idx >= 0) cookies[idx].value = value;
      else cookies.push({ name, value });
      log('document.cookie set:', s.slice(0, 120));
    },
  });

  function xhrFactory() {
    class XMLHttpRequest {
      constructor() {
        this.readyState = 0;
        this.status = 0;
        this.statusText = '';
        this.responseText = '';
        this.response = '';
        this.responseType = '';
        this.responseURL = '';
        this.withCredentials = false;
        this.timeout = 0;
        this.onload = null;
        this.onerror = null;
        this.onreadystatechange = null;
        this.onprogress = null;
        this.onloadend = null;
        this._headers = {};
        this._method = 'GET';
        this._url = '';
      }
      open(method, url) {
        this._method = method;
        this._url = new URL(url, origin).href;
        this.readyState = 1;
        this._fire('onreadystatechange');
      }
      setRequestHeader(k, v) { this._headers[k] = v; }
      getAllResponseHeaders() { return ''; }
      getResponseHeader() { return null; }
      abort() {}
      overrideMimeType() {}
      addEventListener(ev, fn) { this['on' + ev] = fn; }
      removeEventListener() {}
      _fire(prop) { if (typeof this[prop] === 'function') try { this[prop](); } catch (e) { log('xhr handler error', e.message); } }
      async send(bodyData) {
        netLog.push({ method: this._method, url: this._url });
        log('XHR ->', this._method, this._url.slice(0, 110));
        try {
          const { buf, formDataContentType } = toBuffer(bodyData);
          if (formDataContentType && !this._headers['Content-Type'] && !this._headers['content-type']) {
            this._headers['Content-Type'] = formDataContentType;
          }
          const r = await httpRequest(this._url, {
            method: this._method,
            headers: {
              ...this._headers,
              Origin: origin,
              Referer: pageUrl,
            },
            body: buf,
          });
          log('XHR <-', r.status, 'len=' + r.buffer.length);
          this.status = r.status;
          this.responseText = r.text;
          this.response = r.text;
          this.responseURL = this._url;
          this.readyState = 4;
          this._fire('onreadystatechange');
          this._fire('onload');
          this._fire('onloadend');
        } catch (e) {
          log('XHR failed:', e.message);
          this.readyState = 4;
          this._fire('onreadystatechange');
          this._fire('onerror');
          this._fire('onloadend');
        }
      }
    }
    Object.assign(XMLHttpRequest, {
      UNSENT: 0, OPENED: 1, HEADERS_RECEIVED: 2, LOADING: 3, DONE: 4,
    });
    return XMLHttpRequest;
  }

  const navigator = {
    userAgent: ua,
    appName: 'Netscape',
    appCodeName: 'Mozilla',
    appVersion: ua.replace(/^Mozilla\//, ''),
    platform: 'Linux x86_64',
    product: 'Gecko',
    productSub: '20030107',
    vendor: 'Google Inc.',
    vendorSub: '',
    language: 'en-US',
    languages: Object.freeze(['en-US', 'en']),
    onLine: true,
    cookieEnabled: true,
    webdriver: false,
    pdfRenderer: 'pdf.js',
    hardwareConcurrency: 8,
    deviceMemory: 8,
    maxTouchPoints: 0,
    doNotTrack: null,
    globalPrivacyControl: false,
    plugins: { length: 5, item: () => null, namedItem: () => null, refresh() {}, [Symbol.iterator]: function* () {} },
    mimeTypes: { length: 2, item: () => null, namedItem: () => null, [Symbol.iterator]: function* () {} },
    geolocation: {},
    mediaDevices: { enumerateDevices: async () => [] },
    permissions: { query: async () => ({ state: 'granted', addEventListener() {} }) },
    sendBeacon: () => true,
    javaEnabled: () => false,
    getBattery: async () => ({ charging: true, level: 1, chargingTime: Infinity, dischargingTime: Infinity }),
    connection: { effectiveType: '4g', rtt: 50, downlink: 10, saveData: false },
    userAgentData: {
      brands: [{ brand: 'Not=A?Brand', version: '99' }, { brand: 'Chromium', version: '151' }],
      mobile: false,
      platform: 'Linux',
      getHighEntropyValues: async () => ({}),
    },
  };

  const screen = {
    width: 1920, height: 1080,
    availWidth: 1920, availHeight: 1053,
    colorDepth: 24, pixelDepth: 24,
    availLeft: 0, availTop: 27,
    orientation: { type: 'landscape-primary', angle: 0, onchange: null },
  };

  const liveFormData = [];
  const fdSlots = new WeakMap();
  function fdSlot(obj) {
    let s = fdSlots.get(obj);
    if (!s) { s = { entries: [], overrides: {} }; fdSlots.set(obj, s); }
    return s;
  }
  function ensureEntries(t) {
    if (!Array.isArray(t._entries)) t._entries = [];
    return t._entries;
  }
  const FD_DEFAULTS = {
    append(name, value, filename) {
      ensureEntries(this).push([String(name), value, filename]);
      log('FormData.append:', String(name), typeof value);
    },
    set(name, value, filename) {
      name = String(name);
      const e = ensureEntries(this);
      this._entries = e.filter(x => x[0] !== name);
      this._entries.push([name, value, filename]);
    },
    get(name) { const e = ensureEntries(this).find(e => e[0] === String(name)); return e ? e[1] : null; },
    getAll(name) { return ensureEntries(this).filter(e => e[0] === String(name)).map(e => e[1]); },
    has(name) { return ensureEntries(this).some(e => e[0] === String(name)); },
    delete(name) { this._entries = ensureEntries(this).filter(e => e[0] !== String(name)); },
    forEach(cb, thisArg) { ensureEntries(this).forEach(([n, v]) => cb.call(thisArg, v, n, this)); },
    *entries() { yield* ensureEntries(this).map(e => [e[0], e[1]]); },
    *keys() { yield* ensureEntries(this).map(e => e[0]); },
    *values() { yield* ensureEntries(this).map(e => e[1]); },
  };
  class SandboxFormData {
    constructor() {
      this._entries = [];
      liveFormData.unshift(this);
      log('new FormData()');
    }
  }
  for (const [name, fn] of Object.entries(FD_DEFAULTS)) {
    Object.defineProperty(SandboxFormData.prototype, name, {
      configurable: true,
      get() {
        const s = fdSlots.get(this);
        if (s && s.overrides[name]) return s.overrides[name];
        if (this && Array.isArray(this._entries)) return fn;
        return fn;
      },
      set(v) {
        const s = fdSlot(this);
        s.overrides[name] = v;
        if ((name === 'append' || name === 'set') && typeof v === 'function') {
          s.overrides[name] = function (...a) {
            s.entries.push([String(a[0]), a[1], a[2]]);
            log('FormData.' + name + ' captured via shadow:', String(a[0]), typeof a[1]);
            return v.apply(this, a);
          };
        }
      },
    });
  }
  Object.defineProperty(SandboxFormData.prototype, Symbol.iterator, {
    configurable: true,
    get() { return FD_DEFAULTS.entries; },
  });

  const t0 = Date.now();
  let frame = 0;

  const blobSources = new Map();
  let blobSeq = 0;
  const workers = new Set();

  function SandboxBlob(parts, opts) {
    const bufs = [];
    const descs = [];
    for (const p of parts || []) {
      if (typeof p === 'string') { descs.push('str:' + JSON.stringify(p.slice(0, 40))); bufs.push(Buffer.from(p, 'utf8')); }
      else if (typeof p === 'function') { descs.push('fn:' + String(p).slice(0, 60)); bufs.push(Buffer.from(String(p), 'utf8')); }
      else if (p && typeof p === 'object' && typeof p.byteLength === 'number' && !p._buf) {
        if (p.buffer && typeof p.buffer.byteLength === 'number') {
          descs.push('view:' + p.byteLength);
          bufs.push(Buffer.from(p.buffer, p.byteOffset ?? 0, p.byteLength));
        } else {
          descs.push('arraybuffer:' + p.byteLength);
          bufs.push(Buffer.from(p));
        }
      }
      else if (p && p._buf) { descs.push('blob:' + p.size); bufs.push(p._buf); }
      else { descs.push('other:' + String(p).slice(0, 20)); bufs.push(Buffer.from(String(p), 'utf8')); }
    }
    this._buf = Buffer.concat(bufs);
    this._text = this._buf.toString('utf8');
    this.size = this._buf.length;
    this.type = (opts && opts.type) || '';
    if (descs.some(d => d.startsWith('arraybuffer'))) {
      log('BINARY BLOB FULL STACK:\n' + (new Error().stack || ''));
    }
    log('new Blob(', descs.join(' , ').slice(0, 200), ') type=', this.type, 'size=', this.size);
  }
  SandboxBlob.prototype.text = function () { return Promise.resolve(this._buf.toString('utf8')); };
  SandboxBlob.prototype.arrayBuffer = function () {
    const ab = new ArrayBuffer(this._buf.length);
    new Uint8Array(ab).set(this._buf);
    return Promise.resolve(ab);
  };
  SandboxBlob.prototype.slice = function (start, end, contentType) {
    const b = this._buf.subBuffer ? this._buf.subarray(start ?? 0, end ?? this._buf.length) : this._buf;
    const nb = new SandboxBlob([], {});
    nb._buf = Buffer.from(b);
    nb._text = nb._buf.toString('utf8');
    nb.size = nb._buf.length;
    nb.type = contentType || '';
    return nb;
  };
  SandboxBlob.prototype.stream = function () {
    const buf = this._buf;
    return new (require('stream/web').ReadableStream)({
      start(c) { c.enqueue(new Uint8Array(buf)); c.close(); },
    });
  };

  function SandboxFileReader() {
    const self = this;
    this.readyState = 0;
    this.result = null;
    this.onload = null; this.onerror = null; this.onloadend = null; this.onprogress = null;
    this.addEventListener = (t, fn) => { self['on' + t] = fn; };
    this.removeEventListener = () => {};
    const fire = (...names) => {
      for (const n of names) {
        const evt = { type: n.replace(/^on/, ''), target: self };
        if (typeof self[n] === 'function') { try { self[n](evt); } catch (e) { log('fileReader handler error:', e.message); } }
      }
    };
    const done = buf => {
      self.readyState = 2;
      fire('onload', 'onloadend');
    };
    this.readAsText = blob => {
      self.readyState = 1;
      setImmediate(() => { self.result = blob._buf.toString('utf8'); done(); });
    };
    this.readAsArrayBuffer = blob => {
      self.readyState = 1;
      setImmediate(() => {
        const ab = new ArrayBuffer(blob._buf.length);
        new Uint8Array(ab).set(blob._buf);
        self.result = ab; done();
      });
    };
    this.readAsDataURL = blob => {
      self.readyState = 1;
      setImmediate(() => { self.result = 'data:' + (blob.type || 'application/octet-stream') + ';base64,' + blob._buf.toString('base64'); done(); });
    };
    this.abort = () => {};
  }

  function makeWorkerGlobalScope(log2) {
    const listeners = {};
    const scope = {
      self: null,
      postMessage: data => {
        log2('worker -> main:', typeof data === 'string' ? String(data).slice(0, 80) : '[object]');
        setImmediate(() => emitMessage(listeners, { data }));
      },
      addEventListener: (type, fn) => { (listeners[String(type)] = listeners[String(type)] || []).push(fn); },
      removeEventListener: () => {},
      dispatchEvent: () => true,
      close: () => {},
      importScripts: () => {},
      setTimeout, clearTimeout, setInterval, clearInterval,
      Date, Math, JSON, Promise, Array, Object, String, Number, Boolean, Error,
      Uint8Array, Uint32Array, Int32Array, Float64Array, ArrayBuffer, DataView,
      TextEncoder, TextDecoder,
      console: { log() {}, error() {}, warn() {}, info() {} },
      navigator: {
        userAgent: navigator.userAgent,
        platform: 'Linux x86_64',
        hardwareConcurrency: 8,
        language: 'en-US',
        languages: ['en-US', 'en'],
        deviceMemory: 8,
      },
      location: { href: pageUrl, origin },
      crypto: { getRandomValues: arr => webcrypto.getRandomValues(arr), randomUUID: () => crypto.randomUUID(), subtle: webcrypto.subtle },
      performance: { now: () => Date.now() - t0 },
      btoa: s => Buffer.from(s, 'binary').toString('base64'),
      atob: s => Buffer.from(s, 'base64').toString('binary'),
    };
    scope.self = scope;
    scope.globalThis = scope;
    return { scope, listeners };
  }

  function emitMessage(map, evt) {
    for (const fn of [...(map.message || [])]) {
      try { fn(evt); } catch (e) { log('worker listener error:', e.message); }
    }
  }

  class SandboxWorker {
    constructor(url) {
      const u = String(url);
      const id = u.slice(u.lastIndexOf('/') + 1);
      const src = blobSources.get(id);
      log('new Worker from', u.slice(0, 60), src ? `(${src.length}B): ${src.slice(0, 160).replace(/\n/g, '\\n')}` : '(SOURCE MISSING)');
      this.onmessage = null;
      this.onerror = null;
      if (!src) {
        setImmediate(() => { if (typeof this.onerror === 'function') this.onerror(new Error('worker source not found')); });
        return;
      }
      const { scope, listeners } = makeWorkerGlobalScope(log);
      const wctx = vm.createContext(scope);
      const self = this;
      const outerListeners = [];
      this.addEventListener = (type, fn) => { (outerListeners[String(type)] = outerListeners[String(type)] || []).push(fn); };
      this.removeEventListener = () => {};
      this.terminate = () => {};
      this.postMessage = data => {
        log('main msg -> worker:', JSON.stringify(data).slice(0, 100));
        setImmediate(() => emitMessage(listeners, { data }));
      };
      const emitOuter = evt => {
        log('worker msg -> main thread:', JSON.stringify(evt.data).slice(0, 100));
        if (typeof self.onmessage === 'function') self.onmessage(evt);
        for (const fn of [...(outerListeners.message || [])]) {
          try { fn(evt); } catch (e) { log('main worker handler error:', e.message); }
        }
      };
      scope.__emitToMain = emitOuter;
      scope.postMessage = data => {
        log('worker -> main:', typeof data === 'string' ? String(data).slice(0, 100) : '[object]');
        setImmediate(() => emitOuter({ data }));
      };
      workers.add(this);
      try {
        vm.runInContext(src, wctx, { filename: 'worker-blob.js' });
      } catch (e) {
        log('worker eval error:', e.message);
      }
    }
  }

  class FakeURL extends URL {}
  markClassNative(SandboxFormData);
  markClassNative(SandboxBlob);
  markClassNative(SandboxFileReader);
  markClassNative(SandboxWorker);
  markNative(FakeURL, 'URL');
  FakeURL.createObjectURL = blob => {
    const id = 'wafblob' + (++blobSeq);
    let text;
    if (blob && blob._text !== undefined) text = blob._text;
    else if (typeof blob === 'function') text = blob.toString();
    else {
      text = String(blob);
      log('createObjectURL non-blob arg:', typeof blob, JSON.stringify(blob).slice(0, 100));
    }
    const srcId = blob && blob._text !== undefined ? id : id + ':raw';
    blobSources.set(id, text);
    log('createObjectURL ->', id, 'len=', text.length,
      'from:', (new Error().stack || '').split('\n').slice(2, 4).map(s => s.trim().slice(0, 80)).join(' | '));
    return `blob:${origin}/${id}`;
  };
  FakeURL.revokeObjectURL = () => {};

  const sandbox = {
    URL, URLSearchParams,
    TextEncoder, TextDecoder,
    atob: s => Buffer.from(s, 'base64').toString('binary'),
    btoa: s => Buffer.from(s, 'binary').toString('base64'),
    console: {
      log: (...a) => { if (debug) console.error('[page-console]', ...a); },
      warn: (...a) => { if (debug) console.error('[page-console-warn]', ...a); },
      error: (...a) => { if (debug) console.error('[page-console-error]', ...a); },
      info: (...a) => { if (debug) console.error('[page-console-info]', ...a); },
      debug: () => {}, trace: () => {}, dir: () => {}, table: () => {},
      group() {}, groupEnd() {}, groupCollapsed() {}, time() {}, timeEnd() {}, count() {}, countReset() {}, assert() {}, clear() {},
    },
    setTimeout: (...a) => { log('setTimeout', String(a[1] ?? 0) + 'ms'); return setTimeout(...a); },
    setInterval: (...a) => { log('setInterval', String(a[1] ?? 0) + 'ms'); return setInterval(...a); },
    clearTimeout, clearInterval, queueMicrotask,
    structuredClone,
    requestAnimationFrame: cb => setTimeout(() => cb(++frame * 16 + (Date.now() - t0)), 16),
    cancelAnimationFrame: id => clearTimeout(id),
    requestIdleCallback: cb => setTimeout(() => cb({ didTimeout: false, timeRemaining: () => 12 }), 1),
    cancelIdleCallback: id => clearTimeout(id),
    crypto: {
      getRandomValues: arr => webcrypto.getRandomValues(arr),
      randomUUID: () => crypto.randomUUID(),
      subtle: webcrypto.subtle,
    },
    performance: new Proxy({
      now: () => Date.now() - t0 + Math.random(),
      timeOrigin: t0,
      clearMarks() {}, clearMeasures() {}, clearResourceTimings() {}, setResourceTimingBufferSize() {},
      mark() {}, measure() {}, toJSON: () => ({}),
      getEntries: () => [], getEntriesByName: () => [], getEntriesByType: () => [],
      addEventListener() {}, removeEventListener() {},
    }, {
      get(t, p) {
        if (p in t) return t[p];
        if (p === 'memory') return { jsHeapSizeLimit: 4294705152, totalJSHeapSize: 35000000, usedJSHeapSize: 33000000 };
        return undefined;
      },
    }),
    history: {
      length: 2, scrollRestoration: 'auto', state: null,
      back() {}, forward() {}, go() {}, pushState() {}, replaceState() {},
    },
    localStorage: storage(),
    sessionStorage: storage(),
    indexedDB: { open: () => ({ addEventListener() {}, set onsuccess(f) { if (f) setTimeout(() => f({ target: { result: null } }), 0); } }) },
    caches: { keys: async () => [], open: async () => ({ match: async () => undefined }), match: async () => undefined },
    navigator,
    screen,
    document,
    XMLHttpRequest: xhrFactory(),
    WebSocket: function () { this.close = () => {}; this.send = () => {}; Object.defineProperty(this, 'readyState', { value: 0 }); },
    chrome: {
      app: { isInstalled: false, InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' }, RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' }, getDetails: () => null, getIsInstalled: () => false, installState: () => 'not_installed', runningState: () => 'cannot_run' },
      runtime: { OnInstalledReason: {}, OnRestartRequiredReason: {}, PlatformArch: {}, PlatformNaclArch: {}, PlatformOs: {}, RequestUpdateCheckStatus: {}, connect: () => ({ disconnect() {}, onMessage: { addListener() {} }, postMessage() {} }), sendMessage: () => {}, id: undefined },
      csi: () => ({}), loadTimes: () => ({}),
    },
    Worker: SandboxWorker,
    SharedWorker: function () {},
    BroadcastChannel: function () { this.postMessage = () => {}; this.close = () => {}; this.onmessage = null; this.addEventListener = () => {}; },
    Blob: SandboxBlob,
    URL: FakeURL,
    ServiceWorker: function () {},
    EventSource: function () {},
    Image: function () { return makeElement('img'); },
    Option: function () { return makeElement('option'); },
    MutationObserver: function () { this.observe = () => {}; this.disconnect = () => {}; this.takeRecords = () => []; },
    ResizeObserver: function () { this.observe = () => {}; this.disconnect = () => {}; },
    IntersectionObserver: function () { this.observe = () => {}; this.disconnect = () => {}; },
    PerformanceObserver: function () { this.observe = () => {}; this.disconnect = () => {}; this.takeRecords = () => []; },
    AbortController,
    File: function (parts, name, opts) {
      SandboxBlob.call(this, parts, opts);
      this.name = String(name || 'file');
      this.lastModified = (opts && opts.lastModified) || Date.now();
    },
    FormData: SandboxFormData,
    FileReader: SandboxFileReader,
    DOMParser: function () { this.parseFromString = () => makeElement('#doc'); },
    CustomEvent: function (type) { this.type = type; },
    Event: function (type) { this.type = type; },
    MessageChannel: function () { this.port1 = { postMessage() {}, close() {}, start() {} }; this.port2 = { postMessage() {}, close() {}, start() {} }; },
    Notification: { permission: 'default', requestPermission: async () => 'default' },
    innerWidth: 1440, innerHeight: 900,
    outerWidth: 1440, outerHeight: 900,
    pageXOffset: 0, pageYOffset: 0,
    scrollX: 0, scrollY: 0,
    devicePixelRatio: 1,
    isSecureContext: true,
    originAgentCluster: true,
    crossOriginIsolated: false,
    onmessage: null,
    alert() {}, confirm: () => false, prompt: () => null,
    fetch: null,
    getComputedStyle: () => new Proxy({ getPropertyValue: () => '' }, { get: (t, p) => (p in t ? t[p] : '') }),
    matchMedia: q => ({ matches: false, media: String(q), onchange: null, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent: () => false }),
    addEventListener() {},
    removeEventListener() {},
    dispatchEvent: () => true,
    scrollTo() {}, scrollBy() {}, scroll() {},
    focus() {}, blur() {}, open: () => null, close() {}, print() {},
    stop() {}, postMessage() {},
  };

  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.top = sandbox;
  sandbox.parent = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.frames = sandbox;
  sandbox.addEventListener = addListener(winListeners);
  sandbox.removeEventListener = removeListener(winListeners);
  sandbox.dispatchEvent = () => true;

  const NativeObject = Object;
  const patchedCreate = function (proto, descriptors) {
    if (proto === SandboxFormData.prototype) {
      log('Object.create(FormData.prototype) intercepted -> real instance');
      const inst = new SandboxFormData();
      if (descriptors) NativeObject.defineProperties(inst, descriptors);
      return inst;
    }
    return NativeObject.create(proto, descriptors);
  };
  sandbox.Object = new Proxy(NativeObject, {
    get(t, p, recv) {
      if (p === 'create') return patchedCreate;
      const v = Reflect.get(t, p, t);
      return typeof v === 'function' ? v.bind(t) : v;
    },
  });
  markNative(patchedCreate, 'create');
  sandbox.location = {
    href: pageUrl,
    protocol: u.protocol,
    host: u.host,
    hostname: u.hostname,
    port: u.port || '',
    pathname: u.pathname,
    search: u.search,
    hash: '',
    origin,
    ancestorOrigins: { length: 1, item: () => origin, [Symbol.iterator]: function* () { yield origin; }, contains: () => true },
    assign() {}, replace() {}, reload() {}, toString() { return pageUrl; },
  };
  sandbox.document = document;
  sandbox.navigator = navigator;
  sandbox.screen = screen;
  sandbox.XMLHttpRequest = xhrFactory();


  function serializeEntries(entries) {
    const boundary = '----WebKitFormBoundary' + crypto.randomBytes(16).toString('hex');
    const chunks = [];
    for (const [name, value, filename] of entries) {
      const isBlob = value && value._buf !== undefined;
      const fname = filename ?? (isBlob ? value.name : null) ?? 'blob';
      if (isBlob) {
        chunks.push(Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="${name}"; filename="${fname}"\r\n` +
          `Content-Type: ${value.type || 'application/octet-stream'}\r\n\r\n`));
        chunks.push(value._buf);
        chunks.push(Buffer.from('\r\n'));
      } else {
        chunks.push(Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${String(value)}\r\n`));
      }
    }
    chunks.push(Buffer.from(`--${boundary}--\r\n`));
    return { buf: Buffer.concat(chunks), contentType: `multipart/form-data; boundary=${boundary}` };
  }

  function looksLikeFormData(b) {
    if (!b || typeof b !== 'object') return false;
    if (Array.isArray(b._entries)) return true;
    const pn = Object.getPrototypeOf(b)?.constructor?.name;
    return pn === 'FormData' || typeof b.append === 'function';
  }

  function dumpFormDataMystery(b) {
    const d = Object.getOwnPropertyDescriptor(b, 'append');
    log('FD mystery: desc=', JSON.stringify({ writable: d?.writable, hasGet: !!d?.get, hasValue: !!d?.value }));
    if (d && d.value) {
      log('FD mystery append src:', String(d.value).slice(0, 400));
      try { log('FD mystery append native-looking?', nativeLooking.has(d.value)); } catch {}
    }
    let p = Object.getPrototypeOf(b), depth = 0;
    while (p && depth < 4) {
      log(`FD mystery proto[${depth}]:`, p.constructor?.name, 'ownKeys=', JSON.stringify(Object.getOwnPropertyNames(p).slice(0, 12)));
      p = Object.getPrototypeOf(p); depth++;
    }
  }

  function findBackingEntries(wrapper) {
    if (Array.isArray(wrapper._entries) && wrapper._entries.length) return wrapper._entries;
    const s = fdSlots.get(wrapper);
    if (s && s.entries.length) return s.entries;
    const recent = liveFormData.find(f => f !== wrapper && f._entries.length > 0);
    if (recent) return recent._entries;
    const slot = fdSlots.get(wrapper);
    return slot ? slot.entries : [];
  }

  function toBuffer(bodyData) {
    if (bodyData == null) return { buf: null };
    if (looksLikeFormData(bodyData)) {
      const entries = findBackingEntries(bodyData);
      log('formData serialize: entries =', JSON.stringify(entries.map(e => [e[0], typeof e[1]])));
      const syms = Object.getOwnPropertySymbols(bodyData);
      for (const sym of syms) {
        try {
          const v = bodyData[sym];
          log('formData symbol prop:', String(sym.description || sym.toString()), '->', typeof v,
            v && v._entries ? JSON.stringify(v._entries.map(e => e[0])) : '');
        } catch (e) {}
      }
      const s = serializeEntries(entries);
      return { buf: s.buf, formDataContentType: s.contentType };
    }
    if (typeof bodyData === 'string') return { buf: Buffer.from(bodyData, 'utf8') };
    if (bodyData && typeof bodyData === 'object' && typeof bodyData.byteLength === 'number' && !bodyData._buf) {
      if (bodyData.buffer && typeof bodyData.buffer.byteLength === 'number') {
        return { buf: Buffer.from(bodyData.buffer, bodyData.byteOffset ?? 0, bodyData.byteLength) };
      }
      return { buf: Buffer.from(bodyData) };
    }
    if (bodyData instanceof ArrayBuffer) return { buf: Buffer.from(bodyData) };
    if (ArrayBuffer.isView(bodyData)) return { buf: Buffer.from(bodyData.buffer, bodyData.byteOffset, bodyData.byteLength) };
    if (bodyData && bodyData._buf) return { buf: Buffer.from(bodyData._buf) };
    if (typeof bodyData === 'object') {
      log('toBuffer FALLBACK object:', 'ctor=' + (bodyData.constructor && bodyData.constructor.name),
        'keys=' + JSON.stringify(Object.keys(bodyData)),
        'syms=' + Object.getOwnPropertySymbols(bodyData).map(String).join(','),
        'proto=' + (Object.getPrototypeOf(bodyData) && Object.getPrototypeOf(bodyData).constructor?.name));
    }
    return { buf: Buffer.from(String(bodyData), 'utf8') };
  }

  sandbox.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url, origin).href;
    netLog.push({ method: init.method || 'GET', url });
    log('fetch ->', (init.method || 'GET'), url.slice(0, 110));
    const headers = { ...(init.headers || {}) };
    if (headers.constructor === Object && typeof headers !== 'function' && !(headers instanceof Array)) {
      Object.assign(headers, headers instanceof Object ? headers : {});
    }
    const flat = {};
    for (const [k, v] of Object.entries(headers || {})) flat[k] = String(v);
    const { buf, formDataContentType } = toBuffer(init.body);
    if (formDataContentType) flat['Content-Type'] = formDataContentType;
    log('fetch body:', 'ct=' + JSON.stringify(flat['Content-Type'] || '(none)'), 'len=' + (buf ? buf.length : 0), buf ? JSON.stringify(buf.toString('utf8').slice(0, 200)) : '');
    const r = await httpRequest(url, {
      method: init.method || 'GET',
      headers: { ...flat, Referer: flat.Referer || pageUrl, ...(flat.Origin ? {} : { Origin: origin }) },
      body: buf,
    });
    log('fetch <-', r.status, 'len=' + r.buffer.length, JSON.stringify(r.text.slice(0, 120)).slice(0, 130));
    return {
      ok: r.status >= 200 && r.status < 300,
      status: r.status,
      statusText: '',
      url,
      redirected: false,
      type: 'basic',
      headers: {
        get: k => r.headers[k.toLowerCase()] ?? null,
        has: k => k.toLowerCase() in r.headers,
        forEach: f => Object.entries(r.headers).forEach(([k, v]) => f(v, k)),
      },
      text: async () => r.text,
      json: async () => JSON.parse(r.text),
      arrayBuffer: async () => r.buffer.buffer.slice(r.buffer.byteOffset, r.buffer.byteOffset + r.buffer.byteLength),
      blob: async () => new SandboxBlob([r.buffer], {}),
      formData: async () => ({}),
    };
  };

  return { sandbox, cookies, netLog, fireListeners, winListeners, docListeners };
}

async function runChallengeScript(challengeJs, pageUrl, opts = {}) {
  const debug = !!opts.debug;
  const log = makeLogger(debug);
  const ua = opts.userAgent || 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36';
  const timeoutMs = opts.timeoutMs || 45000;

  const { sandbox, cookies, netLog, fireListeners, winListeners, docListeners } = buildEnvironment(pageUrl, ua, log);
  const ctx = vm.createContext(sandbox);

  if (!sandbox.awsWafCookieDomainList && Array.isArray(opts.cookieDomains)) {
    sandbox.awsWafCookieDomainList = opts.cookieDomains;
  }

  vm.runInContext(`
    Object.defineProperty(globalThis, 'FormData', {
      value: globalThis.FormData, writable: false, configurable: false,
    });
    Object.defineProperty(globalThis, 'Blob', {
      value: globalThis.Blob, writable: false, configurable: false,
    });
  `, ctx);

  let scriptEl = null;
  if (opts.scriptUrl) {
    scriptEl = sandbox.document.createElement('script');
    scriptEl.src = opts.scriptUrl;
    sandbox.document.scripts.push(scriptEl);
    sandbox.document.currentScript = scriptEl;
    sandbox.document.head.appendChild(scriptEl);
  }

  try {
    vm.runInContext(challengeJs, ctx, { filename: opts.scriptUrl || 'challenge.js', timeout: 10000 });
  } catch (e) {
    log('challenge.js threw during eval:', e.message);
    if (debug && e.stack) log(e.stack.split('\n').slice(0, 6).join('\n'));
  }
  sandbox.document.currentScript = null;

  if (debug) {
    try {
      const probe = vm.runInContext(`
        (() => {
          const out = {};
          try {
            out.typeofFD = typeof FormData;
            out.name = FormData && FormData.name;
            out.str = String(FormData).slice(0, 60);
            out.protoCtor = Object.getPrototypeOf(FormData.prototype || {}).constructor?.name;
            out.gopn = Object.getOwnPropertyNames(FormData.prototype).slice(0, 14);
            out.tsc = Object.prototype.toString.call(FormData.prototype);
            const f = new FormData();
            out.ctorOk = true;
            f.append("k", "v");
            out.roundtrip = f.get ? f.get("k") : "(no get)";
            out.otsc2 = Object.prototype.toString.call(f);
          } catch (e) { out.err = String(e); }
          return JSON.stringify(out);
        })()
      `, ctx);
      log('VM FormData probe:', probe);
    } catch (e) { log('probe failed:', e.message); }
  }

  setTimeout(() => fireListeners(docListeners, 'DOMContentLoaded'), 30);
  setTimeout(() => fireListeners(winListeners, 'DOMContentLoaded'), 40);
  setTimeout(() => fireListeners(winListeners, 'visibilitychange'), 150);
  setTimeout(() => {
    if (typeof sandbox.onload === 'function') {
      try { sandbox.onload({ type: 'load' }); } catch (e) { log('onload error:', e.message); }
    }
    fireListeners(winListeners, 'load');
  }, 120);

  process.on('unhandledRejection', r => log('UNHANDLED REJECTION:', r && r.stack ? r.stack.split('\n').slice(0, 4).join(' | ') : String(r)));
  process.on('uncaughtException', e => log('UNCAUGHT:', e.message));

  const start = Date.now();
  let lastCookieCount = -1;
  while (Date.now() - start < timeoutMs) {
    await new Promise(r => setTimeout(r, 250));
    const tok = cookies.find(c => /^aws-waf-token$/i.test(c.name));
    if (tok) {
      log('token captured after', Date.now() - start, 'ms; network calls:', netLog.length);
      return { token: tok.value, cookieHeader: `aws-waf-token=${tok.value}`, cookies, netLog };
    }
    if (cookies.length !== lastCookieCount) {
      lastCookieCount = cookies.length;
      log('cookies so far:', cookies.map(c => c.name).join(','));
    }
  }
  const err = new Error(
    `no aws-waf-token produced within ${timeoutMs}ms. ` +
    `network calls observed: ${JSON.stringify(netLog)}`
  );
  throw err;
}

async function solveFromHtml(challengeHtml, pageUrl, opts = {}) {
  const { scriptUrl, gokuProps } = extractChallenge(challengeHtml);
  if (!scriptUrl) {
    throw new Error('no challenge.js <script src> found in response HTML' +
      (gokuProps ? ' (looks like a CAPTCHA/goku page; needs human interaction)' : ''));
  }
  const absolute = new URL(scriptUrl, pageUrl).href;
  makeLogger(opts.debug)('downloading challenge.js:', absolute);
  const r = await httpRequest(absolute, {
    headers: {
      'User-Agent': opts.userAgent || 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36',
      Referer: pageUrl,
      Accept: '*/*',
    },
  });
  if (r.status !== 200) throw new Error(`challenge.js fetch failed: ${r.status}`);
  return runChallengeScript(r.text, pageUrl, { ...opts, scriptUrl: absolute });
}

async function solveForSite(urlToProtect, opts = {}) {
  const r = await httpRequest(urlToProtect, {
    headers: {
      'User-Agent': opts.userAgent || 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36',
      Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.9',
      ...(opts.cookie ? { Cookie: opts.cookie } : {}),
    },
  });
  const challenged = r.headers['x-amzn-waf-action'] === 'challenge' || r.status === 202 ||
    /challenge\.js|awsWaf|gokuProps/i.test(r.body);
  if (!challenged) return { challenged: false, status: r.status, token: null };
  const solved = await solveFromHtml(r.body, urlToProtect, opts);
  return { challenged: true, status: r.status, ...solved };
}

module.exports = { solveForSite, solveFromHtml, runChallengeScript, extractChallenge, httpRequest, buildEnvironment };

if (require.main === module) {
  const args = process.argv.slice(2);
  (async () => {
    if (args[0] === '--file' && args[1]) {
      const html = require('fs').readFileSync(args[1], 'utf8');
      const out = await solveFromHtml(html, args[2] || 'https://www.goodreads.com/', { debug: process.env.DEBUG });
      console.log(out.cookieHeader);
    } else if (args[0] === '--js' && args[1]) {
      const js = require('fs').readFileSync(args[1], 'utf8');
      const out = await runChallengeScript(js, args[2] || 'https://www.goodreads.com/', {
        debug: process.env.DEBUG,
        scriptUrl: args[3],
        cookieDomains: ['.goodreads.com'],
      });
      console.log(out.cookieHeader);
    } else if (args[0]) {
      const out = await solveForSite(args[0], { debug: process.env.DEBUG, cookie: process.env.WAF_COOKIE });
      console.log(JSON.stringify({ challenged: out.challenged, token: out.token }, null, 1));
    } else {
      console.error('usage: node waf-solver.js <url> | --file <challenge.html> <pageUrl>');
      process.exit(2);
    }
  })().catch(e => { console.error('FAILED:', e.message); process.exit(1); });
}
