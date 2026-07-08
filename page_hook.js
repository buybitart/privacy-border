// Runs in the page's MAIN world. No chrome.* APIs here by design.
// It only watches page API use and sends small local events to bridge.js.
(() => {
  'use strict';

  const INSTALL_FLAG = '__PRIVACY_BORDER_INSTALLED__';
  const EVENT_MARKER = '__PRIVACY_BORDER_EVENT__';
  const CONTROL_MARKER = '__PRIVACY_BORDER_CONTROL__';
  const MAX_PREVIEW = 900;
  const MAX_STACK_LINES = 8;
  const MAX_QUEUE = 4000;
  const MAX_BATCH = 200;
  const FLUSH_MS = 120;

  if (window[INSTALL_FLAG]) return;
  Object.defineProperty(window, INSTALL_FLAG, { value: true, configurable: false });

  let recording = true;
  let pendingEvents = [];
  let flushTimer = 0;
  let droppedLowRisk = 0;
  const originals = Object.create(null);
  const PAGE_START_MS = (() => {
    try { return Number(performance?.timeOrigin || Date.now()); } catch (_) { return Date.now(); }
  })();

  function elapsedMs() {
    return Math.max(0, Math.round(Date.now() - PAGE_START_MS));
  }

  const pageState = {
    domContentLoaded: document.readyState !== 'loading',
    windowLoad: document.readyState === 'complete',
    firstPaintMs: null,
    firstContentfulPaintMs: null
  };

  function pagePhase() {
    if (pageState.windowLoad) return 'after-window-load';
    if (pageState.domContentLoaded) return 'after-domcontentloaded-before-load';
    return 'before-domcontentloaded';
  }

  function pagePhaseSnapshot() {
    return {
      phase: pagePhase(),
      beforeDomContentLoaded: !pageState.domContentLoaded,
      beforeWindowLoad: !pageState.windowLoad,
      firstPaintMs: pageState.firstPaintMs,
      firstContentfulPaintMs: pageState.firstContentfulPaintMs
    };
  }

  try {
    document.addEventListener('DOMContentLoaded', () => { pageState.domContentLoaded = true; }, { once: true, capture: true });
    window.addEventListener('load', () => { pageState.windowLoad = true; }, { once: true, capture: true });
    if (typeof PerformanceObserver === 'function') {
      const paintObserver = new PerformanceObserver(list => {
        for (const entry of list.getEntries() || []) {
          if (entry.name === 'first-paint') pageState.firstPaintMs = Math.round(entry.startTime || 0);
          if (entry.name === 'first-contentful-paint') pageState.firstContentfulPaintMs = Math.round(entry.startTime || 0);
        }
      });
      paintObserver.observe({ type: 'paint', buffered: true });
    }
  } catch (_) {}

  originals.postMessage = window.postMessage.bind(window);
  originals.setTimeout = window.setTimeout.bind(window);
  originals.clearTimeout = window.clearTimeout.bind(window);
  originals.console = {};
  ['log', 'warn', 'error', 'info', 'debug', 'clear'].forEach(name => {
    if (typeof console?.[name] === 'function') originals.console[name] = console[name];
  });

  const sensitivePorts = new Map([
    [22, 'SSH'], [23, 'Telnet'], [25, 'SMTP'], [53, 'DNS'], [80, 'HTTP'], [110, 'POP3'],
    [135, 'RPC'], [139, 'NetBIOS'], [143, 'IMAP'], [443, 'HTTPS'], [445, 'SMB'],
    [1433, 'MSSQL'], [1521, 'Oracle DB'], [3306, 'MySQL'], [3389, 'RDP'], [5432, 'PostgreSQL'],
    [5900, 'VNC'], [5901, 'VNC'], [6379, 'Redis'], [7070, 'XMPP/AnyDesk'], [8080, 'HTTP-alt'],
    [9200, 'Elasticsearch'], [27017, 'MongoDB'], [49664, 'Windows dynamic/private']
  ]);

  function nowIso() {
    return new Date().toISOString();
  }

  function redact(value) {
    let text = String(value ?? '');
    text = text.replace(/(authorization\s*[:=]\s*bearer\s+)[^\s&;]+/gi, '$1[REDACTED]');
    text = text.replace(/((?:token|api[_-]?key|password|passwd|pwd|secret|session|auth)\s*[=:]\s*)[^\s&;]+/gi, '$1[REDACTED]');
    text = text.replace(/([?&](?:token|api[_-]?key|password|passwd|pwd|secret|session|auth)=)[^&#]+/gi, '$1[REDACTED]');
    return text;
  }

  function truncate(text, max = MAX_PREVIEW) {
    const str = redact(String(text ?? ''));
    return str.length > max ? `${str.slice(0, max)}...[cut ${str.length - max} chars]` : str;
  }

  function getStack() {
    try {
      const stack = new Error().stack || '';
      return stack.split('\n').slice(2, 2 + MAX_STACK_LINES).map(line => line.trim());
    } catch (_) {
      return [];
    }
  }


  const obfuscatedSources = new Map();

  function extractSourceFromStackLine(line) {
    const text = String(line || '');
    const match = text.match(/((?:https?|file|blob|data|chrome-extension|moz-extension):\/\/[^\s)]+|\/[^\s)]*?\.js[^\s)]*)/i);
    if (!match) return '';
    return match[1].replace(/:\d+:\d+$/, '').replace(/:\d+$/, '');
  }

  function isOwnExtensionSource(source) {
    const s = String(source || '');
    return s.startsWith('chrome-extension://') || s.startsWith('moz-extension://') || s.startsWith('safari-extension://');
  }

  function fileNameFromSource(source) {
    try {
      const noQuery = String(source || '').split('?')[0].split('#')[0];
      const last = noQuery.split('/').pop() || noQuery;
      return last || 'unknown';
    } catch (_) {
      return 'unknown';
    }
  }

  function detectObfuscationText(text) {
    const s = String(text || '');
    const indicators = [];
    if (/\batob\s*\(/.test(s)) indicators.push('atob');
    if (/TextDecoder/.test(s)) indicators.push('TextDecoder');
    if (/Uint8Array\.from|new\s+Uint8Array/.test(s)) indicators.push('Uint8Array');
    if (/charCodeAt\s*\(/.test(s)) indicators.push('charCodeAt');
    if (/toString\s*\(\s*16\s*\)/.test(s)) indicators.push('hex-index');
    if (/\^\s*[A-Za-z0-9_]+|\d+\s*\^/.test(s)) indicators.push('xor-like');
    if (/[A-Za-z0-9+/]{180,}={0,2}/.test(s)) indicators.push('long-base64');
    if (/switch\s*\([^)]*\)\s*\{\s*case\s+\d/.test(s)) indicators.push('switch-decoder');
    if (/function\s+[A-Za-z_$]{1,2}\s*\(/.test(s) && s.length > 1000) indicators.push('short-name-functions');
    return {
      suspicious: indicators.length >= 2 || (indicators.includes('long-base64') && indicators.length >= 1),
      indicators: [...new Set(indicators)]
    };
  }

  function sourceNameLooksPacked(fileName) {
    const name = String(fileName || '').replace(/\.js$/i, '');
    const hasDigit = /\d/.test(name);
    const hasUpper = /[A-Z]/.test(name);
    const hasLower = /[a-z]/.test(name);
    const hasSymbol = /[_-]/.test(name);
    const randomLike = name.length >= 8 && hasDigit && hasLower && (hasUpper || hasSymbol);
    return randomLike || /(?:packed|obf|obfuscated)/i.test(name);
  }

  function rememberObfuscatedSource(source, indicators) {
    if (!source) return;
    const old = obfuscatedSources.get(source) || { indicators: [], count: 0 };
    obfuscatedSources.set(source, {
      indicators: [...new Set([...(old.indicators || []), ...(indicators || [])])].slice(0, 12),
      count: (old.count || 0) + 1,
      lastSeen: nowIso()
    });
  }

  function analyzeStack(stack) {
    const sources = [];
    const indicators = [];
    let score = 0;
    for (const line of stack || []) {
      const source = extractSourceFromStackLine(line);
      if (!source || isOwnExtensionSource(source) || sources.includes(source)) continue;
      sources.push(source);
      const file = fileNameFromSource(source);
      if (source.startsWith('data:') || source.startsWith('blob:')) {
        indicators.push('blob-or-data-script');
        score += 2;
      }
      if (sourceNameLooksPacked(file)) {
        indicators.push(`packed-name:${file}`);
        score += 2;
      }
      const known = obfuscatedSources.get(source);
      if (known) {
        indicators.push(...known.indicators.map(item => `runtime:${item}`));
        score += 3;
      }
    }
    return {
      bestSource: sources[0] || '',
      file: fileNameFromSource(sources[0] || ''),
      sources: sources.slice(0, 5),
      suspicious: score >= 2,
      score,
      indicators: [...new Set(indicators)].slice(0, 12)
    };
  }

  function headersToObject(headers) {
    const out = {};
    try {
      if (!headers) return out;
      const h = headers instanceof Headers ? headers : new Headers(headers);
      h.forEach((value, key) => {
        out[key] = /authorization|cookie|token|secret|key/i.test(key) ? '[REDACTED]' : truncate(value, 180);
      });
    } catch (_) {}
    return out;
  }

  function safeSerialize(value, depth = 0, seen = new WeakSet()) {
    try {
      if (value == null) return value;
      if (typeof value === 'string') return truncate(value);
      if (typeof value === 'number' || typeof value === 'boolean') return value;
      if (typeof value === 'bigint') return `${value.toString()}n`;
      if (typeof value === 'function') return `[Function ${value.name || 'anonymous'}]`;
      if (value instanceof Error) return { name: value.name, message: truncate(value.message) };
      if (typeof URL !== 'undefined' && value instanceof URL) return value.toString();
      if (typeof Headers !== 'undefined' && value instanceof Headers) return headersToObject(value);
      if (typeof Request !== 'undefined' && value instanceof Request) {
        return { type: 'Request', url: truncate(value.url), method: value.method, mode: value.mode, credentials: value.credentials, headers: headersToObject(value.headers) };
      }
      if (typeof Response !== 'undefined' && value instanceof Response) return { type: 'Response', url: truncate(value.url), status: value.status, ok: value.ok };
      if (typeof Blob !== 'undefined' && value instanceof Blob) return `[Blob ${value.type || 'unknown'} ${value.size} bytes]`;
      if (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) return `[ArrayBuffer ${value.byteLength} bytes]`;
      if (ArrayBuffer.isView(value)) return `[${value.constructor.name} ${value.byteLength} bytes]`;
      if (depth > 2) return `[${Object.prototype.toString.call(value)}]`;
      if (typeof value === 'object') {
        if (seen.has(value)) return '[Circular]';
        seen.add(value);
        if (Array.isArray(value)) return value.slice(0, 16).map(v => safeSerialize(v, depth + 1, seen));
        const out = {};
        for (const key of Object.keys(value).slice(0, 24)) out[key] = safeSerialize(value[key], depth + 1, seen);
        return out;
      }
      return truncate(String(value));
    } catch (error) {
      return `[No read: ${error.message}]`;
    }
  }

  function bodySummary(body) {
    if (body == null) return { present: false };
    if (typeof body === 'string') return { present: true, type: 'string', length: body.length, preview: truncate(body, 300) };
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) return { present: true, type: 'URLSearchParams', preview: truncate(body.toString(), 300) };
    if (typeof FormData !== 'undefined' && body instanceof FormData) return { present: true, type: 'FormData', fields: Array.from(body.keys()).slice(0, 20) };
    if (typeof Blob !== 'undefined' && body instanceof Blob) return { present: true, type: `Blob:${body.type || 'unknown'}`, length: body.size };
    if (typeof ArrayBuffer !== 'undefined' && body instanceof ArrayBuffer) return { present: true, type: 'ArrayBuffer', length: body.byteLength };
    if (ArrayBuffer.isView(body)) return { present: true, type: body.constructor.name, length: body.byteLength };
    return { present: true, type: Object.prototype.toString.call(body) };
  }

  function inspectUrl(rawUrl) {
    const result = { raw: truncate(rawUrl, 500), protocol: null, host: null, port: null, isLocal: false, isPrivateNetwork: false, isExtension: false, portLabel: null, risk: 'normal' };
    try {
      const url = new URL(String(rawUrl), location.href);
      const host = url.hostname.toLowerCase();
      const port = Number(url.port || (url.protocol === 'https:' || url.protocol === 'wss:' ? 443 : url.protocol === 'http:' || url.protocol === 'ws:' ? 80 : 0));
      const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0' || host === '::1' || host === '[::1]';
      const isPrivate = isLocal || /^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) || /^169\.254\./.test(host);
      const isExtension = url.protocol === 'chrome-extension:' || url.protocol === 'moz-extension:' || url.protocol === 'safari-extension:';
      result.protocol = url.protocol;
      result.host = host;
      result.port = port || null;
      result.isLocal = isLocal;
      result.isPrivateNetwork = isPrivate;
      result.isExtension = isExtension;
      result.portLabel = sensitivePorts.get(port) || null;
      result.risk = isExtension || isLocal || sensitivePorts.has(port) ? 'high' : isPrivate ? 'medium' : 'normal';
    } catch (_) {}
    return result;
  }

  function shouldAddStack(kind, severity) {
    if (kind === 'console') return false;
    return severity !== 'info' || kind === 'code' || kind === 'network' || kind === 'extension';
  }

  function flushEvents() {
    flushTimer = 0;
    if (!pendingEvents.length) return;
    if (droppedLowRisk > 0) {
      pendingEvents.unshift({
        ts: nowIso(), href: truncate(location.href, 500), frame: window.top === window ? 'top' : 'iframe',
        kind: 'system', operation: 'low-risk-events-dropped', severity: 'warn',
        details: { count: droppedLowRisk, note: 'The page was very busy. Some low risk events were skipped.' }, stack: []
      });
      droppedLowRisk = 0;
    }
    const batch = pendingEvents.splice(0, MAX_BATCH);
    try {
      originals.postMessage({ [EVENT_MARKER]: true, events: batch }, '*');
    } catch (_) {}
    if (pendingEvents.length) scheduleFlush();
  }

  function scheduleFlush() {
    if (flushTimer) return;
    flushTimer = originals.setTimeout(flushEvents, FLUSH_MS);
  }

  function emit(kind, operation, details = {}, severity = 'info') {
    if (!recording) return;
    try {
      if (pendingEvents.length >= MAX_QUEUE && severity === 'info' && kind !== 'network' && kind !== 'code') {
        droppedLowRisk++;
        return;
      }

      let eventDetails = details && typeof details === 'object' ? { ...details } : { value: details };
      const rawStack = shouldAddStack(kind, severity) ? getStack() : [];

      if ((kind === 'network' || kind === 'extension' || kind === 'code') && rawStack.length) {
        const source = analyzeStack(rawStack);
        eventDetails.source = source;
        if ((kind === 'network' || kind === 'extension') && source.suspicious && severity !== 'error') {
          severity = 'high';
        }
      }

      if (kind === 'code') {
        const source = eventDetails.source;
        const indicators = eventDetails?.obfuscation?.indicators || [];
        if (source?.bestSource && (eventDetails?.obfuscation?.suspicious || operation === 'atob.large' || operation === 'TextDecoder.decode')) {
          rememberObfuscatedSource(source.bestSource, indicators.length ? indicators : [operation]);
        }
      }

      const phase = pagePhaseSnapshot();
      const event = {
        ts: nowIso(),
        pageElapsedMs: elapsedMs(),
        href: truncate(location.href, 500),
        frame: window.top === window ? 'top' : 'iframe',
        pagePhase: phase.phase,
        beforeDomContentLoaded: phase.beforeDomContentLoaded,
        beforeWindowLoad: phase.beforeWindowLoad,
        firstPaintMs: phase.firstPaintMs,
        firstContentfulPaintMs: phase.firstContentfulPaintMs,
        kind,
        operation,
        severity,
        details: safeSerialize({ ...eventDetails, pagePhase: phase }),
        stack: rawStack
      };
      pendingEvents.push(event);
      if (pendingEvents.length >= MAX_BATCH) flushEvents();
      else scheduleFlush();
    } catch (_) {}
  }

  window.addEventListener('pagehide', flushEvents, { capture: true });

  window.addEventListener('message', event => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data[CONTROL_MARKER] !== true) return;
    if (data.command === 'setRecording') {
      recording = data.enabled !== false;
      emit('system', 'recording-state', { enabled: recording }, 'info');
    }
  });

  function consentActionFromText(text) {
    const s = String(text || '').replace(/\s+/g, ' ').trim().toLowerCase();
    if (!s) return '';
    if (/\b(reject|decline|deny|disable|necessary only|essential only|reject all|decline all)\b/.test(s) || /nur das notwendige|ablehnen|alle ablehnen/i.test(s)) return 'rejected';
    if (/\b(accept|agree|allow all|accept all|allow cookies|enable all)\b/.test(s) || /alle cookies akzeptieren|akzeptieren/i.test(s)) return 'accepted';
    if (/\b(customize|settings|preferences|manage|options|privacy settings)\b/.test(s) || /einstellungen|anpassen/i.test(s)) return 'custom';
    return '';
  }

  try {
    document.addEventListener('click', event => {
      const target = event.target;
      const el = target && target.closest ? target.closest('button, a, input, [role=button]') : target;
      if (!el) return;
      const label = truncate(el.innerText || el.value || el.getAttribute?.('aria-label') || el.getAttribute?.('title') || '', 180);
      const action = consentActionFromText(label);
      if (!action) return;
      emit('consent', 'consent.action', { action, label, tag: el.tagName || 'unknown' }, 'info');
    }, true);
  } catch (error) { emit('hook-error', 'consent-click', { message: error.message }, 'warn'); }



  function observeResourceTiming() {
    try {
      const seen = new Set();
      const scan = list => {
        for (const entry of list || []) {
          if (!entry || !entry.name || seen.has(entry.name)) continue;
          if (!['script', 'fetch', 'xmlhttprequest'].includes(entry.initiatorType)) continue;
          seen.add(entry.name);
          const info = inspectUrl(entry.name);
          if (entry.initiatorType === 'script') {
            emit('resource', 'resource.script', {
              name: info,
              duration: Math.round(entry.duration || 0),
              startTime: Math.round(entry.startTime || 0),
              renderBlockingStatus: typeof entry.renderBlockingStatus === 'string' ? entry.renderBlockingStatus : 'unknown'
            }, info.risk === 'high' ? 'warn' : 'info');
          }
        }
      };
      if (performance?.getEntriesByType) {
        scan(performance.getEntriesByType('resource'));
      }
      if (typeof PerformanceObserver === 'function') {
        const observer = new PerformanceObserver(list => scan(list.getEntries()));
        observer.observe({ entryTypes: ['resource'] });
      }
    } catch (_) {}
  }

  function wrapFunction(target, key, wrapperFactory) {
    try {
      if (!target || typeof target[key] !== 'function') return;
      const original = target[key];
      const wrapped = wrapperFactory(original);
      Object.defineProperty(wrapped, 'name', { value: original.name || key, configurable: true });
      target[key] = wrapped;
      originals[key] = original;
    } catch (error) {
      emit('hook-error', key, { message: error.message }, 'warn');
    }
  }

  observeResourceTiming();

  // Dynamic code execution and obfuscation markers
  wrapFunction(window, 'eval', original => function(code) {
    const text = String(code ?? '');
    const obfuscation = detectObfuscationText(text);
    emit('code', 'eval', { length: text.length, preview: truncate(text), type: typeof code, obfuscation }, 'high');
    return original.call(this, code);
  });

  try {
    const OriginalFunction = window.Function;
    const WrappedFunction = function(...args) {
      const body = args.length ? String(args[args.length - 1]) : '';
      const obfuscation = detectObfuscationText(body);
      emit('code', 'Function', { parameterCount: Math.max(0, args.length - 1), bodyLength: body.length, bodyPreview: truncate(body), obfuscation }, 'high');
      return OriginalFunction.apply(this, args);
    };
    WrappedFunction.prototype = OriginalFunction.prototype;
    Object.setPrototypeOf(WrappedFunction, OriginalFunction);
    window.Function = WrappedFunction;
    originals.Function = OriginalFunction;
  } catch (error) {
    emit('hook-error', 'Function', { message: error.message }, 'warn');
  }

  wrapFunction(window, 'atob', original => function(input) {
    const text = String(input ?? '');
    const obfuscation = detectObfuscationText(text);
    if (text.length >= 180 || obfuscation.suspicious) {
      emit('code', 'atob.large', { length: text.length, preview: truncate(text, 180), obfuscation: { suspicious: true, indicators: [...new Set(['atob-big-base64', ...obfuscation.indicators])] } }, 'warn');
    }
    return original.call(this, input);
  });

  try {
    if (typeof TextDecoder !== 'undefined' && TextDecoder.prototype?.decode) {
      const originalDecode = TextDecoder.prototype.decode;
      TextDecoder.prototype.decode = function(input, options) {
        const size = input?.byteLength || input?.length || 0;
        if (size >= 80) {
          emit('code', 'TextDecoder.decode', { inputType: input?.constructor?.name || 'unknown', length: size, obfuscation: { suspicious: true, indicators: ['TextDecoder', 'binary-string-decode'] } }, 'warn');
        }
        return originalDecode.call(this, input, options);
      };
    }
  } catch (error) {
    emit('hook-error', 'TextDecoder.decode', { message: error.message }, 'warn');
  }

  try {
    if (typeof Uint8Array !== 'undefined' && typeof Uint8Array.from === 'function') {
      const originalUint8From = Uint8Array.from;
      Uint8Array.from = function(source, mapFn, thisArg) {
        const size = source?.length || source?.byteLength || 0;
        const mapText = typeof mapFn === 'function' ? Function.prototype.toString.call(mapFn) : '';
        const indicators = ['Uint8Array.from'];
        if (/charCodeAt\s*\(/.test(mapText)) indicators.push('charCodeAt');
        if (/\^|xor/i.test(mapText)) indicators.push('xor-like');
        if (size >= 80 || indicators.length > 1) {
          emit('code', 'Uint8Array.from', {
            inputType: source?.constructor?.name || typeof source,
            length: size,
            mapper: mapText ? truncate(mapText, 180) : '',
            obfuscation: { suspicious: true, indicators }
          }, 'warn');
        }
        return originalUint8From.call(this, source, mapFn, thisArg);
      };
    }
  } catch (error) {
    emit('hook-error', 'Uint8Array.from', { message: error.message }, 'warn');
  }

  // Timers
  wrapFunction(window, 'setTimeout', original => function(callback, delay, ...args) {
    emit('timer', 'setTimeout', { delay, callback: typeof callback === 'string' ? truncate(callback, 500) : `[Function ${callback?.name || 'anonymous'}]`, stringCallback: typeof callback === 'string' }, typeof callback === 'string' ? 'high' : 'info');
    return original.call(this, callback, delay, ...args);
  });

  wrapFunction(window, 'setInterval', original => function(callback, delay, ...args) {
    emit('timer', 'setInterval', { delay, callback: typeof callback === 'string' ? truncate(callback, 500) : `[Function ${callback?.name || 'anonymous'}]`, stringCallback: typeof callback === 'string' }, typeof callback === 'string' ? 'high' : 'info');
    return original.call(this, callback, delay, ...args);
  });

  // Network: fetch
  wrapFunction(window, 'fetch', original => function(input, init = undefined) {
    const inputUrl = typeof input === 'string' || input instanceof URL ? String(input) : input?.url;
    const method = init?.method || input?.method || 'GET';
    const urlInfo = inspectUrl(inputUrl);
    emit(urlInfo.isExtension ? 'extension' : 'network', 'fetch.request', {
      method, url: urlInfo, headers: headersToObject(init?.headers || input?.headers), body: bodySummary(init?.body)
    }, urlInfo.risk === 'high' ? 'high' : 'info');

    return original.apply(this, arguments).then(response => {
      emit('network', 'fetch.response', {
        method, url: inspectUrl(response.url || inputUrl), status: response.status, ok: response.ok, type: response.type, redirected: response.redirected
      }, response.ok ? 'info' : 'warn');
      return response;
    }, error => {
      emit('network', 'fetch.error', { method, url: inspectUrl(inputUrl), message: error?.message || String(error) }, 'error');
      throw error;
    });
  });

  // Network: XMLHttpRequest
  try {
    if (window.XMLHttpRequest?.prototype) {
      const proto = window.XMLHttpRequest.prototype;
      const open = proto.open;
      const send = proto.send;
      proto.open = function(method, url, ...rest) {
        const urlInfo = inspectUrl(url);
        this.__siLabXhr = { method: String(method || 'GET'), url: String(url || '') };
        emit(urlInfo.isExtension ? 'extension' : 'network', 'xhr.open', { method, url: urlInfo }, urlInfo.risk === 'high' ? 'high' : 'info');
        return open.call(this, method, url, ...rest);
      };
      proto.send = function(body) {
        const meta = this.__siLabXhr || { method: 'GET', url: '' };
        emit('network', 'xhr.send', { method: meta.method, url: inspectUrl(meta.url), body: bodySummary(body) }, inspectUrl(meta.url).risk === 'high' ? 'high' : 'info');
        try {
          this.addEventListener('loadend', () => {
            emit('network', 'xhr.response', { method: meta.method, url: inspectUrl(meta.url), status: this.status, responseURL: inspectUrl(this.responseURL || meta.url) }, this.status >= 400 ? 'warn' : 'info');
          }, { once: true });
        } catch (_) {}
        return send.call(this, body);
      };
      originals.xhrOpen = open;
      originals.xhrSend = send;
    }
  } catch (error) { emit('hook-error', 'XMLHttpRequest', { message: error.message }, 'warn'); }

  // Network: WebSocket
  try {
    if (typeof window.WebSocket === 'function') {
      const OriginalWebSocket = window.WebSocket;
      const WrappedWebSocket = function(url, protocols) {
        const urlInfo = inspectUrl(url);
        emit(urlInfo.isExtension ? 'extension' : 'network', 'WebSocket.create', { url: urlInfo, protocols: safeSerialize(protocols) }, urlInfo.risk === 'high' ? 'high' : 'info');
        const ws = protocols === undefined ? new OriginalWebSocket(url) : new OriginalWebSocket(url, protocols);
        const originalSend = ws.send;
        ws.send = function(data) {
          emit('network', 'WebSocket.send', { url: inspectUrl(url), data: bodySummary(data) }, inspectUrl(url).risk === 'high' ? 'high' : 'info');
          return originalSend.call(this, data);
        };
        try {
          ws.addEventListener('open', () => emit('network', 'WebSocket.open', { url: inspectUrl(url) }, 'info'));
          ws.addEventListener('close', event => emit('network', 'WebSocket.close', { url: inspectUrl(url), code: event.code, reason: truncate(event.reason, 180), clean: event.wasClean }, 'info'));
          ws.addEventListener('error', () => emit('network', 'WebSocket.error', { url: inspectUrl(url) }, 'error'));
          ws.addEventListener('message', event => emit('network', 'WebSocket.message', { url: inspectUrl(url), data: bodySummary(event.data) }, 'info'));
        } catch (_) {}
        return ws;
      };
      WrappedWebSocket.prototype = OriginalWebSocket.prototype;
      Object.setPrototypeOf(WrappedWebSocket, OriginalWebSocket);
      Object.defineProperty(WrappedWebSocket, 'CONNECTING', { value: OriginalWebSocket.CONNECTING });
      Object.defineProperty(WrappedWebSocket, 'OPEN', { value: OriginalWebSocket.OPEN });
      Object.defineProperty(WrappedWebSocket, 'CLOSING', { value: OriginalWebSocket.CLOSING });
      Object.defineProperty(WrappedWebSocket, 'CLOSED', { value: OriginalWebSocket.CLOSED });
      window.WebSocket = WrappedWebSocket;
      originals.WebSocket = OriginalWebSocket;
    }
  } catch (error) { emit('hook-error', 'WebSocket', { message: error.message }, 'warn'); }

  // DOM sinks
  wrapFunction(document, 'write', original => function(...args) {
    emit('dom', 'document.write', { length: args.join('').length, preview: truncate(args.join(''), 500) }, 'warn');
    return original.apply(this, args);
  });

  try {
    const proto = Element.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'innerHTML');
    if (desc?.set && desc?.get && desc.configurable) {
      Object.defineProperty(proto, 'innerHTML', {
        configurable: true,
        enumerable: desc.enumerable,
        get: function() { return desc.get.call(this); },
        set: function(value) {
          emit('dom', 'Element.innerHTML.set', { tag: this.tagName, length: String(value ?? '').length, preview: truncate(value, 500) }, 'warn');
          return desc.set.call(this, value);
        }
      });
    }
  } catch (error) { emit('hook-error', 'innerHTML', { message: error.message }, 'warn'); }

  function maybeExtensionUrl(value) {
    const info = inspectUrl(value);
    return info.isExtension ? info : null;
  }

  try {
    if (Element?.prototype?.setAttribute) {
      const original = Element.prototype.setAttribute;
      Element.prototype.setAttribute = function(name, value) {
        const attr = String(name || '').toLowerCase();
        if ((attr === 'src' || attr === 'href' || attr === 'action') && typeof value === 'string') {
          const info = maybeExtensionUrl(value);
          if (info) emit('extension', 'element.setAttribute', { tag: this.tagName, attr, targetUrl: info }, 'high');
        }
        return original.call(this, name, value);
      };
    }
  } catch (error) { emit('hook-error', 'Element.setAttribute', { message: error.message }, 'warn'); }

  function hookUrlProperty(proto, property, label) {
    try {
      const desc = Object.getOwnPropertyDescriptor(proto, property);
      if (!desc?.set || !desc?.get || !desc.configurable) return;
      Object.defineProperty(proto, property, {
        configurable: true,
        enumerable: desc.enumerable,
        get: function() { return desc.get.call(this); },
        set: function(value) {
          const urlInfo = inspectUrl(value);
          if (urlInfo.isExtension) {
            emit('extension', `${label}.${property}.set`, { targetUrl: urlInfo }, 'high');
          } else if (label === 'HTMLImageElement' && property === 'src' && urlInfo.raw) {
            emit('network', `${label}.${property}.set`, { targetUrl: urlInfo }, urlInfo.risk === 'high' ? 'high' : 'info');
          }
          return desc.set.call(this, value);
        }
      });
    } catch (error) { emit('hook-error', `${label}.${property}`, { message: error.message }, 'warn'); }
  }

  if (window.HTMLImageElement) hookUrlProperty(HTMLImageElement.prototype, 'src', 'HTMLImageElement');
  if (window.HTMLScriptElement) hookUrlProperty(HTMLScriptElement.prototype, 'src', 'HTMLScriptElement');
  if (window.HTMLIFrameElement) hookUrlProperty(HTMLIFrameElement.prototype, 'src', 'HTMLIFrameElement');
  if (window.HTMLLinkElement) hookUrlProperty(HTMLLinkElement.prototype, 'href', 'HTMLLinkElement');

  // Cookie
  try {
    const docProto = Document.prototype;
    const htmlDocProto = typeof HTMLDocument !== 'undefined' ? HTMLDocument.prototype : null;
    const cookieDesc = Object.getOwnPropertyDescriptor(docProto, 'cookie') || (htmlDocProto && Object.getOwnPropertyDescriptor(htmlDocProto, 'cookie'));
    if (cookieDesc?.get && cookieDesc?.set && cookieDesc.configurable) {
      Object.defineProperty(docProto, 'cookie', {
        configurable: true,
        enumerable: cookieDesc.enumerable,
        get: function() {
          emit('storage', 'document.cookie.get', {}, 'info');
          return cookieDesc.get.call(this);
        },
        set: function(value) {
          emit('storage', 'document.cookie.set', { value: truncate(value, 700) }, 'warn');
          return cookieDesc.set.call(this, value);
        }
      });
    }
  } catch (error) { emit('hook-error', 'document.cookie', { message: error.message }, 'warn'); }

  // Storage
  try {
    if (window.Storage?.prototype) {
      const proto = window.Storage.prototype;
      ['getItem', 'setItem', 'removeItem', 'clear', 'key'].forEach(method => {
        if (typeof proto[method] !== 'function') return;
        const original = proto[method];
        proto[method] = function(...args) {
          emit('storage', `Storage.${method}`, { storage: this === localStorage ? 'localStorage' : this === sessionStorage ? 'sessionStorage' : 'Storage', args: args.map(a => truncate(a, 500)) }, method === 'setItem' || method === 'clear' ? 'warn' : 'info');
          return original.apply(this, args);
        };
      });
    }
  } catch (error) { emit('hook-error', 'Storage', { message: error.message }, 'warn'); }

  // Browser/environment APIs
  try {
    if (navigator.sendBeacon) {
      const original = navigator.sendBeacon.bind(navigator);
      navigator.sendBeacon = function(url, data) {
        const urlInfo = inspectUrl(url);
        emit(urlInfo.isExtension ? 'extension' : 'network', 'navigator.sendBeacon', { url: urlInfo, data: bodySummary(data) }, urlInfo.risk === 'high' ? 'high' : 'info');
        return original(url, data);
      };
    }
  } catch (error) { emit('hook-error', 'sendBeacon', { message: error.message }, 'warn'); }

  try {
    if (navigator.geolocation) {
      wrapFunction(navigator.geolocation, 'getCurrentPosition', original => function(success, error, options) {
        emit('permission', 'geolocation.getCurrentPosition', { options: safeSerialize(options) }, 'warn');
        return original.call(this, success, error, options);
      });
      wrapFunction(navigator.geolocation, 'watchPosition', original => function(success, error, options) {
        emit('permission', 'geolocation.watchPosition', { options: safeSerialize(options) }, 'warn');
        return original.call(this, success, error, options);
      });
    }
  } catch (error) { emit('hook-error', 'geolocation', { message: error.message }, 'warn'); }

  try {
    if (navigator.mediaDevices?.getUserMedia) {
      const original = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
      navigator.mediaDevices.getUserMedia = function(constraints) {
        emit('permission', 'mediaDevices.getUserMedia', { constraints: safeSerialize(constraints) }, 'warn');
        return original(constraints);
      };
    }
  } catch (error) { emit('hook-error', 'mediaDevices', { message: error.message }, 'warn'); }

  try {
    if (navigator.clipboard) {
      ['readText', 'writeText', 'read', 'write'].forEach(method => {
        if (typeof navigator.clipboard[method] !== 'function') return;
        const original = navigator.clipboard[method].bind(navigator.clipboard);
        navigator.clipboard[method] = function(...args) {
          emit('permission', `clipboard.${method}`, { args: args.map(a => safeSerialize(a)) }, 'warn');
          return original(...args);
        };
      });
    }
  } catch (error) { emit('hook-error', 'clipboard', { message: error.message }, 'warn'); }

  try {
    if (navigator.serviceWorker?.register) {
      const original = navigator.serviceWorker.register.bind(navigator.serviceWorker);
      navigator.serviceWorker.register = function(scriptURL, options) {
        emit('worker', 'serviceWorker.register', { scriptURL: truncate(scriptURL), options: safeSerialize(options) }, 'warn');
        return original(scriptURL, options);
      };
    }
  } catch (error) { emit('hook-error', 'serviceWorker', { message: error.message }, 'warn'); }

  try {
    if (typeof window.Worker === 'function') {
      const OriginalWorker = window.Worker;
      window.Worker = function(scriptURL, options) {
        emit('worker', 'Worker', { scriptURL: truncate(scriptURL), options: safeSerialize(options) }, 'info');
        return new OriginalWorker(scriptURL, options);
      };
      window.Worker.prototype = OriginalWorker.prototype;
      Object.setPrototypeOf(window.Worker, OriginalWorker);
    }
  } catch (error) { emit('hook-error', 'Worker', { message: error.message }, 'warn'); }

  try {
    if (typeof window.SharedWorker === 'function') {
      const OriginalSharedWorker = window.SharedWorker;
      window.SharedWorker = function(scriptURL, options) {
        emit('worker', 'SharedWorker', { scriptURL: truncate(scriptURL), options: safeSerialize(options) }, 'info');
        return new OriginalSharedWorker(scriptURL, options);
      };
      window.SharedWorker.prototype = OriginalSharedWorker.prototype;
      Object.setPrototypeOf(window.SharedWorker, OriginalSharedWorker);
    }
  } catch (error) { emit('hook-error', 'SharedWorker', { message: error.message }, 'warn'); }

  try {
    const push = history.pushState;
    history.pushState = function(state, title, url) {
      emit('navigation', 'history.pushState', { url: truncate(url), state: safeSerialize(state) }, 'info');
      return push.apply(this, arguments);
    };
    const replace = history.replaceState;
    history.replaceState = function(state, title, url) {
      emit('navigation', 'history.replaceState', { url: truncate(url), state: safeSerialize(state) }, 'info');
      return replace.apply(this, arguments);
    };
  } catch (error) { emit('hook-error', 'history', { message: error.message }, 'warn'); }

  try {
    if (crypto?.getRandomValues) {
      const original = crypto.getRandomValues.bind(crypto);
      crypto.getRandomValues = function(array) {
        emit('crypto', 'crypto.getRandomValues', { type: array?.constructor?.name, length: array?.length, byteLength: array?.byteLength }, 'info');
        return original(array);
      };
    }
  } catch (error) { emit('hook-error', 'crypto.getRandomValues', { message: error.message }, 'warn'); }

  // Console hook is OFF by default.
  // Reason: ad SDKs and error trackers often use console methods.
  // A wrapper can put page errors in the extension stack trace.
  // This keeps Chrome extension error page clean on busy ad pages.

  emit('system', 'installed', { version: '0.40.10', userAgent: navigator.userAgent, href: location.href }, 'info');
})();
