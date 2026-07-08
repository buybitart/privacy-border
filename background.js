const MAX_MEMORY_LOGS_PER_TAB = 5000;
const MAX_PERSISTED_LOGS_PER_TAB = 1500;
const MAX_ALERT_REPORTS_PER_TAB = 10;
const ALERT_DEBOUNCE_MS = 60000;

const WATCHED_PORTS = new Map([
  [135, 'RPC'],
  [3389, 'RDP'],
  [5900, 'VNC'],
  [5901, 'VNC'],
  [7070, 'XMPP/AnyDesk'],
  [49664, 'unknown']
]);

let enabled = true;
const logsByTab = new Map();
const recentAlerts = new Map();

chrome.storage.local.get({ enabled: true }).then(items => {
  enabled = items.enabled !== false;
}).catch(() => {});

function storageKey(tabId) { return `pb_logs_${tabId}`; }
function oldStorageKey(tabId) { return `si_logs_${tabId}`; }
function reportKey(tabId) { return `pb_reports_${tabId}`; }
function normalizeTabId(sender) { return sender?.tab?.id ?? -1; }
function safeHost(url) { try { return new URL(url || '').hostname || 'page'; } catch (_) { return 'page'; } }
function safePageUrl(sender, fallback = '') { return sender?.tab?.url || sender?.url || fallback || ''; }
function safePageHost(sender, fallback = '') { return safeHost(safePageUrl(sender, fallback)); }
function logPageHost(log) { return log?.pageHost || safeHost(log?.pageUrl || log?.url || log?.href || log?.host || ''); }
function latestLogPageHost(logs) {
  for (let i = (logs || []).length - 1; i >= 0; i -= 1) {
    const host = logPageHost(logs[i]);
    if (host && host !== 'page') return host;
  }
  return '';
}
async function resetTabProof(tabId) {
  logsByTab.set(tabId, []);
  recentAlerts.delete(`${tabId}:user-profiling-pattern`);
  await chrome.storage.local.remove([storageKey(tabId), oldStorageKey(tabId), reportKey(tabId)]).catch(() => {});
  if (tabId >= 0) {
    await chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
    await chrome.action.setIcon({ tabId, path: actionIconPaths('none') }).catch(() => {});
    await chrome.action.setTitle({ tabId, title: 'Privacy Border' }).catch(() => {});
  }
}
function percent(part, total) { return total ? `${((part / total) * 100).toFixed(2)}%` : '0.00%'; }

function riskLevelMeta(level) {
  const normalized = String(level || 'none').toLowerCase();
  const map = {
    critical: {
      level: 'critical', label: 'Critical', badge: '', color: 'orange', colorHex: '#f57c00', textColor: '#000000',
      meaning: 'Critical signal. Strong local or device profiling pattern needs urgent review.'
    },
    high: {
      level: 'high', label: 'High', badge: '', color: 'red', colorHex: '#d32f2f', textColor: '#ffffff',
      meaning: 'High signal. Strong privacy-sensitive browser behavior was observed.'
    },
    medium: {
      level: 'medium', label: 'Medium', badge: '', color: 'yellow', colorHex: '#ffd54a', textColor: '#000000',
      meaning: 'Medium signal. Several privacy-sensitive browser API groups were observed.'
    },
    low: {
      level: 'low', label: 'Low', badge: '', color: 'green', colorHex: '#2e7d32', textColor: '#ffffff',
      meaning: 'Low signal. One weak privacy signal was observed.'
    },
    info: {
      level: 'info', label: 'Info', badge: '', color: 'green', colorHex: '#2e7d32', textColor: '#ffffff',
      meaning: 'Informational signal. Review only if it repeats or appears with other signals.'
    },
    none: {
      level: 'none', label: 'None', badge: '', color: 'none', colorHex: '#ffffff', textColor: '#000000',
      meaning: 'No active privacy alert.'
    }
  };
  return map[normalized] || map.none;
}



function actionIconPaths(level = 'none') {
  const normalized = String(level || 'none').toLowerCase();
  const suffix = ['low', 'medium', 'high', 'critical'].includes(normalized) ? `-${normalized}` : '';
  return {
    16: `icons/icon16${suffix}.png`,
    32: `icons/icon32${suffix}.png`,
    48: `icons/icon48${suffix}.png`,
    128: `icons/icon128${suffix}.png`
  };
}

function riskLevelFromProofDetails(proofDetails, fallback = 'low') {
  // Use the main alert level first.
  // This keeps the Chrome badge, popup status, and top report color aligned.
  // Proof strength can still be higher as technical context, but it must not
  // silently override the alert level shown to the user.
  return proofDetails?.alertLevel ||
    proofDetails?.alert?.details?.riskLevel?.level ||
    proofDetails?.earlyExecution?.level ||
    proofDetails?.proofStrength?.level ||
    proofDetails?.privacyImpact?.level ||
    fallback;
}


const SYSTEM_INTERCEPTOR_SIGNAL_LEVELS = {
  high: ['eval', 'Function'],
  medium: ['document.write', 'Element.innerHTML.set', 'crypto.getRandomValues', 'performance.mark', 'performance.measure', 'window.open', 'window.postMessage'],
  low: ['setTimeout', 'setInterval', 'xhr.open', 'xhr.send', 'xhr.response', 'fetch.request', 'fetch.response', 'navigator.sendBeacon', 'WebSocket.create', 'WebSocket.send', 'Storage.getItem', 'Storage.setItem', 'Storage.removeItem', 'Storage.clear', 'geolocation.getCurrentPosition', 'geolocation.watchPosition', 'mediaDevices.getUserMedia', 'clipboard.readText', 'clipboard.writeText', 'history.pushState', 'history.replaceState', 'resource.script', 'HTMLImageElement.src.set', 'HTMLScriptElement.src.set', 'Element.setAttribute']
};

function systemInterceptorSignalSeverity(log) {
  const op = String(log?.operation || '');
  if (SYSTEM_INTERCEPTOR_SIGNAL_LEVELS.high.includes(op)) return 'high';
  if (SYSTEM_INTERCEPTOR_SIGNAL_LEVELS.medium.includes(op)) return 'medium';
  if (SYSTEM_INTERCEPTOR_SIGNAL_LEVELS.low.includes(op)) return 'low';
  if (op.startsWith('Storage.')) return 'low';
  if (op.startsWith('WebSocket.')) return 'low';
  if (op.startsWith('console.')) return 'low';
  if (op.startsWith('MutationObserver') || op.startsWith('IntersectionObserver') || op.startsWith('ResizeObserver')) return 'low';
  return 'none';
}

function isStrongHighSignal(log) {
  const op = String(log?.operation || '');
  if (!['eval', 'Function'].includes(op)) return false;
  const d = log?.details || {};
  const code = String(d.code || d.body || d.value || d.sample || '');
  const payloadLength = Number(d.payloadLength || d.length || code.length || 0);
  const indicators = indicatorList(log).join(' ');
  if (/long-base64|atob-big-base64|TextDecoder|Uint8Array|charCodeAt|xor|hex-index|switch-decoder|short-name-functions|binary-string-decode/i.test(indicators)) return true;
  if (payloadLength >= 120) return true;
  if (/atob\s*\(|TextDecoder|Uint8Array|charCodeAt|fromCharCode|\^|0x[0-9a-f]{2}/i.test(code) && payloadLength >= 40) return true;
  return false;
}

function buildSignalSeveritySummary(logs) {
  const items = (logs || []).filter(log => log && log.kind !== 'system' && log.kind !== 'hook-error').map(log => ({
    operation: log.operation || '',
    level: systemInterceptorSignalSeverity(log),
    sourceHost: pickSourceHost(log),
    strongHigh: isStrongHighSignal(log)
  })).filter(x => x.level !== 'none');
  const counts = { high: 0, medium: 0, low: 0, strongHigh: 0 };
  const operations = { high: new Set(), medium: new Set(), low: new Set(), strongHigh: new Set() };
  const hosts = { high: new Set(), medium: new Set(), low: new Set(), strongHigh: new Set() };
  for (const item of items) {
    counts[item.level] += 1;
    operations[item.level].add(String(item.operation || ''));
    if (item.sourceHost && item.sourceHost !== 'unknown') hosts[item.level].add(item.sourceHost);
    if (item.strongHigh) {
      counts.strongHigh += 1;
      operations.strongHigh.add(String(item.operation || ''));
      if (item.sourceHost && item.sourceHost !== 'unknown') hosts.strongHigh.add(item.sourceHost);
    }
  }
  const highest = counts.high ? 'high' : counts.medium ? 'medium' : counts.low ? 'low' : 'none';
  const toList = obj => Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, [...v].filter(Boolean).sort()]));
  return {
    model: 'System-Interceptor.html signal severity map',
    note: 'Single API severity follows System-Interceptor.html. Final alert level is based on combined privacy context.',
    counts,
    highestSingleSignal: highest,
    operations: toList(operations),
    sourceHosts: toList(hosts),
    mapping: {
      high: 'eval(), Function()',
      medium: 'document.write, innerHTML, crypto, window.open, postMessage',
      low: 'timers, XHR/fetch, WebSocket, storage, navigator, ES/runtime support APIs'
    }
  };
}

function combinedPrivacyLevelFromSignals({ beforeConsent = false, hasPortScan = false, runtimeDecode = 0, cookies = 0, storage = 0, http = 0, ws = 0, images = 0, timers = 0, dynamicCode = 0, localNetwork = 0, ports = 0, extensions = 0, earlyScriptLoads = 0, signalSeverity = null } = {}) {
  const strongHigh = Number(signalSeverity?.counts?.strongHigh || 0);
  const highSignals = Number(signalSeverity?.counts?.high || 0);
  const mediumSignals = Number(signalSeverity?.counts?.medium || 0);
  const lowSignals = Number(signalSeverity?.counts?.low || 0);
  const privacyGroupCount = [runtimeDecode, cookies, storage, http, images, timers, dynamicCode].filter(Boolean).length;
  const strongExtended = Boolean(localNetwork || ports || extensions);
  if (hasPortScan && beforeConsent && (ws || localNetwork || extensions) && (runtimeDecode || dynamicCode)) return 'critical';
  if (strongExtended && beforeConsent && (runtimeDecode || cookies || storage || http || dynamicCode)) return 'high';
  if (ws && beforeConsent && (runtimeDecode || cookies || storage || http || dynamicCode)) return 'high';
  if (strongHigh && beforeConsent && privacyGroupCount >= 2) return 'high';
  if (privacyGroupCount >= 2 || (highSignals && (runtimeDecode || cookies || storage || http)) || (mediumSignals && privacyGroupCount >= 1)) return 'medium';
  if (privacyGroupCount === 1 || highSignals || mediumSignals || lowSignals || earlyScriptLoads) return 'low';
  return 'none';
}

async function loadPersistedLogs(tabId) {
  const key = storageKey(tabId);
  const oldKey = oldStorageKey(tabId);
  const data = await chrome.storage.local.get({ [key]: null, [oldKey]: [] });
  if (Array.isArray(data[key])) return data[key];
  return Array.isArray(data[oldKey]) ? data[oldKey] : [];
}

async function getLogs(tabId) {
  if (logsByTab.has(tabId)) return logsByTab.get(tabId);
  const persisted = await loadPersistedLogs(tabId);
  logsByTab.set(tabId, persisted);
  return persisted;
}

async function persistLogs(tabId, logs) {
  await chrome.storage.local.set({ [storageKey(tabId)]: logs.slice(-MAX_PERSISTED_LOGS_PER_TAB) }).catch(() => {});
}

async function loadReports(tabId) {
  const data = await chrome.storage.local.get({ [reportKey(tabId)]: [] });
  return Array.isArray(data[reportKey(tabId)]) ? data[reportKey(tabId)] : [];
}

async function persistReport(tabId, report) {
  const reports = await loadReports(tabId);
  reports.unshift(report);
  await chrome.storage.local.set({ [reportKey(tabId)]: reports.slice(0, MAX_ALERT_REPORTS_PER_TAB) }).catch(() => {});
}

function extractUrlInfo(log) {
  const d = log?.details || {};
  const list = [d.url, d.responseURL, d.targetUrl, d.request, d.scriptURL, d.name];
  for (const x of list) {
    if (x && typeof x === 'object' && ('host' in x || 'raw' in x || 'port' in x)) return x;
  }
  return null;
}

function isWebSocket(log) { return log?.operation === 'WebSocket.create'; }
function isHttpRequest(log) { return log?.kind === 'network' && ['fetch.request', 'xhr.open', 'navigator.sendBeacon'].includes(log.operation); }
function isImageRequest(log) { return log?.kind === 'network' && String(log.operation || '') === 'HTMLImageElement.src.set'; }
function isConsoleCall(log) { return log?.kind === 'console' || String(log?.operation || '').startsWith('console.'); }
function isCookie(log) { return log?.kind === 'storage' && String(log.operation || '').startsWith('document.cookie'); }
function isCookieSet(log) { return log?.operation === 'document.cookie.set'; }
function isExtensionTry(log) {
  const info = extractUrlInfo(log);
  return log?.kind === 'extension' || Boolean(info?.isExtension);
}
function isProfileAlert(log) { return log?.kind === 'analysis' && log?.operation === 'user-profiling-pattern'; }
function isPackedSignal(log) {
  if (log?.kind !== 'code') return false;
  const op = String(log.operation || '');
  const d = log.details || {};
  const indicators = [
    ...(Array.isArray(d.obfuscation?.indicators) ? d.obfuscation.indicators : []),
    ...(Array.isArray(d.source?.indicators) ? d.source.indicators : [])
  ].join(' ');
  return ['atob.large', 'TextDecoder.decode', 'Uint8Array.from'].includes(op) ||
    (['eval', 'Function'].includes(op) && /Base64|long-base64|Uint8Array|TextDecoder|xor|charCodeAt|hex-index|switch-decoder|short-name-functions/i.test(indicators));
}
function isExternalScriptResource(log) {
  if (log?.operation !== 'resource.script') return false;
  const info = extractUrlInfo(log);
  return Boolean(info?.host && info.host !== safeHost(log?.href || ''));
}

function isEarlyExternalScriptResource(log) {
  if (!isExternalScriptResource(log)) return false;
  const startTime = Number(log?.details?.startTime || 0);
  return Number.isFinite(startTime) && startTime <= 3500;
}
function isStorageOperation(log) {
  return log?.kind === 'storage' && String(log.operation || '').startsWith('Storage.');
}
function isLocalNetworkEvent(log) {
  const info = extractUrlInfo(log);
  return Boolean(info && (info.isLocal || info.isPrivateNetwork));
}
function isTargetPortEvent(log) {
  const info = extractUrlInfo(log);
  return Boolean(info?.port && WATCHED_PORTS.has(Number(info.port)) && (info.isLocal || info.isPrivateNetwork));
}
function eventTime(log) {
  const t = Date.parse(log?.ts || '');
  return Number.isFinite(t) ? t : 0;
}

function collectPorts(logs) {
  const map = new Map();
  for (const log of logs) {
    const info = extractUrlInfo(log);
    if (!info?.port) continue;
    const port = Number(info.port);
    if (!Number.isFinite(port)) continue;
    if (!info.isLocal && !info.isPrivateNetwork && !WATCHED_PORTS.has(port)) continue;
    const key = String(port);
    const old = map.get(key) || { port, label: info.portLabel || WATCHED_PORTS.get(port) || 'unknown', count: 0, localCount: 0, privateCount: 0 };
    old.count += 1;
    if (info.isLocal) old.localCount += 1;
    if (info.isLocal || info.isPrivateNetwork) old.privateCount += 1;
    old.label = info.portLabel || WATCHED_PORTS.get(port) || old.label;
    map.set(key, old);
  }
  return [...map.values()].sort((a, b) => a.port - b.port);
}

function detectPortScan(logs) {
  const events = [];
  for (const log of logs) {
    const info = extractUrlInfo(log);
    if (!info?.port) continue;
    const port = Number(info.port);
    if (!Number.isFinite(port)) continue;
    if (!info.isLocal && !info.isPrivateNetwork && !WATCHED_PORTS.has(port)) continue;
    events.push({ ts: eventTime(log), port, watched: WATCHED_PORTS.has(port) });
  }
  events.sort((a, b) => a.ts - b.ts);
  let bestUniquePorts = 0;
  let bestWatchedPorts = 0;
  for (let i = 0; i < events.length; i++) {
    const p = new Set();
    const w = new Set();
    for (let j = i; j < events.length; j++) {
      if (events[i].ts && events[j].ts && events[j].ts - events[i].ts > 12000) break;
      p.add(events[j].port);
      if (events[j].watched) w.add(events[j].port);
    }
    bestUniquePorts = Math.max(bestUniquePorts, p.size);
    bestWatchedPorts = Math.max(bestWatchedPorts, w.size);
  }
  return {
    eventCount: events.length,
    uniquePortsInWindow: bestUniquePorts,
    watchedPortsInWindow: bestWatchedPorts,
    detected: bestWatchedPorts >= 2 || bestUniquePorts >= 4
  };
}

function collectTimerDelays(logs) {
  const map = new Map();
  for (const log of logs) {
    if (log?.operation !== 'setTimeout' && log?.operation !== 'setInterval') continue;
    const delay = Number(log.details?.delay || 0);
    if (Number.isFinite(delay)) map.set(delay, (map.get(delay) || 0) + 1);
  }
  return map;
}

function parseCookieExpire(log) {
  const value = String(log?.details?.value || '');
  const ts = log?.ts ? new Date(log.ts) : new Date();
  const expires = value.match(/(?:^|;)\s*expires=([^;]+)/i);
  if (expires) {
    const date = new Date(expires[1].trim());
    if (!Number.isNaN(date.getTime())) return date;
  }
  const maxAge = value.match(/(?:^|;)\s*max-age=(-?\d+)/i);
  if (maxAge) {
    const seconds = Number(maxAge[1]);
    if (Number.isFinite(seconds)) return new Date(ts.getTime() + seconds * 1000);
  }
  return null;
}

function hasCookieProfilePattern(log) {
  const v = String(log?.details?.value || '');
  return /\d{12,}_[a-f0-9]{6,16}_[a-f0-9]{6,16}_[a-f0-9]{24,40}_[A-Za-z0-9+/=_-]{20,}/i.test(v);
}

function normalizeSourceFile(source) {
  let text = cleanLine(String(source || '')).trim();
  if (!text || text === 'unknown') return 'unknown';
  text = text.replace(/^at\s+/i, '');
  const match = text.match(/((?:https?|file|blob):\/\/[^\s)]+|\/\/[^\s)]+|\/[^\s)]*?\.js[^\s)]*)/i);
  let out = match ? match[1] : text;
  out = out.replace(/:\d+:\d+$/, '').replace(/:\d+$/, '');
  out = out.replace(/^at\s+/i, '').trim();
  return out || 'unknown';
}

function isOwnExtensionSource(source) {
  const s = String(source || '').toLowerCase();
  return /chrome-extension:\/\//i.test(s) || /moz-extension:\/\//i.test(s) ||
    /(^|\/)(page_hook|bridge|background|popup)\.js(?:[?#].*)?$/i.test(s) ||
    /\/\/[a-z]{16,64}\/(page_hook|bridge|background|popup)\.js(?:[?#].*)?$/i.test(s);
}

function urlTextFromInfo(info) {
  return cleanLine(info?.raw || info?.href || info?.url || info?.targetUrl || info?.scriptURL || info?.name || '');
}

function sourceForResourceLog(log, info = extractUrlInfo(log)) {
  if (log?.operation !== 'resource.script') return '';
  const raw = urlTextFromInfo(info);
  const src = normalizeSourceFile(raw);
  if (src && src !== 'unknown' && !isOwnExtensionSource(src)) return src;
  return 'unknown';
}

function getLogSource(log) {
  if (log?.operation === 'resource.script') {
    const resourceSource = sourceForResourceLog(log);
    if (resourceSource && resourceSource !== 'unknown') return resourceSource;
  }
  const source = log?.details?.source?.bestSource;
  if (source && typeof source === 'string') {
    const clean = normalizeSourceFile(source);
    if (!isOwnExtensionSource(clean)) return clean;
  }
  const stack = Array.isArray(log?.stack) ? log.stack : [];
  for (const line of stack) {
    const m = String(line || '').match(/((?:https?|file|blob|data):\/\/[^\s)]+|\/\/[^\s)]+|\/[^\s)]*?\.js[^\s)]*)/i);
    if (m) {
      const clean = normalizeSourceFile(m[1]);
      if (!isOwnExtensionSource(clean)) return clean;
    }
  }
  return 'unknown';
}

function sourceHost(source) {
  const clean = normalizeSourceFile(source);
  if (!clean || clean === 'unknown' || isOwnExtensionSource(clean)) return '';
  try {
    const urlText = clean.startsWith('//') ? `https:${clean}` : clean;
    if (/^(https?|file|blob|data):/i.test(urlText)) return new URL(urlText).hostname.toLowerCase();
  } catch (_) {}
  return '';
}

function isKnownPackedNoiseSource(source) {
  const host = sourceHost(source);
  const s = String(source || '').toLowerCase();
  return /(^|\.)gstatic\.com$/.test(host) && /recaptcha/.test(s) ||
    /(^|\.)google\.com$/.test(host) && /recaptcha/.test(s) ||
    /(^|\.)hcaptcha\.com$/.test(host) ||
    /(^|\.)cloudflare\.com$/.test(host) && /turnstile/.test(s);
}

function indicatorList(log) {
  const d = log?.details || {};
  return [
    ...(Array.isArray(d.obfuscation?.indicators) ? d.obfuscation.indicators : []),
    ...(Array.isArray(d.source?.indicators) ? d.source.indicators : [])
  ].map(String);
}

function detectPackedDecoderPattern(logs) {
  const groups = new Map();
  for (const log of logs) {
    if (log?.kind !== 'code') continue;
    const op = String(log.operation || '');
    if (!['atob.large', 'TextDecoder.decode', 'Uint8Array.from', 'eval', 'Function'].includes(op)) continue;
    const source = getLogSource(log);
    const old = groups.get(source) || {
      source, host: sourceHost(source), atobLarge: 0, textDecoder: 0, uint8From: 0, dynamicCode: 0,
      totalBase64Length: 0, indicators: new Set(), operations: [], firstSeen: log.ts || '', lastSeen: log.ts || ''
    };
    if (op === 'atob.large') {
      old.atobLarge += 1;
      old.totalBase64Length += Number(log?.details?.length || 0) || 0;
    }
    if (op === 'TextDecoder.decode') old.textDecoder += 1;
    if (op === 'Uint8Array.from') old.uint8From += 1;
    if (op === 'eval' || op === 'Function') old.dynamicCode += 1;
    for (const ind of indicatorList(log)) old.indicators.add(ind);
    old.operations.push(op);
    old.lastSeen = log.ts || old.lastSeen;
    groups.set(source, old);
  }

  let best = null;
  for (const group of groups.values()) {
    const indicators = [...group.indicators];
    const hasDecoderShape = indicators.some(x => /charCodeAt|xor|hex-index|switch-decoder|short-name-functions|binary-string-decode/i.test(x));
    let score = 0;
    if (group.atobLarge >= 1) score += 2;
    if (group.atobLarge >= 2) score += 2;
    if (group.atobLarge >= 4) score += 1;
    if (group.totalBase64Length >= 4000) score += 2;
    if (group.textDecoder >= 1) score += 2;
    if (group.uint8From >= 1) score += 2;
    if (group.dynamicCode >= 1 && hasDecoderShape) score += 2;
    if (hasDecoderShape) score += 2;
    if (String(group.source).startsWith('blob:') || String(group.source).startsWith('data:')) score += 1;
    if (isKnownPackedNoiseSource(group.source)) score -= 4;
    const item = {
      source: group.source, host: group.host, score,
      atobLarge: group.atobLarge, textDecoder: group.textDecoder, uint8From: group.uint8From, dynamicCode: group.dynamicCode,
      totalBase64Length: group.totalBase64Length,
      indicators: indicators.slice(0, 12),
      operations: [...new Set(group.operations)].slice(0, 8),
      knownNoise: isKnownPackedNoiseSource(group.source),
      firstSeen: group.firstSeen, lastSeen: group.lastSeen
    };
    if (!best || item.score > best.score) best = item;
  }

  const detected = Boolean(best) && !best.knownNoise && (
    (best.atobLarge >= 2 && best.textDecoder >= 1 && (best.uint8From >= 1 || best.indicators.some(x => /charCodeAt|xor|hex-index|binary-string-decode/i.test(x)))) ||
    (best.atobLarge >= 3 && best.textDecoder >= 1 && best.score >= 7) ||
    (best.atobLarge >= 1 && best.textDecoder >= 1 && best.uint8From >= 1 && best.score >= 7)
  );

  return {
    detected,
    best: best || null,
    sourceCount: groups.size,
    note: detected ? 'Packed decoder JavaScript pattern found.' : 'No packed decoder pattern found.'
  };
}

function buildSummaryData(logs) {
  const visible = logs.filter(log => log && log.kind !== 'system' && log.kind !== 'hook-error');
  const total = visible.length;
  const ws = visible.filter(isWebSocket).length;
  const http = visible.filter(isHttpRequest).length;
  const imageRequests = visible.filter(isImageRequest).length;
  const consoleCalls = visible.filter(isConsoleCall).length;
  const localNetworkEvents = visible.filter(isLocalNetworkEvent).length;
  const targetPortEvents = visible.filter(isTargetPortEvent).length;
  const cookies = visible.filter(isCookie).length;
  const cookieSets = visible.filter(isCookieSet).length;
  const storageOps = visible.filter(isStorageOperation).length;
  const extensionTries = visible.filter(isExtensionTry).length;
  const packedSignals = visible.filter(isPackedSignal).length;
  const packedSignalDetails = visible.filter(isPackedSignal).map(log => ({ operation: log.operation, source: getLogSource(log), indicators: indicatorList(log) })).slice(-12);
  const externalScripts = visible.filter(isExternalScriptResource).length;
  const earlyExternalScripts = visible.filter(isEarlyExternalScriptResource).length;
  const cookieProfile = visible.filter(hasCookieProfilePattern).length;
  const packedDecoder = detectPackedDecoderPattern(visible);
  const ports = collectPorts(visible);
  const watchedPorts = ports.filter(p => WATCHED_PORTS.has(Number(p.port)) && p.privateCount > 0);
  const portScan = detectPortScan(visible);
  const timeouts = visible.filter(l => l.operation === 'setTimeout').length;
  const intervals = visible.filter(l => l.operation === 'setInterval').length;
  const timerCalls = timeouts + intervals;
  const delayMap = collectTimerDelays(visible);
  const delay2500 = delayMap.get(2500) || 0;
  const delay5 = delayMap.get(5) || 0;
  const otherDelayCount = Math.max(0, timerCalls - delay2500 - delay5);
  const cookieExpireDates = visible.filter(isCookieSet).map(parseCookieExpire).filter(Boolean).sort((a,b) => b-a);
  const maxCookieExpire = cookieExpireDates[0] || null;
  return {
    totalOperations: total,
    counts: {
      webSocketConnections: ws,
      httpRequests: http,
      imageRequests,
      consoleCalls,
      localNetworkEvents,
      targetPortEvents,
      cookieOperations: cookies,
      cookieSetOperations: cookieSets,
      storageOperations: storageOps,
      extensionAccessTries: extensionTries,
      packedJsSignals: packedSignals,
      uploadedPatternHits: packedSignals,
      externalScriptLoads: externalScripts,
      earlyExternalScriptLoads: earlyExternalScripts,
      cookieProfilePatterns: cookieProfile,
      packedDecoderScripts: packedDecoder.detected ? 1 : 0
    },
    percents: {
      webSocketConnections: percent(ws, total),
      httpRequests: percent(http, total),
      consoleCalls: percent(consoleCalls, total),
      cookieOperations: percent(cookies, total),
      extensionAccessTries: percent(extensionTries, total)
    },
    targetPorts: ports,
    watchedPorts,
    portScan,
    timePatterns: {
      setTimeoutCalls: timeouts,
      setIntervalCalls: intervals,
      timerCalls,
      delay2500ms: { count: delay2500, percent: percent(delay2500, timerCalls) },
      delay5ms: { count: delay5, percent: percent(delay5, timerCalls) },
      otherDelays: { count: otherDelayCount, percent: percent(otherDelayCount, timerCalls) }
    },
    packedDecoder,
    uploadedPattern: {
      hitCount: packedSignals,
      hits: packedSignalDetails,
      note: packedSignals ? 'One or more packed decoder signals were seen.' : 'No packed decoder signal was seen.'
    },
    cookies: {
      setOperations: cookieSets,
      maxLifeUntil: maxCookieExpire ? maxCookieExpire.toISOString() : null
    }
  };
}

function formatPorts(ports) {
  return ports.length ? ports.map(p => `${p.port} (${p.label})`).join(', ') : 'none';
}
function maxCookieLifeText(summary) {
  const iso = summary.cookies.maxLifeUntil;
  if (!iso) return 'not found';
  const year = new Date(iso).getFullYear();
  return year >= 2038 ? 'until 2038 or later' : `until ${year}`;
}


const RULE_CHECK_DESCRIPTIONS = {
  totalOperations: 'All browser-side operations recorded in this proof.',
  decoderHits: 'Packed decoder signals found while the page was running.',
  jsFiles: 'Unique JavaScript code sources linked to the proof. This can include JS files and inline page scripts.',
  webSocketConnections: 'WebSocket connections created by the page.',
  httpRequests: 'XHR, fetch, or sendBeacon calls seen on the page. Script resource loads are counted in Early privacy gate.',
  consoleCalls: 'Console calls seen while the page was running.',
  cookieOperations: 'Cookie read or write operations seen in the browser.',
  storageOperations: 'Browser storage operations, for example localStorage or sessionStorage.',
  extensionAccessTries: 'Attempts to check browser extension URLs or extension APIs.',
  targetPorts: 'Local or private ports seen in the proof.',
  setTimeoutCalls: 'setTimeout calls seen on the page.',
  setIntervalCalls: 'setInterval calls seen on the page.',
  delay2500ms: 'Timer calls with a 2.5 second delay.',
  delay5ms: 'Timer calls with a 5 millisecond delay.',
  otherDelays: 'Timer calls with other delay values.',
  maxCookieLife: 'The longest cookie life seen in the proof.'
};

const PRIVACY_PARAMETER_GUIDE = [
  { name: 'Packed JavaScript', values: 'one big JS line, large JS file, packed chunk name', risk: 'the code is hard to read.' },
  { name: 'Obfuscated code', values: 'eval, Function(), IIFE', risk: 'the real logic is not clear.' },
  { name: 'Runtime decode', values: 'Base64, XOR, hex, MD5', risk: 'hidden data can appear only after run.' },
  { name: 'Local host checks', values: '127.0.0.1, http://127.0.0.1, https://127.0.0.1', risk: 'it can test the user device.' },
  { name: 'Local port checks', values: '3389 RDP, 5900/5901 VNC, 135 RPC, 7070 XMPP/AnyDesk', risk: 'it can show remote access tools or local services.' },
  { name: 'WebSocket checks', values: 'ws://, wss://', risk: 'it can send or test browser and device signals in real time.' },
  { name: 'Browser extension checks', values: 'chrome.runtime', risk: 'it can show installed extensions or privacy tools.' },
  { name: 'Image request checks', values: 'Image, new Image', risk: 'it can make hidden browser requests.' },
  { name: 'Background timing', values: '5 ms interval, 2.5 sec pause', risk: 'checks can run fast and with low user notice.' },
  { name: 'Cookies', values: 'long-life cookies; Chrome about 400 days; RFC6265bis about 400 days', risk: 'this may be a privacy risk because GDPR says personal data must not be kept longer than needed.' },
  { name: 'Combined signals', values: 'many values together', risk: 'one value may be normal. Many values together can create a browser or device fingerprint.' }
];


const SYSTEM_API_LOGIC = [
  {
    category: 'Dynamic code and decode',
    operations: ['eval', 'Function', 'atob.large', 'TextDecoder.decode', 'Uint8Array.from'],
    kinds: ['code'],
    apiGroup: 'eval, Function, atob, TextDecoder, Uint8Array',
    meaning: 'The page can make code or decode data while it runs.',
    privacyNote: 'This can hide data or logic until the page runs.'
  },
  {
    category: 'Timers',
    operations: ['setTimeout', 'setInterval'],
    kinds: ['timer'],
    apiGroup: 'setTimeout, setInterval',
    meaning: 'The page can run code later or many times.',
    privacyNote: 'Fast timers can run checks with low user notice.'
  },
  {
    category: 'DOM write and HTML',
    operations: ['document.write', 'Element.innerHTML.set'],
    kinds: ['dom'],
    apiGroup: 'document.write, innerHTML',
    meaning: 'The page can write HTML or change page content.',
    privacyNote: 'This can add hidden script or hidden page parts.'
  },
  {
    category: 'XHR and fetch',
    operations: ['fetch.request', 'xhr.open', 'xhr.send', 'navigator.sendBeacon'],
    kinds: ['network'],
    apiGroup: 'fetch, XMLHttpRequest, sendBeacon',
    meaning: 'The page can send or ask for data.',
    privacyNote: 'This can send browser or page signals to a server.'
  },
  {
    category: 'WebSocket',
    operations: ['WebSocket.*'],
    kinds: [],
    apiGroup: 'WebSocket',
    meaning: 'The page can keep a live network channel open.',
    privacyNote: 'This can send or test signals in real time.'
  },
  {
    category: 'WebRTC',
    operations: ['RTCPeerConnection'],
    kinds: ['webrtc'],
    apiGroup: 'RTCPeerConnection',
    meaning: 'The page can use browser real-time media network code.',
    privacyNote: 'This can show network or device signals.'
  },
  {
    category: 'Cookies',
    operations: ['document.cookie.get', 'document.cookie.set'],
    kinds: [],
    apiGroup: 'document.cookie',
    meaning: 'The page can read or write cookies.',
    privacyNote: 'Cookies can keep user state for a long time.'
  },
  {
    category: 'Browser storage',
    operations: ['Storage.*'],
    kinds: ['storage'],
    apiGroup: 'localStorage, sessionStorage',
    meaning: 'The page can save data in the browser.',
    privacyNote: 'Storage can keep user or session state.'
  },
  {
    category: 'Permission and device APIs',
    operations: ['geolocation.*', 'mediaDevices.getUserMedia', 'clipboard.*', 'Notification.*'],
    kinds: ['permission'],
    apiGroup: 'Geolocation, camera, mic, clipboard, notifications',
    meaning: 'The page can ask for device or permission APIs.',
    privacyNote: 'This can touch sensitive user data if allowed.'
  },
  {
    category: 'Workers',
    operations: ['Worker', 'SharedWorker', 'serviceWorker.register'],
    kinds: ['worker'],
    apiGroup: 'Worker, SharedWorker, Service Worker',
    meaning: 'The page can run code in the background.',
    privacyNote: 'Background code can keep working outside the main page flow.'
  },
  {
    category: 'History and window',
    operations: ['history.pushState', 'history.replaceState', 'location.assign', 'location.replace', 'window.open', 'window.postMessage'],
    kinds: ['navigation'],
    apiGroup: 'History, Location, Window',
    meaning: 'The page can change navigation or send window messages.',
    privacyNote: 'This can change page state or pass data between frames.'
  },
  {
    category: 'Crypto and performance',
    operations: ['crypto.getRandomValues', 'performance.mark', 'performance.measure'],
    kinds: ['crypto', 'performance'],
    apiGroup: 'Crypto, Performance',
    meaning: 'The page can use random bytes or timing marks.',
    privacyNote: 'Timing data can help measure browser behavior.'
  },
  {
    category: 'Observers',
    operations: ['MutationObserver', 'IntersectionObserver', 'ResizeObserver'],
    kinds: ['observer'],
    apiGroup: 'MutationObserver, IntersectionObserver, ResizeObserver',
    meaning: 'The page can watch page changes, view state, or size changes.',
    privacyNote: 'This can show how the user sees or changes the page.'
  },
  {
    category: 'Console',
    operations: ['console.*'],
    kinds: ['console'],
    apiGroup: 'console log APIs',
    meaning: 'The page can write messages to the browser console.',
    privacyNote: 'Console data can show debug or tracking logic.'
  },
  {
    category: 'Script resources',
    operations: ['resource.script'],
    kinds: ['resource'],
    apiGroup: 'script resource load',
    meaning: 'The browser loaded JavaScript files.',
    privacyNote: 'Early script load can run before the user sees the page.'
  },
  {
    category: 'Extension checks',
    operations: ['chrome-extension://', 'moz-extension://', 'chrome.runtime', 'browser.runtime'],
    kinds: ['extension'],
    countKinds: true,
    strictExtensionOnly: true,
    apiGroup: 'chrome-extension URL checks',
    meaning: 'The page may try to check extension URLs or tools.',
    privacyNote: 'This can show installed extensions or privacy tools.'
  }
];

function cookieMaxShort(summary) {
  const text = maxCookieLifeText(summary);
  if (!text || text === 'not found') return 'not found';
  const m = String(text).match(/(\d{4})/);
  if (!m) return text;
  const year = Number(m[1]);
  if (year >= 2038) return '2038+';
  return String(year);
}

function rulePortText(summary) {
  const ports = Array.isArray(summary?.watchedPorts) ? summary.watchedPorts : [];
  const list = ports.map(p => p?.port || p).filter(Boolean);
  if (!list.length) return '0';
  const unique = [...new Set(list.map(String))];
  return unique.length <= 3 ? unique.join(', ') : `${unique.slice(0, 3).join(', ')} +${unique.length - 3}`;
}

function buildRuleCheckItems(summary = {}, sourceFiles = []) {
  const c = summary.counts || {};
  const p = summary.percents || {};
  const t = summary.timePatterns || summary.timers || {};
  const total = Number(summary.totalOperations || 0);
  const pct = (count, key) => p[key] || percent(Number(count || 0), total);
  const decoderHits = Number(c.packedJsSignals || 0);
  const cleanSourceFiles = Array.isArray(sourceFiles) ? sourceFiles.filter(src => !isOwnExtensionSource(src?.sourceFile || src)) : [];
  const jsFiles = Number(cleanSourceFiles.length || c.packedDecoderScripts || (summary.packedDecoder?.best?.source ? 1 : 0) || 0);
  const ws = Number(c.webSocketConnections || 0);
  const http = Number(c.httpRequests || 0);
  const consoleCount = Number(c.consoleCalls || 0);
  const cookieOps = Number(c.cookieOperations || 0);
  const storageOps = Number(c.storageOperations || 0);
  const extensionTries = Number(c.extensionAccessTries || 0);
  const setTimeoutCalls = Number(t.setTimeoutCalls || 0);
  const setIntervalCalls = Number(t.setIntervalCalls || 0);
  const delay2500 = t.delay2500ms || { count: 0, percent: '0.00%' };
  const delay5 = t.delay5ms || { count: 0, percent: '0.00%' };
  const other = t.otherDelays || { count: 0, percent: '0.00%' };
  return [
    { id: 'totalOperations', label: 'Total ops', value: String(total), rawValue: total, description: RULE_CHECK_DESCRIPTIONS.totalOperations },
    { id: 'decoderHits', label: 'Decoder hits', value: `${decoderHits} / ${pct(decoderHits, 'packedJsSignals')}`, count: decoderHits, percent: pct(decoderHits, 'packedJsSignals'), description: RULE_CHECK_DESCRIPTIONS.decoderHits },
    { id: 'jsFiles', label: 'JS sources', value: String(jsFiles), rawValue: jsFiles, description: RULE_CHECK_DESCRIPTIONS.jsFiles },
    { id: 'webSocketConnections', label: 'WebSocket', value: `${ws} / ${pct(ws, 'webSocketConnections')}`, count: ws, percent: pct(ws, 'webSocketConnections'), description: RULE_CHECK_DESCRIPTIONS.webSocketConnections },
    { id: 'httpRequests', label: 'XHR/fetch', value: `${http} / ${pct(http, 'httpRequests')}`, count: http, percent: pct(http, 'httpRequests'), description: RULE_CHECK_DESCRIPTIONS.httpRequests },
    { id: 'consoleCalls', label: 'Console', value: `${consoleCount} / ${pct(consoleCount, 'consoleCalls')}`, count: consoleCount, percent: pct(consoleCount, 'consoleCalls'), description: RULE_CHECK_DESCRIPTIONS.consoleCalls },
    { id: 'cookieOperations', label: 'Cookie ops', value: `${cookieOps} / ${pct(cookieOps, 'cookieOperations')}`, count: cookieOps, percent: pct(cookieOps, 'cookieOperations'), description: RULE_CHECK_DESCRIPTIONS.cookieOperations },
    { id: 'storageOperations', label: 'Storage', value: String(storageOps), rawValue: storageOps, description: RULE_CHECK_DESCRIPTIONS.storageOperations },
    { id: 'extensionAccessTries', label: 'Ext tries', value: `${extensionTries} / ${pct(extensionTries, 'extensionAccessTries')}`, count: extensionTries, percent: pct(extensionTries, 'extensionAccessTries'), description: RULE_CHECK_DESCRIPTIONS.extensionAccessTries },
    { id: 'targetPorts', label: 'Ports', value: rulePortText(summary), rawValue: summary.watchedPorts || [], description: RULE_CHECK_DESCRIPTIONS.targetPorts },
    { id: 'setTimeoutCalls', label: 'setTimeout', value: String(setTimeoutCalls), rawValue: setTimeoutCalls, description: RULE_CHECK_DESCRIPTIONS.setTimeoutCalls },
    { id: 'setIntervalCalls', label: 'setInterval', value: String(setIntervalCalls), rawValue: setIntervalCalls, description: RULE_CHECK_DESCRIPTIONS.setIntervalCalls },
    { id: 'delay2500ms', label: 'Delay 2.5s', value: `${Number(delay2500.count || 0)} / ${delay2500.percent || '0.00%'}`, count: Number(delay2500.count || 0), percent: delay2500.percent || '0.00%', description: RULE_CHECK_DESCRIPTIONS.delay2500ms },
    { id: 'delay5ms', label: 'Delay 5ms', value: `${Number(delay5.count || 0)} / ${delay5.percent || '0.00%'}`, count: Number(delay5.count || 0), percent: delay5.percent || '0.00%', description: RULE_CHECK_DESCRIPTIONS.delay5ms },
    { id: 'otherDelays', label: 'Other delay', value: `${Number(other.count || 0)} / ${other.percent || '0.00%'}`, count: Number(other.count || 0), percent: other.percent || '0.00%', description: RULE_CHECK_DESCRIPTIONS.otherDelays },
    { id: 'maxCookieLife', label: 'Cookie max', value: cookieMaxShort(summary), rawValue: maxCookieLifeText(summary), description: RULE_CHECK_DESCRIPTIONS.maxCookieLife }
  ];
}

function buildRuleCheck(summary = {}, sourceFiles = []) {
  return {
    note: 'These values are the same values shown in the popup Rule Check.',
    items: buildRuleCheckItems(summary, sourceFiles)
  };
}

function escapeMdCell(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

function markdownRuleCheck(ruleCheck) {
  const items = Array.isArray(ruleCheck?.items) ? ruleCheck.items : [];
  if (!items.length) return 'No rule check values were saved.';
  return [
    '| Parameter | Value | Description |',
    '|---|---:|---|',
    ...items.map(item => `| ${escapeMdCell(item.label)} | ${escapeMdCell(item.value)} | ${escapeMdCell(item.description)} |`)
  ].join('\n');
}

function markdownParameterGuide() {
  return PRIVACY_PARAMETER_GUIDE.map(item => [
    `- ${item.name}`,
    `  - Values: ${item.values}.`,
    `  - Risk: ${item.risk}`
  ].join('\n')).join('\n');
}


function stableHash(value) {
  const text = String(value ?? '');
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `fnv1a32:${(hash >>> 0).toString(16).padStart(8, '0')}`;
}

function visibleProofLogs(logs) {
  return (logs || []).filter(log => log && log.kind !== 'system' && log.kind !== 'hook-error' && !isProfileAlert(log));
}

function pageOriginMs(logs) {
  const withElapsed = (logs || []).find(log => Number.isFinite(Number(log?.pageElapsedMs)) && eventTime(log));
  if (withElapsed) return eventTime(withElapsed) - Number(withElapsed.pageElapsedMs || 0);
  const first = visibleProofLogs(logs).map(eventTime).filter(Boolean).sort((a, b) => a - b)[0];
  return first || Date.now();
}

function elapsedMsForLog(log, originMs) {
  const direct = Number(log?.pageElapsedMs);
  if (Number.isFinite(direct)) return Math.max(0, Math.round(direct));
  const t = eventTime(log);
  return t ? Math.max(0, Math.round(t - originMs)) : null;
}

function firstTimelinePoint(logs, originMs, label, predicate) {
  const hit = visibleProofLogs(logs).filter(predicate).sort((a, b) => eventTime(a) - eventTime(b))[0];
  return {
    label,
    observed: Boolean(hit),
    msAfterPageStart: hit ? elapsedMsForLog(hit, originMs) : null,
    time: hit?.ts || null,
    operation: hit?.operation || null
  };
}

function buildConsentState(logs, originMs = pageOriginMs(logs)) {
  const actions = (logs || []).filter(log => log?.kind === 'consent' && log?.operation === 'consent.action');
  const last = actions.slice().sort((a, b) => eventTime(a) - eventTime(b)).pop();
  if (!last) {
    return {
      state: 'not clicked during proof',
      action: null,
      time: null,
      msAfterPageStart: null,
      label: null,
      note: 'No consent button click was recorded in this proof.'
    };
  }
  return {
    state: String(last?.details?.action || 'clicked'),
    action: String(last?.details?.action || 'clicked'),
    time: last.ts || null,
    msAfterPageStart: elapsedMsForLog(last, originMs),
    label: cleanLine(last?.details?.label || ''),
    note: 'A consent-related click was recorded in this proof.'
  };
}

function buildTimeline(logs, alert) {
  const originMs = pageOriginMs(logs);
  const points = [
    firstTimelinePoint(logs, originMs, 'first decoder signal', isPackedSignal),
    firstTimelinePoint(logs, originMs, 'first cookie operation', isCookie),
    firstTimelinePoint(logs, originMs, 'first cookie set', isCookieSet),
    firstTimelinePoint(logs, originMs, 'first storage operation', isStorageOperation),
    firstTimelinePoint(logs, originMs, 'first XHR/fetch request', isHttpRequest),
    firstTimelinePoint(logs, originMs, 'first WebSocket connection', isWebSocket),
    firstTimelinePoint(logs, originMs, 'first image request', isImageRequest),
    firstTimelinePoint(logs, originMs, 'first local or private network event', isLocalNetworkEvent),
    firstTimelinePoint(logs, originMs, 'first extension check', isExtensionTry),
    firstTimelinePoint(logs, originMs, 'first timer call', log => log.operation === 'setTimeout' || log.operation === 'setInterval'),
    firstTimelinePoint(logs, originMs, 'first consent action', log => log.kind === 'consent' && log.operation === 'consent.action')
  ];
  if (alert?.ts) {
    points.push({
      label: 'alert created',
      observed: true,
      msAfterPageStart: elapsedMsForLog(alert, originMs),
      time: alert.ts,
      operation: alert.operation || 'user-profiling-pattern'
    });
  }
  return {
    note: 'Times are relative to page start when available. If page start was not available, times are relative to the first recorded event.',
    points
  };
}

function pagePhaseOfLog(log) {
  const phase = log?.pagePhase || log?.details?.pagePhase?.phase || '';
  return String(phase || 'unknown');
}

function isBeforeDomContentLoaded(log) {
  if (log?.beforeDomContentLoaded === true) return true;
  const phase = pagePhaseOfLog(log);
  return phase === 'before-domcontentloaded';
}

function isBeforeWindowLoad(log) {
  if (log?.beforeWindowLoad === true) return true;
  const phase = pagePhaseOfLog(log);
  return phase === 'before-domcontentloaded' || phase === 'after-domcontentloaded-before-load';
}

function isEarlyScriptByTiming(log) {
  if (log?.operation !== 'resource.script') return false;
  const start = Number(log?.details?.startTime);
  return Number.isFinite(start) && start <= 3500;
}

function isEarlyByElapsedMs(log, maxMs = 3500) {
  const direct = Number(log?.pageElapsedMs);
  return Number.isFinite(direct) && direct <= maxMs;
}

function isEarlyPageActivity(log) {
  return isBeforeWindowLoad(log) || isEarlyScriptByTiming(log) || isEarlyByElapsedMs(log);
}

function isTimerLog(log) {
  return log?.operation === 'setTimeout' || log?.operation === 'setInterval';
}

function isDynamicCodeLog(log) {
  return log?.kind === 'code' && (log.operation === 'eval' || log.operation === 'Function');
}

function isEarlyPrivacyEvidenceLog(log) {
  if (!isEarlyPageActivity(log)) return false;
  return isPackedSignal(log) || isCookie(log) || isStorageOperation(log) || isHttpRequest(log) || isWebSocket(log) ||
    isImageRequest(log) || isLocalNetworkEvent(log) || isTargetPortEvent(log) || isExtensionTry(log) || isTimerLog(log) || isDynamicCodeLog(log) ||
    log?.operation === 'resource.script';
}

function renderBlockingStatusFor(logs) {
  const values = visibleProofLogs(logs)
    .filter(log => log?.operation === 'resource.script' && isEarlyPageActivity(log))
    .map(log => String(log?.details?.renderBlockingStatus || 'unknown').toLowerCase())
    .filter(Boolean);
  if (values.some(v => v === 'blocking')) return 'blocking';
  if (values.some(v => v === 'non-blocking')) return 'non-blocking';
  return 'unknown';
}

function firstEarlyPrivacySignal(logs, originMs) {
  return visibleProofLogs(logs)
    .filter(isEarlyPrivacyEvidenceLog)
    .sort((a, b) => eventTime(a) - eventTime(b))[0] || null;
}

function buildEarlyExecution(logs, summary, consentState = null) {
  const originMs = pageOriginMs(logs);
  const visible = visibleProofLogs(logs);
  const early = visible.filter(isEarlyPageActivity);
  const runtimeDecodeObserved = visible.filter(isPackedSignal).length;
  const runtimeDecodeEarly = early.filter(isPackedSignal).length;
  const runtimeDecode = runtimeDecodeEarly || runtimeDecodeObserved || Number(summary?.counts?.packedJsSignals || 0);
  const earlyScriptLoads = early.filter(log => log?.operation === 'resource.script').length;
  const http = early.filter(isHttpRequest).length;
  const ws = early.filter(isWebSocket).length;
  const images = early.filter(isImageRequest).length;
  const cookies = early.filter(isCookie).length;
  const storage = early.filter(isStorageOperation).length;
  const timers = early.filter(isTimerLog).length;
  const localNetwork = early.filter(isLocalNetworkEvent).length;
  const ports = early.filter(isTargetPortEvent).length;
  const extensions = early.filter(isExtensionTry).length;
  const dynamicCode = early.filter(isDynamicCodeLog).length;
  const signalSeverity = buildSignalSeveritySummary(early.length ? early : visible);
  const consent = consentState || buildConsentState(logs, originMs);
  const first = firstEarlyPrivacySignal(logs, originMs);
  const firstTime = eventTime(first);
  const consentTime = consent?.time ? Date.parse(consent.time) : 0;

  const signals = [];
  if (earlyScriptLoads) signals.push('early script load');
  if (runtimeDecode) signals.push('runtime decode');
  if (cookies) signals.push('cookie read or write');
  if (storage) signals.push('browser storage');
  if (http) signals.push('XHR/fetch');
  if (ws) signals.push('WebSocket');
  if (images) signals.push('image request');
  if (localNetwork) signals.push('local or private network');
  if (ports) signals.push('local port check');
  if (extensions) signals.push('browser extension check');
  if (timers) signals.push('timer');
  if (dynamicCode) signals.push('dynamic code');

  const beforeConsent = first ? (!consentTime || firstTime < consentTime) : (!consentTime && signals.length > 0);
  const hasPortScan = Boolean(summary?.portScan?.detected) || ports >= 2;
  let level = combinedPrivacyLevelFromSignals({
    beforeConsent,
    hasPortScan,
    runtimeDecode,
    cookies,
    storage,
    http,
    ws,
    images,
    timers,
    dynamicCode,
    localNetwork,
    ports,
    extensions,
    earlyScriptLoads,
    signalSeverity
  });
  if (signals.length === 1 && earlyScriptLoads) level = 'info';

  const notObserved = [];
  if (!ws) notObserved.push('WebSocket');
  if (!ports) notObserved.push('local port checks');
  if (!extensions) notObserved.push('browser extension checks');
  if (!localNetwork) notObserved.push('local or private network');
  if (!images) notObserved.push('image request');

  return {
    observed: level !== 'none',
    alertName: 'Early privacy gate signal',
    level,
    signalSeverity,
    firstEarlySignalMs: first ? elapsedMsForLog(first, originMs) : null,
    firstEarlySignalOperation: first?.operation || null,
    firstEarlySignalTime: first?.ts || null,
    beforeDomContentLoaded: early.some(isBeforeDomContentLoaded),
    beforeWindowLoad: early.some(isBeforeWindowLoad),
    beforeConsent,
    consentState: consent?.state || 'unknown',
    renderBlockingStatus: renderBlockingStatusFor(logs),
    reason: level === 'info'
      ? 'A script loaded early. No privacy-sensitive browser API group was confirmed with it.'
      : 'A script ran before the page was fully loaded and used privacy-sensitive browser APIs.',
    signals: [...new Set(signals)],
    notObserved,
    counts: {
      earlyEvents: early.length,
      earlyScriptLoads,
      runtimeDecode,
      http,
      webSocket: ws,
      imageRequests: images,
      cookieOperations: cookies,
      storageOperations: storage,
      timerCalls: timers,
      localNetworkEvents: localNetwork,
      localPortEvents: ports,
      extensionChecks: extensions,
      dynamicCode,
      highSignalOperations: signalSeverity.counts.high,
      mediumSignalOperations: signalSeverity.counts.medium,
      lowSignalOperations: signalSeverity.counts.low,
      strongHighSignalOperations: signalSeverity.counts.strongHigh
    },
    note: 'This is an early browser-side privacy signal. It does not prove malware or data theft.'
  };
}

function relationForHost(host, pageHost) {
  const h = String(host || '').toLowerCase();
  const p = String(pageHost || '').toLowerCase();
  if (!h) return 'unknown';
  if (h === p) return 'same host';
  if (p && (h.endsWith(`.${p}`) || p.endsWith(`.${h}`))) return 'related host';
  return 'third-party';
}

function domainTypeForLog(log) {
  const op = String(log?.operation || '');
  if (op === 'resource.script') return 'script';
  if (op === 'fetch.request') return 'fetch';
  if (op.startsWith('xhr.')) return 'xhr';
  if (op.startsWith('WebSocket.')) return 'websocket';
  if (op === 'navigator.sendBeacon') return 'beacon';
  if (op === 'HTMLImageElement.src.set') return 'image';
  if (log?.kind === 'code') return 'source-file';
  if (log?.kind === 'extension') return 'extension-check';
  return log?.kind || 'event';
}

function buildThirdPartyDomains(logs, pageHost) {
  const map = new Map();
  const originMs = pageOriginMs(logs);
  const add = (host, type, log) => {
    const h = String(host || '').toLowerCase();
    if (!h) return;
    const old = map.get(h) || { domain: h, relation: relationForHost(h, pageHost), types: new Set(), operations: new Set(), eventCount: 0, firstSeen: '', lastSeen: '', firstSeenMs: null, lastSeenMs: null };
    old.types.add(type || 'event');
    if (log?.operation) old.operations.add(String(log.operation));
    old.eventCount += 1;
    const ms = elapsedMsForLog(log, originMs);
    if (!old.firstSeen || (log?.ts && log.ts < old.firstSeen)) { old.firstSeen = log.ts || old.firstSeen; old.firstSeenMs = ms; }
    if (!old.lastSeen || (log?.ts && log.ts > old.lastSeen)) { old.lastSeen = log.ts || old.lastSeen; old.lastSeenMs = ms; }
    map.set(h, old);
  };
  for (const log of visibleProofLogs(logs)) {
    const info = extractUrlInfo(log);
    if (info?.host) add(info.host, domainTypeForLog(log), log);
    if (log?.kind === 'code' || log?.kind === 'extension') {
      const src = getLogSource(log);
      const host = sourceHost(src);
      if (host) add(host, 'source-file', log);
    }
  }
  return [...map.values()].map(x => ({
    domain: x.domain,
    relation: x.relation,
    types: [...x.types].sort(),
    operations: [...x.operations].slice(0, 12),
    eventCount: x.eventCount,
    firstSeen: x.firstSeen || null,
    firstSeenMs: x.firstSeenMs,
    lastSeen: x.lastSeen || null,
    lastSeenMs: x.lastSeenMs
  })).sort((a, b) => (a.relation === 'third-party' ? -1 : 1) || b.eventCount - a.eventCount);
}

function parseCookieDetails(value) {
  const raw = String(value || '');
  const parts = raw.split(';').map(x => x.trim()).filter(Boolean);
  const first = parts.shift() || '';
  const eq = first.indexOf('=');
  const name = eq >= 0 ? first.slice(0, eq) : first;
  const val = eq >= 0 ? first.slice(eq + 1) : '';
  const attrs = { domain: null, path: null, expires: null, maxAge: null, sameSite: null, secure: false };
  for (const part of parts) {
    const [k, ...rest] = part.split('=');
    const key = String(k || '').trim().toLowerCase();
    const attrValue = rest.join('=').trim();
    if (key === 'domain') attrs.domain = attrValue;
    else if (key === 'path') attrs.path = attrValue;
    else if (key === 'expires') attrs.expires = attrValue;
    else if (key === 'max-age') attrs.maxAge = attrValue;
    else if (key === 'samesite') attrs.sameSite = attrValue;
    else if (key === 'secure') attrs.secure = true;
  }
  return {
    nameHash: name ? stableHash(name) : null,
    nameLength: name.length,
    valueHash: val ? stableHash(val) : null,
    valueLength: val.length,
    domain: attrs.domain,
    path: attrs.path,
    expires: attrs.expires,
    maxAge: attrs.maxAge,
    sameSite: attrs.sameSite,
    secure: attrs.secure,
    secureStatus: attrs.secure ? 'yes' : 'no',
    httpOnlyVisible: 'not visible from JavaScript'
  };
}

function buildCookieDetailsRedacted(logs) {
  const originMs = pageOriginMs(logs);
  return visibleProofLogs(logs).filter(isCookie).slice(-40).map(log => {
    const location = parseStackLocation(log);
    const sourceFile = normalizeSourceFile(location.sourceFile && location.sourceFile !== 'unknown' ? location.sourceFile : getLogSource(log));
    const setOperation = isCookieSet(log);
    const parsed = setOperation ? parseCookieDetails(log?.details?.value || '') : {
      nameHash: null,
      nameLength: 0,
      valueHash: null,
      valueLength: null,
      domain: null,
      path: null,
      expires: null,
      maxAge: null,
      sameSite: 'not visible from JavaScript',
      secure: null,
      secureStatus: 'not visible from JavaScript',
      httpOnlyVisible: 'not visible from JavaScript'
    };
    return {
      time: log.ts || null,
      msAfterPageStart: elapsedMsForLog(log, originMs),
      operation: log.operation || 'document.cookie',
      sourceFile,
      sourceHost: sourceHost(sourceFile) || pickSourceHost(log),
      rawLength: String(log?.details?.value || '').length,
      ...parsed,
      note: setOperation ? 'Cookie value is redacted. Hash and length are saved as proof.' : 'Cookie read was recorded. Cookie value was not saved. Cookie attributes are not visible from JavaScript reads.'
    };
  });
}

function buildStorageDetailsRedacted(logs) {
  const originMs = pageOriginMs(logs);
  return visibleProofLogs(logs).filter(isStorageOperation).slice(-60).map(log => {
    const args = Array.isArray(log?.details?.args) ? log.details.args : [];
    const key = args.length ? String(args[0] ?? '') : '';
    const value = args.length > 1 ? String(args[1] ?? '') : '';
    const location = parseStackLocation(log);
    const sourceFile = normalizeSourceFile(location.sourceFile && location.sourceFile !== 'unknown' ? location.sourceFile : getLogSource(log));
    return {
      time: log.ts || null,
      msAfterPageStart: elapsedMsForLog(log, originMs),
      operation: log.operation || 'Storage',
      storage: log?.details?.storage || 'Storage',
      sourceFile,
      sourceHost: sourceHost(sourceFile) || pickSourceHost(log),
      keyHash: key ? stableHash(key) : null,
      keyLength: key.length,
      valueHash: value ? stableHash(value) : null,
      valueLength: value.length,
      note: 'Storage key and value are redacted. Hash and length are saved as proof.'
    };
  });
}

function operationMatchesPattern(operation, pattern) {
  const op = String(operation || '');
  const p = String(pattern || '');
  if (!p) return false;
  if (p.endsWith('*')) return op.startsWith(p.slice(0, -1));
  return op === p;
}

function countOperations(logs, patterns) {
  const visible = visibleProofLogs(logs);
  return visible.filter(log => patterns.some(pattern => operationMatchesPattern(log.operation, pattern))).length;
}

function buildSystemApiMap(logs) {
  const visible = visibleProofLogs(logs);
  const originMs = pageOriginMs(logs);
  return SYSTEM_API_LOGIC.map(item => {
    const matched = visible.filter(log => {
      if (item.strictExtensionOnly === true) {
        return isExtensionTry(log);
      }
      const opMatch = (item.operations || []).some(pattern => operationMatchesPattern(log.operation, pattern));
      const kindMatch = item.countKinds === true && Array.isArray(item.kinds) && item.kinds.includes(log.kind);
      return opMatch || kindMatch;
    });
    const operationsSeen = [...new Set(matched.map(log => String(log.operation || '')).filter(Boolean))].sort();
    const sourceHosts = [...new Set(matched.map(log => pickSourceHost(log)).filter(Boolean).filter(x => x !== 'unknown'))].sort();
    const firstMs = matched.length ? Math.min(...matched.map(log => elapsedMsForLog(log, originMs)).filter(Number.isFinite)) : null;
    return {
      category: item.category,
      observed: matched.length > 0,
      count: matched.length,
      apiGroup: item.apiGroup,
      operationsWatched: item.operations || [],
      operationsSeen,
      firstSeenMs: Number.isFinite(firstMs) ? firstMs : null,
      sourceHosts,
      meaning: item.meaning,
      privacyNote: item.privacyNote
    };
  });
}

function markdownSystemApiMap(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) return 'No system API map was saved.';
  return [
    '| Category | Seen | Count | Seen operations | API group | Meaning | Privacy note |',
    '|---|---:|---:|---|---|---|---|',
    ...rows.map(x => `| ${escapeMdCell(x.category)} | ${x.observed ? 'yes' : 'no'} | ${escapeMdCell(x.count)} | ${escapeMdCell((x.operationsSeen || []).join(', ') || 'none')} | ${escapeMdCell(x.apiGroup || (x.operationsWatched || x.operations || []).join(', '))} | ${escapeMdCell(x.meaning)} | ${escapeMdCell(x.privacyNote || '')} |`)
  ].join('\n');
}

function buildEvidenceMatrix(summary, earlyExecution = null, systemApiMap = null) {
  const c = summary.counts || {};
  const t = summary.timePatterns || {};
  const best = summary.packedDecoder?.best || {};
  const indicators = Array.isArray(best.indicators) ? best.indicators : [];
  const packedDynamic = Number(best.dynamicCode || 0);
  const pageDynamic = Number(earlyExecution?.counts?.dynamicCode || 0);
  const dynamicTotal = Math.max(packedDynamic, pageDynamic);
  const obfuscationIndicators = indicators.filter(x => /charCodeAt|xor|hex-index|switch-decoder|short-name-functions/i.test(x));
  const decodeMapRow = Array.isArray(systemApiMap)
    ? systemApiMap.find(x => String(x?.category || '') === 'Dynamic code and decode')
    : null;
  const decodeOpsSeen = Array.isArray(decodeMapRow?.operationsSeen) ? decodeMapRow.operationsSeen.map(String) : [];
  const atobSeen = Number(best.atobLarge || 0) || (decodeOpsSeen.includes('atob.large') ? 1 : 0);
  const textDecoderSeen = Number(best.textDecoder || 0) || (decodeOpsSeen.includes('TextDecoder.decode') ? 1 : 0);
  const uint8Seen = Number(best.uint8From || 0) || (decodeOpsSeen.includes('Uint8Array.from') ? 1 : 0);
  const earlyRuntimeDecode = Number(earlyExecution?.counts?.runtimeDecode || 0);
  const decoderHits = Math.max(Number(c.packedJsSignals || 0), earlyRuntimeDecode, atobSeen + textDecoderSeen + uint8Seen);
  const runtimeDecodeValue = `${atobSeen || 0} atob.large, ${textDecoderSeen || 0} TextDecoder, ${uint8Seen || 0} Uint8Array, ${decoderHits || 0} decoder hits`;
  const items = [
    { name: 'Packed JavaScript', status: c.packedJsSignals ? 'observed' : 'not observed', value: `${c.packedJsSignals || 0} decoder hits`, risk: 'the code can be hard to read.' },
    { name: 'Dynamic code on page', status: dynamicTotal ? 'observed' : 'not observed', value: dynamicTotal ? `${dynamicTotal} Function or eval calls; not proven malicious` : '0 Function or eval calls', risk: 'dynamic code may be normal runtime code generation, but it should be clear and reviewable.' },
    { name: 'Obfuscation indicators', status: obfuscationIndicators.length ? 'observed' : 'not observed', value: obfuscationIndicators.join(', ') || 'not observed', risk: 'the real logic may not be clear.' },
    { name: 'Runtime decode', status: decoderHits ? 'observed' : 'not observed', value: runtimeDecodeValue, risk: 'hidden data can appear only after run.' },
    { name: 'Local host checks', status: c.localNetworkEvents ? 'observed' : 'not observed', value: `${c.localNetworkEvents || 0} local or private events`, risk: 'it can test the user device.' },
    { name: 'Local port checks', status: c.targetPortEvents ? 'observed' : 'not observed', value: formatPorts(summary.watchedPorts || []), risk: 'it can show local services.' },
    { name: 'WebSocket checks', status: c.webSocketConnections ? 'observed' : 'not observed', value: `${c.webSocketConnections || 0} WebSocket connections`, risk: 'it can send or test signals in real time.' },
    { name: 'Browser extension checks', status: c.extensionAccessTries ? 'observed' : 'not observed', value: `${c.extensionAccessTries || 0} extension tries`, risk: 'it can show installed extensions or privacy tools.' },
    { name: 'Image request checks', status: c.imageRequests ? 'observed' : 'not observed', value: `${c.imageRequests || 0} image requests`, risk: 'it can make hidden browser requests.' },
    { name: 'Background timing', status: (t.timerCalls || 0) ? 'observed' : 'not observed', value: `${t.setTimeoutCalls || 0} setTimeout, ${t.setIntervalCalls || 0} setInterval`, risk: 'checks can run with low user notice.' },
    { name: 'Cookies', status: (c.cookieOperations || c.cookieSetOperations || summary.cookies?.maxLifeUntil) ? 'observed' : 'not observed', value: `${c.cookieOperations || 0} cookie ops, ${c.cookieSetOperations || 0} set, max ${maxCookieLifeText(summary)}`, risk: 'state can be kept for a long time.' }
  ];
  const scoreItems = items.filter(x => x.name !== 'Dynamic code on page' && x.name !== 'Obfuscation indicators');
  const observedCount = scoreItems.filter(x => x.status === 'observed').length;
  items.push({ name: 'Combined signals', status: observedCount >= 2 ? 'observed' : 'low', value: `${observedCount} observed groups`, risk: 'many values together can create a browser or device fingerprint.' });
  const signalSeverity = earlyExecution?.signalSeverity || null;
  const level = combinedPrivacyLevelFromSignals({
    beforeConsent: Boolean(earlyExecution?.beforeConsent),
    hasPortScan: Boolean(summary?.portScan?.detected),
    runtimeDecode: decoderHits,
    cookies: c.cookieOperations || c.cookieSetOperations || (summary.cookies?.maxLifeUntil ? 1 : 0),
    storage: c.storageOperations,
    http: c.httpRequests,
    ws: c.webSocketConnections,
    images: c.imageRequests,
    timers: t.timerCalls,
    dynamicCode: dynamicTotal,
    localNetwork: c.localNetworkEvents,
    ports: c.targetPortEvents || (Array.isArray(summary?.watchedPorts) ? summary.watchedPorts.length : 0),
    extensions: c.extensionAccessTries,
    earlyScriptLoads: earlyExecution?.counts?.earlyScriptLoads || c.earlyExternalScriptLoads,
    signalSeverity
  }) || (observedCount >= 3 ? 'medium' : observedCount >= 1 ? 'low' : 'none');
  return {
    observedGroups: observedCount,
    level,
    signalSeverity,
    items
  };
}

function buildEnvironment(logs, host, sender) {
  const installed = (logs || []).find(log => log?.kind === 'system' && log?.operation === 'installed');
  const recording = (logs || []).slice().reverse().find(log => log?.kind === 'system' && log?.operation === 'recording-state');
  return {
    browser: 'Chrome browser',
    userAgent: installed?.details?.userAgent || null,
    extensionVersion: installed?.details?.version || '0.40.10',
    recordingMode: recording ? (recording?.details?.enabled === false ? 'OFF' : 'ON') : 'ON',
    pageUrl: sender?.tab?.url || installed?.details?.href || null,
    affectedHost: host,
    loginState: 'not checked by the extension',
    accountUsed: 'not checked by the extension',
    cleanProfile: 'recommended'
  };
}

function buildScriptIdentity(sourceFiles) {
  return (sourceFiles || []).filter(src => !isOwnExtensionSource(src?.sourceFile)).map(src => {
    const sample = Array.isArray(src.codeSamples) && src.codeSamples.length ? String(src.codeSamples[0]) : '';
    return {
      sourceFile: src.sourceFile,
      sourceHost: src.sourceHost,
      sourceUrlHash: stableHash(src.sourceFile || ''),
      firstSeen: src.firstSeen || null,
      lastSeen: src.lastSeen || null,
      triggerCount: src.triggerCount || 0,
      triggerCount: src.triggerCount || 0,
      operations: src.operations || [],
      indicators: src.indicators || [],
      sampleLines: src.sampleLines || [],
      codeSampleHash: sample ? stableHash(sample) : null,
      codeSampleLength: sample.length || 0,
      scriptSize: 'not captured by dynamic mode',
      note: 'Full script hash is not captured because this tool uses dynamic runtime analysis, not static file download.'
    };
  });
}

function buildBeforeAfterConsent(logs, summary) {
  const originMs = pageOriginMs(logs);
  const consent = buildConsentState(logs, originMs);
  if (!consent.time) {
    return {
      consentState: consent.state,
      note: 'No consent action was recorded. All values are treated as before any recorded consent click. After consent was not measured.',
      beforeConsent: { measured: true, ...compactSummary(summary) },
      afterConsent: {
        measured: false,
        reason: 'No consent action was recorded.'
      }
    };
  }
  const actionTime = Date.parse(consent.time) || 0;
  const beforeLogs = (logs || []).filter(log => !eventTime(log) || eventTime(log) < actionTime);
  const afterLogs = (logs || []).filter(log => eventTime(log) >= actionTime);
  return {
    consentState: consent.state,
    actionTime: consent.time,
    actionMsAfterPageStart: consent.msAfterPageStart,
    note: 'Values are split by the first recorded consent action in this proof.',
    beforeConsent: { measured: true, ...compactSummary(buildSummaryData(beforeLogs)) },
    afterConsent: { measured: true, ...compactSummary(buildSummaryData(afterLogs)) }
  };
}

function buildProofStrength(summary, evidenceMatrix, earlyExecution = null) {
  const c = summary?.counts || {};
  const t = summary?.timePatterns || {};
  const best = summary?.packedDecoder?.best || {};
  const reasons = [];
  const noReasons = [];

  if (c.packedJsSignals) reasons.push('runtime decode observed'); else noReasons.push('no runtime decode observed');
  if (c.earlyExternalScriptLoads) reasons.push('early script load observed');
  if (c.cookieOperations) reasons.push('cookie read or write observed');
  if (c.cookieSetOperations) reasons.push('cookie set observed');
  if (c.storageOperations) reasons.push('browser storage observed');
  if (c.webSocketConnections) reasons.push('WebSocket observed'); else noReasons.push('no WebSocket observed');
  if (c.httpRequests) reasons.push('XHR/fetch observed'); else noReasons.push('no XHR/fetch observed in this proof');
  if (c.localNetworkEvents) reasons.push('local or private network event observed'); else noReasons.push('no local network events observed');
  if (Array.isArray(summary?.watchedPorts) && summary.watchedPorts.length) reasons.push('local or private ports observed'); else noReasons.push('no local ports observed');
  if (c.extensionAccessTries) reasons.push('browser extension check observed'); else noReasons.push('no extension checks observed');
  if ((t.timerCalls || 0) > 0) reasons.push('background timing observed');
  if (best.dynamicCode) reasons.push('dynamic code observed');
  if (earlyExecution?.observed && earlyExecution.level !== 'info') reasons.push('early privacy gate observed');

  const levels = ['none', 'info', 'low', 'medium', 'high', 'critical'];
  const matrixLevel = evidenceMatrix?.level || 'none';
  const earlyLevel = earlyExecution?.level || 'none';
  const level = levels.indexOf(earlyLevel) > levels.indexOf(matrixLevel) ? earlyLevel : matrixLevel;
  return {
    level,
    reasons,
    noReasons,
    summary: `Proof strength: ${level}`,
    note: 'This is a privacy proof strength level, not a confirmed vulnerability level.'
  };
}

function reportSeverityFromProof(proofStrength) {
  const level = String(proofStrength?.level || 'low').toLowerCase();
  if (level === 'critical') return 'high';
  if (level === 'high') return 'high';
  if (level === 'medium') return 'medium';
  if (level === 'low' || level === 'info') return 'low';
  return 'low';
}

function buildPrivacyImpact(evidenceMatrix, proofStrength = null) {
  const observed = (evidenceMatrix?.items || []).filter(x => x.status === 'observed').map(x => x.name);
  return {
    level: proofStrength?.level || evidenceMatrix?.level || 'none',
    summary: 'The proof does not show confirmed data theft. It shows browser-side privacy signals that may need clear user notice.',
    observedSignals: observed,
    notClaims: [
      'This proof does not claim malware.',
      'This proof does not claim data exfiltration.',
      'This proof does not claim a confirmed vulnerability.'
    ],
    request: 'Please confirm why these signals are needed and where users are told about them.'
  };
}

function buildPrivacyProofDetails(logs, summary, host, alert, sourceFiles, sender = null) {
  const originMs = pageOriginMs(logs);
  const consentState = buildConsentState(logs, originMs);
  const earlyExecution = buildEarlyExecution(logs, summary, consentState);
  const systemApiMap = buildSystemApiMap(logs);
  const evidenceMatrix = buildEvidenceMatrix(summary, earlyExecution, systemApiMap);
  const proofStrength = buildProofStrength(summary, evidenceMatrix, earlyExecution);
  const alertLevel = alert?.details?.riskLevel?.level || earlyExecution?.level || proofStrength?.level || 'low';
  const privacyImpact = buildPrivacyImpact(evidenceMatrix, proofStrength);
  return {
    environment: buildEnvironment(logs, host, sender),
    consentState,
    timeline: buildTimeline(logs, alert),
    earlyExecution,
    signalSeverity: earlyExecution?.signalSeverity || buildSignalSeveritySummary(logs),
    domainsSeen: buildThirdPartyDomains(logs, host),
    systemApiMap,
    cookieDetailsRedacted: buildCookieDetailsRedacted(logs),
    storageDetailsRedacted: buildStorageDetailsRedacted(logs),
    evidenceMatrix,
    proofStrength,
    riskLevel: riskLevelMeta(riskLevelFromProofDetails({ alertLevel, alert, proofStrength, privacyImpact, earlyExecution })),
    scriptIdentity: buildScriptIdentity(sourceFiles),
    beforeAfterConsent: buildBeforeAfterConsent(logs, summary),
    privacyImpact
  };
}

function markdownKeyValueTable(obj) {
  const rows = Object.entries(obj || {}).filter(([, v]) => v !== null && typeof v !== 'undefined').map(([k, v]) => `| ${escapeMdCell(k)} | ${escapeMdCell(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)} |`);
  if (!rows.length) return 'No data was saved.';
  return ['| Field | Value |', '|---|---|', ...rows].join('\n');
}

function markdownTimeline(timeline) {
  const points = Array.isArray(timeline?.points) ? timeline.points : [];
  if (!points.length) return 'No timeline data was saved.';
  return ['| Event | Seen | ms after page start | Operation | Time |', '|---|---:|---:|---|---|', ...points.map(p => `| ${escapeMdCell(p.label)} | ${p.observed ? 'yes' : 'no'} | ${escapeMdCell(p.msAfterPageStart ?? '')} | ${escapeMdCell(p.operation || '')} | ${escapeMdCell(p.time || '')} |`)].join('\n');
}

function markdownEvidenceMatrix(matrix) {
  const items = Array.isArray(matrix?.items) ? matrix.items : [];
  if (!items.length) return 'No evidence matrix was saved.';
  return ['| Signal | Status | Value | Risk |', '|---|---|---|---|', ...items.map(x => `| ${escapeMdCell(x.name)} | ${escapeMdCell(x.status)} | ${escapeMdCell(x.value)} | ${escapeMdCell(x.risk)} |`)].join('\n');
}

function markdownDomains(domains) {
  const items = Array.isArray(domains) ? domains : [];
  if (!items.length) return 'No domain data was saved.';
  return ['| Domain | Relation | Types | Events | First ms |', '|---|---|---|---:|---:|', ...items.map(x => `| ${escapeMdCell(x.domain)} | ${escapeMdCell(x.relation)} | ${escapeMdCell((x.types || []).join(', '))} | ${escapeMdCell(x.eventCount)} | ${escapeMdCell(x.firstSeenMs ?? '')} |`)].join('\n');
}

function markdownCookieDetails(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) return 'No cookie detail rows were saved.';
  return ['| Time | Operation | Name hash | Value length | Expires | SameSite | Secure | HttpOnly | Source |', '|---|---|---|---:|---|---|---|---|---|', ...rows.map(x => `| ${escapeMdCell(x.time || '')} | ${escapeMdCell(x.operation)} | ${escapeMdCell(x.nameHash || '')} | ${escapeMdCell(x.valueLength ?? '')} | ${escapeMdCell(x.expires || x.maxAge || '')} | ${escapeMdCell(x.sameSite || 'not visible from JavaScript')} | ${escapeMdCell(x.secureStatus || (x.secure === true ? 'yes' : x.secure === false ? 'no' : 'not visible from JavaScript'))} | ${escapeMdCell(x.httpOnlyVisible || 'not visible from JavaScript')} | ${escapeMdCell(x.sourceFile || '')} |`)].join('\n');
}

function markdownStorageDetails(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) return 'No storage detail rows were saved.';
  return ['| Time | Operation | Storage | Key hash | Value length | Source |', '|---|---|---|---|---:|---|', ...rows.map(x => `| ${escapeMdCell(x.time || '')} | ${escapeMdCell(x.operation)} | ${escapeMdCell(x.storage)} | ${escapeMdCell(x.keyHash || '')} | ${escapeMdCell(x.valueLength ?? '')} | ${escapeMdCell(x.sourceFile || '')} |`)].join('\n');
}

function markdownBeforeAfterConsent(item) {
  if (!item) return 'No consent split was saved.';
  const before = item.beforeConsent || {};
  const after = item.afterConsent || {};
  const val = (obj, path, fallback = 0) => {
    if (obj && obj.measured === false) return 'not measured';
    return path.split('.').reduce((acc, key) => acc && acc[key], obj) ?? fallback;
  };
  const rows = [
    ['Total ops', val(before, 'totalOperations'), val(after, 'totalOperations')],
    ['Decoder hits', val(before, 'packedJavaScript.packedJsSignals'), val(after, 'packedJavaScript.packedJsSignals')],
    ['WebSocket', val(before, 'network.webSocketConnections'), val(after, 'network.webSocketConnections')],
    ['XHR/fetch', val(before, 'network.httpRequests'), val(after, 'network.httpRequests')],
    ['Cookie ops', val(before, 'browserData.cookieOperations'), val(after, 'browserData.cookieOperations')],
    ['Storage', val(before, 'browserData.storageOperations'), val(after, 'browserData.storageOperations')],
    ['setTimeout', val(before, 'timers.setTimeoutCalls'), val(after, 'timers.setTimeoutCalls')],
    ['setInterval', val(before, 'timers.setIntervalCalls'), val(after, 'timers.setIntervalCalls')]
  ];
  return [`Consent state: ${item.consentState || 'unknown'}`, item.note || '', '', '| Value | Before consent | After consent |', '|---|---|---|', ...rows.map(r => `| ${escapeMdCell(r[0])} | ${escapeMdCell(r[1])} | ${escapeMdCell(r[2])} |`)].join('\n');
}

function markdownScriptIdentity(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) return 'No script identity data was saved.';
  return ['| Source file | Host | URL hash | Trigger count | Lines | Code sample hash | Note |', '|---|---|---|---:|---|---|---|', ...rows.map(x => `| ${escapeMdCell(x.sourceFile)} | ${escapeMdCell(x.sourceHost)} | ${escapeMdCell(x.sourceUrlHash)} | ${escapeMdCell(x.triggerCount)} | ${escapeMdCell((x.sampleLines || []).join(', '))} | ${escapeMdCell(x.codeSampleHash || '')} | ${escapeMdCell(x.note || '')} |`)].join('\n');
}


function markdownProofStrength(item) {
  if (!item) return 'No proof strength data was saved.';
  const lines = [
    `Level: ${item.level || 'unknown'}`,
    item.note || '',
    '',
    'Reason:',
    ...((item.reasons || []).length ? item.reasons.map(x => `- ${x}`) : ['- none']),
    '',
    'Not observed:',
    ...((item.noReasons || []).length ? item.noReasons.map(x => `- ${x}`) : ['- none'])
  ];
  return lines.join('\n');
}

function markdownPrivacyImpact(impact) {
  if (!impact) return 'No privacy impact summary was saved.';
  const lines = [
    `Level: ${impact.level || 'unknown'}`,
    impact.summary || '',
    '',
    'Observed signals:',
    ...((impact.observedSignals || []).length ? impact.observedSignals.map(x => `- ${x}`) : ['- none']),
    '',
    'Not claimed:',
    ...((impact.notClaims || []).map(x => `- ${x}`)),
    '',
    impact.request || ''
  ];
  return lines.filter((x, i) => x || i === 2 || i === 5 || i === 8).join('\n');
}

function markdownEarlyExecution(item) {
  if (!item || !item.observed) return 'No early privacy gate signal was saved.';
  const rows = [
    ['Level', item.level || 'unknown'],
    ['First signal', item.firstEarlySignalOperation || 'unknown'],
    ['First signal ms', item.firstEarlySignalMs ?? 'unknown'],
    ['Before DOMContentLoaded', item.beforeDomContentLoaded ? 'yes' : 'no'],
    ['Before window load', item.beforeWindowLoad ? 'yes' : 'no'],
    ['Before consent', item.beforeConsent ? 'yes' : 'no'],
    ['Render blocking', item.renderBlockingStatus || 'unknown'],
    ['Early script loads', item.counts?.earlyScriptLoads ?? 0],
    ['Runtime decode', item.counts?.runtimeDecode ?? 0],
    ['Dynamic code', item.counts?.dynamicCode ?? 0],
    ['Cookie ops', item.counts?.cookieOperations ?? 0],
    ['Storage ops', item.counts?.storageOperations ?? 0],
    ['XHR/fetch', item.counts?.http ?? 0],
    ['Timers', item.counts?.timerCalls ?? 0],
    ['High API signals', item.counts?.highSignalOperations ?? item.signalSeverity?.counts?.high ?? 0],
    ['Medium API signals', item.counts?.mediumSignalOperations ?? item.signalSeverity?.counts?.medium ?? 0],
    ['Low API signals', item.counts?.lowSignalOperations ?? item.signalSeverity?.counts?.low ?? 0],
    ['Strong high API signals', item.counts?.strongHighSignalOperations ?? item.signalSeverity?.counts?.strongHigh ?? 0]
  ];
  const observed = (item.signals || []).length ? item.signals.map(x => `- ${x}`) : ['- none'];
  const notObserved = (item.notObserved || []).length ? item.notObserved.map(x => `- ${x}`) : ['- none'];
  return [
    `Level: ${item.level || 'unknown'}`,
    item.reason || '',
    '',
    '| Field | Value |',
    '|---|---|',
    ...rows.map(r => `| ${escapeMdCell(r[0])} | ${escapeMdCell(r[1])} |`),
    '',
    'System-Interceptor signal severity:',
    `- High: ${(item.signalSeverity?.operations?.high || []).join(', ') || 'none'}`,
    `- Medium: ${(item.signalSeverity?.operations?.medium || []).join(', ') || 'none'}`,
    `- Low: ${(item.signalSeverity?.operations?.low || []).join(', ') || 'none'}`,
    '',
    'Observed before page load:',
    ...observed,
    '',
    'Not observed before page load:',
    ...notObserved,
    '',
    item.note || ''
  ].join('\n');
}

function markdownAdvancedProof(details) {
  if (!details) return [];
  return [
    '# Environment',
    markdownKeyValueTable(details.environment || {}),
    '',
    '# Consent state',
    markdownKeyValueTable(details.consentState || {}),
    '',
    '# Timeline',
    markdownTimeline(details.timeline),
    '',
    '# Early privacy gate signal',
    markdownEarlyExecution(details.earlyExecution),
    '',
    '# Evidence matrix',
    markdownEvidenceMatrix(details.evidenceMatrix),
    '',
    '# Domains seen',
    markdownDomains(details.domainsSeen),
    '',
    '# System API logic map',
    markdownSystemApiMap(details.systemApiMap),
    '',
    '# Cookie details redacted',
    markdownCookieDetails(details.cookieDetailsRedacted),
    '',
    '# Storage details redacted',
    markdownStorageDetails(details.storageDetailsRedacted),
    '',
    '# Before and after consent',
    markdownBeforeAfterConsent(details.beforeAfterConsent),
    '',
    '# Script identity',
    markdownScriptIdentity(details.scriptIdentity),
    '',
    '# Proof strength',
    markdownProofStrength(details.proofStrength),
    '',
    '# Privacy impact',
    markdownPrivacyImpact(details.privacyImpact),
    ''
  ];
}

function buildSummaryText(summary) {
  const c = summary.counts;
  const p = summary.percents;
  return [
    `Total work: ${summary.totalOperations} operations.`,
    `WebSocket: ${c.webSocketConnections} (${p.webSocketConnections})`,
    `XHR/fetch: ${c.httpRequests} (${p.httpRequests})`,
    `console calls: ${c.consoleCalls || 0} (${p.consoleCalls || '0.00%'})`,
    `cookie operations: ${c.cookieOperations} (${p.cookieOperations})`,
    `extension tries: ${c.extensionAccessTries} (${p.extensionAccessTries})`,
    `target ports: ${formatPorts(summary.watchedPorts)}`,
    `port scan: ${summary.portScan?.detected ? 'yes' : 'no'}`,
    `pattern signal hits: ${summary.uploadedPattern?.hitCount || 0}`,
    `packed decoder: ${summary.packedDecoder?.detected ? 'yes' : 'no'}`,
    `setTimeout calls: ${summary.timePatterns.setTimeoutCalls}`,
    `setInterval calls: ${summary.timePatterns.setIntervalCalls}`,
    `2.5 sec delays: ${summary.timePatterns.delay2500ms.count} (${summary.timePatterns.delay2500ms.percent})`,
    `5 ms delays: ${summary.timePatterns.delay5ms.count} (${summary.timePatterns.delay5ms.percent})`,
    `other delays: ${summary.timePatterns.otherDelays.count} (${summary.timePatterns.otherDelays.percent})`,
    `cookies: ${summary.cookies.setOperations} set, max life: ${maxCookieLifeText(summary)}`
  ].join('\n');
}

function countCorePorts(summary) {
  const seen = new Set(summary.watchedPorts.map(p => Number(p.port)));
  const groups = [
    seen.has(135),
    seen.has(3389),
    seen.has(5900) || seen.has(5901),
    seen.has(7070),
    seen.has(49664)
  ];
  return groups.filter(Boolean).length;
}

function profileSignals(summary) {
  const c = summary.counts;
  const corePorts = countCorePorts(summary);
  const hasTargetPorts = corePorts >= 2 || summary.watchedPorts.length >= 2 || c.targetPortEvents >= 3;
  const hasPortScan = Boolean(summary.portScan?.detected) || summary.portScan?.watchedPortsInWindow >= 2;
  const hasLocalProbe = hasTargetPorts && (hasPortScan || c.localNetworkEvents >= 4 || c.targetPortEvents >= 3);
  const hasNetwork = c.webSocketConnections >= 1 || c.httpRequests >= 2 || c.localNetworkEvents >= 3;
  const hasTimers =
    summary.timePatterns.delay5ms.count >= 3 ||
    summary.timePatterns.delay2500ms.count >= 3 ||
    summary.timePatterns.timerCalls >= 30;
  const hasCookies =
    c.cookieOperations >= 3 ||
    c.cookieSetOperations >= 1 ||
    c.cookieProfilePatterns >= 1 ||
    Boolean(summary.cookies.maxLifeUntil) ||
    c.storageOperations >= 3;
  const hasExtensions = c.extensionAccessTries >= 2;
  const hasUploadedPatternSignal = c.packedJsSignals >= 1 || Boolean(summary.uploadedPattern?.hitCount);
  const hasPacked = c.packedJsSignals >= 2;
  const hasPackedDecoder = Boolean(summary.packedDecoder?.detected);
  const hasExternalEarlyScript = c.earlyExternalScriptLoads >= 1;
  const supportCount = [hasCookies, hasExtensions, hasPacked, hasPackedDecoder, hasExternalEarlyScript].filter(Boolean).length;
  let score = 0;
  if (hasTargetPorts) score += 3;
  if (hasPortScan) score += 2;
  if (hasNetwork) score += 2;
  if (hasTimers) score += 2;
  if (hasCookies) score += 2;
  if (hasExtensions) score += 1;
  if (hasUploadedPatternSignal) score += 3;
  if (hasPacked) score += 1;
  if (hasPackedDecoder) score += 3;
  if (hasExternalEarlyScript) score += 1;
  const parts = [];
  if (hasTargetPorts) parts.push('target local ports');
  if (hasPortScan) parts.push('port scan pattern');
  if (hasNetwork) parts.push('WebSocket or XHR/fetch');
  if (hasTimers) parts.push('5 ms / 2.5 sec timers');
  if (hasCookies) parts.push('cookies or storage');
  if (hasExtensions) parts.push('extension checks');
  if (hasUploadedPatternSignal) parts.push('packed decoder signal');
  if (hasPacked) parts.push('packed JavaScript');
  if (hasPackedDecoder) parts.push('packed decoder pattern');
  if (hasExternalEarlyScript) parts.push('early external script');
  return {
    score,
    corePorts,
    supportCount,
    hasTargetPorts,
    hasPortScan,
    hasLocalProbe,
    hasNetwork,
    hasTimers,
    hasCookies,
    hasExtensions,
    hasUploadedPatternSignal,
    hasPacked,
    hasPackedDecoder,
    hasExternalEarlyScript,
    parts
  };
}

function shouldAlertProfile(summary) {
  const s = profileSignals(summary);

  // Rule B can alert from one uploaded-pattern signal.
  // Do not block it with a minimum total event count.

  // Rule A: System-Interceptor privacy profiling pattern.
  // Port probing is the main signal here.
  const profiling = s.hasLocalProbe && s.hasNetwork && s.hasTimers && s.supportCount >= 1;
  const scoredProfiling = s.hasTargetPorts && s.score >= 8 && s.supportCount >= 1;

  // Rule B: uploaded packed decoder pattern.
  // The user asked for an alert if at least one part of this pattern runs.
  // Any runtime signal from this family is enough: large atob, TextDecoder,
  // Uint8Array.from, charCodeAt/XOR mapper, or full packed decoder chain.
  const oneUploadedPatternSignal = s.hasUploadedPatternSignal;
  const packed = Boolean(summary.packedDecoder?.detected) && Number(summary.packedDecoder?.best?.score || 0) >= 2;

  if (oneUploadedPatternSignal || packed) return true;
  if (summary.totalOperations < 3) return false;
  return profiling || scoredProfiling;
}

function makeProfileAlert(tabId, logs, sender) {
  const summary = buildSummaryData(logs);
  if (!shouldAlertProfile(summary)) return null;
  const now = Date.now();
  const key = `${tabId}:user-profiling-pattern`;
  const last = recentAlerts.get(key) || 0;
  if (now - last < ALERT_DEBOUNCE_MS) return null;
  recentAlerts.set(key, now);
  const signals = profileSignals(summary);
  const earlyExecution = buildEarlyExecution(logs, summary);
  const isEarlyGate = earlyExecution?.observed && ['medium', 'high', 'critical'].includes(String(earlyExecution.level));
  const isPackedOnly = (signals.hasUploadedPatternSignal || Boolean(summary.packedDecoder?.detected)) && !signals.hasLocalProbe;
  const alertType = isEarlyGate ? 'early-privacy-gate' : (isPackedOnly ? 'packed-decoder-pattern' : 'device-profiling-pattern');
  return {
    id: crypto.randomUUID(),
    ts: new Date(now).toISOString(),
    tabId,
    frameId: sender?.frameId ?? 0,
    host: safeHost(sender?.tab?.url || sender?.url || ''),
    kind: 'analysis',
    operation: 'user-profiling-pattern',
    severity: reportSeverityFromProof({ level: isEarlyGate ? earlyExecution.level : 'high' }),
    details: {
      title: isEarlyGate ? 'Early privacy gate signal' : (isPackedOnly ? 'Packed JavaScript decoder signal' : 'Possible JS device profiling'),
      signals: [...new Set([...(signals.parts || []), ...(isEarlyGate ? ['early privacy gate'] : [])])],
      ruleId: isEarlyGate ? 'early_privacy_gate' : (isPackedOnly ? 'packed_decoder_signal' : 'profiling_chain'),
      alertType,
      riskLevel: riskLevelMeta(isEarlyGate ? earlyExecution.level : (isPackedOnly ? 'medium' : 'high')),
      earlyExecution,
      summary,
      summaryText: buildSummaryText(summary),
      note: isEarlyGate ? 'A script ran before page load and used privacy-sensitive browser APIs.' : (isPackedOnly ? 'A site JavaScript file used a packed decoder signal.' : 'Main alert: the page matches the System-Interceptor privacy profiling pattern.')
    }
  };
}

function latestProfileAlertLog(logs) {
  return (logs || []).filter(isProfileAlert).pop() || null;
}

function setBadge(tabId, logs) {
  if (!Number.isFinite(Number(tabId)) || Number(tabId) < 0) return;
  const alert = latestProfileAlertLog(logs);
  const hasAlert = Boolean(alert);
  const meta = hasAlert ? riskLevelMeta(alert?.details?.riskLevel?.level || alert?.details?.earlyExecution?.level || alert?.severity || 'low') : riskLevelMeta('none');
  chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: hasAlert ? meta.colorHex : '#000000' }).catch(() => {});
  chrome.action.setBadgeTextColor?.({ tabId, color: hasAlert ? meta.textColor : '#ffffff' })?.catch?.(() => {});
  chrome.action.setIcon({ tabId, path: actionIconPaths(hasAlert ? meta.level : 'none') }).catch(() => {});
  chrome.action.setTitle({ tabId, title: hasAlert ? `Privacy Border: ${meta.label} privacy signal` : 'Privacy Border' }).catch(() => {});
}

function cleanLine(value) {
  return String(value ?? '').replace(/\s+/g, ' ').trim();
}

function cleanStack(stack) {
  return (Array.isArray(stack) ? stack : [])
    .map(x => String(x || ''))
    .filter(x => x && !/chrome-extension:\/\//i.test(x) && !/page_hook\.js|bridge\.js|background\.js/i.test(x))
    .slice(0, 6);
}


function parseStackLocation(log) {
  const stack = Array.isArray(log?.stack) ? log.stack : [];
  for (const line of stack) {
    const text = String(line || '');
    if (!text || /chrome-extension:\/\//i.test(text) || /page_hook\.js|bridge\.js|background\.js/i.test(text)) continue;
    const inside = (text.match(/\(([^)]+)\)/) || [null, text])[1];
    const m = String(inside || '').match(/^(.*):(\d+):(\d+)$/);
    if (!m) continue;
    const sourceFile = normalizeSourceFile(m[1]);
    if (/chrome-extension:\/\//i.test(sourceFile)) continue;
    return {
      sourceFile,
      sourceLine: Number(m[2]),
      sourceColumn: Number(m[3]),
      raw: cleanLine(text)
    };
  }
  return { sourceFile: getLogSource(log), sourceLine: null, sourceColumn: null, raw: '' };
}

function codeExcerptForLog(log) {
  const d = log?.details || {};
  const op = String(log?.operation || '');
  let text = '';
  if (typeof d.preview === 'string') text = d.preview;
  else if (typeof d.bodyPreview === 'string') text = d.bodyPreview;
  else if (typeof d.callback === 'string' && d.stringCallback) text = d.callback;
  else if (typeof d.value === 'string' && op === 'document.cookie.set') text = d.value;
  else if (op === 'TextDecoder.decode') text = `TextDecoder.decode(${d.inputType || 'input'}, length=${Number(d.length || 0)})`;
  else if (op === 'Uint8Array.from') text = `Uint8Array.from(${d.sourceType || 'source'}, length=${Number(d.length || 0)})`;
  else if (op === 'WebSocket.create') text = 'new WebSocket(...)';
  else if (op === 'fetch.request') text = `fetch(${d.method || 'GET'}, ${d.url?.raw || d.url?.href || d.url?.host || 'url'})`;
  else if (op === 'xhr.open') text = `XMLHttpRequest.open(${d.method || 'GET'}, ${d.url?.raw || d.url?.href || d.url?.host || 'url'})`;
  if (!text) return '';
  return cleanLine(text).slice(0, 420);
}

function pickSourceHost(log) {
  const info = extractUrlInfo(log);
  const source = getLogSource(log);
  const host = sourceHost(source) || info?.host || '';
  if (!host || host === 'placeholder.invalid') return 'unknown';
  return host;
}

function makeLogNote(log) {
  const info = extractUrlInfo(log);
  const indicators = indicatorList(log);
  const notes = [];
  if (info?.port) notes.push(`port ${info.port}`);
  if (info?.portLabel) notes.push(`service ${info.portLabel}`);
  if (info?.isLocal || info?.isPrivateNetwork) notes.push('local or private network');
  if (typeof log?.details?.delay !== 'undefined') notes.push(`delay ${Number(log.details.delay)} ms`);
  if (typeof log?.details?.length !== 'undefined') notes.push(`size ${Number(log.details.length)} chars`);
  if (log?.details?.method) notes.push(`method ${log.details.method}`);
  if (indicators.length) notes.push(`signals: ${indicators.slice(0, 8).join(', ')}`);
  if (log?.operation === 'resource.script') notes.push('script resource');
  return cleanLine(notes.join('; '));
}

function alertTypeFrom(alert) {
  return alert?.details?.alertType || 'device-profiling-pattern';
}

function sourceFromSummary(summary) {
  const out = [];
  const best = summary?.packedDecoder?.best;
  if (best?.source) {
    out.push({
      sourceFile: normalizeSourceFile(best.source),
      sourceHost: best.host || sourceHost(best.source) || 'unknown',
      firstSeen: best.firstSeen || '',
      lastSeen: best.lastSeen || '',
      operations: best.operations || [],
      indicators: best.indicators || [],
      atobLarge: best.atobLarge || 0,
      textDecoder: best.textDecoder || 0,
      uint8From: best.uint8From || 0,
      dynamicCode: best.dynamicCode || 0,
      totalBase64Length: best.totalBase64Length || 0,
      score: best.score,
      knownNoise: Boolean(best.knownNoise),
      triggerCount: Number(best.atobLarge || 0) + Number(best.textDecoder || 0) + Number(best.uint8From || 0) + Number(best.dynamicCode || 0)
    });
  }
  const hits = summary?.uploadedPattern?.hits || [];
  for (const hit of hits) {
    const src = normalizeSourceFile(hit?.source || 'unknown');
    if (!src || src === 'unknown') continue;
    if (out.some(x => normalizeSourceFile(x.sourceFile) === src)) continue;
    out.push({
      sourceFile: src,
      sourceHost: sourceHost(src) || 'unknown',
      operations: [hit.operation].filter(Boolean),
      indicators: Array.isArray(hit.indicators) ? hit.indicators.slice(0, 12) : [],
      triggerCount: 1
    });
  }
  return out;
}

function triggerFacts(summary, alert) {
  const type = alertTypeFrom(alert);
  const signals = profileSignals(summary);
  const c = summary.counts || {};
  const t = summary.timePatterns || {};
  const facts = [];
  const srcs = sourceFromSummary(summary);

  if (type === 'early-privacy-gate') {
    const early = alert?.details?.earlyExecution || {};
    facts.push({ key: 'alert type', value: 'early privacy gate signal' });
    facts.push({ key: 'early gate level', value: early.level || 'unknown' });
    if (early.firstEarlySignalMs !== null && typeof early.firstEarlySignalMs !== 'undefined') facts.push({ key: 'first early signal', value: `${early.firstEarlySignalOperation || 'unknown'} at ${early.firstEarlySignalMs} ms` });
    facts.push({ key: 'before page load', value: early.beforeWindowLoad ? 'yes' : 'not confirmed' });
    facts.push({ key: 'before consent', value: early.beforeConsent ? 'yes' : 'no' });
    if (srcs[0]?.sourceFile) facts.push({ key: 'source file', value: srcs[0].sourceFile });
    if (srcs[0]?.sourceHost) facts.push({ key: 'source host', value: srcs[0].sourceHost });
    const earlySignalList = Array.isArray(early.signals) ? [...early.signals] : [];
    if (c.packedJsSignals > 0 && !earlySignalList.includes('runtime decode')) earlySignalList.push('runtime decode');
    if (earlySignalList.length) facts.push({ key: 'early signals', value: earlySignalList.join(', ') });
    if (c.packedJsSignals > 0) facts.push({ key: 'decoder signal hits', value: `${c.packedJsSignals}` });
    if (c.httpRequests || c.webSocketConnections) facts.push({ key: 'network on page', value: `${c.webSocketConnections || 0} WebSocket, ${c.httpRequests || 0} XHR/fetch` });
    if (c.cookieOperations || c.storageOperations) facts.push({ key: 'browser data use', value: `${c.cookieOperations || 0} cookie operations, ${c.storageOperations || 0} storage operations` });
    if ((t.setTimeoutCalls || 0) || (t.delay2500ms?.count || 0) || (t.delay5ms?.count || 0)) facts.push({ key: 'time patterns', value: `${t.setTimeoutCalls || 0} setTimeout, ${t.delay2500ms?.count || 0} x 2.5 sec, ${t.delay5ms?.count || 0} x 5 ms, ${t.otherDelays?.count || 0} other` });
    return facts;
  }

  if (type === 'packed-decoder-pattern') {
    facts.push({ key: 'alert type', value: 'packed JavaScript decoder signal' });
    if (srcs[0]?.sourceFile) facts.push({ key: 'source file', value: srcs[0].sourceFile });
    if (srcs[0]?.sourceHost) facts.push({ key: 'source host', value: srcs[0].sourceHost });
    if (c.packedJsSignals > 0) facts.push({ key: 'decoder signal hits', value: `${c.packedJsSignals}` });
    if (summary.packedDecoder?.best?.atobLarge) facts.push({ key: 'large Base64 decode', value: `${summary.packedDecoder.best.atobLarge} atob calls` });
    if (summary.packedDecoder?.best?.textDecoder) facts.push({ key: 'binary decode', value: `${summary.packedDecoder.best.textDecoder} TextDecoder calls` });
    if (summary.packedDecoder?.best?.uint8From) facts.push({ key: 'byte array decode', value: `${summary.packedDecoder.best.uint8From} Uint8Array.from calls` });
    if (summary.packedDecoder?.best?.dynamicCode) facts.push({ key: 'dynamic code', value: `${summary.packedDecoder.best.dynamicCode} eval or Function calls` });
    if (summary.packedDecoder?.best?.totalBase64Length) facts.push({ key: 'Base64 size', value: `${summary.packedDecoder.best.totalBase64Length} chars` });
    const inds = summary.packedDecoder?.best?.indicators || srcs[0]?.indicators || [];
    if (inds.length) facts.push({ key: 'indicators', value: inds.slice(0, 8).join(', ') });
    if (c.httpRequests || c.webSocketConnections) facts.push({ key: 'network on page', value: `${c.webSocketConnections || 0} WebSocket, ${c.httpRequests || 0} XHR/fetch` });
    if (c.consoleCalls) facts.push({ key: 'console calls', value: `${c.consoleCalls || 0} calls` });
    if (c.cookieOperations || c.storageOperations) facts.push({ key: 'browser data use', value: `${c.cookieOperations || 0} cookie operations, ${c.storageOperations || 0} storage operations` });
    if ((t.setTimeoutCalls || 0) || (t.delay2500ms?.count || 0) || (t.delay5ms?.count || 0)) facts.push({ key: 'time patterns', value: `${t.setTimeoutCalls || 0} setTimeout, ${t.delay2500ms?.count || 0} x 2.5 sec, ${t.delay5ms?.count || 0} x 5 ms, ${t.otherDelays?.count || 0} other` });
    if (summary.cookies?.setOperations || summary.cookies?.maxLifeUntil) facts.push({ key: 'cookies', value: `${summary.cookies.setOperations || 0} set, max life ${maxCookieLifeText(summary)}` });
    if ((t.setTimeoutCalls || t.setIntervalCalls)) facts.push({ key: 'timers on page', value: `${t.setTimeoutCalls || 0} setTimeout, ${t.setIntervalCalls || 0} setInterval` });
    return facts;
  }

  facts.push({ key: 'alert type', value: 'client-side browser or device profiling pattern' });
  if (signals.hasTargetPorts) facts.push({ key: 'target ports', value: formatPorts(summary.watchedPorts || []) });
  if (signals.hasPortScan) facts.push({ key: 'port scan', value: `${summary.portScan?.eventCount || 0} local or private port events` });
  if (signals.hasNetwork) facts.push({ key: 'network', value: `${c.webSocketConnections || 0} WebSocket, ${c.httpRequests || 0} XHR/fetch` });
  if (signals.hasTimers) facts.push({ key: 'timers', value: `${t.setTimeoutCalls || 0} setTimeout, ${t.setIntervalCalls || 0} setInterval, ${t.delay5ms?.count || 0} with 5 ms, ${t.delay2500ms?.count || 0} with 2.5 sec` });
  if (signals.hasCookies) facts.push({ key: 'cookies and storage', value: `${c.cookieOperations || 0} cookie operations, ${c.storageOperations || 0} storage operations, max cookie life ${maxCookieLifeText(summary)}` });
  if (signals.hasExtensions) facts.push({ key: 'extension checks', value: `${c.extensionAccessTries || 0} tries` });
  if (signals.hasPacked || signals.hasUploadedPatternSignal || signals.hasPackedDecoder) facts.push({ key: 'packed JavaScript', value: `${c.packedJsSignals || 0} decoder signal hits` });
  if (signals.hasExternalEarlyScript) facts.push({ key: 'early external script', value: `${c.earlyExternalScriptLoads || 0} early external script loads` });
  if (srcs[0]?.sourceFile) facts.push({ key: 'source file to review', value: srcs[0].sourceFile });
  return facts;
}

function logTriggerReason(log, alert, summary) {
  if (!log || log.kind === 'system' || log.kind === 'hook-error' || isProfileAlert(log)) return '';
  const type = alertTypeFrom(alert);
  const sig = profileSignals(summary);
  const op = String(log.operation || '');
  const info = extractUrlInfo(log) || {};

  if (type === 'early-privacy-gate') {
    if (isPackedSignal(log)) return isEarlyPageActivity(log) ? 'runtime decode happened before page load' : 'runtime decode observed in the same early privacy proof';
    if (!isEarlyPrivacyEvidenceLog(log)) return '';
    if (isCookie(log)) return 'cookie access happened before page load';
    if (isStorageOperation(log)) return 'browser storage was used before page load';
    if (isHttpRequest(log)) return 'XHR/fetch happened before page load';
    if (isWebSocket(log)) return 'WebSocket was created before page load';
    if (isTargetPortEvent(log)) return 'local port check happened before page load';
    if (isLocalNetworkEvent(log)) return 'local or private network access happened before page load';
    if (isExtensionTry(log)) return 'browser extension check happened before page load';
    if (isTimerLog(log)) return 'timer was created before page load';
    if (log?.operation === 'resource.script') return 'script resource loaded early';
    return 'early privacy gate evidence';
  }

  if (type === 'packed-decoder-pattern') {
    if (isPackedSignal(log)) {
      if (op === 'atob.large') return 'large Base64 decode used by a JavaScript file';
      if (op === 'TextDecoder.decode') return 'binary string decode used by a JavaScript file';
      if (op === 'Uint8Array.from') return 'byte array decode used by a JavaScript file';
      if (op === 'eval' || op === 'Function') return 'dynamic code used with packed-code indicators';
      return 'packed decoder signal used by a JavaScript file';
    }
    return '';
  }

  if (sig.hasTargetPorts && isTargetPortEvent(log)) return `target local port ${info.port} was requested`;
  if (sig.hasPortScan && isLocalNetworkEvent(log) && info.port) return `local or private port ${info.port} was requested`;
  if (sig.hasNetwork && isWebSocket(log)) return 'WebSocket connection was opened';
  if (sig.hasNetwork && isHttpRequest(log)) return 'XHR/fetch request was made by page JavaScript';
  if (sig.hasTimers && (op === 'setTimeout' || op === 'setInterval')) {
    const delay = Number(log.details?.delay || 0);
    if (delay === 5) return '5 ms timer was used';
    if (delay === 2500) return '2.5 sec timer was used';
    if (summary.timePatterns?.timerCalls >= 30) return 'many timer calls were used';
  }
  if (sig.hasCookies && isCookie(log)) return isCookieSet(log) ? 'cookie was set' : 'cookie was read';
  if (sig.hasCookies && isStorageOperation(log)) return 'browser storage was used';
  if (sig.hasCookies && hasCookieProfilePattern(log)) return 'encoded cookie pattern was used';
  if (sig.hasExtensions && isExtensionTry(log)) return 'browser extension check was made';
  if ((sig.hasPacked || sig.hasUploadedPatternSignal || sig.hasPackedDecoder) && isPackedSignal(log)) return 'packed JavaScript decoder signal was used';
  if (sig.hasExternalEarlyScript && isEarlyExternalScriptResource(log)) return 'external script loaded early';
  return '';
}

function buildDetailedLog(logs, limit = 160, alert = null) {
  const summary = alert?.details?.summary || buildSummaryData(logs || []);
  const rows = [];
  for (const log of logs || []) {
    const reason = logTriggerReason(log, alert, summary);
    if (!reason) continue;
    const info = extractUrlInfo(log) || {};
    const location = parseStackLocation(log);
    let sourceFile = log.operation === 'resource.script'
      ? sourceForResourceLog(log, info)
      : normalizeSourceFile(location.sourceFile && location.sourceFile !== 'unknown' ? location.sourceFile : getLogSource(log));
    if (isOwnExtensionSource(sourceFile)) sourceFile = 'unknown';
    if (!sourceFile) sourceFile = 'unknown';
    if (log.operation === 'resource.script' && sourceFile === 'unknown') continue;
    const cleanSourceHost = sourceHost(sourceFile) || info.host || pickSourceHost(log);
    rows.push({
      time: log.ts || '',
      frameId: log.frameId ?? 0,
      kind: cleanLine(log.kind || ''),
      operation: cleanLine(String(log.operation || '')),
      reason,
      sourceHost: cleanSourceHost,
      sourceFile,
      sourceLine: location.sourceLine,
      sourceColumn: location.sourceColumn,
      line: location.sourceLine,
      column: location.sourceColumn,
      stackLocation: location.raw,
      codeExcerpt: codeExcerptForLog(log),
      code: codeExcerptForLog(log),
      targetUrl: cleanLine(info.raw || info.href || info.url || info.targetUrl || info.scriptURL || info.name || ''),
      targetHost: info.host || null,
      port: info.port || null,
      portLabel: info.portLabel || (info.port ? WATCHED_PORTS.get(Number(info.port)) || null : null),
      delayMs: typeof log?.details?.delay !== 'undefined' ? Number(log.details.delay) : null,
      method: log?.details?.method || null,
      base64Length: log.operation === 'atob.large' && typeof log?.details?.length !== 'undefined' ? Number(log.details.length) : undefined,
      inputLength: ['TextDecoder.decode', 'Uint8Array.from'].includes(String(log.operation || '')) && typeof log?.details?.length !== 'undefined' ? Number(log.details.length) : undefined,
      payloadLength: typeof log?.details?.length !== 'undefined' ? Number(log.details.length) : undefined,
      inputType: log?.details?.inputType || null,
      sourceType: log?.details?.sourceType || null,
      indicators: indicatorList(log).slice(0, 12),
      stack: cleanStack(log?.stack),
      note: makeLogNote(log)
    });
  }
  return rows.slice(-limit);
}

function buildSourceFiles(rows, summary) {
  const map = new Map();
  const add = (sourceFile, item = {}) => {
    const cleanSource = normalizeSourceFile(sourceFile);
    if (!cleanSource || cleanSource === 'unknown' || isOwnExtensionSource(cleanSource)) return;
    const key = cleanSource;
    const old = map.get(key) || {
      sourceFile: cleanSource,
      sourceHost: sourceHost(cleanSource) || item.sourceHost || 'unknown',
      firstSeen: item.firstSeen || '',
      lastSeen: item.lastSeen || '',
      triggerCount: 0,
      operations: new Set(),
      reasons: new Set(),
      indicators: new Set(),
      ports: new Set(),
      delaysMs: new Set(),
      base64LengthTotal: 0,
      payloadLengthTotal: 0,
      sampleLines: new Set(),
      codeSamples: new Set()
    };
    old.triggerCount += item.triggerCount || 0;
    if (item.time) {
      if (!old.firstSeen || item.time < old.firstSeen) old.firstSeen = item.time;
      if (!old.lastSeen || item.time > old.lastSeen) old.lastSeen = item.time;
    }
    for (const x of item.operations || []) old.operations.add(x);
    for (const x of item.reasons || []) old.reasons.add(x);
    for (const x of item.indicators || []) old.indicators.add(x);
    for (const x of item.ports || []) old.ports.add(String(x));
    for (const x of item.delaysMs || []) if (Number.isFinite(Number(x))) old.delaysMs.add(Number(x));
    for (const x of item.sampleLines || []) if (Number.isFinite(Number(x))) old.sampleLines.add(Number(x));
    for (const x of item.codeSamples || []) if (x) old.codeSamples.add(cleanLine(x).slice(0, 300));
    if (item.base64LengthTotal) old.base64LengthTotal += Number(item.base64LengthTotal) || 0;
    if (item.payloadLengthTotal) old.payloadLengthTotal += Number(item.payloadLengthTotal) || 0;
    map.set(key, old);
  };

  for (const row of rows || []) {
    // Pure script resource load rows are kept in the trigger log and earlyExecution counts.
    // They are not added to sourceFiles to review unless they also have code evidence.
    if (row.operation === 'resource.script' && !row.codeExcerpt && !(row.indicators || []).length) continue;
    add(row.sourceFile, {
      sourceHost: row.sourceHost,
      time: row.time,
      triggerCount: 1,
      operations: [row.operation].filter(Boolean),
      reasons: [row.reason].filter(Boolean),
      indicators: row.indicators || [],
      ports: row.port ? [row.port] : [],
      delaysMs: Number.isFinite(row.delayMs) ? [row.delayMs] : [],
      sampleLines: Number.isFinite(row.sourceLine) ? [row.sourceLine] : [],
      codeSamples: row.codeExcerpt ? [row.codeExcerpt] : [],
      base64LengthTotal: row.operation === 'atob.large' ? (row.base64Length || 0) : 0,
      payloadLengthTotal: row.payloadLength || 0
    });
  }

  for (const src of sourceFromSummary(summary)) {
    const cleanSource = normalizeSourceFile(src.sourceFile);
    const existing = map.get(cleanSource);
    add(src.sourceFile, {
      sourceHost: src.sourceHost,
      firstSeen: src.firstSeen,
      lastSeen: src.lastSeen,
      triggerCount: existing && existing.triggerCount ? 0 : (src.triggerCount || 0),
      operations: src.operations || [],
      indicators: src.indicators || [],
      base64LengthTotal: src.totalBase64Length || 0,
      payloadLengthTotal: src.totalBase64Length || 0
    });
    const updated = map.get(cleanSource);
    if (updated && !updated.triggerCount && src.triggerCount) updated.triggerCount = src.triggerCount;
  }

  return [...map.values()].map(x => ({
    sourceFile: x.sourceFile,
    sourceHost: x.sourceHost,
    firstSeen: x.firstSeen,
    lastSeen: x.lastSeen,
    triggerCount: x.triggerCount,
    operations: [...x.operations],
    reasons: [...x.reasons],
    indicators: [...x.indicators].slice(0, 20),
    ports: [...x.ports],
    delaysMs: [...x.delaysMs].sort((a,b) => a-b),
    sampleLines: [...x.sampleLines].sort((a,b) => a-b).slice(0, 12),
    codeSamples: [...x.codeSamples].slice(0, 6),
    sampleCode: [...x.codeSamples].slice(0, 3),
    base64LengthTotal: x.base64LengthTotal,
    payloadLengthTotal: x.payloadLengthTotal
  })).sort((a, b) => b.triggerCount - a.triggerCount);
}

function buildMarkdownLog(rows) {
  if (!rows.length) return 'No trigger log rows were recorded.';
  return rows.map((row, index) => {
    const bits = [
      `${index + 1}. time: ${row.time || 'unknown'}`,
      `event: ${row.operation || 'unknown'}`,
      `reason: ${row.reason || 'unknown'}`,
      `source file: ${row.sourceFile || 'unknown'}`,
      `source host: ${row.sourceHost || 'unknown'}`
    ];
    if (Number.isFinite(row.sourceLine)) bits.push(`line: ${row.sourceLine}${Number.isFinite(row.sourceColumn) ? ':' + row.sourceColumn : ''}`);
    if (row.codeExcerpt) bits.push(`code: ${row.codeExcerpt}`);
    if (row.targetUrl) bits.push(`target: ${row.targetUrl}`);
    if (row.port) bits.push(`port: ${row.port}${row.portLabel ? ' (' + row.portLabel + ')' : ''}`);
    if (Number.isFinite(row.delayMs)) bits.push(`delay: ${row.delayMs} ms`);
    if (Number.isFinite(row.base64Length)) bits.push(`base64 size: ${row.base64Length} chars`);
    if (Number.isFinite(row.inputLength)) bits.push(`input size: ${row.inputLength} chars`);
    if (row.indicators?.length) bits.push(`indicators: ${row.indicators.slice(0, 6).join(', ')}`);
    return bits.join(' | ');
  }).join('\n');
}

function buildTriggeredEvidence(summary, alert, logs) {
  const facts = triggerFacts(summary, alert);
  const rows = buildDetailedLog(logs, 160, alert);
  const sourceFiles = buildSourceFiles(rows, summary);
  return {
    alertType: alertTypeFrom(alert),
    facts,
    rows,
    rowCount: rows.length,
    sourceFiles,
    note: 'Only events that made the alert are included.'
  };
}

function technicalNotesFromFacts(facts) {
  const text = facts.map(x => `${x.key} ${x.value}`.toLowerCase()).join(' ');
  const notes = [];
  if (/source file|source host|early external script/.test(text)) notes.push('A JavaScript file from the listed source was part of the evidence.');
  if (/packed|base64|textdecoder|uint8array|dynamic code|decoder/.test(text)) notes.push('The file used encoded or packed JavaScript behavior.');
  if (/network|websocket|http/.test(text)) notes.push('Browser network activity was seen with the page behavior.');
  if (/timer|settimeout|setinterval|5 ms|2\.5 sec/.test(text)) notes.push('Timer behavior was seen with the page behavior.');
  if (/cookie|storage/.test(text)) notes.push('Cookie or browser storage use was seen with the page behavior.');
  if (/extension/.test(text)) notes.push('Browser extension checking was part of the evidence.');
  if (/port|scan|local/.test(text)) notes.push('Local or private port activity was part of the evidence.');
  if (!notes.length) notes.push('The trigger log has the main facts.');
  return notes;
}

function bugBountyMarkdown(alert, logs) {
  const summary = alert.details?.summary || buildSummaryData(logs || []);
  const type = alert.details?.alertType || 'device-profiling-pattern';
  const evidence = buildTriggeredEvidence(summary, alert, logs || []);
  const detailedLog = evidence.rows;
  const title = type === 'early-privacy-gate'
    ? 'Early privacy gate signal'
    : type === 'packed-decoder-pattern'
      ? 'Packed JavaScript decoder signal in client-side code'
      : 'Client-side browser and device profiling signals';

  const factLines = evidence.facts.length
    ? evidence.facts.map(x => `- ${x.key}: ${x.value}`)
    : ['- No trigger fact was saved.'];

  const ruleCheck = buildRuleCheck(summary, evidence.sourceFiles);
  const proofDetails = buildPrivacyProofDetails(logs || [], summary, alert.host || 'unknown', alert, evidence.sourceFiles);

  const sourceLines = evidence.sourceFiles.length
    ? evidence.sourceFiles.map(x => {
        const parts = [`- source file: ${x.sourceFile}`, `host: ${x.sourceHost}`];
        if (x.operations?.length) parts.push(`events: ${x.operations.join(', ')}`);
        if (x.triggerCount) parts.push(`trigger rows: ${x.triggerCount}`);
        if (x.sampleLines?.length) parts.push(`lines: ${x.sampleLines.slice(0, 8).join(', ')}`);
        if (x.codeSamples?.length) parts.push(`code sample: ${x.codeSamples[0]}`);
        if (x.indicators?.length) parts.push(`indicators: ${x.indicators.slice(0, 8).join(', ')}`);
        return parts.join(' | ');
      })
    : ['- No source file was saved.'];

  const needed = [
    '- Chrome browser.',
    '- A clean browser profile is recommended.',
    '- Access to the affected page.',
    '- The attached JSON proof file.'
  ];

  const expected = [
    '- The page should load without hidden browser or device profiling.',
    '- Any local port check should have a clear reason and user notice.',
    '- Any browser extension check should have a clear reason and user notice.',
    '- Any long-life cookie used for profiling should have a clear reason and user notice.',
    '- Security code should be easy enough for the site team to review.'
  ];

  const actual = [
    '- I observed client-side JavaScript behavior that matched the trigger facts below.',
    '- The attached JSON contains only the events related to this alert.',
    '- I do not claim this is malware.',
    '- I report this as a privacy and transparency issue.'
  ];

  return [
    `Title: ${title}`,
    `Affected area: ${alert.host || 'unknown'}`,
    '',
    'What is required to reproduce this issue?',
    ...needed,
    '',
    '# Summary',
    'I found client-side JavaScript behavior that may affect user privacy.',
    'The pattern is close to public research about scripts that run early in the page and check the browser, device, local network, cookies, timers, or packed code.',
    'The main concern is transparency. A user may not clearly see that this browser-side check is running.',
    'The attached JSON file is technical proof. It has the source file, trigger events, and indicators.',
    '',
    '# Technical context',
    '- Security code is changing. It can run on well-known sites and users may trust it.',
    '- Some scripts run before the page is fully shown.',
    '- This code can be complex and flexible. It can react to the browser, debug tools, network state, and client state.',
    '- The code can keep state with long-life cookies, encoded data, unique IDs, hashes, or browser storage.',
    '- It can work with CSP and SOP and still use XHR/fetch, WebSocket, timers, cookies, extension checks, or local port checks.',
    '- This does not prove malware. The issue is privacy and clear notice to the user.',
    '- Please review external scripts, file checksums, CSP rules, dependencies, and unused code.',
    '',
    '# Steps to reproduce',
    '1. Open the affected page in Chrome.',
    '2. Use a clean browser profile if possible.',
    '3. Reload the page.',
    '4. Watch the early JavaScript files and browser API calls.',
    '5. Check the attached JSON proof and the source file listed below.',
    '',
    '# Expected results',
    ...expected,
    '',
    '# Actual results',
    ...actual,
    '',
    '# Trigger facts',
    ...factLines,
    '',
    '# Rule check values',
    'These values match the popup Rule Check.',
    markdownRuleCheck(ruleCheck),
    '',
    '# Parameter descriptions',
    markdownParameterGuide(),
    '',
    ...markdownAdvancedProof(proofDetails),
    '# Source files to review',
    ...sourceLines,
    '',
    '# Technical notes',
    '- This pattern can be built from packed JavaScript, Base64 data, byte arrays, and TextDecoder calls.',
    '- In the public research pattern, the same class of script can also use WebSocket or XHR/fetch, short timers, cookies, browser extension checks, and local port checks.',
    '- These facts can help the site team find the JavaScript file and review why it runs in the browser.',
    ...technicalNotesFromFacts(evidence.facts).map(x => `- ${x}`),
    '',
    '# Trigger log',
    buildMarkdownLog(detailedLog),
    '',
    '# Request',
    '- Please confirm why the listed JavaScript file needs these checks.',
    '- Please confirm if this code profiles the browser, device, extensions, cookies, or local ports.',
    '- Please add a clear user notice if this profiling is used.',
    '- Please reduce or remove the checks if they are not needed.'
  ].join('\n');
}

function bugBountyMessage(alert, logs) {
  return bugBountyMarkdown(alert, logs);
}

function compactSummary(summary) {
  const c = summary.counts || {};
  return {
    totalOperations: summary.totalOperations || 0,
    network: {
      webSocketConnections: c.webSocketConnections || 0,
      httpRequests: c.httpRequests || 0,
      imageRequests: c.imageRequests || 0,
      localNetworkEvents: c.localNetworkEvents || 0
    },
    ports: {
      targetPorts: summary.watchedPorts || [],
      portScan: summary.portScan || {}
    },
    timers: summary.timePatterns || {},
    browserData: {
      cookieOperations: c.cookieOperations || 0,
      cookieSetOperations: c.cookieSetOperations || 0,
      storageOperations: c.storageOperations || 0,
      maxCookieLife: maxCookieLifeText(summary)
    },
    checks: {
      extensionAccessTries: c.extensionAccessTries || 0,
      earlyExternalScriptLoads: c.earlyExternalScriptLoads || 0
    },
    packedJavaScript: {
      packedJsSignals: c.packedJsSignals || 0,
      packedDecoderScripts: c.packedDecoderScripts || (summary.packedDecoder?.best?.source ? 1 : 0),
      best: summary.packedDecoder?.best ? { ...summary.packedDecoder.best, source: normalizeSourceFile(summary.packedDecoder.best.source) } : null
    }
  };
}

function buildAlertReport(tabId, alert, logs, sender) {
  const summary = alert.details?.summary || buildSummaryData(logs);
  const type = alert.details?.alertType || 'device-profiling-pattern';
  const triggeredEvidence = buildTriggeredEvidence(summary, alert, logs);
  const ruleCheck = buildRuleCheck(summary, triggeredEvidence.sourceFiles);
  const host = safeHost(sender?.tab?.url || alert.host || '');
  const proofDetails = buildPrivacyProofDetails(logs, summary, host, alert, triggeredEvidence.sourceFiles, sender);
  const title = type === 'early-privacy-gate'
    ? 'Early privacy gate signal'
    : type === 'packed-decoder-pattern'
      ? 'Packed JavaScript decoder signal'
      : 'Client-side browser and device profiling signals';
  const pageUrl = safePageUrl(sender, alert.url || '');
  const proofId = crypto.randomUUID();
  const alertLevel = alert?.details?.riskLevel?.level || proofDetails?.earlyExecution?.level || reportSeverityFromProof(proofDetails.proofStrength);
  const riskLevel = riskLevelMeta(riskLevelFromProofDetails({ ...proofDetails, alertLevel, alert }, alertLevel));
  return {
    schema: 'client-side-privacy-alert-proof/v1',
    proofId,
    tabId,
    pageUrl,
    generatedAt: new Date().toISOString(),
    affectedHost: host,
    title,
    severity: reportSeverityFromProof({ level: riskLevel.level }),
    riskLevel,
    alertType: type,
    technicalSummary: {
      operation: alert.operation || 'user-profiling-pattern',
      host,
      pageUrl,
      proofId,
      tabId,
      riskLevel,
      frameId: alert.frameId ?? 0,
      alertTime: alert.ts || null,
      totalOperations: summary.totalOperations || 0
    },
    trigger: {
      facts: triggeredEvidence.facts,
      signals: alert.details?.signals || [],
      note: triggeredEvidence.note
    },
    sourceFiles: triggeredEvidence.sourceFiles,
    triggerLog: triggeredEvidence.rows,
    triggerLogCount: triggeredEvidence.rowCount,
    ruleCheck,
    parameterGuide: PRIVACY_PARAMETER_GUIDE,
    environment: proofDetails.environment,
    consentState: proofDetails.consentState,
    timeline: proofDetails.timeline,
    earlyExecution: proofDetails.earlyExecution,
    domainsSeen: proofDetails.domainsSeen,
    systemApiMap: proofDetails.systemApiMap,
    cookieDetailsRedacted: proofDetails.cookieDetailsRedacted,
    storageDetailsRedacted: proofDetails.storageDetailsRedacted,
    evidenceMatrix: proofDetails.evidenceMatrix,
    proofStrength: proofDetails.proofStrength,
    scriptIdentity: proofDetails.scriptIdentity,
    beforeAfterConsent: proofDetails.beforeAfterConsent,
    privacyImpact: proofDetails.privacyImpact,
    summary: compactSummary(summary)
  };
}

async function handleAlert(tabId, alert, logs, sender) {
  const report = buildAlertReport(tabId, alert, logs, sender);
  await persistReport(tabId, report);
}

function normalizeEvent(tabId, event, sender) {
  const pageUrl = safePageUrl(sender, event?.href || '');
  const pageHost = safeHost(pageUrl);
  return {
    id: crypto.randomUUID(),
    tabId,
    pageUrl,
    pageHost,
    frameId: sender?.frameId ?? 0,
    url: sender?.url || event?.href || '',
    title: sender?.tab?.title || '',
    ...event
  };
}

async function appendEvents(tabId, events, sender) {
  let logs = await getLogs(tabId);
  const safeEvents = Array.isArray(events) ? events.slice(0, 300) : [];
  const currentHost = safePageHost(sender, safeEvents.find(e => e?.href)?.href || '');
  const oldHost = latestLogPageHost(logs);
  if (oldHost && currentHost && currentHost !== 'page' && oldHost !== currentHost) {
    await resetTabProof(tabId);
    logs = [];
  }
  for (const event of safeEvents) {
    if (!event || typeof event !== 'object') continue;
    logs.push(normalizeEvent(tabId, event, sender));
  }
  const profileAlert = makeProfileAlert(tabId, logs, sender);
  if (profileAlert) {
    logs.push(profileAlert);
    await handleAlert(tabId, profileAlert, logs, sender);
  }
  while (logs.length > MAX_MEMORY_LOGS_PER_TAB) logs.shift();
  logsByTab.set(tabId, logs);
  setBadge(tabId, logs);
  await persistLogs(tabId, logs);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    if (message?.type === 'SI_LOG_BATCH') {
      if (!enabled) { sendResponse({ ok: true, recorded: false }); return; }
      await appendEvents(normalizeTabId(sender), message.events, sender);
      sendResponse({ ok: true, recorded: true });
      return;
    }
    if (message?.type === 'SI_LOG') {
      if (!enabled) { sendResponse({ ok: true, recorded: false }); return; }
      await appendEvents(normalizeTabId(sender), [message.event], sender);
      sendResponse({ ok: true, recorded: true });
      return;
    }
    if (message?.type === 'SI_GET_STATE') { sendResponse({ enabled }); return; }
    if (message?.type === 'SI_SET_ENABLED') {
      enabled = message.enabled !== false;
      await chrome.storage.local.set({ enabled });
      sendResponse({ ok: true, enabled });
      return;
    }
    if (message?.type === 'SI_GET_LOGS') {
      const tabId = Number(message.tabId);
      const logs = await getLogs(tabId);
      const pageUrl = String(message.pageUrl || '');
      const pageHost = safeHost(pageUrl);
      const allReports = await loadReports(tabId);
      const reports = allReports.filter(report => {
        const reportHost = report?.affectedHost || safeHost(report?.pageUrl || report?.environment?.pageUrl || report?.technicalSummary?.pageUrl || '');
        return !pageHost || pageHost === 'page' || reportHost === pageHost;
      });
      setBadge(tabId, logs.filter(log => {
        const h = logPageHost(log);
        return !pageHost || pageHost === 'page' || !h || h === 'page' || h === pageHost;
      }));
      sendResponse({ ok: true, enabled, logs, reports, pageUrl, pageHost, staleReportCount: Math.max(0, allReports.length - reports.length) });
      return;
    }
    if (message?.type === 'SI_CLEAR_LOGS') {
      const tabId = Number(message.tabId);
      logsByTab.set(tabId, []);
      recentAlerts.delete(`${tabId}:user-profiling-pattern`);
      await chrome.storage.local.remove([storageKey(tabId), oldStorageKey(tabId), reportKey(tabId)]);
      if (tabId >= 0) {
        await chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
        await chrome.action.setIcon({ tabId, path: actionIconPaths('none') }).catch(() => {});
        await chrome.action.setTitle({ tabId, title: 'Privacy Border' }).catch(() => {});
      }
      sendResponse({ ok: true });
      return;
    }
  })().catch(error => sendResponse({ ok: false, error: error.message }));
  return true;
});

chrome.tabs?.onRemoved?.addListener(tabId => {
  logsByTab.delete(tabId);
  recentAlerts.delete(`${tabId}:user-profiling-pattern`);
  chrome.storage.local.remove([storageKey(tabId), oldStorageKey(tabId), reportKey(tabId)]).catch(() => {});
});
