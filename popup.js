const $ = selector => document.querySelector(selector);
let activeTabId = null;
let activeTabUrl = '';
let enabled = true;
let logs = [];
let reports = [];
let pageHostFromBackground = '';
let staleReportCount = 0;


function riskLevelMeta(level) {
  const normalized = String(level || 'none').toLowerCase();
  const map = {
    critical: { level: 'critical', label: 'Critical', badge: '', color: 'orange', colorHex: '#f57c00', cssClass: 'level-critical', meaning: 'Critical signal. Strong local or device profiling pattern needs urgent review.' },
    high: { level: 'high', label: 'High', badge: '', color: 'red', colorHex: '#d32f2f', cssClass: 'level-high', meaning: 'High signal. Strong privacy-sensitive browser behavior was observed.' },
    medium: { level: 'medium', label: 'Medium', badge: '', color: 'yellow', colorHex: '#ffd54a', cssClass: 'level-medium', meaning: 'Medium signal. Several privacy-sensitive browser API groups were observed.' },
    low: { level: 'low', label: 'Low', badge: '', color: 'green', colorHex: '#2e7d32', cssClass: 'level-low', meaning: 'Low signal. One weak privacy signal was observed.' },
    info: { level: 'info', label: 'Info', badge: '', color: 'green', colorHex: '#2e7d32', cssClass: 'level-low', meaning: 'Informational signal. Review only if it repeats or appears with other signals.' },
    none: { level: 'none', label: 'None', badge: '', color: 'none', colorHex: '#ffffff', cssClass: '', meaning: 'No active privacy alert.' }
  };
  return map[normalized] || map.none;
}

function riskLevelFromReport(report, alert = null) {
  // Use the main alert level first so the popup matches the Chrome badge.
  return report?.riskLevel?.level ||
    alert?.details?.riskLevel?.level ||
    report?.earlyExecution?.level ||
    alert?.details?.earlyExecution?.level ||
    report?.proofStrength?.level ||
    report?.privacyImpact?.level ||
    alert?.severity ||
    'none';
}

function riskLevelFor(report, alert = null) {
  // Prefer the current live alert. This prevents old saved reports from
  // overriding the badge/status color in the popup.
  return alert?.details?.riskLevel || report?.riskLevel || riskLevelMeta(riskLevelFromReport(report, alert));
}

function hostFrom(url) {
  try { return new URL(url || '').hostname || 'Active page'; } catch (_) { return 'Active page'; }
}
function activeHost() {
  const host = hostFrom(activeTabUrl);
  return host === 'Active page' ? '' : host;
}
function reportHost(report) {
  return report?.affectedHost || hostFrom(report?.pageUrl || report?.environment?.pageUrl || report?.technicalSummary?.pageUrl || '');
}
function reportPageUrl(report) {
  return report?.pageUrl || report?.environment?.pageUrl || report?.technicalSummary?.pageUrl || '';
}
function reportMatchesActivePage(report) {
  if (!report) return false;
  const host = activeHost();
  const rHost = reportHost(report);
  if (host && rHost && rHost !== 'Active page' && rHost !== host) return false;
  if (Number.isFinite(Number(report.tabId)) && Number(report.tabId) !== Number(activeTabId)) return false;
  const rPageHost = hostFrom(reportPageUrl(report));
  if (host && rPageHost && rPageHost !== 'Active page' && rPageHost !== host) return false;
  return true;
}
function logMatchesActivePage(log) {
  const host = activeHost();
  if (!host) return true;
  const h = log?.pageHost || hostFrom(log?.pageUrl || log?.url || log?.host || '');
  return !h || h === 'Active page' || h === host;
}
function normalizeSourceFile(source) {
  let text = String(source || '').trim();
  if (!text || text === 'unknown') return '';
  text = text.replace(/^at\s+/i, '');
  const match = text.match(/((?:https?|file|blob):\/\/[^\s)]+|\/\/[^\s)]+|\/[^\s)]*?\.js[^\s)]*)/i);
  let out = match ? match[1] : text;
  out = out.replace(/:\d+:\d+$/, '').replace(/:\d+$/, '');
  out = out.replace(/^at\s+/i, '').trim();
  return out;
}
function isOwnExtensionSource(source) {
  const s = String(source || '').toLowerCase();
  return /chrome-extension:\/\//i.test(s) || /moz-extension:\/\//i.test(s) ||
    /(^|\/)(page_hook|bridge|background|popup)\.js(?:[?#].*)?$/i.test(s) ||
    /\/\/[a-z]{16,64}\/(page_hook|bridge|background|popup)\.js(?:[?#].*)?$/i.test(s);
}
function dedupeSources(list) {
  const map = new Map();
  for (const item of list || []) {
    const src = normalizeSourceFile(item?.sourceFile || item?.source || '');
    if (!src || isOwnExtensionSource(src)) continue;
    const old = map.get(src) || { ...item, sourceFile: src, triggerCount: 0 };
    old.triggerCount += Number(item?.triggerCount || 0);
    old.sourceHost = item?.sourceHost || old.sourceHost || hostFrom(src);
    old.operations = [...new Set([...(old.operations || []), ...(item?.operations || [])])];
    old.indicators = [...new Set([...(old.indicators || []), ...(item?.indicators || [])])];
    old.sampleLines = [...new Set([...(old.sampleLines || []), ...(item?.sampleLines || [])])];
    old.codeSamples = [...new Set([...(old.codeSamples || []), ...(item?.codeSamples || [])])];
    map.set(src, old);
  }
  return [...map.values()];
}

function safeFilePart(text) {
  return String(text || 'page').replace(/[^a-z0-9._-]+/gi, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'page';
}
function downloadText(filename, content, mime = 'application/json') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function send(message) {
  try { return await chrome.runtime.sendMessage(message); }
  catch (error) { return { ok: false, error: error.message }; }
}
async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTabId = tab?.id ?? null;
  activeTabUrl = tab?.url ?? '';
  $('#pageInfo').textContent = hostFrom(activeTabUrl);
}
function latestProfileAlert() {
  return logs
    .filter(log => log?.kind === 'analysis' && log?.operation === 'user-profiling-pattern' && logMatchesActivePage(log))
    .pop() || null;
}
function latestReport() {
  if (!Array.isArray(reports) || !reports.length) return null;
  const candidates = reports
    .filter(reportMatchesActivePage)
    .slice()
    .sort((a, b) => {
      const at = Date.parse(a.generatedAt || a.technicalSummary?.alertTime || '') || 0;
      const bt = Date.parse(b.generatedAt || b.technicalSummary?.alertTime || '') || 0;
      return bt - at;
    });
  return candidates[0] || null;
}

function activeProofReport(alert) {
  return latestReport();
}
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = String(text ?? '');
  return div.innerHTML;
}

function fallbackReport(alert) {
  const host = hostFrom(activeTabUrl);
  const alertType = alert?.details?.alertType || 'unknown';
  const title = alertType === 'early-privacy-gate'
    ? 'Early privacy gate signal'
    : alertType === 'packed-decoder-pattern'
      ? 'Packed JavaScript decoder signal'
      : 'Client-side browser and device profiling signals';
  const facts = [];
  const summary = alert?.details?.summary;
  if (summary?.counts?.packedJsSignals) facts.push({ key: 'decoder signal hits', value: String(summary.counts.packedJsSignals) });
  if (summary?.packedDecoder?.best?.source) facts.push({ key: 'source file', value: normalizeSourceFile(summary.packedDecoder.best.source) });
  if (summary?.packedDecoder?.best?.host) facts.push({ key: 'source host', value: summary.packedDecoder.best.host });
  return {
    schema: 'client-side-privacy-alert-proof/v1',
    generatedAt: new Date().toISOString(),
    affectedHost: host,
    title,
    severity: 'low',
    alertType,
    technicalSummary: {
      operation: alert?.operation || 'user-profiling-pattern',
      host,
      frameId: alert?.frameId ?? 0,
      alertTime: alert?.ts || null,
      totalOperations: summary?.totalOperations || 0
    },
    trigger: { facts, signals: alert?.details?.signals || [], note: 'Only events related to the alert should be reviewed.' },
    sourceFiles: [],
    triggerLog: [],
    triggerLogCount: 0,
    summary: summary || {}
  };
}

async function refresh() {
  if (activeTabId == null) return;
  const response = await send({ type: 'SI_GET_LOGS', tabId: activeTabId, pageUrl: activeTabUrl });
  enabled = response?.enabled !== false;
  pageHostFromBackground = response?.pageHost || '';
  staleReportCount = Number(response?.staleReportCount || 0);
  const rawLogs = Array.isArray(response?.logs) ? response.logs : [];
  logs = rawLogs.filter(logMatchesActivePage);
  reports = Array.isArray(response?.reports) ? response.reports.filter(reportMatchesActivePage) : [];
  render();
}

function reportFacts(report, alert) {
  const facts = Array.isArray(report?.trigger?.facts) ? report.trigger.facts : [];
  if (facts.length) return facts;
  const legacy = Array.isArray(report?.evidence?.triggerFacts) ? report.evidence.triggerFacts : [];
  if (legacy.length) return legacy;
  const summary = report?.summary || report?.evidence?.summary || alert?.details?.summary || {};
  const out = [];
  if (summary?.packedDecoder?.best?.source) out.push({ key: 'source file', value: normalizeSourceFile(summary.packedDecoder.best.source) });
  if (summary?.counts?.packedJsSignals) out.push({ key: 'decoder signal hits', value: String(summary.counts.packedJsSignals) });
  if (summary?.counts?.httpRequests) out.push({ key: 'XHR/fetch requests', value: String(summary.counts.httpRequests) });
  if (summary?.counts?.cookieOperations) out.push({ key: 'cookie operations', value: String(summary.counts.cookieOperations) });
  return out;
}

function reportRows(report) {
  const rows = Array.isArray(report?.triggerLog) ? report.triggerLog : (Array.isArray(report?.evidence?.triggerLog) ? report.evidence.triggerLog : []);
  return rows.filter(row => !isOwnExtensionSource(row?.sourceFile || row?.source || ''));
}

function reportSources(report) {
  if (Array.isArray(report?.sourceFiles)) return dedupeSources(report.sourceFiles).filter(src => !isOwnExtensionSource(src?.sourceFile));
  const rows = reportRows(report);
  const seen = new Map();
  for (const row of rows) {
    if (row.operation === 'resource.script' && !row.codeExcerpt && !(row.indicators || []).length) continue;
    const src = normalizeSourceFile(row.sourceFile || row.source || '');
    if (!src || src === 'unknown') continue;
    const old = seen.get(src) || { sourceFile: src, sourceHost: row.sourceHost || 'unknown', triggerCount: 0, operations: new Set(), indicators: new Set(), sampleLines: new Set(), codeSamples: new Set() };
    old.triggerCount += 1;
    if (row.operation) old.operations.add(row.operation);
    if (Number.isFinite(row.sourceLine)) old.sampleLines.add(row.sourceLine);
    if (row.codeExcerpt) old.codeSamples.add(row.codeExcerpt);
    for (const i of row.indicators || []) old.indicators.add(i);
    seen.set(src, old);
  }
  return [...seen.values()].map(x => ({ ...x, operations: [...x.operations], indicators: [...x.indicators], sampleLines: [...x.sampleLines], codeSamples: [...x.codeSamples] }));
}

function shortUrl(value, max = 130) {
  const text = String(value || 'unknown');
  if (text.length <= max) return text;
  return `${text.slice(0, 62)}…${text.slice(-58)}`;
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

function privacyParameterGuide() {
  return [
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
}

function formatPercent(count, total) {
  if (!Number(total)) return '0.00%';
  return `${((Number(count || 0) / Number(total)) * 100).toFixed(2)}%`;
}

function cookieMaxShortFromValue(value) {
  if (!value || String(value).toLowerCase() === 'not found') return 'not found';
  if (/2038/.test(String(value))) return '2038+';
  const year = new Date(value).getFullYear();
  if (Number.isFinite(year) && year > 1970) return year >= 2038 ? '2038+' : String(year);
  const m = String(value).match(/(\d{4})/);
  return m ? m[1] : String(value).slice(0, 12);
}

function cookieMaxRaw(summary = {}) {
  const browserData = summary.browserData || {};
  const value = browserData.maxCookieLife || summary.cookies?.maxLifeUntil || 'not found';
  if (!value || String(value).toLowerCase() === 'not found') return 'not found';
  if (/^until\s+/i.test(String(value))) return String(value);
  const year = new Date(value).getFullYear();
  if (Number.isFinite(year) && year > 1970) return year >= 2038 ? 'until 2038 or later' : `until ${year}`;
  return String(value);
}

function portTextFromSummary(summary = {}) {
  const portSummary = summary.ports || {};
  const ports = Array.isArray(portSummary.targetPorts)
    ? portSummary.targetPorts
    : (Array.isArray(summary.watchedPorts) ? summary.watchedPorts : (Array.isArray(summary.targetPorts) ? summary.targetPorts : []));
  const list = ports.map(p => p?.port || p).filter(Boolean);
  if (!list.length) return '0';
  const unique = [...new Set(list.map(String))];
  return unique.length <= 3 ? unique.join(', ') : `${unique.slice(0, 3).join(', ')} +${unique.length - 3}`;
}

function buildRuleCheckItems(report, alert) {
  const facts = reportFacts(report, alert);
  const rows = reportRows(report);
  const sources = reportSources(report);
  const summary = report?.summary || report?.evidence?.summary || alert?.details?.summary || {};
  const counts = summary.counts || {};
  const percents = summary.percents || {};
  const network = summary.network || {};
  const browserData = summary.browserData || {};
  const checks = summary.checks || {};
  const timers = summary.timers || summary.timePatterns || {};
  const packed = summary.packedJavaScript || {};
  const total = Number(summary.totalOperations || 0);
  const factValue = pattern => facts.find(x => pattern.test(String(x.key || '')))?.value;
  const numberFromFact = pattern => {
    const value = String(factValue(pattern) || '');
    const m = value.match(/\d+/);
    return m ? Number(m[0]) : 0;
  };
  const pct = (count, key) => percents[key] || formatPercent(count, total);
  const consoleCount = Number(counts.consoleCalls || summary.consoleCalls || rows.filter(x => /console\./i.test(`${x.operation || ''}`)).length || 0);
  const cookieOps = Number(counts.cookieOperations || browserData.cookieOperations || numberFromFact(/cookie operations/i) || 0);
  const storageOps = Number(counts.storageOperations || browserData.storageOperations || 0);
  const extensionTries = Number(counts.extensionAccessTries || checks.extensionAccessTries || numberFromFact(/extension/i) || 0);
  const http = Number(counts.httpRequests || network.httpRequests || 0);
  const ws = Number(counts.webSocketConnections || network.webSocketConnections || 0);
  const decoderHits = Number(packed.packedJsSignals || counts.packedJsSignals || numberFromFact(/decoder signal hits/i) || rows.filter(x => /TextDecoder|atob|Uint8Array/i.test(`${x.operation || ''} ${x.codeExcerpt || ''}`)).length || 0);
  const jsFileCount = sources.length || Number(packed.packedDecoderScripts || counts.packedDecoderScripts || 0);
  const delay2500 = timers.delay2500ms || { count: 0, percent: '0.00%' };
  const delay5 = timers.delay5ms || { count: 0, percent: '0.00%' };
  const other = timers.otherDelays || { count: 0, percent: '0.00%' };
  return [
    { id: 'totalOperations', label: 'Total ops', value: String(total || rows.length || 0), rawValue: total || rows.length || 0, description: RULE_CHECK_DESCRIPTIONS.totalOperations },
    { id: 'decoderHits', label: 'Decoder hits', value: `${decoderHits} / ${pct(decoderHits, 'packedJsSignals')}`, count: decoderHits, percent: pct(decoderHits, 'packedJsSignals'), description: RULE_CHECK_DESCRIPTIONS.decoderHits },
    { id: 'jsFiles', label: 'JS sources', value: String(jsFileCount || 0), rawValue: jsFileCount || 0, description: RULE_CHECK_DESCRIPTIONS.jsFiles },
    { id: 'webSocketConnections', label: 'WebSocket', value: `${ws} / ${pct(ws, 'webSocketConnections')}`, count: ws, percent: pct(ws, 'webSocketConnections'), description: RULE_CHECK_DESCRIPTIONS.webSocketConnections },
    { id: 'httpRequests', label: 'XHR/fetch', value: `${http} / ${pct(http, 'httpRequests')}`, count: http, percent: pct(http, 'httpRequests'), description: RULE_CHECK_DESCRIPTIONS.httpRequests },
    { id: 'consoleCalls', label: 'Console', value: `${consoleCount} / ${pct(consoleCount, 'consoleCalls')}`, count: consoleCount, percent: pct(consoleCount, 'consoleCalls'), description: RULE_CHECK_DESCRIPTIONS.consoleCalls },
    { id: 'cookieOperations', label: 'Cookie ops', value: `${cookieOps} / ${pct(cookieOps, 'cookieOperations')}`, count: cookieOps, percent: pct(cookieOps, 'cookieOperations'), description: RULE_CHECK_DESCRIPTIONS.cookieOperations },
    { id: 'storageOperations', label: 'Storage', value: String(storageOps || 0), rawValue: storageOps || 0, description: RULE_CHECK_DESCRIPTIONS.storageOperations },
    { id: 'extensionAccessTries', label: 'Ext tries', value: `${extensionTries} / ${pct(extensionTries, 'extensionAccessTries')}`, count: extensionTries, percent: pct(extensionTries, 'extensionAccessTries'), description: RULE_CHECK_DESCRIPTIONS.extensionAccessTries },
    { id: 'targetPorts', label: 'Ports', value: portTextFromSummary(summary), description: RULE_CHECK_DESCRIPTIONS.targetPorts },
    { id: 'setTimeoutCalls', label: 'setTimeout', value: String(timers.setTimeoutCalls || 0), rawValue: Number(timers.setTimeoutCalls || 0), description: RULE_CHECK_DESCRIPTIONS.setTimeoutCalls },
    { id: 'setIntervalCalls', label: 'setInterval', value: String(timers.setIntervalCalls || 0), rawValue: Number(timers.setIntervalCalls || 0), description: RULE_CHECK_DESCRIPTIONS.setIntervalCalls },
    { id: 'delay2500ms', label: 'Delay 2.5s', value: `${delay2500.count || 0} / ${delay2500.percent || '0.00%'}`, count: Number(delay2500.count || 0), percent: delay2500.percent || '0.00%', description: RULE_CHECK_DESCRIPTIONS.delay2500ms },
    { id: 'delay5ms', label: 'Delay 5ms', value: `${delay5.count || 0} / ${delay5.percent || '0.00%'}`, count: Number(delay5.count || 0), percent: delay5.percent || '0.00%', description: RULE_CHECK_DESCRIPTIONS.delay5ms },
    { id: 'otherDelays', label: 'Other delay', value: `${other.count || 0} / ${other.percent || '0.00%'}`, count: Number(other.count || 0), percent: other.percent || '0.00%', description: RULE_CHECK_DESCRIPTIONS.otherDelays },
    { id: 'maxCookieLife', label: 'Cookie max', value: cookieMaxShortFromValue(browserData.maxCookieLife || summary.cookies?.maxLifeUntil), rawValue: cookieMaxRaw(summary), description: RULE_CHECK_DESCRIPTIONS.maxCookieLife }
  ];
}

function buildRuleCheckPayload(report, alert) {
  return {
    note: 'These values are the same values shown in the popup Rule Check.',
    items: buildRuleCheckItems(report, alert)
  };
}

function enrichReportForExport(report, alert) {
  const copy = JSON.parse(JSON.stringify(report || {}));
  if (!copy.ruleCheck) copy.ruleCheck = buildRuleCheckPayload(report, alert);
  if (!copy.parameterGuide) copy.parameterGuide = privacyParameterGuide();
  copy.riskLevel = riskLevelFor(report, alert);
  if (copy.riskLevel?.level) copy.severity = copy.riskLevel.level === 'critical' ? 'high' : copy.riskLevel.level;
  return copy;
}

function escapeMdCell(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
}


function markdownRiskLevel(report, alert) {
  const meta = riskLevelFor(report, alert);
  const rows = [
    ['Level', meta.level],
    ['Color', meta.color],
    ['Color hex', meta.colorHex],
    ['Meaning', meta.meaning]
  ];
  return ['| Field | Value |', '|---|---|', ...rows.map(r => `| ${escapeMdCell(r[0])} | ${escapeMdCell(r[1])} |`)].join('\n');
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

function markdownParameterGuide(guide) {
  const items = Array.isArray(guide) && guide.length ? guide : privacyParameterGuide();
  return items.map(item => [
    `- ${item.name}`,
    `  - Values: ${item.values}.`,
    `  - Risk: ${item.risk}`
  ].join('\n')).join('\n');
}


function markdownKeyValueTable(obj) {
  const rows = Object.entries(obj || {})
    .filter(([, v]) => v !== null && typeof v !== 'undefined')
    .map(([k, v]) => `| ${escapeMdCell(k)} | ${escapeMdCell(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)} |`);
  if (!rows.length) return 'No data was saved.';
  return ['| Field | Value |', '|---|---|', ...rows].join('\n');
}

function markdownTimeline(timeline) {
  const points = Array.isArray(timeline?.points) ? timeline.points : [];
  if (!points.length) return 'No timeline data was saved.';
  return ['| Event | Seen | ms after page start | Operation | Time |', '|---|---:|---:|---|---|', ...points.map(p => `| ${escapeMdCell(p.label)} | ${p.observed ? 'yes' : 'no'} | ${escapeMdCell(p.msAfterPageStart ?? '')} | ${escapeMdCell(p.operation || '')} | ${escapeMdCell(p.time || '')} |`)].join('\n');
}

function markdownSystemApiMap(items) {
  const rows = Array.isArray(items) ? items : [];
  if (!rows.length) return 'No system API map was saved.';
  return [
    '| Category | Seen | Count | Seen operations | API group | Meaning | Privacy note |',
    '|---|---:|---:|---|---|---|---|',
    ...rows.map(x => `| ${escapeMdCell(x.category)} | ${x.observed ? 'yes' : 'no'} | ${escapeMdCell(x.count)} | ${escapeMdCell((x.operationsSeen || x.operations || []).join(', ') || 'none')} | ${escapeMdCell(x.apiGroup || (x.operationsWatched || []).join(', '))} | ${escapeMdCell(x.meaning)} | ${escapeMdCell(x.privacyNote || '')} |`)
  ].join('\n');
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
  return lines.join('\n');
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

function markdownAdvancedProof(report) {
  return [
    '# Environment',
    markdownKeyValueTable(report?.environment || {}),
    '',
    '# Consent state',
    markdownKeyValueTable(report?.consentState || {}),
    '',
    '# Timeline',
    markdownTimeline(report?.timeline),
    '',
    '# Early privacy gate signal',
    markdownEarlyExecution(report?.earlyExecution),
    '',
    '# Evidence matrix',
    markdownEvidenceMatrix(report?.evidenceMatrix),
    '',
    '# Domains seen',
    markdownDomains(report?.domainsSeen),
    '',
    '# System API logic map',
    markdownSystemApiMap(report?.systemApiMap),
    '',
    '# Cookie details redacted',
    markdownCookieDetails(report?.cookieDetailsRedacted),
    '',
    '# Storage details redacted',
    markdownStorageDetails(report?.storageDetailsRedacted),
    '',
    '# Before and after consent',
    markdownBeforeAfterConsent(report?.beforeAfterConsent),
    '',
    '# Script identity',
    markdownScriptIdentity(report?.scriptIdentity),
    '',
    '# Proof strength',
    markdownProofStrength(report?.proofStrength),
    '',
    '# Privacy impact',
    markdownPrivacyImpact(report?.privacyImpact),
    ''
  ];
}

function renderEvidence(report, alert) {
  const items = buildRuleCheckItems(report, alert);

  if (!alert) {
    for (const item of items) {
      if (item.id === 'targetPorts') item.value = '0';
      else if (item.id === 'maxCookieLife') item.value = 'not found';
      else if (/webSocketConnections|httpRequests|consoleCalls|cookieOperations|extensionAccessTries|delay2500ms|delay5ms|otherDelays|decoderHits/.test(item.id)) item.value = '0 / 0.00%';
      else item.value = '0';
    }
  }

  $('#evidenceList').innerHTML = items.map(x => `
    <span class="kv" title="${escapeHtml(x.label)}: ${escapeHtml(x.value)}"><span class="k">${escapeHtml(x.label)}</span><span class="v">${escapeHtml(x.value)}</span></span>
  `).join('');
}

function render() {
  const alert = latestProfileAlert();
  const report = latestReport();
  const proof = activeProofReport(alert);
  const hasAlert = Boolean(alert || report);
  const hasSavedProof = Boolean(report);
  const risk = hasAlert ? riskLevelFor(proof, alert) : riskLevelMeta('none');
  const levelClasses = ['level-low', 'level-medium', 'level-high', 'level-critical'];
  $('#badgeState').classList.remove('hot', ...levelClasses);
  $('#alertCard').classList.remove(...levelClasses);
  $('#riskMark')?.classList.remove(...levelClasses);
  $('#badgeState').textContent = '';
  $('#badgeState').classList.toggle('hot', hasAlert && !risk.cssClass);
  if (hasAlert && risk.cssClass) {
    $('#badgeState').classList.add(risk.cssClass);
    $('#alertCard').classList.add(risk.cssClass);
    $('#riskMark')?.classList.add(risk.cssClass);
  }
  $('#riskLine').textContent = hasAlert ? `Risk level: ${risk.label}` : 'Risk level: None';
  const exactTitle = proof?.title || alert?.details?.title || 'Alert found';
  $('#alertTitle').textContent = hasAlert ? exactTitle : 'No alert';
  $('#alertText').textContent = hasAlert
    ? (proof?.alertType === 'early-privacy-gate' || alert?.details?.alertType === 'early-privacy-gate'
      ? 'A script ran before page load and used privacy-sensitive browser APIs.'
      : (proof?.alertType === 'packed-decoder-pattern' || alert?.details?.alertType === 'packed-decoder-pattern' ? 'Binary string decode was used by a JavaScript file.' : 'A local profiling pattern is present.'))
    : 'No local profiling pattern was found.';
  const guard = exportGuard(proof);
  $('#reportText').textContent = hasAlert
    ? (hasSavedProof && guard.ok ? 'MD and JSON are ready for this tab.' : 'No report for this tab yet.')
    : 'When a privacy pattern is found, MD and JSON proof are ready.';
  if (hasAlert && hasSavedProof && guard.ok) {
    const extra = staleReportCount ? ` Current proof: ${guard.reportHost}. Old tab reports hidden: ${staleReportCount}.` : ` Current proof: ${guard.reportHost}.`;
    showGuardMessage(`Export guard OK.${extra}`, false);
  } else if (hasAlert && proof && !guard.ok) {
    showGuardMessage(guard.reasons.join(' '), true);
  } else if (staleReportCount) {
    showGuardMessage(`Old reports for another host are hidden: ${staleReportCount}.`, true);
  } else {
    showGuardMessage('', false);
  }

  // Rule Check must match the same proof snapshot that MD and JSON use.
  // Do not mix live page logs with saved proof values.
  renderEvidence(proof, hasAlert ? alert : null);

  $('#exportLogs').disabled = !hasAlert || !proof || !guard.ok;
  $('#saveMd').disabled = !hasAlert || !proof || !guard.ok;
  $('#copyText').disabled = !hasAlert || !proof || !guard.ok;
  $('#toggleRecording').textContent = enabled ? 'Record ON' : 'Record OFF';
}

function proofOnly(report, alert = null) {
  const copy = enrichReportForExport(report, alert);
  delete copy.markdownReport;
  delete copy.reportText;
  delete copy.bugBountyText;
  delete copy.language;
  delete copy.alertRule;
  delete copy.alertReason;
  delete copy.reportRules;
  delete copy.appName;
  delete copy.extensionVersion;
  if (String(copy.schema || '').includes('privacy-border')) copy.schema = 'client-side-privacy-alert-proof/v1';
  if (copy.technicalSummary) delete copy.technicalSummary.ruleId;
  if (copy.evidence && !copy.triggerLog && copy.evidence.triggerLog) {
    copy.triggerLog = copy.evidence.triggerLog;
    copy.triggerLogCount = copy.evidence.triggerLogCount || copy.evidence.triggerLog.length;
  }
  if (copy.evidence && !copy.trigger && copy.evidence.triggerFacts) {
    copy.trigger = { facts: copy.evidence.triggerFacts, signals: copy.evidence.signals || [], note: 'Only events related to the alert are included.' };
  }
  delete copy.evidence;
  return copy;
}

function markdownLog(rows) {
  if (!rows.length) return 'No trigger log rows were recorded.';
  return rows.map((row, index) => {
    const bits = [
      `${index + 1}. time: ${row.time || 'unknown'}`,
      `event: ${row.operation || 'unknown'}`,
      `reason: ${row.reason || 'unknown'}`,
      `source file: ${row.sourceFile || row.source || 'unknown'}`,
      `source host: ${row.sourceHost || 'unknown'}`
    ];
    if (Number.isFinite(row.sourceLine)) bits.push(`line: ${row.sourceLine}${Number.isFinite(row.sourceColumn) ? ':' + row.sourceColumn : ''}`);
    if (row.codeExcerpt) bits.push(`code: ${row.codeExcerpt}`);
    if (row.targetUrl) bits.push(`target: ${row.targetUrl}`);
    if (row.port) bits.push(`port: ${row.port}${row.portLabel ? ' (' + row.portLabel + ')' : ''}`);
    if (Number.isFinite(row.delayMs)) bits.push(`delay: ${row.delayMs} ms`);
    if (Number.isFinite(row.base64Length)) bits.push(`base64 size: ${row.base64Length} chars`);
    if (Number.isFinite(row.inputLength)) bits.push(`input size: ${row.inputLength} chars`);
    if (Array.isArray(row.indicators) && row.indicators.length) bits.push(`indicators: ${row.indicators.slice(0, 6).join(', ')}`);
    return bits.join(' | ');
  }).join('\n');
}

function markdownFromReport(report, alert) {
  const host = report?.affectedHost || hostFrom(activeTabUrl);
  const title = report?.title || (alert?.details?.alertType === 'packed-decoder-pattern' ? 'Packed JavaScript decoder signal in client-side code' : 'Client-side browser and device profiling signals');
  const facts = reportFacts(report, alert);
  const rows = reportRows(report);
  const sources = reportSources(report);

  const factLines = facts.length ? facts.map(x => `- ${x.key}: ${x.value}`) : ['- No trigger fact was saved.'];
  const ruleCheck = report?.ruleCheck || buildRuleCheckPayload(report, alert);
  const parameterGuide = report?.parameterGuide || privacyParameterGuide();

  const sourceLines = sources.length ? sources.map(src => {
    const parts = [`- source file: ${src.sourceFile || 'unknown'}`, `host: ${src.sourceHost || 'unknown'}`];
    if (src.operations?.length) parts.push(`events: ${src.operations.join(', ')}`);
    if (src.triggerCount) parts.push(`trigger rows: ${src.triggerCount}`);
    if (src.sampleLines?.length) parts.push(`lines: ${src.sampleLines.slice(0, 8).join(', ')}`);
    if (src.codeSamples?.length) parts.push(`code sample: ${src.codeSamples[0]}`);
    if (src.indicators?.length) parts.push(`indicators: ${src.indicators.slice(0, 8).join(', ')}`);
    return parts.join(' | ');
  }) : ['- No source file was saved.'];

  return [
    `Title: ${title}`,
    `Affected area: ${host}`,
    '',
    '# Risk level color',
    markdownRiskLevel(report, alert),
    '',
    'What is required to reproduce this issue?',
    '- Chrome browser.',
    '- A clean browser profile is recommended.',
    '- Access to the affected page.',
    '- The attached JSON proof file.',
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
    '- The page should load without hidden browser or device profiling.',
    '- Any local port check should have a clear reason and user notice.',
    '- Any browser extension check should have a clear reason and user notice.',
    '- Any long-life cookie used for profiling should have a clear reason and user notice.',
    '- Security code should be easy enough for the site team to review.',
    '',
    '# Actual results',
    '- I observed client-side JavaScript behavior that matched the trigger facts below.',
    '- The attached JSON contains only the events related to this alert.',
    '- I do not claim this is malware.',
    '- I report this as a privacy and transparency issue.',
    '',
    '# Trigger facts',
    ...factLines,
    '',
    '# Rule check values',
    'These values match the popup Rule Check.',
    markdownRuleCheck(ruleCheck),
    '',
    '# Parameter descriptions',
    markdownParameterGuide(parameterGuide),
    '',
    ...markdownAdvancedProof(report),
    '# Source files to review',
    ...sourceLines,
    '',
    '# Technical notes',
    '- This pattern can use packed JavaScript and hidden string decode.',
    '- The decoder can use Base64 data, byte arrays, TextDecoder, charCodeAt, XOR, or hex style indexes.',
    '- The same class of client-side logic can also use WebSocket or XHR/fetch, short timers, cookies, browser extension checks, and local or private port checks.',
    '- The source file and line values below help the team find the code path faster.',
    '',
    '# Trigger log',
    markdownLog(rows),
    '',
    '# Request',
    '- Please confirm why the listed JavaScript file needs these checks.',
    '- Please confirm if this code profiles the browser, device, extensions, cookies, or local ports.',
    '- Please add a clear user notice if this profiling is used.',
    '- Please reduce or remove the checks if they are not needed.'
  ].join('\n');
}

function exportGuard(report) {
  const host = activeHost();
  const rHost = reportHost(report);
  const rPageHost = hostFrom(reportPageUrl(report));
  const reasons = [];
  if (!report) reasons.push('No report for this tab.');
  if (report && host && rHost && rHost !== 'Active page' && rHost !== host) reasons.push('Report host does not match this tab.');
  if (report && host && rPageHost && rPageHost !== 'Active page' && rPageHost !== host) reasons.push('Report page URL does not match this tab.');
  if (report && Number.isFinite(Number(report.tabId)) && Number(report.tabId) !== Number(activeTabId)) reasons.push('Report tab ID does not match this tab.');
  return { ok: reasons.length === 0, reasons, host: host || rHost || 'page', reportHost: rHost, reportPageHost: rPageHost };
}
function fileHostForReport(report) {
  const guard = exportGuard(report);
  return guard.host || reportHost(report) || hostFrom(activeTabUrl);
}
function showGuardMessage(text, warn = false) {
  const el = $('#proofGuard');
  if (!el) return;
  el.textContent = text || '';
  el.classList.toggle('warn', Boolean(warn));
}

async function copyReportText() {
  const alert = latestProfileAlert();
  if (!alert) return;
  const report = activeProofReport(alert);
  const guard = exportGuard(report);
  if (!guard.ok) { showGuardMessage(guard.reasons.join(' '), true); return; }
  try {
    await navigator.clipboard.writeText(markdownFromReport(report, alert));
    $('#copyText').textContent = 'Copied';
    setTimeout(() => { $('#copyText').textContent = 'Copy'; }, 900);
  } catch (_) {}
}
function saveJsonReport() {
  const alert = latestProfileAlert();
  if (!alert) return;
  const report = activeProofReport(alert);
  const guard = exportGuard(report);
  if (!guard.ok) { showGuardMessage(guard.reasons.join(' '), true); return; }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  downloadText(`client-side-privacy-proof-${safeFilePart(fileHostForReport(report))}-${stamp}.json`, JSON.stringify(proofOnly(report, alert), null, 2), 'application/json');
}
function saveMarkdownReport() {
  const alert = latestProfileAlert();
  if (!alert) return;
  const report = activeProofReport(alert);
  const guard = exportGuard(report);
  if (!guard.ok) { showGuardMessage(guard.reasons.join(' '), true); return; }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const md = markdownFromReport(report, alert);
  downloadText(`client-side-privacy-report-${safeFilePart(fileHostForReport(report))}-${stamp}.md`, md, 'text/markdown');
}
async function init() {
  await getActiveTab();
  await refresh();
  $('#toggleRecording').addEventListener('click', async () => {
    const response = await send({ type: 'SI_SET_ENABLED', enabled: !enabled });
    enabled = response?.enabled !== false;
    if (activeTabId != null) chrome.tabs.sendMessage(activeTabId, { type: 'SI_SET_RECORDING', enabled }).catch(() => {});
    render();
  });
  $('#clearLogs').addEventListener('click', async () => {
    if (activeTabId == null) return;
    await send({ type: 'SI_CLEAR_LOGS', tabId: activeTabId });
    await refresh();
  });
  $('#saveMd').addEventListener('click', saveMarkdownReport);
  $('#exportLogs').addEventListener('click', saveJsonReport);
  $('#copyText').addEventListener('click', copyReportText);
  setInterval(refresh, 2500);
}
init().catch(error => { $('#pageInfo').textContent = `Error: ${error.message}`; });
