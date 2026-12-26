// Static validation of the extension package: manifest, references, privacy
// invariants and UI wiring. Behavioural browser tests live in tests/browser/run.js.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { ENGINE_FILES, ROOT } = require('./helpers/load-engine');

const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const exists = (rel) => fs.existsSync(path.join(ROOT, rel));
const ACTIVE_JS = [
  'background.js', 'content.js', 'interceptor.js', 'popup.js', 'api.js'
].concat(ENGINE_FILES);

function stripComments(code) {
  return code.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function activeCode() {
  return ACTIVE_JS.map(function (file) { return { file: file, code: stripComments(read(file)) }; });
}

function loadManifest() {
  return JSON.parse(read('manifest.json'));
}

// ---------------------------------------------------------------- manifest
test('manifest: valid MV3, minimal permissions, least-privilege hosts', function () {
  const m = loadManifest();
  assert.equal(m.manifest_version, 3);
  assert.equal(m.version, '0.1.0');
  assert.match(m.version, /^\d+\.\d+\.\d+$/);
  assert.ok(m.name && m.short_name === 'SHIVAX');
  assert.ok(m.description.length > 20 && m.description.length <= 132);
  assert.deepEqual(m.permissions.slice().sort(), ['notifications', 'storage', 'webNavigation']);
  assert.equal((m.permissions || []).includes('tabs'), false, 'tabs permission is not requested');
  assert.equal((m.permissions || []).includes('activeTab'), false);
  assert.deepEqual(m.host_permissions.slice().sort(), ['http://*/*', 'https://*/*']);
  assert.equal((m.host_permissions || []).includes('<all_urls>'), false);
  assert.equal(m.background.service_worker, 'background.js');
  assert.equal(m.action.default_popup, 'popup.html');
  assert.ok(m.content_security_policy.extension_pages.includes("script-src 'self'"));
  assert.ok(m.content_security_policy.extension_pages.includes("object-src 'self'"));
  assert.equal(m.content_scripts.length, 1);
  assert.equal(m.content_scripts[0].run_at, 'document_start');
  assert.equal(m.content_scripts[0].all_frames, false);
  assert.deepEqual(m.content_scripts[0].matches.slice().sort(), ['http://*/*', 'https://*/*']);
});

test('manifest references: every listed script, icon, audio and popup asset exists', function () {
  const m = loadManifest();
  const refs = [m.background.service_worker, m.action.default_popup];
  Object.values(m.icons).forEach(function (p) { refs.push(p); });
  Object.values(m.action.default_icon).forEach(function (p) { refs.push(p); });
  m.content_scripts[0].js.forEach(function (p) { refs.push(p); });
  refs.forEach(function (ref) { assert.ok(exists(ref), 'missing manifest file: ' + ref); });

  // Content script list = the shared engine (same order as Node tests) + content + interceptor.
  const expected = ENGINE_FILES.concat(['content.js', 'interceptor.js']);
  assert.deepEqual(Array.from(m.content_scripts[0].js), expected);

  // Icons are real PNG files.
  Object.values(m.icons).forEach(function (p) {
    const buf = fs.readFileSync(path.join(ROOT, p));
    assert.deepEqual(Array.from(buf.slice(0, 8)), [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 'PNG signature: ' + p);
  });

  // Web-accessible audio resources exist and are real MP3 files.
  const war = m.web_accessible_resources[0];
  assert.deepEqual(war.resources, ['audio/*.mp3', 'fonts/*.woff2']);
  assert.deepEqual(war.matches.slice().sort(), ['http://*/*', 'https://*/*']);
  ['voice-mismatch-en.mp3', 'voice-warning-en.mp3', 'voice-safe-en.mp3'].forEach(function (file) {
    const p = path.join(ROOT, 'audio', file);
    assert.ok(fs.existsSync(p), 'missing audio clip ' + file);
    const buf = fs.readFileSync(p);
    assert.ok(buf.length > 2000, 'audio clip is not empty: ' + file);
    const isMp3 = (buf[0] === 0x49 && buf[1] === 0x44 && buf[2] === 0x33) || (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0);
    assert.ok(isMp3, 'audio clip has an MP3 header: ' + file);
  });
  assert.equal(war.resources.some(function (r) { return /html|js/.test(r); }), false);

  // Bundled Devanagari font (SIL OFL) ships with the extension so Nepali text renders offline.
  const fontPath = path.join(ROOT, 'fonts', 'NotoSansDevanagari.woff2');
  assert.ok(fs.existsSync(fontPath), 'bundled Devanagari font exists');
  const fontBuf = fs.readFileSync(fontPath);
  assert.equal(fontBuf.slice(0, 4).toString('ascii'), 'wOF2', 'font is a WOFF2 file');
  assert.ok(fontBuf.length > 20000);
  const ofl = read('fonts/OFL.txt');
  assert.match(ofl, /SIL Open Font License/i);
  assert.ok(read('popup.css').includes('fonts/NotoSansDevanagari.woff2'));
  assert.ok(read('demo/demo.css').includes('../fonts/NotoSansDevanagari.woff2'));
  const ui = read('engine/intervention-ui.js');
  assert.ok(ui.includes("chrome.runtime.getURL('fonts/NotoSansDevanagari.woff2')"), 'intervention UI loads the bundled font');
  assert.ok(/style\.id = 'shivax-font-style'/.test(ui) && /@font-face \{ font-family: 'Noto Sans Devanagari'/.test(ui), 'font rule is added at document level (shadow roots ignore @font-face)');
  assert.ok(!/https?:\/\//.test(read('popup.css')), 'popup.css has no remote font or resource URL');
  // Engine audio does not reference any remote host.
  const voice = read('engine/voice.js');
  assert.ok(!/https?:\/\//.test(voice), 'voice fallback is bundled, not remote');
});

test('all active extension scripts parse as classic scripts and popup.html has no inline code', function () {
  ACTIVE_JS.forEach(function (file) {
    assert.doesNotThrow(function () { new vm.Script(read(file), { filename: file }); }, 'syntax: ' + file);
  });
  const html = read('popup.html');
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'popup.html has no inline <script> block');
  assert.ok(!/\son[a-z]+\s*=/i.test(html), 'popup.html has no inline event handlers');
  assert.ok(!/https?:\/\//i.test(html), 'popup.html loads no remote resources');

  // Every script and stylesheet referenced by popup.html exists.
  const srcs = Array.from(html.matchAll(/<script\s+src="([^"]+)"/g)).map(function (m) { return m[1]; });
  srcs.forEach(function (src) { assert.ok(exists(src), 'popup script missing: ' + src); });
  const links = Array.from(html.matchAll(/<link[^>]+href="([^"]+)"/g)).map(function (m) { return m[1]; });
  links.forEach(function (href) { assert.ok(exists(href), 'popup asset missing: ' + href); });
  // Popup loads the full local engine except the on-page intervention UI (browser only).
  ENGINE_FILES.forEach(function (file) {
    if (file === 'engine/intervention-ui.js') return;
    assert.ok(srcs.includes(file), 'popup.html should load ' + file);
  });
  assert.ok(!srcs.includes('api.js') || srcs.indexOf('api.js') > srcs.indexOf('engine/intent-engine.js'));
});

// ---------------------------------------------------------------- privacy / security invariants
test('privacy: no secret-reading APIs, no microphone, no remote code, no covert storage', function () {
  const forbidden = [
    [/getUserMedia/, 'microphone/camera access'],
    [/navigator\.mediaDevices/, 'mediaDevices access'],
    [/\bwebkitSpeechRecognition\b|\bSpeechRecognition\b/, 'speech recognition'],
    [/document\.cookie/, 'cookie access'],
    [/\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b/, 'page storage access'],
    [/\beval\s*\(/, 'eval'],
    [/new\s+Function\s*\(/, 'new Function'],
    [/\.sendBeacon\s*\(/, 'sendBeacon'],
    [/new\s+WebSocket/, 'WebSocket'],
    [/XMLHttpRequest/, 'XMLHttpRequest'],
    [/chrome\.history\b/, 'history permission usage'],
    [/chrome\.cookies\b/, 'cookies permission usage'],
    [/chrome\.tabs\.executeScript/, 'script injection']
  ];
  activeCode().forEach(function (item) {
    forbidden.forEach(function (pair) {
      assert.ok(!pair[0].test(item.code), item.file + ' must not use ' + pair[1]);
    });
  });

  // Only the optional backend client may call fetch, and it is not a content script.
  activeCode().forEach(function (item) {
    if (item.file === 'api.js') return;
    assert.ok(!/\bfetch\s*\(/.test(item.code), item.file + ' must not call fetch');
  });
  const manifest = loadManifest();
  assert.ok(!manifest.content_scripts[0].js.includes('api.js'));
  assert.ok(!manifest.content_scripts[0].js.includes('background.js'));
});

test('privacy: page context code only reads metadata, never input values or secrets', function () {
  const analyzer = stripComments(read('engine/context-analyzer.js'));
  // Button labels may be read via button.value (input[type=submit] text); no input value is read.
  const analyzerWithoutButtonLabels = analyzer.replace(/cleanText\(b\.value \|\| b\.textContent\)/g, '');
  assert.ok(!/\.value\b/.test(analyzerWithoutButtonLabels), 'context-analyzer never reads input values');
  assert.ok(!/\.checked\b/.test(analyzer), 'context-analyzer does not read control state');
  assert.ok(/classifyField/.test(analyzer) && /describeField/.test(analyzer));

  // Interceptor clears the locked field on cancel and never reads what was typed.
  const interceptor = stripComments(read('interceptor.js'));
  const valueUses = interceptor.match(/[\w$.]+\.value\b/g) || [];
  valueUses.forEach(function (use) {
    assert.equal(use, 'el.value', 'only el.value clearing is allowed');
  });
  assert.ok(/el\.value = ''/.test(interceptor), 'cancel clears the locked field');
  assert.ok(!/value\s*[:=]\s*[A-Za-z_$][\w$]*\.value\b/.test(interceptor.replace(/el\.value = ''/g, '')), 'no value is stored or sent');

  // Popup and content scripts never persist page content or form values.
  const content = stripComments(read('content.js'));
  assert.ok(!/localStorage|sessionStorage|indexedDB/.test(content));
  const popup = stripComments(read('popup.js'));
  const popupNoOwnSelects = popup.replace(/\$\('select-(?:language|voice-mode)'\)\.value/g, '');
  assert.ok(!/\.value\b/.test(popupNoOwnSelects), 'popup only reads its own language and voice-mode select controls');
  assert.ok(/chrome\.storage\.local\.get/.test(popup));
});

test('history is opt-in, bounded, allow-listed and stores no secrets', function () {
  const bg = stripComments(read('background.js'));
  const saveCase = bg.slice(bg.indexOf("case 'SAVE_HISTORY'"), bg.indexOf("case 'GET_HISTORY'"));
  const entryMatch = saveCase.match(/const entry = \{([\s\S]*?)\n      \};/);
  assert.ok(entryMatch, 'SAVE_HISTORY builds an entry object');
  const keys = Array.from(entryMatch[1].matchAll(/^\s*([A-Za-z]+):/gm)).map(function (m) { return m[1]; });
  assert.deepEqual(keys, ['domain', 'score', 'level', 'intentId', 'kind', 'timestamp']);
  assert.ok(!/text|value|otp|password|card|token|message/i.test(entryMatch[1]));
  assert.ok(/if \(!r\.historyEnabled\) \{ sendResponse\(\{ success: true, saved: false/.test(saveCase), 'history is not saved unless opt-in is enabled');
  assert.ok(/SHIVAXConfig\.LIMITS\.maxHistory/.test(saveCase), 'history length is capped');
  assert.ok(/ALLOWED_LEVELS\.indexOf/.test(saveCase) && /ALLOWED_INTENTS\.indexOf/.test(saveCase) && /ALLOWED_KINDS\.indexOf/.test(saveCase));
  assert.ok(/sender\.tab && sender\.tab\.url/.test(saveCase), 'domain is bound to the sender tab');
  // Defaults are opt-out.
  const defaults = bg.slice(0, bg.indexOf('function setBadge'));
  assert.ok(/historyEnabled: false/.test(defaults));
  const content = stripComments(read('content.js'));
  assert.ok(/historyEnabled: false/.test(content));
  // History is clearable by the popup.
  assert.ok(/CLEAR_HISTORY/.test(bg) && /CLEAR_HISTORY/.test(stripComments(read('popup.js'))));
  assert.ok(/chrome\.storage\.local\.clear/.test(stripComments(read('popup.js'))), 'popup can clear all SHIVAX data');
});

test('messaging security: page scripts cannot trigger privileged actions; payloads are validated', function () {
  const bg = stripComments(read('background.js'));
  assert.ok(/function isExtensionSender\(sender\) \{\s*return !!\(sender && sender\.id === chrome\.runtime\.id\);/.test(bg));
  assert.ok(/function isExtensionPage\(sender\)/.test(bg));
  assert.ok(/sender\.url\.indexOf\(chrome\.runtime\.getURL\(''\)\) === 0/.test(bg), 'only our own extension pages are privileged');
  assert.ok(/if \(!isExtensionSender\(sender\)\) \{[\s\S]*?Unauthorized sender/.test(bg));
  ['GET_TAB_INFO', 'ANALYZE_PAGE_IN_TAB', 'REQUEST_OPEN_REPLAY', 'GET_HISTORY', 'CLEAR_HISTORY'].forEach(function (type) {
    const idx = bg.indexOf("case '" + type + "'");
    assert.ok(idx !== -1, 'handler exists: ' + type);
    const slice = bg.slice(idx, idx + 320);
    assert.ok(/isExtensionPage\(sender\)/.test(slice), type + ' requires an extension page sender');
  });
  // GET_TAB_INFO: toolbar popup uses the active tab; a SHIVAX page opened in a tab uses the last web page.
  assert.ok(/if \(!sender\.tab\) \{\s*chrome\.tabs\.query\(\{ active: true, currentWindow: true \}/.test(bg));
  assert.ok(/chrome\.tabs\.query\(\{ currentWindow: true \}/.test(bg) && /lastAccessed/.test(bg), 'an extension page opened in a tab falls back to the last web page');
  const pageScan = bg.slice(bg.indexOf("case 'PAGE_CONTEXT_SCAN'"), bg.indexOf("case 'SAVE_HISTORY'"));
  assert.ok(/if \(!sender\.tab\)/.test(pageScan), 'PAGE_CONTEXT_SCAN only accepts content script senders');
  assert.ok(/sanitizePageSummary\(message\.payload\)/.test(pageScan));
  assert.ok(/function sanitizePageSummary/.test(bg));
  assert.ok(/clampStr|clampNum|clampArr/.test(bg));
  // The content script never sends full page text or field values to the background.
  const content = stripComments(read('content.js'));
  const summarize = content.slice(content.indexOf('function summarizeForBackground'), content.indexOf('function saveHistory'));
  assert.ok(!/textSample|context\.title|fields:|rawText/.test(summarize), 'page summary has no page text or field values');
  assert.ok(/type: 'PAGE_CONTEXT_SCAN'/.test(content));
});

test('intervention UI: trusted events only, keyboard accessible, reduced motion', function () {
  const ui = read('engine/intervention-ui.js');
  assert.ok(/if \(!e\.isTrusted\) return;/.test(ui), 'synthetic clicks are ignored');
  assert.ok(/role="dialog" aria-modal="true"/.test(ui));
  assert.ok(/e\.key === 'Escape'/.test(ui) && /e\.key === 'Tab'/.test(ui), 'keyboard escape and focus trap');
  assert.ok(/prefers-reduced-motion: reduce/.test(ui), 'reduced motion is respected');
  assert.ok(/aria-pressed/.test(ui) && /aria-current/.test(ui));
  assert.ok(/data-svx="override-checkbox"/.test(ui), 'risky approvals need an explicit override checkbox');
  assert.ok(/_canApprove\(\)/.test(ui) && /if \(!this\._canApprove\(\)\) return;/.test(ui));
  // Voice is never treated as approval: no speech event calls onApprove.
  const approveBlocks = ui.match(/action === 'approve'[\s\S]{0,500}/g) || [];
  assert.ok(approveBlocks.length >= 1);
  assert.ok(!/webkitSpeechRecognition|SpeechRecognition/.test(ui));
  // Consequence text is labelled as potential.
  assert.ok(/potential outcome, not a certain prediction/i.test(ui));
  const replay = read('engine/replay-script.js');
  assert.ok(/Educational simulation/.test(replay) && /No real transaction is made/.test(replay));
  assert.ok(/Potential Outcome/.test(replay));
});

test('before-you-type and submit protection: delegation, lock, single-use approval, fresh review', function () {
  const it = stripComments(read('interceptor.js'));
  assert.ok(/document\.addEventListener\('focusin'/.test(it), 'event delegation for dynamic fields');
  assert.ok(/document\.addEventListener\('submit'/.test(it), 'submit-time review is the second layer');
  assert.ok(/beforeinput/.test(it) && /'paste'/.test(it), 'typing and paste are blocked on a locked field');
  assert.ok(/readOnly = false/.test(it) && !/readOnly\s*=\s*true/.test(it));
  assert.ok(/function shouldInterveneOnFocus/.test(it));
  // Legit low-risk login does not trigger the focus intervention.
  const focusFn = it.slice(it.indexOf('function shouldInterveneOnFocus'), it.indexOf('function shouldInterveneOnSubmit'));
  assert.ok(/risk\.level === 'high' \|\| risk\.level === 'critical'/.test(focusFn));
  assert.ok(/if \(risk\.score >= 30\) return true;/.test(focusFn), 'low and mild caution pages are not interrupted before typing');
  // Single-use approvals bound to destination + field set, cleared after one use.
  assert.ok(/if \(approvals\.has\(form\)\) \{[\s\S]*?approvals\.delete\(form\);[\s\S]*?token\.destinationKey === dKey && token\.fieldsKey === fKey && Date\.now\(\) <= token\.expiresAt/.test(it));
  assert.ok(/destinationKey\(dest\)/.test(it) && /function destinationKey\(dest\) \{\s*return \[dest\.hostname, dest\.pathname, dest\.method, dest\.protocol, dest\.target\]\.join\('\|'\);/.test(it));
  assert.ok(/expiresAt: Date\.now\(\) \+ 5000/.test(it));
  assert.ok(/invalid'/.test(it) && /approvals\.delete\(form\)/.test(it), 'invalid events invalidate an approval');
  assert.ok(/HTMLFormElement\.prototype\.requestSubmit\.call\(form/.test(it));
  // Cancel path never submits.
  const cancelStart = it.indexOf('onCancel: function (reason) {');
  const cancelEnd = it.indexOf('onApprove: function () {', cancelStart);
  assert.ok(cancelStart !== -1 && cancelEnd > cancelStart);
  const cancelBlock = it.slice(cancelStart, cancelEnd);
  assert.ok(!/requestSubmit|\.submit\(/.test(cancelBlock), 'cancellation never submits the form');
  assert.ok(/approvals\.delete\(form\)/.test(cancelBlock));
  // A destination changed while the dialog is open is re-read before approval.
  assert.ok(/const freshDest = getDestinationInfo\(form/.test(it));
  // Bounded dynamic form observation lives in content.js.
  const content = stripComments(read('content.js'));
  assert.ok(/new MutationObserver/.test(content));
  assert.ok(/rescanCount < 8/.test(content) && /60000/.test(content), 'observer is bounded in count and time');
  assert.ok(/observer\.disconnect\(\)/.test(content));
  // No speech recognition anywhere, so voice can never authorize an action.
  activeCode().forEach(function (item) {
    assert.ok(!/SpeechRecognition|webkitSpeechRecognition/.test(item.code), item.file + ' does not use speech recognition');
  });
});

test('automatic scanning works without the popup: navigation scan, content auto-scan, badge', function () {
  const bg = stripComments(read('background.js'));
  assert.ok(/chrome\.webNavigation\.onCommitted\.addListener/.test(bg));
  assert.ok(/analyzeTab\(details\.tabId, details\.url\)/.test(bg));
  assert.ok(/chrome\.action\.setBadgeText/.test(bg));
  assert.ok(/notifyIfRisky/.test(bg) && /chrome\.notifications\.create/.test(bg));
  const content = stripComments(read('content.js'));
  assert.ok(/function scheduleAutoScan/.test(content) && /scheduleAutoScan\(450\)/.test(content));
  assert.ok(/function runAutoScan/.test(content) && /type: 'PAGE_CONTEXT_SCAN'/.test(content));
  assert.ok(/showWarningForCurrentRisk\(\)/.test(content));
  const manifest = loadManifest();
  assert.ok(manifest.permissions.includes('webNavigation') && manifest.permissions.includes('notifications'));
});

test('backend is optional: engine and content scripts never require network access', function () {
  const bg = stripComments(read('background.js'));
  assert.ok(/enableBackend: false/.test(bg), 'backend is off by default');
  assert.ok(/if \(settings\.enableBackend\) \{[\s\S]*?SHIVAXAPI\.analyzeURL/.test(bg));
  const api = read('api.js');
  assert.ok(api.includes('/health') && api.includes('data.service === \'shivax\''), 'health check validates the service marker');
  assert.ok(api.includes('/api/analyze'));
  const cfg = read('engine/config.js');
  assert.ok(/ENABLE_BACKEND: false/.test(cfg));
  // Local analysis works before any backend response exists.
  activeCode().forEach(function (item) {
    if (item.file === 'api.js' || item.file === 'background.js' || item.file === 'popup.js') return;
    assert.ok(!/SHIVAXAPI/.test(item.code), item.file + ' does not call the backend');
  });
  assert.ok(/notChecked\.push/.test(stripComments(read('engine/scanner.js'))), 'missing checks are reported as unknown');
});

// ---------------------------------------------------------------- popup UI contract
test('popup: five tabs, required Overview elements, bilingual labels, accessibility hooks', function () {
  const html = read('popup.html');
  const js = read('popup.js');
  const css = read('popup.css');
  const navScreens = Array.from(html.matchAll(/class="nav-btn[^"]*"[^>]*data-screen="([^"]+)"/g)).map(function (m) { return m[1]; });
  assert.deepEqual(navScreens, ['overview', 'full', 'replay', 'history', 'settings']);
  navScreens.forEach(function (name) {
    assert.ok(html.includes('id="screen-' + name + '"'), 'screen exists: ' + name);
  });
  assert.ok(/role="tablist"/.test(html) && /role="tab"/.test(html) && /aria-selected/.test(html));
  // Overview required items.
  ['domain-display', 'risk-score', 'risk-level', 'scan-status', 'findings-list', 'positive-list',
    'recommendation-text', 'btn-rescan', 'btn-full-analysis', 'intent-body'].forEach(function (id) {
    assert.ok(html.includes('id="' + id + '"'), 'overview element present: ' + id);
  });
  // Every element id used by popup.js exists in popup.html.
  const used = Array.from(js.matchAll(/\$\('([^']+)'\)/g)).map(function (m) { return m[1]; });
  used.forEach(function (id) { assert.ok(html.includes('id="' + id + '"'), 'popup.js references missing id: ' + id); });
  // i18n: every data-i18n key exists in both languages; Nepali values use Devanagari.
  const keys = Array.from(html.matchAll(/data-i18n="([^"]+)"/g)).map(function (m) { return m[1]; });
  const m = js.match(/en:\s*\{([\s\S]*?)\n    \},\n    ne:\s*\{([\s\S]*?)\n    \}\n  \};/);
  assert.ok(m, 'I18N dictionary found');
  const parseKeys = (block) => Array.from(block.matchAll(/(\w+):\s*['"]/g)).map(function (x) { return x[1]; });
  const en = new Set(parseKeys(m[1]));
  const ne = new Set(parseKeys(m[2]));
  keys.forEach(function (k) {
    assert.ok(en.has(k), 'missing English i18n key: ' + k);
    assert.ok(ne.has(k), 'missing Nepali i18n key: ' + k);
  });
  // Every Nepali entry has Devanagari text.
  const neValues = Array.from(m[2].matchAll(/:\s*(?:'((?:\\'|[^'])*)'|"([^"]*)")/g)).map(function (x) { return x[1] || x[2]; });
  assert.ok(neValues.length >= keys.length - 3);
  neValues.forEach(function (v) {
    assert.ok(/[\u0900-\u097F]/.test(v), 'Nepali i18n value has Devanagari: ' + v.slice(0, 30));
  });
  // Language switch button, arrow-key navigation, focus styles, reduced motion, Nepali font stack.
  assert.ok(/lang-toggle/.test(html) && /lang-toggle/.test(js));
  assert.ok(/ArrowRight/.test(js) && /ArrowLeft/.test(js));
  assert.ok(/:focus-visible/.test(css));
  assert.ok(/@media \(prefers-reduced-motion: reduce\)/.test(css));
  assert.ok(/Noto Sans Devanagari/.test(css), 'Nepali-capable font stack in popup.css');
  assert.ok(/<html lang="en">/.test(html));
  assert.ok(/document\.documentElement\.lang = state\.lang/.test(js), 'document language follows the selected language');
  // Theme direction.
  assert.ok(/#050b18|#071126/.test(css) && /--emerald: #2ee6a6/.test(css) && /--amber: #f5a524/.test(css) && /--red: #ff4d5e/.test(css));
});

// ---------------------------------------------------------------- archive / distractions
test('distraction modules are archived and not referenced by the active build', function () {
  ['deepfake.js', 'password.js', 'fingerprint.js', 'monitors.js', 'page-hooks.js', 'warning.js', 'safebrowsing.js', 'virustotal.js', 'urlhaus.js', 'phishtank.js'].forEach(function (file) {
    assert.ok(exists('archive/v0/' + file), 'archived module present: ' + file);
  });
  for (const file of ['deepfake', 'password', 'fingerprint', 'monitors', 'page-hooks', 'safebrowsing', 'virustotal', 'urlhaus', 'phishtank']) {
    assert.ok(!exists(file + '.js'), 'distraction removed from the active root: ' + file + '.js');
  }
  const m = loadManifest();
  const allRefs = m.content_scripts[0].js.concat(m.background.service_worker, m.action.default_popup).join(' ');
  ['deepfake', 'password.js', 'fingerprint', 'monitors', 'page-hooks', 'safebrowsing', 'virustotal', 'urlhaus', 'phishtank'].forEach(function (word) {
    assert.ok(!allRefs.includes(word), 'manifest does not load ' + word);
  });
});

// ---------------------------------------------------------------- demo
test('offline demo: five fictional scenarios, same engine, no hardcoded verdicts, no scripts in pages', function () {
  const scenarios = ['legit-login.html', 'cashback-otp.html', 'password-reset.html', 'external-payment.html', 'nepali-telecom.html'];
  scenarios.forEach(function (file) {
    assert.ok(exists('demo/scenarios/' + file), 'scenario exists: ' + file);
    const html = read('demo/scenarios/' + file);
    assert.ok(!/<script/i.test(html), 'scenario page has no scripts and no hardcoded verdicts: ' + file);
    assert.ok(!/https?:\/\/(?!secure-verify\.demo|pay-portal\.demo|kyc-update\.demo|www\.w3\.org)/i.test(html.replace(/action="[^"]*"/g, '').replace(/<html[^>]*>/g, '')), 'scenario loads no external resources: ' + file);
  });
  const harness = read('demo/demo-harness.js');
  assert.ok(/SHIVAXIntentEngine\.analyzeContext\(context, \{[\s\S]*?includeDemoBrands: true/.test(harness), 'demo uses the shared engine with demo brands');
  assert.ok(/SHIVAXContextAnalyzer\.collectContext/.test(harness));
  assert.ok(!/score:\s*\d/.test(harness), 'demo does not hardcode scores');
  assert.ok(!/verdict:\s*'/.test(harness), 'demo does not hardcode verdicts');
  assert.ok(/SHIVAXInterventionUI\.open/.test(harness), 'demo uses the real intervention UI');
  assert.ok(/SHIVAXDestination\.renderFlowHTML/.test(harness));
  assert.ok(/event\.preventDefault|e\.preventDefault/.test(harness) && /submit/.test(harness), 'demo blocks form submission');
  const index = read('demo/index.html');
  assert.ok(/fictional brands/i.test(index));
  assert.ok(/<script\s+src="\.\.\/engine\/intent-engine\.js"/.test(index));
  assert.ok(/<script\s+src="\.\.\/engine\/intervention-ui\.js"/.test(index));
  assert.ok(!/<script[^>]+https?:/i.test(index), 'demo loads no remote scripts');
  // Demo brands are fictional .demo names.
  const cfg = read('engine/config.js');
  const demoBlock = cfg.slice(cfg.indexOf('DEMO_BRANDS'), cfg.indexOf('LIMITS:'));
  const domains = Array.from(demoBlock.matchAll(/domains:\s*\[([^\]]+)\]/g)).map(function (m) { return m[1]; }).join(' ');
  assert.ok(domains.includes('.demo'));
  assert.ok(!/\.(com|np|org|net)\b/.test(domains), 'demo brands are not real domains');
});
