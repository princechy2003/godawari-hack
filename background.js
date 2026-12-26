// TRUSTLENS Background Service Worker - v3.1
// Now with automatic, always-on per-navigation protection (ported from SecureBrowse):
// auto risk scoring on every page load, per-tab badges, system notifications for
// high-risk sites, dynamic tracker-blocking rules, and an IP/proxy check.

importScripts('config.js', 'utils.js', 'scanner.js', 'api.js');

// Create context menu on install
chrome.runtime.onInstalled.addListener(function() {
  chrome.contextMenus.create({ id: 'trustlens-scan', title: 'Analyze with TRUSTLENS', contexts: ['link'] });
  installBlockingRules();
});
chrome.runtime.onStartup.addListener(installBlockingRules);
chrome.storage.onChanged.addListener(function(c) {
  if (c.blockTrackers || c.httpsUpgrade) installBlockingRules();
});

// Handle context menu click
chrome.contextMenus.onClicked.addListener(function(info, tab) {
  if (info.menuItemId === 'trustlens-scan' && info.linkUrl) {
    chrome.storage.local.set({
      pendingScan: { url: info.linkUrl, timestamp: Date.now() }
    });
    var popupUrl = chrome.runtime.getURL('popup.html') + '?scan=' + encodeURIComponent(info.linkUrl);
    chrome.tabs.create({ url: popupUrl });
  }
});

// Badge management (tabId optional — omit for the legacy popup-driven global badge)
function setBadge(text, color, tabId) {
  var opts = { text: text };
  if (tabId) opts.tabId = tabId;
  chrome.action.setBadgeText(opts);
  var colorOpts = { color: color };
  if (tabId) colorOpts.tabId = tabId;
  chrome.action.setBadgeBackgroundColor(colorOpts);
}

function updateBadgeForScore(score, tabId) {
  if (score >= 75) {
    setBadge('\u2713', '#00ff88', tabId);
  } else if (score >= 50) {
    setBadge('!', '#ffb800', tabId);
  } else {
    setBadge('!', '#ff3b5c', tabId);
  }
}

// ---------------------------------------------------------------------------
// Automatic per-navigation risk analysis (mirrors SecureBrowse's analyzeTab)
// ---------------------------------------------------------------------------
var tabStates = {}; // tabId -> { url, riskResult, scanning, timestamp }

function isInternalUrl(url) {
  return !url || /^(chrome|chrome-extension|about|edge|brave|file|devtools):/.test(url);
}

function getAutoSettings() {
  return new Promise(function(resolve) {
    chrome.storage.local.get({ autoProtect: true, enableBackend: false }, resolve);
  });
}

async function fetchBackendAnalysis(url) {
  var data = await TrustLensAPI.analyzeURL(url);
  return data.available ? data : null;
}

async function analyzeTabAuto(tabId, url) {
  if (isInternalUrl(url)) {
    delete tabStates[tabId];
    chrome.action.setBadgeText({ tabId: tabId, text: '' });
    return;
  }

  var settings = await getAutoSettings();
  if (!settings.autoProtect) {
    chrome.action.setBadgeText({ tabId: tabId, text: '' });
    return;
  }

  tabStates[tabId] = { url: url, riskResult: null, scanning: true, timestamp: Date.now() };
  setBadge('\u2026', '#00d4ff', tabId);

  var urlAnalysis = TrustLensScanner.analyzeURL(url);
  var riskResult = TrustLensScanner.getWeightedScore(urlAnalysis, null, null);

  tabStates[tabId] = { url: url, riskResult: riskResult, scanning: false, timestamp: Date.now() };
  updateBadgeForScore(riskResult.score, tabId);
  pushTabState(tabId);
  notifyIfHighRisk(tabId, url, riskResult);

  // Non-blocking backend enrichment (Safe Browsing / PhishTank / URLhaus / SSL / WHOIS)
  if (settings.enableBackend) {
    var backendData = await fetchBackendAnalysis(url);
    if (backendData && tabStates[tabId] && tabStates[tabId].url === url) {
      var enriched = TrustLensScanner.getWeightedScore(urlAnalysis, null, backendData);
      tabStates[tabId] = { url: url, riskResult: enriched, scanning: false, timestamp: Date.now() };
      updateBadgeForScore(enriched.score, tabId);
      pushTabState(tabId);
      notifyIfHighRisk(tabId, url, enriched);
    }
  }
}

function pushTabState(tabId) {
  var state = tabStates[tabId];
  if (!state) return;
  try {
    chrome.tabs.sendMessage(tabId, { type: 'TAB_STATE_UPDATE', payload: state }).catch(function() {});
  } catch (e) { /* content script may not be ready yet */ }
}

var notifiedTabs = {};
function notifyIfHighRisk(tabId, url, riskResult) {
  if (riskResult.score >= 40) return;
  var key = tabId + '|' + url;
  if (notifiedTabs[key]) return;
  notifiedTabs[key] = true;
  try {
    var hostname = TrustLensUtils.extractDomain(url) || url;
    chrome.notifications.create('tl-risk-' + tabId + '-' + Date.now(), {
      type: 'basic',
      iconUrl: 'icons/icon48.png',
      title: '\u26A0 TRUSTLENS: High Risk Website',
      message: hostname + ' has a risk score of ' + riskResult.score + '/100. Use caution.',
      priority: 2
    });
  } catch (e) { /* notifications may be unavailable */ }
}

chrome.webNavigation.onCommitted.addListener(function(details) {
  if (details.frameId !== 0) return; // main frame only
  if (details.transitionQualifiers && details.transitionQualifiers.indexOf('server_redirect') !== -1) {
    chrome.storage.local.get({ tlEventLog: [] }, function(r) {
      var log = r.tlEventLog;
      log.unshift({ id: 'redir-' + Date.now(), timestamp: Date.now(), type: 'redirect', severity: 'low', action: 'warned', message: 'Server redirect detected on ' + details.url });
      if (log.length > 100) log.length = 100;
      chrome.storage.local.set({ tlEventLog: log });
    });
  }
  analyzeTabAuto(details.tabId, details.url);
});

chrome.webNavigation.onErrorOccurred.addListener(function(details) {
  if (details.frameId !== 0) return;
  delete tabStates[details.tabId];
  chrome.action.setBadgeText({ tabId: details.tabId, text: '' });
});

chrome.tabs.onRemoved.addListener(function(tabId) {
  delete tabStates[tabId];
});

// ---------------------------------------------------------------------------
// Dynamic tracker-blocking + HTTP\u2192HTTPS upgrade rules (SecureBrowse parity)
// ---------------------------------------------------------------------------
var TL_BLOCKED_TRACKER_DOMAINS = [
  'malicious-test.trustlens.demo',
  'malware-test.trustlens.demo',
  'evil-phishing.trustlens.demo',
  'google-analytics.com',
  'doubleclick.net',
  'scorecardresearch.com',
  'quantserve.com',
  'criteo.com',
  'taboola.com',
  'outbrain.com',
  'hotjar.com'
];

async function installBlockingRules() {
  var rules = TL_BLOCKED_TRACKER_DOMAINS.map(function(domain, i) {
    return {
      id: i + 100,
      priority: 1,
      action: { type: 'block' },
      condition: {
        urlFilter: '||' + domain + '^',
        resourceTypes: ['sub_frame', 'script', 'xmlhttprequest', 'image', 'other'],
        domainType: 'thirdParty'
      }
    };
  });

  var opts = await chrome.storage.local.get({ blockTrackers: false, httpsUpgrade: false });
  if (!opts.blockTrackers) rules = [];
  if (opts.httpsUpgrade) {
    rules.push({ id: 99, priority: 2, action: { type: 'upgradeScheme' },
      condition: { regexFilter: '^http://', resourceTypes: ['main_frame', 'sub_frame'] } });
    // local network devices and single-label hosts stay on HTTP
    rules.push({ id: 98, priority: 3, action: { type: 'allow' },
      condition: { regexFilter: '^http://(localhost|127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|[^/.:]+[:/])', resourceTypes: ['main_frame', 'sub_frame'] } });
  }

  try {
    var existing = await chrome.declarativeNetRequest.getDynamicRules();
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: existing.map(function(r) { return r.id; }),
      addRules: rules
    });
  } catch (e) {
    console.warn('[TRUSTLENS] Could not install blocking rules:', e);
  }
}

// Warning interstitial
function injectWarning(tabId, score, reasons, url) {
  var reasonText = reasons.slice(0, 5).join('||');
  var warningUrl = chrome.runtime.getURL('warning.html') +
    '?score=' + encodeURIComponent(score) +
    '&reasons=' + encodeURIComponent(reasonText) +
    '&url=' + encodeURIComponent(url || '');
  chrome.tabs.update(tabId, { url: warningUrl });
}

// ---- HIBP Password Breach Check (k-anonymity) ----
async function checkHIBP(prefix, suffix) {
  try {
    var response = await fetch('https://api.pwnedpasswords.com/range/' + prefix, {
      headers: {
        'User-Agent': 'TRUSTLENS/3.0',
        'Add-Padding': 'true'
      }
    });
    if (!response.ok) return { pwned: null, error: true };
    var text = await response.text();
    var lines = text.split('\n');
    for (var i = 0; i < lines.length; i++) {
      var parts = lines[i].split(':');
      if (parts[0].trim() === suffix) {
        return { pwned: true, count: parseInt(parts[1].trim(), 10) };
      }
    }
    return { pwned: false, count: 0 };
  } catch (e) {
    return { pwned: null, error: true };
  }
}

// Handle messages
chrome.runtime.onMessage.addListener(function(message, sender, sendResponse) {
  if (message.type === 'GET_TAB_INFO') {
    chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
      if (tabs && tabs[0]) {
        sendResponse({
          success: true,
          tab: { url: tabs[0].url, title: tabs[0].title, id: tabs[0].id }
        });
      } else {
        sendResponse({ success: false, error: 'No active tab' });
      }
    });
    return true;
  }

  if (message.type === 'ANALYZE_PAGE_IN_TAB') {
    chrome.tabs.sendMessage(message.tabId, { type: 'ANALYZE_PAGE' }, function(response) {
      if (chrome.runtime.lastError) {
        sendResponse({ success: false, error: chrome.runtime.lastError.message });
      } else {
        sendResponse(response);
      }
    });
    return true;
  }

  if (message.type === 'UPDATE_BADGE') {
    updateBadgeForScore(message.score);
    sendResponse({ success: true });
    return true;
  }

  if (message.type === 'INJECT_WARNING') {
    injectWarning(message.tabId, message.score, message.reasons, message.url);
    sendResponse({ success: true });
    return true;
  }

  if (message.type === 'SAVE_SCAN_RESULT') {
    chrome.storage.local.get({ scanHistory: [] }, function(result) {
      var history = result.scanHistory;
      history.unshift(message.data);
      if (history.length > 50) history.length = 50;
      chrome.storage.local.set({ scanHistory: history });
      sendResponse({ success: true });
    });
    return true;
  }

  if (message.type === 'GET_SCAN_HISTORY') {
    chrome.storage.local.get({ scanHistory: [] }, function(result) {
      sendResponse({ success: true, history: result.scanHistory });
    });
    return true;
  }

  if (message.type === 'CLEAR_HISTORY') {
    chrome.storage.local.set({ scanHistory: [] });
    sendResponse({ success: true });
    return true;
  }

  // ---- HIBP Check ----
  if (message.type === 'CHECK_HIBP') {
    checkHIBP(message.prefix, message.suffix).then(function(result) {
      sendResponse(result);
    });
    return true;
  }

  // ---- Deepfake scan forwarding ----
  if (message.type === 'SCAN_DEEPFAKE_IN_TAB') {
    chrome.tabs.sendMessage(message.tabId, { type: 'SCAN_DEEPFAKE' }, function(response) {
      if (chrome.runtime.lastError) {
        sendResponse({ success: false, error: chrome.runtime.lastError.message });
      } else {
        sendResponse(response);
      }
    });
    return true;
  }

  // ---- Password analysis forwarding ----
  if (message.type === 'ANALYZE_PASSWORDS_IN_TAB') {
    chrome.tabs.sendMessage(message.tabId, { type: 'ANALYZE_PASSWORDS' }, function(response) {
      if (chrome.runtime.lastError) {
        sendResponse({ success: false, error: chrome.runtime.lastError.message });
      } else {
        sendResponse(response);
      }
    });
    return true;
  }

  // ---- Automatic per-tab risk state (requested by monitors.js and popup.js) ----
  if (message.type === 'GET_TAB_STATE') {
    var reqTabId = message.tabId || (sender.tab && sender.tab.id);
    sendResponse(reqTabId ? (tabStates[reqTabId] || null) : null);
    return true;
  }

  // ---- Security events reported by monitors.js (clipboard, permission, script, etc.) ----
  if (message.type === 'CONTENT_SECURITY_EVENT') {
    var evt = message.payload && message.payload.event;
    if (evt) {
      chrome.storage.local.get({ tlEventLog: [] }, function(r) {
        var log = r.tlEventLog;
        log.unshift(evt);
        if (log.length > 100) log.length = 100;
        chrome.storage.local.set({ tlEventLog: log });
      });
          }
    sendResponse({ success: true });
    return true;
  }

  if (message.type === 'GET_EVENT_LOG') {
    chrome.storage.local.get({ tlEventLog: [] }, function(r) { sendResponse(r.tlEventLog); });
    return true;
  }

  if (message.type === 'CLEAR_EVENT_LOG') {
    chrome.storage.local.set({ tlEventLog: [] }, function() { sendResponse({ success: true }); });
    return true;
  }


});
