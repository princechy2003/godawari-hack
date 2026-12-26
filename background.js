// SHIVAX background service worker.
// Automatic per-navigation URL scan, per-tab badge, optional backend enrichment,
// and validated message handling. Page scripts can never call these actions.
importScripts('engine/utils.js', 'engine/config.js', 'engine/scanner.js', 'api.js');

const tabStates = {};        // tabId -> state
const notified = {};         // dedupe notifications
const MAX_PAGE_STRING = 200;
const ALLOWED_LEVELS = ['low', 'caution', 'high', 'critical'];
const ALLOWED_KINDS = ['scan', 'replay'];
const ALLOWED_INTENTS = [
  'receive_money', 'claim_cashback', 'login', 'make_payment', 'reset_password',
  'register_device', 'update_kyc', 'claim_prize', 'request_refund', 'uncertain', 'other'
];

function isInternalUrl(url) {
  return !url || /^(chrome|chrome-extension|edge|about|brave|file|devtools|data|view-source|moz-extension):/i.test(url);
}

function isExtensionSender(sender) {
  return !!(sender && sender.id === chrome.runtime.id);
}

function isExtensionPage(sender) {
  if (!isExtensionSender(sender)) return false;
  if (!sender.tab) return true;
  // Our popup (or another SHIVAX page) opened in a normal tab is still our own UI.
  // Content scripts run in web pages, so their sender.url is never chrome-extension://.
  try { return !!sender.url && sender.url.indexOf(chrome.runtime.getURL('')) === 0; } catch (e) { return false; }
}

function getSettings() {
  return new Promise(function (resolve) {
    chrome.storage.local.get({
      autoProtect: true,
      showAlerts: true,
      enableBackend: false,
      language: 'en',
      historyEnabled: false
    }, resolve);
  });
}

function setBadge(tabId, text, color) {
  try {
    chrome.action.setBadgeText({ tabId: tabId, text: text });
    if (color) chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: color });
  } catch (e) {}
}

function updateBadgeForRisk(tabId, risk) {
  if (!risk) { setBadge(tabId, '', '#000000'); return; }
  const level = risk.level;
  if (level === 'low') setBadge(tabId, '\u2713', '#0f9d76');
  else if (level === 'caution') setBadge(tabId, '!', '#c8820f');
  else if (level === 'high') setBadge(tabId, '!!', '#e0621f');
  else setBadge(tabId, '\u2715', '#d9364a');
}

function pushTabState(tabId) {
  const state = tabStates[tabId];
  if (!state) return;
  try {
    const p = chrome.tabs.sendMessage(tabId, { type: 'TAB_STATE_UPDATE', payload: publicState(state) });
    if (p && p.catch) p.catch(function () {});
  } catch (e) { /* content script may not be ready */ }
}

function publicState(state) {
  return {
    tabId: state.tabId,
    url: state.url,
    domain: state.domain,
    risk: state.risk,
    scanning: state.scanning,
    backendStatus: state.backendStatus,
    updatedAt: state.updatedAt
  };
}

function notifyIfRisky(tabId, url, risk, domain, language) {
  if (!risk || (risk.level !== 'high' && risk.level !== 'critical')) return;
  const key = tabId + '|' + url + '|' + risk.level;
  if (notified[key]) return;
  notified[key] = true;
  try {
    const ne = language === 'ne';
    const title = ne ? 'SHIVAX: \u092e\u093e\u0930\u094d\u0915\u093e \u0909\u091a\u094d\u091a \u091c\u094b\u0916\u093f\u092e' : 'SHIVAX: High risk website';
    const message = ne
      ? (domain || url) + ' \u0915\u094b \u091c\u094b\u0916\u093f\u092e \u0938\u094d\u0915\u094b\u0930 ' + risk.score + '/100 \u0939\u094b\u0964 \u092a\u0947\u091c \u0916\u094b\u0932\u0947\u0930 \u0939\u0947\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      : (domain || url) + ' has a risk score of ' + risk.score + '/100. Open the page to review before you type anything.';
    chrome.notifications.create('shivax-risk-' + tabId + '-' + Date.now(), {
      type: 'basic',
      iconUrl: 'icons/icon128.png',
      title: title,
      message: message,
      priority: 2
    }, function () {});
  } catch (e) {}
}

function buildRiskForTab(state) {
  const pageSummary = state.pageSummary || null;
  const input = {
    url: state.url,
    urlAnalysis: state.urlAnalysis,
    pageAnalysis: pageSummary ? pageSummary.pageAnalysis : null,
    manipulation: pageSummary ? pageSummary.manipulation : null,
    intent: pageSummary ? pageSummary.intent : null,
    ai: pageSummary ? pageSummary.ai : null,
    backend: state.backendData || null
  };
  return SHIVAXScanner.getRiskScore(input);
}

async function analyzeTab(tabId, url) {
  if (isInternalUrl(url)) {
    delete tabStates[tabId];
    setBadge(tabId, '', '#000000');
    return;
  }
  const settings = await getSettings();
  if (!settings.autoProtect) {
    delete tabStates[tabId];
    setBadge(tabId, '', '#000000');
    return;
  }

  const urlAnalysis = SHIVAXScanner.analyzeURL(url);
  const state = {
    tabId: tabId,
    url: url,
    domain: SHIVAXUtils.extractDomain(url) || '',
    urlAnalysis: urlAnalysis,
    pageSummary: null,
    backendData: null,
    backendStatus: { enabled: !!settings.enableBackend, available: null, reason: null },
    risk: null,
    scanning: true,
    updatedAt: Date.now()
  };
  tabStates[tabId] = state;
  setBadge(tabId, '\u2026', '#3b6cf6');

  state.risk = buildRiskForTab(state);
  state.scanning = false;
  state.updatedAt = Date.now();
  updateBadgeForRisk(tabId, state.risk);
  pushTabState(tabId);
  notifyIfRisky(tabId, url, state.risk, state.domain, settings.language);

  if (settings.enableBackend) {
    let backend = null;
    try {
      backend = await SHIVAXAPI.analyzeURL(url);
    } catch (e) {
      backend = { available: false, reason: 'Backend request failed' };
    }
    const current = tabStates[tabId];
    if (!current || current.url !== url) return;
    if (backend && backend.available) {
      current.backendData = backend;
      current.backendStatus = { enabled: true, available: true, reason: null };
    } else {
      current.backendData = null;
      current.backendStatus = { enabled: true, available: false, reason: (backend && (backend.reason || backend.error)) || 'Backend not reachable' };
    }
    current.risk = buildRiskForTab(current);
    current.updatedAt = Date.now();
    updateBadgeForRisk(tabId, current.risk);
    pushTabState(tabId);
    const latest = await getSettings();
    notifyIfRisky(tabId, url, current.risk, current.domain, latest.language);
  }
}

function clampStr(v, max) {
  return typeof v === 'string' ? v.slice(0, max) : '';
}
function clampNum(v, min, max, fallback) {
  const n = Number(v);
  if (!isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}
function clampArr(v, max) {
  return Array.isArray(v) ? v.slice(0, max) : [];
}

// Validate the page summary sent by our own content script. Page data is untrusted input.
function sanitizePageSummary(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const p = payload.pageAnalysis && typeof payload.pageAnalysis === 'object' ? payload.pageAnalysis : {};
  const pageAnalysis = {
    supported: true,
    title: clampStr(p.title, 200),
    hasPasswordField: !!p.hasPasswordField,
    hasEmailField: !!p.hasEmailField,
    hasPaymentField: !!p.hasPaymentField,
    hasLoginForm: !!p.hasLoginForm,
    formCount: clampNum(p.formCount, 0, 500, 0),
    hiddenIframes: clampArr(p.hiddenIframes, 10).map(function (x) { return { src: clampStr(x && x.src, 200) }; }),
    obfuscatedJS: clampArr(p.obfuscatedJS, 10).map(function (x) { return clampStr(x, 80); }),
    externalFormActions: clampArr(p.externalFormActions, 10).map(function (x) { return { action: clampStr(x && x.action, 200), target: clampStr(x && x.target, 200), method: clampStr(x && x.method, 10) }; }),
    clipboardHijack: !!p.clipboardHijack,
    cryptoMiners: clampArr(p.cryptoMiners, 10).map(function (x) { return clampStr(x, 50); }),
    dataExfil: clampArr(p.dataExfil, 10).map(function (x) { return clampStr(x, 50); }),
    fakeSecurityBadges: clampArr(p.fakeSecurityBadges, 10).map(function (x) { return clampStr(x, 60); }),
    overlayElements: clampNum(p.overlayElements, 0, 1000, 0),
    baseTagHijack: !!p.baseTagHijack,
    suspiciousRedirects: clampArr(p.suspiciousRedirects, 10).map(function (x) { return { type: clampStr(x && x.type, 30), target: clampStr(x && x.target, 200), targetHost: clampStr(x && x.targetHost, 200) }; }),
    cryptoWalletRequests: clampArr(p.cryptoWalletRequests, 10).map(function (x) { return clampStr(x, 80); }),
    keypressLoggers: clampNum(p.keypressLoggers, 0, 10000, 0),
    brandMismatch: p.brandMismatch && typeof p.brandMismatch === 'object' ? {
      type: clampStr(p.brandMismatch.type, 40),
      brand: clampStr(p.brandMismatch.brand, 80),
      domain: clampStr(p.brandMismatch.domain, 200),
      severity: clampStr(p.brandMismatch.severity, 20),
      message: clampStr(p.brandMismatch.message, 300),
      messageNe: clampStr(p.brandMismatch.messageNe, 400)
    } : null
  };

  const m = payload.manipulation && typeof payload.manipulation === 'object' ? payload.manipulation : null;
  const manipulation = m ? {
    score: clampNum(m.score, 0, 30, 0),
    categories: clampArr(m.categories, 12).map(function (c) {
      return {
        id: clampStr(c && c.id, 50),
        label: clampStr(c && c.label, 80),
        labelNe: clampStr(c && c.labelNe, 120),
        weight: clampNum(c && c.weight, 0, 10, 0),
        explanationEn: clampStr(c && c.explanationEn, 300)
      };
    })
  } : null;

  const it = payload.intent && typeof payload.intent === 'object' ? payload.intent : null;
  const intent = it ? {
    riskIndicators: clampArr(it.riskIndicators, 10).map(function (r) {
      return {
        id: clampStr(r && r.id, 50),
        points: clampNum(r && r.points, 0, 50, 0),
        label: clampStr(r && r.label, 160),
        labelNe: clampStr(r && r.labelNe, 200),
        explanation: clampStr(r && r.explanation, 400)
      };
    }),
    authorization: it.authorization && typeof it.authorization === 'object' ? {
      verdict: ['ok', 'unclear', 'caution', 'high', 'critical'].indexOf(it.authorization.verdict) !== -1 ? it.authorization.verdict : 'unclear',
      serious: !!it.authorization.serious,
      established: !!it.authorization.established,
      otpEstablished: !!it.authorization.otpEstablished
    } : null
  } : null;

  const a = payload.ai && typeof payload.ai === 'object' ? payload.ai : null;
  const ai = a ? {
    available: !!a.available,
    probability: clampNum(a.probability, 0, 1, 0),
    label: clampStr(a.label, 30),
    modelVersion: clampStr(a.modelVersion, 20)
  } : null;

  return { pageAnalysis: pageAnalysis, manipulation: manipulation, intent: intent, ai: ai };
}

// ---- Message router ----
chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
  if (!message || typeof message !== 'object' || typeof message.type !== 'string') return false;
  if (!isExtensionSender(sender)) {
    sendResponse({ success: false, error: 'Unauthorized sender' });
    return false;
  }

  switch (message.type) {
    case 'GET_TAB_INFO': {
      if (!isExtensionPage(sender)) { sendResponse({ success: false, error: 'Forbidden' }); return false; }
      const reply = function (tab) {
        if (tab && tab.url) {
          sendResponse({ success: true, tab: { url: tab.url, title: tab.title, id: tab.id } });
        } else {
          sendResponse({ success: false, error: 'No active tab' });
        }
      };
      // Toolbar popup: sender.tab is undefined, so use the active tab of the current window.
      // Host permissions make the URL available for http(s) tabs; restricted pages arrive without a URL.
      if (!sender.tab) {
        chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
          reply(tabs && tabs[0] ? tabs[0] : null);
        });
        return true;
      }
      // SHIVAX page opened in a normal tab: the active tab is that extension page, and its URL
      // is hidden without the "tabs" permission. Use the most recently used web page instead.
      chrome.tabs.query({ currentWindow: true }, function (all) {
        const pages = (all || []).filter(function (t) { return /^https?:/i.test(t.url || ''); });
        pages.sort(function (a, b) { return (b.lastAccessed || 0) - (a.lastAccessed || 0); });
        reply(pages[0] || null);
      });
      return true;
    }

    case 'ANALYZE_PAGE_IN_TAB': {
      if (!isExtensionPage(sender)) { sendResponse({ success: false, error: 'Forbidden' }); return false; }
      const tabId = Number(message.tabId);
      if (!Number.isInteger(tabId)) { sendResponse({ success: false, error: 'Invalid tab' }); return false; }
      chrome.tabs.sendMessage(tabId, { type: 'ANALYZE_PAGE' }, function (response) {
        if (chrome.runtime.lastError) sendResponse({ success: false, error: chrome.runtime.lastError.message });
        else sendResponse(response || { success: false, error: 'No response' });
      });
      return true;
    }

    case 'REQUEST_OPEN_REPLAY': {
      if (!isExtensionPage(sender)) { sendResponse({ success: false, error: 'Forbidden' }); return false; }
      const tabId = Number(message.tabId);
      if (!Number.isInteger(tabId)) { sendResponse({ success: false, error: 'Invalid tab' }); return false; }
      chrome.tabs.sendMessage(tabId, { type: 'SHIVAX_OPEN_REPLAY' }, function (response) {
        if (chrome.runtime.lastError) sendResponse({ success: false, error: chrome.runtime.lastError.message });
        else sendResponse(response || { success: true });
      });
      return true;
    }

    case 'GET_TAB_STATE': {
      let tabId;
      if (sender.tab) tabId = sender.tab.id;
      else if (isExtensionPage(sender)) tabId = Number(message.tabId);
      if (!Number.isInteger(tabId)) { sendResponse(null); return false; }
      const st = tabStates[tabId];
      sendResponse(st ? publicState(st) : null);
      return false;
    }

    case 'PAGE_CONTEXT_SCAN': {
      if (!sender.tab) { sendResponse({ success: false, error: 'Forbidden' }); return false; }
      const tabId = sender.tab.id;
      const state = tabStates[tabId];
      if (!state) { sendResponse({ success: false, error: 'Tab not tracked' }); return false; }
      const summary = sanitizePageSummary(message.payload);
      if (!summary) { sendResponse({ success: false, error: 'Invalid payload' }); return false; }
      state.pageSummary = summary;
      state.risk = buildRiskForTab(state);
      state.updatedAt = Date.now();
      updateBadgeForRisk(tabId, state.risk);
      pushTabState(tabId);
      getSettings().then(function (settings) {
        notifyIfRisky(tabId, state.url, state.risk, state.domain, settings.language);
      });
      sendResponse({ success: true, risk: state.risk });
      return false;
    }

    case 'SAVE_HISTORY': {
      const d = message.data && typeof message.data === 'object' ? message.data : null;
      if (!d) { sendResponse({ success: false, error: 'Invalid entry' }); return false; }
      const entry = {
        domain: clampStr(d.domain, 200).replace(/[^a-z0-9.\-:\[\]]/gi, ''),
        score: clampNum(d.score, 0, 100, 0),
        level: ALLOWED_LEVELS.indexOf(d.level) !== -1 ? d.level : 'low',
        intentId: ALLOWED_INTENTS.indexOf(d.intentId) !== -1 ? d.intentId : 'uncertain',
        kind: ALLOWED_KINDS.indexOf(d.kind) !== -1 ? d.kind : 'scan',
        timestamp: Date.now()
      };
      if (sender.tab && sender.tab.url) {
        const senderDomain = SHIVAXUtils.extractDomain(sender.tab.url);
        if (senderDomain && entry.domain !== senderDomain) entry.domain = senderDomain;
      }
      chrome.storage.local.get({ historyEnabled: false, history: [] }, function (r) {
        if (!r.historyEnabled) { sendResponse({ success: true, saved: false, reason: 'History is off (opt-in)' }); return; }
        const history = Array.isArray(r.history) ? r.history : [];
        history.unshift(entry);
        if (history.length > SHIVAXConfig.LIMITS.maxHistory) history.length = SHIVAXConfig.LIMITS.maxHistory;
        chrome.storage.local.set({ history: history }, function () { sendResponse({ success: true, saved: true }); });
      });
      return true;
    }

    case 'GET_HISTORY': {
      if (!isExtensionPage(sender)) { sendResponse({ success: false, error: 'Forbidden' }); return false; }
      chrome.storage.local.get({ history: [], historyEnabled: false }, function (r) {
        sendResponse({ success: true, history: Array.isArray(r.history) ? r.history : [], enabled: !!r.historyEnabled });
      });
      return true;
    }

    case 'CLEAR_HISTORY': {
      if (!isExtensionPage(sender)) { sendResponse({ success: false, error: 'Forbidden' }); return false; }
      chrome.storage.local.set({ history: [] }, function () { sendResponse({ success: true }); });
      return true;
    }

    default:
      return false;
  }
});

// ---- Automatic navigation scan ----
chrome.webNavigation.onCommitted.addListener(function (details) {
  if (details.frameId !== 0) return;
  analyzeTab(details.tabId, details.url);
});

chrome.webNavigation.onErrorOccurred.addListener(function (details) {
  if (details.frameId !== 0) return;
  delete tabStates[details.tabId];
  setBadge(details.tabId, '', '#000000');
});

chrome.tabs.onRemoved.addListener(function (tabId) {
  delete tabStates[tabId];
});

chrome.storage.onChanged.addListener(function (changes) {
  if (changes.autoProtect || changes.enableBackend) {
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      if (tabs && tabs[0] && !isInternalUrl(tabs[0].url)) analyzeTab(tabs[0].id, tabs[0].url);
    });
  }
});

chrome.runtime.onInstalled.addListener(function () {
  // Defaults are read lazily; nothing to install.
});
