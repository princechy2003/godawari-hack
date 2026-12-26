// SHIVAX content script.
// Automatic page-level scanning, shared runtime state, automatic page warnings,
// voice alerts, and the ANALYZE_PAGE responder for the popup.
// It never reads input values and never sends sensitive content to the background.
(function () {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  if (typeof chrome === 'undefined' || !chrome.runtime) return;

  const runtime = (typeof globalThis !== 'undefined' ? globalThis : window).SHIVAXRuntime = {
    settings: {
      autoProtect: true,
      showAlerts: true,
      intentFirewallEnabled: true,
      beforeTypeProtection: true,
      submitReviewEnabled: true,
      language: 'en',
      voiceMuted: false,
      voiceMode: 'warning-only',
      voiceSiteSummary: false,
      enableBackend: false,
      historyEnabled: false
    },
    lastAnalysis: null,
    lastRisk: null,
    lastContext: null,
    tabRisk: null,
    tabUrl: location.href,
    lastScanAt: 0
  };

  let scanTimer = null;
  let rescanCount = 0;
  let observer = null;
  let observerStopTimer = null;
  let observerStopped = false;
  let lastBackgroundRisk = null;

  function loadSettings(cb) {
    try {
      chrome.storage.local.get({
        autoProtect: true,
        showAlerts: true,
        intentFirewallEnabled: true,
        beforeTypeProtection: true,
        submitReviewEnabled: true,
        language: 'en',
        voiceMuted: false,
        voiceMode: 'warning-only',
        voiceSiteSummary: false,
        enableBackend: false,
        historyEnabled: false
      }, function (r) {
        runtime.settings = r;
        if (typeof SHIVAXVoice !== 'undefined') {
          SHIVAXVoice.configure({
            muted: !!r.voiceMuted,
            language: r.language,
            mode: r.voiceMode,
            siteSummary: !!r.voiceSiteSummary,
            audioBase: ''
          });
        }
        if (cb) cb(r);
      });
    } catch (e) { if (cb) cb(runtime.settings); }
  }

  chrome.storage.onChanged.addListener(function (changes) {
    const keys = Object.keys(changes);
    let relevant = false;
    keys.forEach(function (k) { if (k in runtime.settings) relevant = true; });
    if (!relevant) return;
    loadSettings(function (s) {
      if (changes.showAlerts && !s.showAlerts && typeof SHIVAXInterventionUI !== 'undefined') SHIVAXInterventionUI.hidePageWarning();
      if (changes.autoProtect && !s.autoProtect && typeof SHIVAXInterventionUI !== 'undefined') SHIVAXInterventionUI.hidePageWarning();
      if (changes.language) {
        // Re-render an open warning is not required; new messages use the new language.
      }
    });
  });

  function isOwnHost(node) {
    if (!node || node.nodeType !== 1) return false;
    return node.id === 'shivax-ui-host' || node.id === 'shivax-page-warning-host';
  }

  function getRiskForDisplay() {
    // Background risk can include optional backend results for the same URL.
    if (lastBackgroundRisk && runtime.tabUrl === location.href) return lastBackgroundRisk;
    return runtime.lastRisk;
  }

  function pageLabel() {
    return document.title ? SHIVAXUtils.truncate(document.title, 80) : location.hostname;
  }

  function showWarningForCurrentRisk() {
    if (typeof SHIVAXInterventionUI === 'undefined') return;
    const settings = runtime.settings;
    if (!settings.autoProtect || !settings.showAlerts) return;
    const risk = getRiskForDisplay();
    if (!risk || risk.level === 'low') return;
    if (SHIVAXInterventionUI.isOpen()) return;
    SHIVAXInterventionUI.showPageWarning({
      risk: risk,
      analysis: runtime.lastAnalysis,
      lang: settings.language,
      onReview: function () {
        openReview('review');
      },
      onLeave: function () {
        try {
          if (history.length > 1) history.back();
          else location.href = 'about:blank';
        } catch (e) {}
      }
    });
  }

  function getActiveAnalysis(selection) {
    selection = selection || {};
    const context = SHIVAXContextAnalyzer.collectContext({ doc: document, loc: window.location });
    const analysis = SHIVAXIntentEngine.analyzeContext(context, {
      userIntentId: selection.intentId || null,
      otpPurposeId: selection.otpPurposeId || null,
      includeDemoBrands: false
    });
    runtime.lastContext = context;
    runtime.lastAnalysis = analysis;
    runtime.lastRisk = analysis.risk;
    runtime.lastScanAt = Date.now();
    return analysis;
  }

  function summarizeForBackground(analysis) {
    return {
      pageAnalysis: analysis.pageAnalysis,
      manipulation: {
        score: analysis.manipulation.score,
        categories: analysis.manipulation.categories.map(function (c) {
          return { id: c.id, label: c.label, labelNe: c.labelNe, weight: c.weight, explanationEn: c.explanationEn };
        })
      },
      intent: {
        riskIndicators: analysis.intentAnalysis.riskIndicators,
        authorization: {
          verdict: analysis.authorization.verdict,
          serious: analysis.authorization.serious,
          established: analysis.authorization.established,
          otpEstablished: analysis.authorization.otpEstablished
        }
      },
      ai: analysis.ai && analysis.ai.available ? {
        available: true,
        probability: analysis.ai.probability,
        label: analysis.ai.label,
        modelVersion: analysis.ai.modelVersion
      } : (analysis.ai ? { available: false, label: '', modelVersion: '' } : null)
    };
  }

  function saveHistory(kind) {
    if (!runtime.settings.historyEnabled || !runtime.lastAnalysis) return;
    const ia = runtime.lastAnalysis.intentAnalysis;
    try {
      chrome.runtime.sendMessage({
        type: 'SAVE_HISTORY',
        data: {
          domain: location.hostname,
          score: runtime.lastAnalysis.risk.score,
          level: runtime.lastAnalysis.risk.level,
          intentId: (ia.intent && ia.intent.expectedId) || 'uncertain',
          kind: kind
        }
      }, function () { void chrome.runtime.lastError; });
    } catch (e) {}
  }

  function openReview(mode) {
    if (typeof SHIVAXInterventionUI === 'undefined') return;
    const analysis = runtime.lastAnalysis || getActiveAnalysis();
    SHIVAXInterventionUI.open({
      mode: mode || 'review',
      analysis: analysis,
      risk: getRiskForDisplay() && getRiskForDisplay().level !== undefined ? getRiskForDisplay() : analysis.risk,
      destination: analysis.destination,
      lang: runtime.settings.language,
      recompute: function (sel) {
        const updated = getActiveAnalysis(sel);
        return { analysis: updated, risk: updated.risk, destination: updated.destination };
      },
      callbacks: {
        onClose: function () { showWarningForCurrentRisk(); },
        onCancel: function (reason) {
          if (reason === 'return-to-safety') {
            try {
              if (history.length > 1) history.back();
              else location.href = 'about:blank';
            } catch (e) {}
          }
        }
      }
    });
  }

  function autoSpeak(analysis) {
    if (typeof SHIVAXVoice === 'undefined') return;
    const settings = runtime.settings;
    const risk = analysis.risk;
    const ia = analysis.intentAnalysis;
    const host = location.hostname;
    if (analysis.authorization.serious && analysis.authorization.voice) {
      SHIVAXVoice.speak({
        key: 'auto:' + host + ':' + risk.level + ':' + (ia.intent.expectedId || '') + ':mismatch',
        en: analysis.authorization.voice.en,
        ne: analysis.authorization.voice.ne,
        type: 'mismatch',
        lang: settings.language
      });
      return;
    }
    if (risk.level === 'high' || risk.level === 'critical') {
      const voice = ia.voice || {
        en: risk.band.label + '. Risk score ' + risk.score + ' out of 100. ' + risk.recommendedAction.en,
        ne: risk.band.labelNe + '। जोखिम स्कोर ' + risk.score + '/100। ' + risk.recommendedAction.ne
      };
      SHIVAXVoice.speak({
        key: 'auto:' + host + ':' + risk.level + ':' + (ia.intent.expectedId || ''),
        en: voice.en,
        ne: voice.ne,
        type: 'warning',
        lang: settings.language
      });
    } else if (settings.voiceSiteSummary && settings.voiceMode === 'every-site' && risk.level === 'low') {
      SHIVAXVoice.speak({
        key: 'summary:' + host + ':' + risk.level,
        en: 'SHIVAX checked ' + host + '. ' + risk.band.label + ', risk score ' + risk.score + ' out of 100. Check the address before you enter anything.',
        ne: 'SHIVAX ले ' + host + ' जाँच गर्‍यो। ' + risk.band.labelNe + ', जोखिम स्कोर ' + risk.score + '/100। केही लेख्नु अघि ठेगाना जाँच्नुहोस्।',
        type: 'site-summary',
        lang: settings.language
      });
    }
  }

  function runAutoScan() {
    if (!runtime.settings.autoProtect) return;
    if (typeof SHIVAXIntentEngine === 'undefined') return;
    try {
      const analysis = getActiveAnalysis();
      const summary = summarizeForBackground(analysis);
      try {
        chrome.runtime.sendMessage({ type: 'PAGE_CONTEXT_SCAN', payload: summary }, function (resp) {
          void chrome.runtime.lastError;
          if (resp && resp.success && resp.risk) {
            lastBackgroundRisk = resp.risk;
            runtime.tabRisk = resp.risk;
            showWarningForCurrentRisk();
          }
        });
      } catch (e) {}
      autoSpeak(analysis);
      showWarningForCurrentRisk();
    } catch (e) { /* never break the page */ }
  }

  function scheduleAutoScan(delay) {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(function () {
      scanTimer = null;
      runAutoScan();
    }, delay === undefined ? 450 : delay);
  }

  // Bounded DOM observation for dynamically generated forms.
  function startObserver() {
    if (observerStopped || typeof MutationObserver === 'undefined' || !document.documentElement) return;
    observer = new MutationObserver(function (mutations) {
      for (let i = 0; i < mutations.length; i++) {
        const m = mutations[i];
        if (m.type !== 'childList') continue;
        for (let j = 0; j < m.addedNodes.length; j++) {
          const node = m.addedNodes[j];
          if (!node || node.nodeType !== 1) continue;
          if (isOwnHost(node)) continue;
          if (node.tagName === 'FORM' || node.tagName === 'INPUT' || node.tagName === 'BUTTON' || node.tagName === 'SELECT' || node.querySelector && node.querySelector('form, input, button, select')) {
            if (rescanCount < 8 && !SHIVAXInterventionUI.isOpen()) {
              rescanCount++;
              scheduleAutoScan(700);
            }
            return;
          }
        }
      }
    });
    try {
      observer.observe(document.documentElement, { childList: true, subtree: true });
    } catch (e) {}
    observerStopTimer = setTimeout(function () {
      if (observer) { try { observer.disconnect(); } catch (e) {} observer = null; }
      observerStopped = true;
    }, 60000);
  }

  // Background pushes merged risk (URL + optional backend + page summary).
  chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
    if (!message || typeof message !== 'object') return;
    if (message.type === 'TAB_STATE_UPDATE' && message.payload) {
      const payload = message.payload;
      if (payload.url === location.href && payload.risk) {
        lastBackgroundRisk = payload.risk;
        runtime.tabRisk = payload.risk;
        showWarningForCurrentRisk();
      }
      return;
    }
    if (message.type === 'ANALYZE_PAGE') {
      try {
        const context = SHIVAXContextAnalyzer.collectContext({ doc: document, loc: window.location });
        const analysis = SHIVAXIntentEngine.analyzeContext(context, { includeDemoBrands: false });
        runtime.lastContext = context;
        runtime.lastAnalysis = analysis;
        runtime.lastRisk = analysis.risk;
        runtime.lastScanAt = Date.now();
        sendResponse({ success: true, context: context, analysis: analysis });
      } catch (err) {
        sendResponse({ success: false, error: err && err.message ? err.message : 'Analysis failed' });
      }
      return true;
    }
    if (message.type === 'SHIVAX_OPEN_REPLAY') {
      try {
        if (typeof SHIVAXInterventionUI === 'undefined') { sendResponse({ success: false, error: 'UI not ready' }); return true; }
        const analysis = runtime.lastAnalysis || getActiveAnalysis();
        saveHistory('replay');
        SHIVAXInterventionUI.hidePageWarning();
        SHIVAXInterventionUI.open({
          mode: 'replay',
          analysis: analysis,
          risk: analysis.risk,
          destination: analysis.destination,
          lang: runtime.settings.language,
          recompute: function (sel) {
            const updated = getActiveAnalysis(sel);
            return { analysis: updated, risk: updated.risk, destination: updated.destination };
          },
          callbacks: {
            onClose: function () { showWarningForCurrentRisk(); },
            onCancel: function () {
              if (history.length > 1) history.back();
            }
          }
        });
        sendResponse({ success: true });
      } catch (err) {
        sendResponse({ success: false, error: err && err.message ? err.message : 'Could not open replay' });
      }
      return true;
    }
  });

  // Ask for current tab state (covers a race where the push arrives before this script loads).
  try {
    chrome.runtime.sendMessage({ type: 'GET_TAB_STATE' }, function (state) {
      void chrome.runtime.lastError;
      if (state && state.risk && state.url === location.href) {
        lastBackgroundRisk = state.risk;
        runtime.tabRisk = state.risk;
        showWarningForCurrentRisk();
      }
    });
  } catch (e) {}

  function boot() {
    loadSettings(function () {
      scheduleAutoScan(450);
      startObserver();
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }

  runtime.reanalyze = function () { return getActiveAnalysis(); };
})();
