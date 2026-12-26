// SHIVAX before-you-type protection and submit-time review (second layer).
// - Uses event delegation only (focusin + submit), so it also covers forms added later.
// - Reads field metadata only. It never reads input values.
// - Approval tokens are single-use and bound to the exact destination and field set.
// - Unsupported submission paths are documented in docs/LIMITATIONS.md
//   (fetch/XHR, sendBeacon, WebSocket, form.submit(), shadow DOM forms, iframes).
(function () {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  if (typeof chrome === 'undefined' || !chrome.runtime) return;
  if (typeof SHIVAXInterventionUI === 'undefined' || typeof SHIVAXIntentRules === 'undefined') return;

  const runtime = (typeof globalThis !== 'undefined' ? globalThis : window).SHIVAXRuntime = (typeof globalThis !== 'undefined' ? globalThis : window).SHIVAXRuntime || {};
  if (!runtime.settings) {
    runtime.settings = {
      autoProtect: true, showAlerts: true, intentFirewallEnabled: true, beforeTypeProtection: true,
      submitReviewEnabled: true, language: 'en', voiceMuted: false, voiceMode: 'warning-only', voiceSiteSummary: false
    };
  }

  let lockedField = null;
  const reviewedFields = new WeakSet();
  const approvals = new Map(); // form -> { destinationKey, fieldsKey, expiresAt }
  let modalOpen = false;
  let lastFocusInAt = 0;

  function loadSettings() {
    try {
      chrome.storage.local.get({
        intentFirewallEnabled: true,
        beforeTypeProtection: true,
        submitReviewEnabled: true,
        language: 'en',
        voiceMuted: false,
        voiceMode: 'warning-only',
        voiceSiteSummary: false
      }, function (r) {
        Object.assign(runtime.settings, r);
      });
    } catch (e) {}
  }
  loadSettings();
  chrome.storage.onChanged.addListener(function (changes) {
    Object.keys(runtime.settings).forEach(function (k) {
      if (changes[k]) runtime.settings[k] = changes[k].newValue;
    });
  });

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

  function saveHistory(entry) {
    if (!runtime.settings.historyEnabled) return;
    try {
      chrome.runtime.sendMessage({ type: 'SAVE_HISTORY', data: entry }, function () { void chrome.runtime.lastError; });
    } catch (e) {}
  }

  function hasExternalRecipient(analysis) {
    return !!(analysis && analysis.destination && analysis.destination.declaredRecipient && analysis.destination.declaredRecipient.isExternal);
  }

  function hasBrandMismatch(analysis) {
    return !!(analysis && analysis.pageAnalysis && analysis.pageAnalysis.brandMismatch);
  }

  function nonLoginOfferIntent(analysis) {
    const id = analysis && analysis.intentAnalysis && analysis.intentAnalysis.intent && analysis.intentAnalysis.intent.expectedId;
    return ['claim_cashback', 'claim_prize', 'receive_money', 'request_refund'].indexOf(id) !== -1;
  }

  function shouldInterveneOnFocus(analysis, category) {
    const risk = analysis.risk;
    const ia = analysis.intentAnalysis;
    if (risk.level === 'high' || risk.level === 'critical') return true;
    if (risk.score >= 30) return true;
    if (hasBrandMismatch(analysis) && risk.score >= 20) return true;
    if (ia.manipulation.score >= 10 && (hasExternalRecipient(analysis) || risk.score >= 15)) return true;
    if (category === 'otp' && ia.asksForOtp && (ia.manipulation.score >= 6 || hasExternalRecipient(analysis) || hasBrandMismatch(analysis) || nonLoginOfferIntent(analysis))) return true;
    if (ia.authorization && ia.authorization.serious) return true;
    return false;
  }

  function shouldInterveneOnSubmit(analysis, dest, fieldCategories) {
    const risk = analysis.risk;
    const ia = analysis.intentAnalysis;
    const sensitive = fieldCategories.some(function (c) {
      const meta = SHIVAXIntentRules.getSensitive(c);
      return meta && meta.beforeTyping;
    });
    if (!sensitive && !dest.isExternal) return false;
    if (risk.level === 'high' || risk.level === 'critical') return true;
    if (risk.score >= 30) return true;
    if (ia.authorization && ia.authorization.serious) return true;
    if (ia.manipulation.combined && ia.manipulation.score >= 10) return true;
    if (dest.isExternal && sensitive) return true;
    if (hasBrandMismatch(analysis) && sensitive) return true;
    return false;
  }

  function describeSensitiveField(el) {
    if (!el || !el.getAttribute) return null;
    const meta = SHIVAXContextAnalyzer.describeField(el, document);
    if (!meta) return null;
    const category = SHIVAXContextAnalyzer.classifyField(meta);
    if (!category) return null;
    const cat = SHIVAXIntentRules.getSensitive(category);
    if (!cat || !cat.beforeTyping) return null;
    return { category: category, label: cat.label };
  }

  function lockField(el) {
    lockedField = el;
  }

  function unlockField(clear) {
    const el = lockedField;
    lockedField = null;
    if (!el) return;
    if (clear) {
      try { el.value = ''; } catch (e) {}
    }
    try { el.readOnly = false; } catch (e) {}
  }

  function blockLockedInput(e) {
    if (!lockedField) return;
    if (e.target === lockedField) {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  }
  document.addEventListener('beforeinput', blockLockedInput, true);
  document.addEventListener('keydown', function (e) {
    if (lockedField && e.target === lockedField && e.key !== 'Tab' && e.key !== 'Escape' && e.key !== 'Shift') {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  }, true);
  document.addEventListener('paste', function (e) {
    if (lockedField && e.target === lockedField) { e.preventDefault(); e.stopImmediatePropagation(); }
  }, true);
  document.addEventListener('drop', function (e) {
    if (lockedField && e.target === lockedField) { e.preventDefault(); e.stopImmediatePropagation(); }
  }, true);

  // ---- Before-you-type protection ----
  document.addEventListener('focusin', function (e) {
    const settings = runtime.settings;
    if (!settings.beforeTypeProtection || !settings.intentFirewallEnabled) return;
    const el = e.target;
    if (!el || !el.tagName || (el.tagName !== 'INPUT' && el.tagName !== 'TEXTAREA')) return;
    if (modalOpen || lockedField) return;
    if (reviewedFields.has(el)) return;
    const field = describeSensitiveField(el);
    if (!field) return;

    let analysis;
    try { analysis = getActiveAnalysis(); } catch (err) { return; }
    if (!shouldInterveneOnFocus(analysis, field.category)) return;

    modalOpen = true;
    lockField(el);
    lastFocusInAt = Date.now();
    const mode = 'type';
    SHIVAXInterventionUI.open({
      mode: mode,
      analysis: analysis,
      risk: analysis.risk,
      destination: analysis.destination,
      lang: settings.language,
      fieldLabel: field.label,
      recompute: function (sel) {
        const updated = getActiveAnalysis(sel);
        return { analysis: updated, risk: updated.risk, destination: updated.destination };
      },
      callbacks: {
        onStateChange: function (updatedAnalysis) {
          runtime.lastAnalysis = updatedAnalysis;
          runtime.lastRisk = updatedAnalysis.risk;
        },
        onCancel: function () {
          modalOpen = false;
          unlockField(true);
          try { el.blur(); } catch (e) {}
          if (typeof SHIVAXInterventionUI !== 'undefined') SHIVAXInterventionUI.hidePageWarning();
        },
        onApprove: function () {
          modalOpen = false;
          reviewedFields.add(el);
          unlockField(false);
          try { el.focus(); } catch (e) {}
          saveHistory({
            domain: location.hostname,
            score: runtime.lastRisk ? runtime.lastRisk.score : 0,
            level: runtime.lastRisk ? runtime.lastRisk.level : 'low',
            intentId: (runtime.lastAnalysis && runtime.lastAnalysis.intentAnalysis.intent.expectedId) || 'uncertain',
            kind: 'scan'
          });
        },
        onClose: function () {
          if (lockedField === el) {
            modalOpen = false;
            unlockField(true);
          }
        }
      }
    });
  }, true);

  // ---- Destination and field-set fingerprints ----
  function getDestinationInfo(form, submitter) {
    const attr = function (n) {
      return (submitter && submitter.getAttribute && submitter.getAttribute('form' + n)) || form.getAttribute(n);
    };
    const action = attr('action') || window.location.href;
    const method = String(attr('method') || 'GET').toUpperCase();
    try {
      const destUrl = new URL(action, window.location.href);
      const sameSite = SHIVAXUtils.getRootDomain(destUrl.hostname) === SHIVAXUtils.getRootDomain(window.location.hostname);
      return {
        url: destUrl.href,
        sanitized: SHIVAXDestination.sanitizeUrl(destUrl.href),
        hostname: destUrl.hostname,
        pathname: destUrl.pathname,
        protocol: destUrl.protocol,
        method: method,
        isHTTPS: destUrl.protocol === 'https:',
        sameSite: sameSite,
        isExternal: !sameSite,
        target: form.getAttribute('target') || ''
      };
    } catch (e) {
      return { url: '', sanitized: '', hostname: '', pathname: '', protocol: '', method: method, isHTTPS: false, sameSite: true, isExternal: false, target: '', invalid: true };
    }
  }

  function getSensitiveFieldCategories(form) {
    const cats = [];
    if (!form || !form.querySelectorAll) return cats;
    form.querySelectorAll('input, textarea, select').forEach(function (el) {
      const meta = SHIVAXContextAnalyzer.describeField(el, document);
      if (!meta) return;
      const category = SHIVAXContextAnalyzer.classifyField(meta);
      if (category) cats.push(category);
    });
    return SHIVAXUtils.uniq(cats);
  }

  function destinationKey(dest) {
    return [dest.hostname, dest.pathname, dest.method, dest.protocol, dest.target].join('|');
  }

  function fieldsKeyFromCategories(cats) {
    return cats.slice().sort().join(',');
  }

  // ---- Submit-time review (second layer) ----
  document.addEventListener('invalid', function (e) {
    const form = e.target && e.target.form ? e.target.form : null;
    if (form) approvals.delete(form);
  }, true);

  document.addEventListener('submit', function (e) {
    const form = e.target;
    if (!form || form.tagName !== 'FORM') return;
    if (form.closest && form.closest('#shivax-ui-host, #shivax-page-warning-host')) return;

    const dest = getDestinationInfo(form, e.submitter);
    const fieldCats = getSensitiveFieldCategories(form);
    const dKey = destinationKey(dest);
    const fKey = fieldsKeyFromCategories(fieldCats);

    // Single-use approval check. Any mismatch (changed destination or fields) forces fresh review.
    if (approvals.has(form)) {
      const token = approvals.get(form);
      approvals.delete(form);
      if (token && token.destinationKey === dKey && token.fieldsKey === fKey && Date.now() <= token.expiresAt) {
        return; // allowed once
      }
      // Fall through: destination changed or token expired -> review again.
    }

    const settings = runtime.settings;
    if (!settings.submitReviewEnabled || !settings.intentFirewallEnabled) return;
    if (modalOpen) { e.preventDefault(); e.stopImmediatePropagation(); return; }

    let analysis;
    try { analysis = getActiveAnalysis(); } catch (err) { return; }
    if (!shouldInterveneOnSubmit(analysis, dest, fieldCats)) return;

    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    modalOpen = true;
    const submitter = e.submitter && e.submitter.isConnected ? e.submitter : undefined;
    const risk = analysis.risk;
    saveHistory({
      domain: location.hostname,
      score: risk.score,
      level: risk.level,
      intentId: (analysis.intentAnalysis.intent && analysis.intentAnalysis.intent.expectedId) || 'uncertain',
      kind: 'replay'
    });

    SHIVAXInterventionUI.open({
      mode: 'submit',
      analysis: analysis,
      risk: risk,
      destination: analysis.destination,
      lang: settings.language,
      recompute: function (sel) {
        const updated = getActiveAnalysis(sel);
        return { analysis: updated, risk: updated.risk, destination: updated.destination };
      },
      callbacks: {
        onStateChange: function (updatedAnalysis) {
          runtime.lastAnalysis = updatedAnalysis;
          runtime.lastRisk = updatedAnalysis.risk;
        },
        onCancel: function (reason) {
          modalOpen = false;
          approvals.delete(form);
          // Submission stays cancelled. No values are read or stored.
          if (reason === 'return-to-safety') {
            try {
              if (history.length > 1) history.back();
              else location.href = 'about:blank';
            } catch (err) {}
          }
        },
        onApprove: function () {
          modalOpen = false;
          // Re-read current destination fresh: if it changed while the dialog was open, do not approve.
          const freshDest = getDestinationInfo(form, submitter && submitter.isConnected ? submitter : null);
          const freshCats = getSensitiveFieldCategories(form);
          approvals.set(form, {
            destinationKey: destinationKey(freshDest),
            fieldsKey: fieldsKeyFromCategories(freshCats),
            expiresAt: Date.now() + 5000
          });
          try {
            HTMLFormElement.prototype.requestSubmit.call(form, submitter && submitter.isConnected ? submitter : undefined);
          } catch (err) {
            approvals.delete(form);
          }
        },
        onClose: function (reason) {
          modalOpen = false;
          approvals.delete(form);
          if (lockedField) unlockField(false);
        }
      }
    });
  }, true);

  runtime.describeSensitiveField = describeSensitiveField;
})();
