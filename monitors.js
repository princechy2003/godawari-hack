// TRUSTLENS — Real-Time Protection Monitors (ported from SecureBrowse/ShieldBrowse)
//
// Runs at document_start on every page, BEFORE any page script.
// Unlike content.js (which only analyzes on-demand when the popup is opened),
// this file runs continuously and automatically — same model as SecureBrowse:
//   1. Auto on-page warning overlay (Shadow DOM), driven by background.js's
//      automatic per-navigation risk score.
//   2. Clipboard/permission events (from page-hooks.js), script and download monitoring.
//
// All events are reported to background.js via CONTENT_SECURITY_EVENT and
// shown, in plain English, directly on the page — no jargon.

(() => {
  var TL_MALICIOUS_SCRIPT_DOMAINS = [
    'malicious-test.trustlens.demo',
    'malware-test.trustlens.demo',
    'evil-phishing.trustlens.demo'
  ];

  // ---------------------------------------------------------------------
  // Event reporting → background.js
  // ---------------------------------------------------------------------
  function reportEvent(type, severity, action, message) {
    try {
      chrome.runtime.sendMessage({
        type: 'CONTENT_SECURITY_EVENT',
        payload: {
          event: {
            id: type + '-' + Date.now() + '-' + Math.floor(Math.random() * 1000),
            timestamp: Date.now(),
            type: type,
            severity: severity,
            action: action,
            message: message
          }
        }
      });
    } catch (e) { /* extension context may be reloading */ }
  }

  function getSetting(key, fallback, cb) {
    try {
      var obj = {};
      obj[key] = fallback;
      chrome.storage.local.get(obj, function(r) { cb(r[key]); });
    } catch (e) { cb(fallback); }
  }

  // =======================================================================
  // 1. ON-PAGE AUTO-WARNING SYSTEM (Shadow DOM overlay)
  // =======================================================================
  var warningInjected = false;

  function getWarningConfig(score, level, reasons) {
    reasons = reasons || [];
    var isPhishing = reasons.some(function(r) { return /phishing|social engineering/i.test(r); });
    var isMalware = reasons.some(function(r) { return /malware|malicious/i.test(r); });
    var isLookalike = reasons.some(function(r) { return /resembles|lookalike|typosquat|impersonat/i.test(r); });
    var noHttps = reasons.some(function(r) { return /https/i.test(r) && !/enabled/i.test(r); });

    if (score < 40) {
      var headline = '\u26D4 Dangerous Website Detected';
      var subtext = 'TRUSTLENS has flagged this page. It may try to harm your device or steal your information.';
      if (isPhishing) {
        headline = '\uD83C\uDFA3 This is a Phishing Website';
        subtext = 'This website is pretending to be a real website to steal your passwords, credit card numbers, or personal information. Do not enter anything on this page.';
      } else if (isMalware) {
        headline = '\u2620\uFE0F This Website Contains Malware';
        subtext = 'This website tries to install harmful software on your device. Visiting it could give hackers access to your computer.';
      } else if (isLookalike) {
        headline = '\u26A0\uFE0F This Website is Faking Another Website';
        subtext = 'This website looks very similar to a real, trusted website but is a fake. It may try to steal your login or payment details.';
      } else if (noHttps) {
        headline = '\uD83D\uDD13 This Website is Not Secure';
        subtext = 'Anything you type here — passwords, card numbers, personal info — can be seen by hackers. Do not enter anything.';
      }
      return { headline: headline, subtext: subtext, accentColor: '#ff3b5c', blocking: true };
    }

    if (level === 'HIGH RISK' || (score >= 40 && score < 60)) {
      return {
        headline: 'TRUSTLENS Warning: This site looks suspicious',
        subtext: isLookalike
          ? 'This website name looks very similar to a real website — it could be a fake. Be very careful about what you type here.'
          : 'Something about this website doesn\u2019t look right. Avoid entering passwords or personal details.',
        accentColor: '#ff6b35',
        blocking: false
      };
    }

    if (noHttps && score < 80) {
      return {
        headline: 'This website connection is not encrypted',
        subtext: 'Do not enter passwords or payment details here.',
        accentColor: '#ffb800',
        blocking: false
      };
    }

    return null;
  }

  function injectWarning(config) {
    if (warningInjected) return;
    warningInjected = true;

    var doInject = function() {
      if (!document.body) { requestAnimationFrame(doInject); return; }

      var host = document.createElement('div');
      host.id = 'trustlens-warning-host';
      host.style.cssText = 'all: initial; position: fixed;' +
        (config.blocking ? 'inset:0; z-index:2147483647;' : 'top:0; left:0; right:0; z-index:2147483646;') +
        'font-family: system-ui, -apple-system, sans-serif;';
      document.body.prepend(host);

      var shadow = host.attachShadow({ mode: 'closed' });

      if (config.blocking) {
        shadow.innerHTML =
          '<style>' +
          '*{box-sizing:border-box;margin:0;padding:0;}' +
          '.ov{position:fixed;inset:0;background:rgba(10,14,23,0.98);backdrop-filter:blur(20px);display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;text-align:center;overflow-y:auto;}' +
          '.icon{font-size:64px;margin-bottom:16px;}' +
          '.h{color:#e6edf3;font-size:22px;font-weight:800;max-width:520px;margin-bottom:10px;}' +
          '.s{color:#8b949e;font-size:14px;line-height:1.6;max-width:460px;margin-bottom:24px;}' +
          '.btns{display:flex;gap:10px;}' +
          'button{border:none;border-radius:10px;font-size:13px;font-weight:700;padding:12px 22px;cursor:pointer;font-family:inherit;}' +
          '.back{background:#00d4ff;color:#0a0e17;}' +
          '.cont{background:transparent;color:#8b949e;border:1px solid #1e2d3d;}' +
          '.tag{display:inline-block;background:rgba(255,59,92,0.1);border:1px solid #ff3b5c;color:#ff3b5c;font-weight:700;font-size:11px;letter-spacing:0.08em;padding:4px 12px;border-radius:8px;margin-bottom:18px;}' +
          '</style>' +
          '<div class="ov">' +
          '<div class="tag">\uD83D\uDEE1\uFE0F TRUSTLENS PROTECTION</div>' +
          '<div class="icon">\uD83D\uDEE1\uFE0F</div>' +
          '<div class="h">' + config.headline + '</div>' +
          '<div class="s">' + config.subtext + '</div>' +
          '<div class="btns">' +
          '<button class="back" id="tl-go-back">\u2190 Go Back to Safety</button>' +
          '<button class="cont" id="tl-continue">Continue Anyway</button>' +
          '</div></div>';

        shadow.getElementById('tl-go-back').addEventListener('click', function() {
          if (history.length > 1) history.back(); else window.close();
        });
        shadow.getElementById('tl-continue').addEventListener('click', function() {
          host.remove();
        });
      } else {
        shadow.innerHTML =
          '<style>' +
          '*{box-sizing:border-box;margin:0;padding:0;}' +
          '.bar{display:flex;align-items:center;gap:12px;background:#111820;border-bottom:2px solid ' + config.accentColor + ';color:#e6edf3;padding:10px 16px;font-size:13px;}' +
          '.bar b{color:' + config.accentColor + ';}' +
          '.close{margin-left:auto;background:none;border:none;color:#8b949e;font-size:16px;cursor:pointer;}' +
          '</style>' +
          '<div class="bar"><span><b>' + config.headline + '</b> — ' + config.subtext + '</span>' +
          '<button class="close" id="tl-dismiss">\u2715</button></div>';
        shadow.getElementById('tl-dismiss').addEventListener('click', function() { host.remove(); });
      }
    };
    doInject();
  }

  function maybeWarn(score, level, reasons) {
    getSetting('showAlerts', true, function(enabled) {
      if (!enabled) return;
      var config = getWarningConfig(score, level, reasons);
      if (config) injectWarning(config);
    });
  }

  // Ask background for the current auto-analysis result as soon as possible
  // (covers the race where this script loads before background's push arrives).
  try {
    chrome.runtime.sendMessage({ type: 'GET_TAB_STATE' }, function(state) {
      if (chrome.runtime.lastError || !state || !state.riskResult) return;
      maybeWarn(state.riskResult.score, state.riskResult.level, state.riskResult.reasons);
    });
  } catch (e) { /* ignore */ }

  // Background pushes updates automatically per navigation.
  chrome.runtime.onMessage.addListener(function(message) {
    if (message && message.type === 'TAB_STATE_UPDATE' && message.payload && message.payload.riskResult) {
      maybeWarn(message.payload.riskResult.score, message.payload.riskResult.level, message.payload.riskResult.reasons);
    }
    return false;
  });

  // Clipboard and permission calls, sent by page-hooks.js
  var hookCount = 0;
  document.addEventListener('trustlens-event', function(e) {
    if (hookCount++ > 10) return;
    try {
      var d = JSON.parse(e.detail);
      if (d.type !== 'clipboard' && d.type !== 'permission') return;
      reportEvent(d.type, 'medium', 'warned', String(d.label).slice(0, 100));
    } catch (err) {}
  });

  // =======================================================================
  // 4. DYNAMIC SCRIPT INJECTION MONITORING + EXISTING-SCRIPT AUDIT
  // =======================================================================
  function isSuspiciousScriptUrl(src) {
    try {
      var host = new URL(src).hostname.toLowerCase();
      return TL_MALICIOUS_SCRIPT_DOMAINS.some(function(d) { return host === d || host.endsWith('.' + d); });
    } catch (e) { return false; }
  }

  var scriptObserver = new MutationObserver(function(mutations) {
    mutations.forEach(function(m) {
      m.addedNodes.forEach(function(node) {
        if (node.nodeName === 'SCRIPT' && node.src && isSuspiciousScriptUrl(node.src)) {
          reportEvent('script', 'high', 'warned', 'Suspicious script detected: ' + new URL(node.src).hostname);
        }
      });
    });
  });
  scriptObserver.observe(document, { childList: true, subtree: true });

  function auditExistingScripts() {
    document.querySelectorAll('script[src]').forEach(function(s) {
      if (isSuspiciousScriptUrl(s.src)) {
        reportEvent('script', 'high', 'warned', 'Suspicious script found on load: ' + new URL(s.src).hostname);
      }
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', auditExistingScripts, { once: true });
  } else {
    auditExistingScripts();
  }

  // =======================================================================
  // 6. DOWNLOAD MONITORING
  // =======================================================================
  document.addEventListener('click', function(e) {
    var anchor = e.target && e.target.closest ? e.target.closest('a') : null;
    if (anchor && anchor.hasAttribute('download')) {
      reportEvent('download', 'low', 'allowed', 'Download: ' + (anchor.href || '(unknown)'));
    }
  }, { capture: true, passive: true });

  console.log('[TRUSTLENS] Real-time protection active on', location.hostname);
})();
