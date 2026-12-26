(() => {
  function analyzePage() {
    var data = {
      title: document.title || '',
      hasPasswordField: false,
      hasEmailField: false,
      hasPaymentField: false,
      hasLoginForm: false,
      formCount: 0,
      visibleText: '',
      externalLinks: 0,
      hiddenIframes: [],
      obfuscatedJS: [],
      externalFormActions: [],
      clipboardHijack: false,
      suspiciousRedirects: [],
      cryptoMiners: [],
      dataExfil: [],
      formDetails: [],
      // NEW deep analysis fields
      deceptivePatterns: [],
      fakeLoginIndicators: [],
      downloadPrompts: [],
      externalScripts: [],
      overlayElements: 0,
      cryptoWalletRequests: [],
      urgencyLanguage: [],
      fakeSecurityBadges: [],
      redirectChains: [],
      metaRefreshRedirects: [],
      windowOpenAttempts: 0,
      localStorageWrites: 0,
      cookieAccess: 0,
      keypressLoggers: 0,
      mouseTrackers: 0,
      fakeFavicon: false,
      baseTagHijack: false
    };

    var pageHTML = document.documentElement.outerHTML.toLowerCase();

    // === FORM ANALYSIS ===
    var forms = document.querySelectorAll('form');
    data.formCount = forms.length;

    forms.forEach(function(form) {
      var formInfo = {
        action: form.action || '',
        method: (form.method || 'GET').toUpperCase(),
        hasPasswordField: false,
        hasEmailField: false,
        hasPaymentField: false,
        submitsExternally: false,
        targetBlank: form.target === '_blank'
      };

      var inputs = form.querySelectorAll('input, select, textarea');
      inputs.forEach(function(input) {
        var type = (input.type || '').toLowerCase();
        var name = (input.name || '').toLowerCase();
        var id = (input.id || '').toLowerCase();
        var autocomplete = (input.autocomplete || '').toLowerCase();

        if (type === 'password') {
          data.hasPasswordField = true;
          formInfo.hasPasswordField = true;
        }
        if (type === 'email' || name.indexOf('email') !== -1 || id.indexOf('email') !== -1 || autocomplete.indexOf('email') !== -1) {
          data.hasEmailField = true;
          formInfo.hasEmailField = true;
        }
        var payKw = ['card', 'credit', 'cvv', 'expiry', 'payment', 'cc-', 'cc_'];
        if (payKw.some(function(kw) { return name.indexOf(kw) !== -1 || id.indexOf(kw) !== -1 || autocomplete.indexOf(kw) !== -1; }) || autocomplete.indexOf('cc-') === 0) {
          data.hasPaymentField = true;
          formInfo.hasPaymentField = true;
        }
      });

      if (form.action) {
        try {
          var actionUrl = new URL(form.action, window.location.href);
          if (actionUrl.hostname !== window.location.hostname) {
            formInfo.submitsExternally = true;
            data.externalFormActions.push({ action: form.action, target: actionUrl.hostname, method: formInfo.method });
          }
        } catch (e) {}
      }
      data.formDetails.push(formInfo);
    });

    // Login form detection
    var loginPatterns = ['login', 'signin', 'sign-in', 'log-in', 'authenticate', 'log_on'];
    if (!data.hasLoginForm) {
      for (var i = 0; i < forms.length; i++) {
        var fHTML = (forms[i].outerHTML || '').toLowerCase();
        var fText = (forms[i].textContent || '').toLowerCase();
        for (var j = 0; j < loginPatterns.length; j++) {
          if (fHTML.indexOf(loginPatterns[j]) !== -1 || fText.indexOf(loginPatterns[j]) !== -1) {
            data.hasLoginForm = true;
            break;
          }
        }
        if (data.hasLoginForm) break;
      }
    }
    if (!data.hasLoginForm && data.hasPasswordField) {
      var submits = document.querySelectorAll('button[type="submit"], input[type="submit"]');
      if (submits.length > 0) data.hasLoginForm = true;
    }

    // === HIDDEN IFRAMES ===
    var iframes = document.querySelectorAll('iframe');
    iframes.forEach(function(iframe) {
      var style = window.getComputedStyle(iframe);
      var isHidden = style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0' ||
                     (parseInt(iframe.width) <= 1 && parseInt(iframe.height) <= 1) ||
                     iframe.style.display === 'none' || iframe.style.visibility === 'hidden';
      if (isHidden && iframe.src) {
        try {
          var iframeUrl = new URL(iframe.src);
          if (iframeUrl.protocol.startsWith('http') && iframeUrl.hostname !== window.location.hostname) {
            data.hiddenIframes.push({ src: iframe.src, reason: 'hidden iframe to external domain' });
          }
        } catch (e) {}
      }
    });

    // === OBFUSCATED JS ===
    var scripts = document.querySelectorAll('script');
    scripts.forEach(function(script) {
      var content = script.textContent || '';
      if (content.length === 0) return;
      if (/eval\s*\(/.test(content)) data.obfuscatedJS.push('eval() usage');
      if (/document\.write\s*\(/.test(content)) data.obfuscatedJS.push('document.write()');
      if (/\bFunction\s*\(/.test(content)) data.obfuscatedJS.push('Function constructor');
      if (/atob\s*\(/.test(content)) data.obfuscatedJS.push('Base64 decode (atob)');
      if (/\\x[0-9a-f]{2}/i.test(content)) data.obfuscatedJS.push('Hex-encoded strings');
      if (/\\u[0-9a-f]{4}/i.test(content)) data.obfuscatedJS.push('Unicode-encoded strings');
      if (/window\s*\[\s*['"]/.test(content)) data.obfuscatedJS.push('Dynamic property access');
      if (/String\.fromCharCode/.test(content)) data.obfuscatedJS.push('String.fromCharCode obfuscation');
      if (/unescape\s*\(/.test(content)) data.obfuscatedJS.push('unescape() usage');

      // Check for external script sources from suspicious domains
      // (This check is for inline scripts that load external resources)
      var externalUrlMatches = content.match(/https?:\/\/[^\s'"]+/g) || [];
      externalUrlMatches.forEach(function(url) {
        try {
          var parsed = new URL(url);
          if (parsed.hostname !== window.location.hostname) {
            data.externalScripts.push(url);
          }
        } catch (e) {}
      });
    });

    // External script tags
    scripts.forEach(function(script) {
      if (script.src) {
        try {
          var scriptUrl = new URL(script.src);
          if (scriptUrl.hostname !== window.location.hostname) {
            data.externalScripts.push(script.src);
          }
        } catch (e) {}
      }
    });

    // === CLIPBOARD HIJACKING ===
    var onCopy = document.querySelectorAll('[oncopy], [oncut], [onpaste]');
    if (onCopy.length > 0) data.clipboardHijack = true;

    // === CRYPTO MINERS ===
    var minerKw = ['coinhive', 'cryptoloot', 'crypto-loot', 'coin-hive', 'authedmine', 'jsecoin', 'webminepool', 'monerominer', 'coinimp'];
    var scriptText = Array.from(scripts).map(function(s) { return (s.src || '') + ' ' + s.textContent; }).join(' ');
    minerKw.forEach(function(kw) {
      if (TrustLensUtils.hasWord(scriptText, kw)) data.cryptoMiners.push(kw);
    });

    // === DECEPTIVE PATTERNS (NEW) ===
    var bodyText = (document.body ? document.body.innerText : '').toLowerCase();

    // Fake login page detection
    var hasLoginKeyword = false;
    ['sign in', 'log in', 'login', 'signin', 'authenticate'].forEach(function(kw) {
      if (bodyText.indexOf(kw) !== -1) hasLoginKeyword = true;
    });
    if (data.hasPasswordField && hasLoginKeyword) {
      // Check if this looks like a login page on a non-standard domain
      data.fakeLoginIndicators.push('Login page detected');
    }

    // Urgency language detection
    if (typeof TrustLensConfig !== 'undefined' && TrustLensConfig.DECEPTIVE_PATTERNS) {
      TrustLensConfig.DECEPTIVE_PATTERNS.urgencyWords.forEach(function(phrase) {
        if (bodyText.indexOf(phrase) !== -1) {
          data.urgencyLanguage.push(phrase);
        }
      });

      // Fake security badges
      TrustLensConfig.DECEPTIVE_PATTERNS.fakeBadges.forEach(function(badge) {
        if (bodyText.indexOf(badge) !== -1) {
          data.fakeSecurityBadges.push(badge);
        }
      });

      // Download prompts
      TrustLensConfig.DECEPTIVE_PATTERNS.downloadTriggers.forEach(function(trigger) {
        if (bodyText.indexOf(trigger) !== -1) {
          data.downloadPrompts.push(trigger);
        }
      });
    }

    // Overlay/popups (modal-like elements)
    var overlays = document.querySelectorAll('[class*="modal"], [class*="popup"], [class*="overlay"], [class*="dialog"]');
    overlays.forEach(function(el) {
      var style = window.getComputedStyle(el);
      if (style.position === 'fixed' || style.position === 'absolute') {
        data.overlayElements++;
      }
    });

    // Crypto wallet connection requests
    if (typeof window.ethereum !== 'undefined') {
      data.cryptoWalletRequests.push('window.ethereum detected (MetaMask-like)');
    }
    if (pageHTML.indexOf('walletconnect') !== -1) {
      data.cryptoWalletRequests.push('WalletConnect integration detected');
    }

    // Base tag hijack detection
    var baseTags = document.querySelectorAll('base');
    baseTags.forEach(function(base) {
      var href = base.getAttribute('href');
      if (href) {
        try {
          var baseUrl = new URL(href);
          if (baseUrl.hostname !== window.location.hostname) {
            data.baseTagHijack = true;
          }
        } catch (e) {}
      }
    });

    // Fake favicon (page tries to look like another site)
    var favicons = document.querySelectorAll('link[rel*="icon"]');
    favicons.forEach(function(favicon) {
      var href = favicon.getAttribute('href');
      if (href) {
        try {
          var favUrl = new URL(href, window.location.href);
          if (favUrl.hostname !== window.location.hostname) {
            data.fakeFavicon = true;
          }
        } catch (e) {}
      }
    });

    // Suspicious redirects
    var metaRefresh = document.querySelectorAll('meta[http-equiv="refresh"]');
    metaRefresh.forEach(function(meta) {
      var content = meta.getAttribute('content') || '';
      var urlMatch = content.match(/url=(.+)/i);
      if (urlMatch) {
        try {
          var redirectUrl = new URL(urlMatch[1], window.location.href);
          if (redirectUrl.hostname !== window.location.hostname) {
            data.suspiciousRedirects.push({ type: 'meta-refresh', target: redirectUrl.href });
          }
        } catch (e) {}
      }
    });

    // window.open attempts
    var scriptContents = Array.from(scripts).map(function(s) { return s.textContent || ''; }).join('\n');

    // === DATA EXFILTRATION ===
    if (/navigator\.sendBeacon\s*\(/i.test(scriptContents)) data.dataExfil.push('sendBeacon()');
    if (/new\s+Image\s*\(\s*\)\s*\.src\s*=/i.test(scriptContents)) data.dataExfil.push('Image pixel tracking');

    var windowOpenMatches = scriptContents.match(/window\.open\s*\(/g);
    if (windowOpenMatches) data.windowOpenAttempts = windowOpenMatches.length;

    // localStorage writes
    var localStorageMatches = scriptContents.match(/localStorage\.(setItem|write)/g);
    if (localStorageMatches) data.localStorageWrites = localStorageMatches.length;

    // Cookie access
    var cookieMatches = scriptContents.match(/document\.cookie/g);
    if (cookieMatches) data.cookieAccess = cookieMatches.length;

    // Keypress/mouse loggers
    var keypressMatches = scriptContents.match(/addEventListener\s*\(\s*['"]key/g);
    if (keypressMatches) data.keypressLoggers = keypressMatches.length;

    var mouseMatches = scriptContents.match(/addEventListener\s*\(\s*['"]mouse/g);
    if (mouseMatches) data.mouseTrackers = mouseMatches.length;

    // Get visible text (limited)
    data.visibleText = bodyText.substring(0, 3000);

    // Count external links
    var currentDomain = window.location.hostname;
    var links = document.querySelectorAll('a[href]');
    var externalCount = 0;
    links.forEach(function(link) {
      try {
        var linkUrl = new URL(link.href);
        if (linkUrl.hostname !== currentDomain && linkUrl.protocol.startsWith('http')) {
          externalCount++;
        }
      } catch (e) {}
    });
    data.externalLinks = externalCount;

    return data;
  }

  chrome.runtime.onMessage.addListener(function(message, sender, sendResponse) {
    if (message.type === 'ANALYZE_PAGE') {
      try {
        var analysis = analyzePage();
        sendResponse({ success: true, data: analysis });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    }
    return true;
  });
})();
