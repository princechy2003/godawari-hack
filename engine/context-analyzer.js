// SHIVAX page context analyzer.
// Reads visible page text, labels, buttons, headings and form metadata.
// It NEVER reads input values, passwords, OTPs or card numbers.
const SHIVAXContextAnalyzer = {
  // Classify one field using metadata only (no value access).
  classifyField(meta) {
    meta = meta || {};
    const type = String(meta.type || 'text').toLowerCase();
    const attrText = [
      meta.name || '', meta.id || '', meta.autocomplete || '', meta.placeholder || '',
      meta.ariaLabel || '', meta.labelText || '', meta.title || '', meta.nearbyText || ''
    ].join(' ').toLowerCase();
    const P = SHIVAXIntentRules.FIELD_PATTERNS;

    if (type === 'hidden' || type === 'submit' || type === 'button' || type === 'checkbox' || type === 'radio' || type === 'file' || type === 'image') {
      return null;
    }

    const autocomplete = String(meta.autocomplete || '').toLowerCase();

    // Card security codes are often rendered as password inputs; check their metadata first.
    if (P.cvv.test(attrText) || autocomplete === 'cc-csc') return 'cvv';
    if (type === 'password' || autocomplete === 'current-password' || autocomplete === 'new-password') {
      if (P.wallet_pin.test(attrText) && !P.otp.test(attrText)) return 'wallet_pin';
      return 'password';
    }

    if (autocomplete === 'one-time-code' || P.otp.test(attrText)) return 'otp';
    if (P.wallet_pin.test(attrText)) return 'wallet_pin';
    if (P.citizenship.test(attrText)) return 'citizenship';
    if (P.passport.test(attrText)) return 'passport';
    if (P.personal_id.test(attrText)) return 'personal_id';
    if (P.bank_info.test(attrText)) return 'bank_info';
    if (/^cc-(number|exp|exp-month|exp-year)$/.test(autocomplete) || P.payment_card.test(attrText)) return 'payment_card';
    if (type === 'email' || autocomplete === 'email' || P.email.test(attrText)) return 'email';
    if (type === 'tel' || P.phone.test(attrText)) return 'phone';
    if (P.dob.test(attrText)) return 'dob';
    if (P.address.test(attrText)) return 'address';
    if (P.password.test(attrText)) return 'password';
    if (/\b(name|fullname|first[\s_-]?name|last[\s_-]?name)\b/.test(attrText) || autocomplete === 'name') return 'name';
    return null;
  },

  // Build a metadata object for a DOM input without touching its value.
  describeField(el, doc) {
    if (!el || !el.getAttribute) return null;
    let labelText = '';
    try {
      if (el.id) {
        const lab = doc.querySelector('label[for="' + String(el.id).replace(/"/g, '\\"') + '"]');
        if (lab) labelText = lab.textContent || '';
      }
      if (!labelText) {
        const parent = el.closest ? el.closest('label') : null;
        if (parent) labelText = parent.textContent || '';
      }
      if (!labelText) {
        const by = el.getAttribute('aria-labelledby');
        if (by) {
          const parts = by.split(/\s+/).map(function (id) {
            const n = doc.getElementById(id);
            return n ? (n.textContent || '') : '';
          });
          labelText = parts.join(' ');
        }
      }
    } catch (e) { /* ignore */ }
    const near = el.parentElement ? SHIVAXUtils.truncate(el.parentElement.textContent || '', 160) : '';
    return {
      tag: el.tagName,
      type: el.getAttribute('type') || (el.tagName === 'TEXTAREA' ? 'textarea' : 'text'),
      name: el.getAttribute('name') || '',
      id: el.getAttribute('id') || '',
      autocomplete: el.getAttribute('autocomplete') || '',
      placeholder: el.getAttribute('placeholder') || '',
      ariaLabel: el.getAttribute('aria-label') || '',
      title: el.getAttribute('title') || '',
      labelText: SHIVAXUtils.truncate(labelText, 120),
      nearbyText: SHIVAXUtils.truncate(near, 120),
      maxLength: el.getAttribute('maxlength') || '',
      required: !!el.required
    };
  },

  _collectFieldNodes(docNode) {
    const doc = docNode || document;
    const nodes = [];
    const seen = typeof WeakSet !== 'undefined' ? new WeakSet() : null;
    const push = function (el) {
      if (!el || !el.getAttribute) return;
      if (seen) { if (seen.has(el)) return; seen.add(el); }
      nodes.push(el);
    };
    try {
      if (doc.querySelectorAll) doc.querySelectorAll('input, textarea, select').forEach(push);
    } catch (e) {}
    // Forms inside open shadow roots
    try {
      if (doc.querySelectorAll) {
        doc.querySelectorAll('*').forEach(function (el) {
          if (el.shadowRoot && el.shadowRoot.querySelectorAll) {
            el.shadowRoot.querySelectorAll('input, textarea, select').forEach(push);
          }
        });
      }
    } catch (e) {}
    return nodes;
  },

  classifyFormFields(form, doc) {
    const out = [];
    if (!form || !form.querySelectorAll) return out;
    doc = doc || document;
    const fields = form.querySelectorAll('input, textarea, select');
    fields.forEach(function (el) {
      const meta = SHIVAXContextAnalyzer.describeField(el, doc);
      if (!meta) return;
      const category = SHIVAXContextAnalyzer.classifyField(meta);
      if (category) out.push({ category: category, label: (SHIVAXIntentRules.getSensitive(category) || {}).label || category });
    });
    return out;
  },

  // Resolve a declared form action into sanitized destination data.
  describeDestination(actionRaw, methodRaw, pageLoc) {
    const base = pageLoc && pageLoc.href ? pageLoc.href : 'https://example.invalid/';
    let resolved;
    try {
      resolved = new URL(actionRaw || base, base);
    } catch (e) {
      return { valid: false, url: '', hostname: '', pathname: '', protocol: '', method: (methodRaw || 'GET').toUpperCase(), isExternal: false, sameSite: false, isHTTPS: false };
    }
    const pageHost = (pageLoc && pageLoc.hostname) || '';
    const pageRoot = SHIVAXUtils.getRootDomain(pageHost);
    const destRoot = SHIVAXUtils.getRootDomain(resolved.hostname);
    const sameSite = !!pageRoot && pageRoot === destRoot;
    return {
      valid: true,
      url: resolved.href,
      hostname: resolved.hostname,
      pathname: resolved.pathname,
      protocol: resolved.protocol,
      method: (methodRaw || 'GET').toUpperCase(),
      sameSite: sameSite,
      isExternal: !sameSite,
      isHTTPS: resolved.protocol === 'https:'
    };
  },

  // Collect full page context. options: { doc, loc, includeDemoBrands }
  collectContext(options) {
    options = options || {};
    const doc = options.doc || (typeof document !== 'undefined' ? document : null);
    const loc = options.loc || (typeof window !== 'undefined' ? window.location : null);
    if (!doc || !loc) {
      return { url: '', hostname: '', protocol: '', title: '', headings: [], buttons: [], labels: [], textSample: '', sensitiveFields: [], forms: [], declaredDestinations: [], signals: {}, metaRefresh: [] };
    }
    const L = SHIVAXConfig.LIMITS;
    const url = String(loc.href || '');
    const hostname = String(loc.hostname || '').toLowerCase();
    const protocol = String(loc.protocol || '');
    const cleanText = function (t) { return SHIVAXUtils.truncate(SHIVAXUtils.normalizeText(t || ''), 200); };

    const headings = [];
    try {
      doc.querySelectorAll('h1, h2, h3, [role="heading"]').forEach(function (h) {
        if (headings.length >= L.maxHeadings) return;
        const t = cleanText(h.textContent);
        if (t) headings.push(t);
      });
    } catch (e) {}

    const buttons = [];
    try {
      doc.querySelectorAll('button, input[type="submit"], input[type="button"], a[role="button"], [role="button"]').forEach(function (b) {
        if (buttons.length >= L.maxButtons) return;
        const t = cleanText(b.value || b.textContent);
        if (t) buttons.push(t);
      });
    } catch (e) {}

    const labels = [];
    try {
      doc.querySelectorAll('label, legend, [role="label"]').forEach(function (l) {
        if (labels.length >= L.maxButtons) return;
        const t = cleanText(l.textContent);
        if (t) labels.push(t);
      });
    } catch (e) {}

    // Visible text sample (bounded).
    let textSample = '';
    try {
      const root = doc.body || doc.documentElement;
      const raw = root ? (root.innerText || root.textContent || '') : '';
      textSample = SHIVAXUtils.truncate(SHIVAXUtils.normalizeText(raw), L.maxText);
    } catch (e) {}

    const sensitiveFields = [];
    const allNodes = this._collectFieldNodes(doc);
    allNodes.forEach(function (el) {
      const meta = SHIVAXContextAnalyzer.describeField(el, doc);
      if (!meta) return;
      const category = SHIVAXContextAnalyzer.classifyField(meta);
      if (category) {
        sensitiveFields.push({
          category: category,
          label: (SHIVAXIntentRules.getSensitive(category) || {}).label || category,
          required: meta.required
        });
      }
    });
    // Deduplicate categories for summaries
    const categories = SHIVAXUtils.uniq(sensitiveFields.map(function (f) { return f.category; }));

    // Forms and declared destinations (declared markup only, no network observation).
    const forms = [];
    const declaredDestinations = [];
    try {
      doc.querySelectorAll('form').forEach(function (form, idx) {
        if (idx >= L.maxForms) return;
        const method = (form.getAttribute('method') || form.method || 'GET').toUpperCase();
        const actionAttr = form.getAttribute('action') || '';
        const dest = SHIVAXContextAnalyzer.describeDestination(actionAttr, method, loc);
        const fields = SHIVAXContextAnalyzer.classifyFormFields(form, doc);
        const fieldCats = SHIVAXUtils.uniq(fields.map(function (f) { return f.category; }));
        let submitLabels = [];
        try {
          form.querySelectorAll('button, input[type="submit"]').forEach(function (b) {
            const t = cleanText(b.value || b.textContent);
            if (t && submitLabels.length < 3) submitLabels.push(t);
          });
        } catch (e) {}
        const info = {
          index: idx,
          actionDeclared: actionAttr,
          destination: dest,
          method: method,
          target: form.getAttribute('target') || '',
          fieldCategories: fieldCats,
          submitLabels: submitLabels
        };
        forms.push(info);
        if (dest.valid && (dest.isExternal || fields.length > 0)) {
          declaredDestinations.push({
            host: dest.hostname,
            path: dest.pathname,
            method: method,
            protocol: dest.protocol,
            isExternal: dest.isExternal,
            isHTTPS: dest.isHTTPS,
            source: 'declared_form_action',
            fieldCategories: fieldCats
          });
        }
      });
    } catch (e) {}

    // Page code signals (lightweight, bounded).
    const signals = {
      hiddenIframes: 0,
      formsCount: forms.length,
      hasPasswordField: categories.indexOf('password') !== -1,
      hasPaymentField: categories.some(function (c) { return c === 'payment_card' || c === 'cvv'; }),
      hasLoginForm: false,
      overlayElements: 0,
      hiddenIframeList: [],
      fakeSecurityBadges: [],
      metaRefresh: []
    };

    try {
      doc.querySelectorAll('iframe').forEach(function (iframe) {
        if (signals.hiddenIframeList.length >= 5) return;
        let hidden = false;
        try {
          const st = window.getComputedStyle ? window.getComputedStyle(iframe) : null;
          hidden = iframe.style.display === 'none' || iframe.style.visibility === 'hidden' || iframe.width === '0' || iframe.width === '1' || iframe.height === '0' || iframe.height === '1' || (st && (st.display === 'none' || st.visibility === 'hidden'));
        } catch (e) {}
        if (hidden && iframe.src) {
          try {
            const u = new URL(iframe.src, url);
            if (/^https?:/.test(u.protocol) && u.hostname.toLowerCase() !== hostname) {
              signals.hiddenIframeList.push({ src: SHIVAXUtils.truncate(u.href, 120) });
            }
          } catch (e) {}
        }
      });
    } catch (e) {}

    try {
      doc.querySelectorAll('[class*="modal"], [class*="popup"], [class*="overlay"], [class*="dialog"], [role="dialog"]').forEach(function (el) {
        try {
          const st = window.getComputedStyle ? window.getComputedStyle(el) : null;
          if (st && (st.position === 'fixed' || st.position === 'absolute')) signals.overlayElements++;
        } catch (e) {}
      });
    } catch (e) {}

    // Meta refresh to another site
    const metaRefresh = [];
    try {
      doc.querySelectorAll('meta[http-equiv="refresh"]').forEach(function (meta) {
        const content = meta.getAttribute('content') || '';
        const m = content.match(/url=(.+)/i);
        if (!m) return;
        try {
          const target = new URL(m[1].trim().replace(/^['"]|['"]$/g, ''), url);
          if (target.hostname.toLowerCase() !== hostname) {
            metaRefresh.push({ type: 'meta-refresh', targetHost: target.hostname });
          }
        } catch (e) {}
      });
    } catch (e) {}

    const sampleText = doc.body ? (doc.body.innerText || doc.body.textContent || '') : '';
    const badges = (SHIVAXConfig.CONTENT_PATTERNS && SHIVAXConfig.CONTENT_PATTERNS.fakeBadges) || ['secured by', 'ssl secured', 'https secured', 'protected by', 'trust seal', 'security verified', 'mcafee secure', 'norton secured', 'verisign trusted'];
    badges.forEach(function (badge) {
      if (SHIVAXUtils.hasWord(sampleText, badge)) signals.fakeSecurityBadges.push(badge);
    });

    signals.hasLoginForm = categories.indexOf('password') !== -1 || /\b(log ?in|sign ?in|signin|login)\b/i.test(textSample.slice(0, 800));

    // Lightweight page-code signals (bounded, metadata and code text only).
    signals.obfuscatedJS = [];
    signals.cryptoMiners = [];
    signals.dataExfil = [];
    signals.clipboardHijack = false;
    signals.baseTagHijack = false;
    signals.keypressLoggers = 0;
    signals.cryptoWalletRequests = [];
    let scriptText = '';
    try {
      const scripts = doc.querySelectorAll('script');
      for (let s = 0; s < scripts.length && s < 50; s++) {
        const code = scripts[s].textContent || '';
        scriptText += code.slice(0, 30000) + '\n';
      }
      if (/\beval\s*\(/.test(scriptText)) signals.obfuscatedJS.push('eval usage');
      if (/\bFunction\s*\(/.test(scriptText)) signals.obfuscatedJS.push('Function constructor');
      if (/\batob\s*\(/.test(scriptText)) signals.obfuscatedJS.push('Base64 decode (atob)');
      if (/String\.fromCharCode/.test(scriptText)) signals.obfuscatedJS.push('String.fromCharCode obfuscation');
      ['coinhive', 'cryptoloot', 'crypto-loot', 'coin-hive', 'authedmine', 'jsecoin', 'coinimp'].forEach(function (kw) {
        if (scriptText.toLowerCase().indexOf(kw) !== -1) signals.cryptoMiners.push(kw);
      });
      if (/navigator\.sendBeacon\s*\(/.test(scriptText)) signals.dataExfil.push('sendBeacon()');
      const keyMatches = scriptText.match(/addEventListener\s*\(\s*['"]key/g) || [];
      signals.keypressLoggers = keyMatches.length;
      if (doc.querySelector('[oncopy], [onpaste], [oncut]')) signals.clipboardHijack = true;
      doc.querySelectorAll('base[href]').forEach(function (base) {
        try {
          const bu = new URL(base.getAttribute('href'), url);
          if (bu.hostname.toLowerCase() !== hostname) signals.baseTagHijack = true;
        } catch (e) {}
      });
      if (scriptText.toLowerCase().indexOf('walletconnect') !== -1) signals.cryptoWalletRequests.push('WalletConnect integration');
    } catch (e) {}
    try {
      if (typeof window !== 'undefined' && window.ethereum) signals.cryptoWalletRequests.push('window.ethereum present');
    } catch (e) {}

    return {
      url: url,
      hostname: hostname,
      protocol: protocol,
      title: SHIVAXUtils.truncate(SHIVAXUtils.normalizeText(doc.title || ''), 200),
      headings: headings,
      buttons: buttons,
      labels: labels,
      textSample: textSample,
      sensitiveFields: sensitiveFields,
      sensitiveCategories: categories,
      forms: forms,
      declaredDestinations: declaredDestinations,
      metaRefresh: metaRefresh,
      signals: signals
    };
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXContextAnalyzer;
}
