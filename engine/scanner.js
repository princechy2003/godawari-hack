// SHIVAX unified risk scoring engine.
// One score (0-100, higher = more risk) is used by the background scan, the
// popup, the on-page Intent Firewall, the demo and the tests.
// Scores are heuristic risk indicators, not measured probabilities.
const SHIVAXScanner = {
  analyzeURL(url) {
    const results = {
      url: url,
      isHTTPS: false,
      isIP: false,
      isPunycode: false,
      hasExcessiveSubdomains: false,
      hasSuspiciousKeywords: false,
      hasSuspiciousPath: false,
      hasSuspiciousTLD: false,
      isShortener: false,
      isLong: false,
      hasSuspiciousChars: false,
      encodedCount: 0,
      hasAtSymbol: false,
      isKnownMalicious: false,
      isKnownSafe: false,
      suspiciousKeyword: null,
      rootDomain: '',
      details: []
    };

    let parsed;
    try {
      parsed = new URL(url);
    } catch (e) {
      results.details.push('Invalid URL');
      return results;
    }

    const hostname = parsed.hostname.toLowerCase();
    results.rootDomain = SHIVAXUtils.getRootDomain(hostname);
    results.isHTTPS = parsed.protocol === 'https:';
    if (!results.isHTTPS) results.details.push('Site does not use HTTPS encryption');

    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.indexOf(':') !== -1) {
      results.isIP = true;
      results.details.push('URL uses an IP address instead of a domain name');
    }

    if (hostname.split('.').some(function (l) { return l.indexOf('xn--') === 0; })) {
      results.isPunycode = true;
      results.details.push('Domain uses Punycode encoding (possible lookalike letters)');
    }

    if (hostname.split('.').length > 4) {
      results.hasExcessiveSubdomains = true;
      results.details.push('Excessive subdomains');
    }

    const tld = '.' + hostname.split('.').pop();
    if (SHIVAXConfig.SUSPICIOUS_TLDS.indexOf(tld) !== -1) {
      results.hasSuspiciousTLD = true;
      results.details.push('Suspicious top-level domain: ' + tld);
    }

    if (SHIVAXConfig.SHORTENERS.indexOf(results.rootDomain) !== -1) {
      results.isShortener = true;
      results.details.push('URL shortener hides the real destination');
    }

    if (SHIVAXConfig.KNOWN_MALICIOUS.indexOf(hostname) !== -1 || SHIVAXConfig.KNOWN_MALICIOUS.indexOf(results.rootDomain) !== -1) {
      results.isKnownMalicious = true;
      results.details.push('Domain is on the demonstration known-malicious list');
    }

    if (SHIVAXConfig.KNOWN_SAFE.indexOf(results.rootDomain) !== -1) {
      results.isKnownSafe = true;
    }

    if (!results.isKnownSafe) {
      const labels = hostname.split(/[.-]/);
      for (let i = 0; i < SHIVAXConfig.SUSPICIOUS_HOST_KEYWORDS.length; i++) {
        const kw = SHIVAXConfig.SUSPICIOUS_HOST_KEYWORDS[i];
        if (labels.indexOf(kw) !== -1) {
          results.hasSuspiciousKeywords = true;
          results.suspiciousKeyword = kw;
          results.details.push('Sensitive word in domain: "' + kw + '"');
          break;
        }
      }
    }

    const fullPath = parsed.pathname + parsed.search;
    for (let j = 0; j < SHIVAXConfig.SUSPICIOUS_PATHS.length; j++) {
      if (SHIVAXConfig.SUSPICIOUS_PATHS[j].test(fullPath)) {
        results.hasSuspiciousPath = true;
        results.details.push('Sensitive page path pattern');
        break;
      }
    }

    if (url.length > 200) {
      results.isLong = true;
      results.details.push('Unusually long URL (' + url.length + ' characters)');
    }

    if (/[%@#^~`|\\{}[\]<>]/.test(hostname)) {
      results.hasSuspiciousChars = true;
      results.details.push('Unusual characters in domain');
    }

    const encoded = (url.match(/%[0-9a-fA-F]{2}/g) || []).length;
    results.encodedCount = encoded;
    if (encoded > 5) {
      results.hasSuspiciousChars = true;
      results.details.push('Excessive URL encoding (' + encoded + ' sequences)');
    }

    results.hasAtSymbol = parsed.username !== '' || parsed.href.split('/')[2].indexOf('@') !== -1;
    if (results.hasAtSymbol) results.details.push('"@" symbol in address can hide the real host');

    return results;
  },

  getBand(score) {
    const s = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
    const bands = SHIVAXConfig.RISK_BANDS;
    for (let i = 0; i < bands.length; i++) {
      if (s >= bands[i].min && s <= bands[i].max) return bands[i];
    }
    return bands[bands.length - 1];
  },

  // input: { url, urlAnalysis, pageAnalysis, backend, manipulation, intent, ai }
  getRiskScore(input) {
    input = input || {};
    const urlAnalysis = input.urlAnalysis || (input.url ? this.analyzeURL(input.url) : null);
    const pageAnalysis = input.pageAnalysis || null;
    const backend = input.backend || null;
    const manipulation = input.manipulation || null;
    const intent = input.intent || null;
    const ai = input.ai || null;
    const cfg = SHIVAXConfig;
    const S = cfg.SCORE;

    const indicators = [];
    const positiveSignals = [];
    const checked = [];
    const notChecked = [];
    const groups = {};

    const self = this;
    function add(group, id, points, label, labelNe, explanation) {
      if (!points || points <= 0) return;
      indicators.push({
        id: id,
        group: group,
        points: Math.round(points),
        label: label,
        labelNe: labelNe || label,
        explanation: explanation || ''
      });
    }

    // ---------------- Web address ----------------
    if (urlAnalysis) {
      checked.push({ id: 'url_structure', label: 'Web address structure' });
      checked.push({ id: 'https', label: 'HTTPS in the address bar' });

      if (!urlAnalysis.isHTTPS) add('transport', 'no_https', S.NO_HTTPS, 'No HTTPS encryption', 'HTTPS \u0938\u0941\u0930\u0915\u094d\u0937\u093e \u091b\u0948\u0928', 'Data sent from this page may travel without encryption. HTTPS alone does not prove a site is honest.');
      if (urlAnalysis.isIP) add('url_structure', 'ip_address', S.IP_ADDRESS, 'IP address used instead of a domain name', '\u0921\u094b\u092e\u0947\u0928\u0915\u094b \u0938\u091f\u094d\u091f\u093e IP \u0920\u0947\u0917\u093e\u0928\u093e', 'Real services usually use a named domain. A bare IP address hides who runs the site.');
      if (urlAnalysis.isPunycode) add('url_structure', 'punycode', S.PUNYCODE, 'Lookalike letters in the domain (Punycode)', '\u0921\u094b\u092e\u0947\u0928\u092e\u093e \u092e\u093f\u0932\u094d\u0928\u0947 \u0926\u0947\u0916\u093f\u0928\u0947 \u0905\u0915\u094d\u0937\u0930', 'The domain uses encoded characters that can look like a trusted name.');
      if (urlAnalysis.hasExcessiveSubdomains) add('url_structure', 'excessive_subdomains', S.EXCESSIVE_SUBDOMAINS, 'Unusually many subdomains', '\u0927\u0947\u0930\u0948 \u0938\u092c\u0921\u094b\u092e\u0947\u0928', 'Long chains of subdomains are often used to look official.');
      if (urlAnalysis.hasSuspiciousTLD) add('url_structure', 'suspicious_tld', S.SUSPICIOUS_TLD, 'Top-level domain often used by scam sites', '\u0920\u0917\u0928\u093e\u0915\u093e \u0932\u093e\u0917\u093f \u092a\u094d\u0930\u092f\u094b\u0917 \u0939\u0941\u0928\u0947 \u0921\u094b\u092e\u0947\u0928', 'Some cheap domain endings are used much more often by scam sites. This is one weak signal, not proof.');
      if (urlAnalysis.isShortener) add('url_structure', 'shortener', S.SHORTENER, 'URL shortener hides the real destination', '\u0938\u094d\u0935\u0932\u094d\u092a URL \u0932\u0947 \u0938\u091a\u094d\u091a\u0947 \u0917\u0928\u094d\u0924\u0935\u094d\u092f \u0932\u0941\u0915\u093e\u0909\u0901\u091b', 'You cannot see which organization runs the final page before you open it.');
      if (urlAnalysis.isLong) add('url_structure', 'long_url', S.LONG_URL, 'Unusually long web address', '\u0905\u0938\u093e\u092e\u093e\u0928\u094d\u092f \u0932\u093e\u092e\u094d\u092c\u094b \u0935\u0947\u092c \u0920\u0947\u0917\u093e\u0928\u093e', 'Long addresses can hide the real domain or carry tracking data.');
      if (urlAnalysis.hasSuspiciousChars) add('url_structure', 'encoded_chars', S.ENCODED_CHARS, 'Unusual encoding in the address', '\u0920\u0947\u0917\u093e\u0928\u093e\u092e\u093e \u0905\u0938\u093e\u092e\u093e\u0928\u094d\u092f \u090f\u0928\u094d\u0915\u094b\u0921\u093f\u0919', 'Encoded characters can hide where a link really goes.');
      if (urlAnalysis.hasSuspiciousKeywords) add('url_structure', 'suspicious_keyword', S.SUSPICIOUS_KEYWORDS, 'Sensitive word in the domain', '\u0921\u094b\u092e\u0947\u0928\u092e\u093e \u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u0936\u092c\u094d\u0926', 'Words like "verify" or "login" in an unknown domain can imitate a real service. One word alone is weak evidence.');
      if (urlAnalysis.hasSuspiciousPath) add('url_structure', 'suspicious_path', S.SUSPICIOUS_PATH, 'Sensitive page path pattern', '\u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u092a\u0947\u091c \u092a\u093e\u0925', 'The page path looks like a login, claim or wallet page on an unknown site.');
      if (urlAnalysis.hasAtSymbol) add('url_structure', 'at_symbol', S.AT_SYMBOL, '"@" symbol in the address', '\u0920\u0947\u0917\u093e\u0928\u093e\u092e\u093e "@" \u0938\u0919\u094d\u0915\u0947\u0924', 'Everything before "@" can be ignored by the browser and used to fake a trusted name.');
      if (urlAnalysis.isKnownMalicious) add('threat_intel', 'known_malicious', S.KNOWN_MALICIOUS_LIST, 'On the demonstration known-malicious list', '\u091c\u094d\u091e\u093e\u0924 \u0926\u0941\u0937\u094d\u091f \u0921\u094b\u092e\u0947\u0928 \u0938\u0942\u091a\u0940\u092e\u093e', 'This exact host is on a short curated demonstration list of fake sites.');

      if (urlAnalysis.isKnownSafe) positiveSignals.push({ id: 'known_safe', label: 'Domain is on the recognized trusted list', labelNe: '\u0915\u094d\u0937\u0947\u0924\u094d\u0930\u0940\u092f \u0905\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0921\u094b\u092e\u0947\u0928 \u0938\u0942\u091a\u0940\u092e\u093e' });
      if (urlAnalysis.isHTTPS) positiveSignals.push({ id: 'https', label: 'HTTPS is present (this alone does not prove the site is legitimate)', labelNe: 'HTTPS \u0938\u0941\u0930\u0915\u094d\u0937\u093e \u091b (\u092f\u094b \u090f\u0915\u0932\u0948 \u092a\u094d\u0930\u092e\u093e\u0923 \u0939\u094b\u0907\u0928)' });

      // ---------------- Page content ----------------
      if (pageAnalysis && pageAnalysis.supported) {
        checked.push({ id: 'page_content', label: 'Page forms, fields and code' });
        const pa = pageAnalysis;
        if (pa.hiddenIframes && pa.hiddenIframes.length > 0) add('page_content', 'hidden_iframes', S.HIDDEN_IFRAMES, 'Hidden frame loads another site', '\u0932\u0941\u0915\u093e\u0907\u090f\u0915\u094b \u092b\u094d\u0930\u0947\u092e', 'Hidden frames can load content or collect data without showing it to you.');
        if (pa.obfuscatedJS && pa.obfuscatedJS.length > 0) add('page_content', 'obfuscated_js', S.OBFUSCATED_JS, 'Obfuscated page code', '\u0917\u0941\u092a\u094d\u0924 \u092a\u0947\u091c \u0915\u094b\u0921', 'Code that is scrambled to hide what it does is harder to review.');
        if (pa.clipboardHijack) add('page_content', 'clipboard_hijack', S.CLIPBOARD_HIJACK, 'Clipboard event handlers present', '\u0915\u094d\u0932\u093f\u092a\u092c\u094b\u0930\u094d\u0921 \u092a\u094d\u0930\u092f\u094b\u0917', 'Pages that watch copy and paste can change what you paste.');
        if (pa.cryptoMiners && pa.cryptoMiners.length > 0) add('page_content', 'crypto_miner', S.CRYPTO_MINER, 'Cryptocurrency miner code', '\u0915\u094d\u0930\u093f\u092a\u094d\u091f\u094b \u092e\u093e\u0907\u0928\u093f\u0919 \u0915\u094b\u0921', 'The page tries to use your device to mine cryptocurrency.');
        if (pa.dataExfil && pa.dataExfil.length > 0) add('page_content', 'data_exfil', S.DATA_EXFIL, 'Data-sending code patterns', '\u0938\u092e\u093e\u091a\u093e\u0930 \u092a\u0920\u093e\u0909\u0928\u0947 \u0915\u094b\u0921', 'The page contains code patterns often used to send data away quietly.');
        if (pa.externalFormActions && pa.externalFormActions.length > 0) add('page_content', 'external_form_action', S.EXTERNAL_FORM_ACTION, 'Form declares an external recipient', '\u092b\u093e\u0930\u092e \u0932\u0947 \u092c\u093e\u0939\u093f\u0930\u0915\u094b \u0910\u0924\u093f\u0939\u093e\u0938\u093f\u0915 \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e \u0926\u093f\u090f\u0915\u094b \u091b', 'The form markup names a different domain as the receiver. This is the declared destination, not a verified network request.');
        if (pa.brandMismatch && pa.hasPasswordField) add('page_content', 'fake_login_page', S.FAKE_LOGIN_PAGE, 'Login form on a page that claims another brand', '\u0905\u0930\u094d\u0915\u094b \u092c\u094d\u0930\u093e\u0928\u094d\u0921 \u092d\u0928\u0947\u0930 \u0932\u0917\u0907\u0928 \u092b\u093e\u0930\u092e', 'A password form on a page that claims a brand it does not own is a common phishing pattern.');
        if (pa.fakeSecurityBadges && pa.fakeSecurityBadges.length > 0) add('page_content', 'fake_security_badge', S.FAKE_SECURITY_BADGE, 'Security badge text on the page', '\u0938\u0941\u0930\u0915\u094d\u0937\u093e \u092c\u0948\u091c \u092a\u093e\u0920', 'Text such as "SSL secured" is easy to type on any page and proves nothing.');
        if (pa.overlayElements > 2) add('page_content', 'overlay_popup', S.OVERLAY_POPUP, 'Several overlay or popup elements', '\u0927\u0947\u0930\u0948 \u092a\u094b\u092a\u0905\u092a', 'Many overlays can be used to cover the real page or push you to click.');
        if (pa.baseTagHijack) add('page_content', 'base_tag_hijack', S.BASE_TAG_HIJACK, 'Base address points to another site', '\u092c\u0947\u0938 \u0920\u0947\u0917\u093e\u0928\u093e \u0905\u0930\u094d\u0915\u094b \u0938\u093e\u0907\u091f', 'A changed base address can redirect links and forms to a different site.');
        if (pa.suspiciousRedirects && pa.suspiciousRedirects.length > 0) add('page_content', 'meta_refresh_external', S.META_REFRESH_EXTERNAL, 'Page auto-redirects to another site', '\u0905\u0928\u094d\u092f \u0938\u093e\u0907\u091f\u092e\u093e \u0938\u094d\u0935\u092f\u0902 \u092c\u0926\u0932\u094d\u0928\u0947', 'A hidden automatic redirect can move you away from the site you chose.');
        if (pa.cryptoWalletRequests && pa.cryptoWalletRequests.length > 0) add('page_content', 'crypto_wallet_connect', S.CRYPTO_WALLET_CONNECT, 'Crypto wallet connection request', '\u0915\u094d\u0930\u093f\u092a\u094d\u091f\u094b \u0935\u093e\u0932\u0947\u091f \u091c\u094b\u0921\u094d\u0928\u0947 \u0905\u0928\u0941\u0930\u094b\u0927', 'Wallet connection requests can lead to signing transactions you do not expect.');
        if (pa.keypressLoggers > 2) add('page_content', 'excessive_keyloggers', S.EXCESSIVE_KEYLOGGERS, 'Many keyboard event listeners', '\u0927\u0947\u0930\u0948 \u0915\u0940\u092c\u094b\u0930\u094d\u0921 \u0932\u093f\u0938\u094d\u0928\u0930', 'Many keyboard listeners can be used to observe what you type.');

        // Brand identity
        checked.push({ id: 'brand', label: 'Organization name check' });
        if (pa.brandMismatch) {
          const bm = pa.brandMismatch;
          const isLookalike = bm.type === 'domain_lookalike';
          add('brand', isLookalike ? 'brand_domain_lookalike' : 'brand_mismatch', isLookalike ? S.BRAND_DOMAIN_LOOKALIKE : S.BRAND_MISMATCH,
            bm.type === 'domain_lookalike' ? 'Domain imitates ' + bm.brand : 'Page claims ' + bm.brand + ' on another domain',
            '\u092c\u094d\u0930\u093e\u0928\u094d\u0921 ' + bm.brand + ' \u0915\u094b \u091b\u0932 \u092a\u094d\u0930\u092f\u094b\u0917',
            bm.message + '. Real organizations use their own domain.');
        }
        if (pa.hasPasswordField && !urlAnalysis.isHTTPS) {
          add('transport', 'password_on_http', S.PASSWORD_ON_HTTP, 'Password field on a page without HTTPS', 'HTTPS \u092c\u093f\u0928\u093e \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u092b\u093e\u0930\u092e', 'A password typed here could travel without encryption.');
        }
        const noPageIndicators = !indicators.some(function (i) { return i.group === 'page_content'; });
        if (noPageIndicators) positiveSignals.push({ id: 'page_clean', label: 'No page-code warnings from the checks that ran', labelNe: '\u092a\u0947\u091c \u0915\u094b\u0921\u092e\u093e \u091a\u0947\u0924\u093e\u0935\u0928\u0940 \u092d\u0947\u091f\u093f\u090f\u0928' });
      } else {
        notChecked.push({ id: 'page_content', label: 'Page forms and code', reason: 'Page content was not analyzed yet' });
        notChecked.push({ id: 'brand', label: 'Organization name check', reason: 'Page content was not analyzed yet' });
      }
    }

    // ---------------- Threat intelligence / backend ----------------
    if (backend && typeof backend === 'object') {
      const sb = backend.safeBrowsing;
      if (sb) {
        if (sb.available === false) {
          notChecked.push({ id: 'safe_browsing', label: 'Google Safe Browsing', reason: sb.reason || 'Not configured or not reachable' });
        } else {
          checked.push({ id: 'safe_browsing', label: 'Google Safe Browsing' });
          if (sb.listed && sb.threats) {
            sb.threats.forEach(function (t) {
              if (t.type === 'MALWARE') add('threat_intel', 'safe_browsing_malware', S.SAFE_BROWSING_MALWARE, 'Safe Browsing: malware report', '\u0938\u0947\u092b \u092c\u094d\u0930\u093e\u0909\u091c\u093f\u0919: \u092e\u093e\u0932\u0935\u0947\u092f\u0930', 'The Safe Browsing database lists this address as a malware risk.');
              else if (t.type === 'SOCIAL_ENGINEERING') add('threat_intel', 'safe_browsing_social', S.SAFE_BROWSING_SOCIAL_ENGINEERING, 'Safe Browsing: phishing report', '\u0938\u0947\u092b \u092c\u094d\u0930\u093e\u0909\u091c\u093f\u0919: \u092b\u093f\u0936\u093f\u0919', 'The Safe Browsing database lists this address as a phishing (social engineering) site.');
              else if (t.type === 'UNWANTED_SOFTWARE') add('threat_intel', 'safe_browsing_unwanted', S.SAFE_BROWSING_UNWANTED, 'Safe Browsing: unwanted software', '\u0938\u0947\u092b \u092c\u094d\u0930\u093e\u0909\u091c\u093f\u0919: \u0905\u0928\u0935\u093e\u0902\u091b\u093f\u0924 \u0938\u092b\u094d\u091f\u0935\u0947\u092f\u0930', 'The Safe Browsing database lists this address as unwanted software.');
              else add('threat_intel', 'safe_browsing_other', S.SAFE_BROWSING_OTHER, 'Safe Browsing: threat report', '\u0938\u0947\u092b \u092c\u094d\u0930\u093e\u0909\u091c\u093f\u0919: \u0916\u0924\u0930\u093e', 'The Safe Browsing database lists this address as a threat.');
            });
          } else if (!sb.listed) {
            positiveSignals.push({ id: 'safe_browsing_clean', label: 'Safe Browsing: no report for this address', labelNe: '\u0938\u0947\u092b \u092c\u094d\u0930\u093e\u0909\u091c\u093f\u0919\u092e\u093e \u0930\u093f\u092a\u094b\u0930\u094d\u091f \u091b\u0948\u0928' });
          }
        }
      } else {
        notChecked.push({ id: 'safe_browsing', label: 'Google Safe Browsing', reason: 'Optional backend check is off' });
      }

      const rdap = backend.rdap || backend.whois;
      if (rdap) {
        if (rdap.available === false) {
          notChecked.push({ id: 'rdap', label: 'Domain registration (RDAP)', reason: rdap.reason || 'RDAP lookup did not answer' });
        } else {
          checked.push({ id: 'rdap', label: 'Domain registration (RDAP)' });
          if (rdap.ageDays !== null && rdap.ageDays !== undefined) {
            const age = rdap.ageDays;
            if (age < 1) add('domain_reputation', 'rdap_age_1d', S.RDAP_AGE_1D, 'Domain registered today', '\u0921\u094b\u092e\u0947\u0928 \u0906\u091c \u0926\u0930\u094d\u0924\u093e \u092d\u090f\u0915\u094b', 'A domain registered in the last day has no history of trust.');
            else if (age < 7) add('domain_reputation', 'rdap_age_7d', S.RDAP_AGE_7D, 'Domain registered less than 7 days ago', '\u0921\u094b\u092e\u0947\u0928 ७ \u0926\u093f\u0928 \u0928\u093e\u0918\u0947\u0915\u094b', 'Very new domains are used more often for short scam campaigns.');
            else if (age < 30) add('domain_reputation', 'rdap_age_30d', S.RDAP_AGE_30D, 'Domain registered less than 30 days ago', '\u0921\u094b\u092e\u0947\u0928 ३० \u0926\u093f\u0928 \u0928\u093e\u0918\u0947\u0915\u094b', 'New domains deserve extra care before you trust them with money or codes.');
            else if (age < 90) add('domain_reputation', 'rdap_age_90d', S.RDAP_AGE_90D, 'Domain registered less than 90 days ago', '\u0921\u094b\u092e\u0947\u0928 ९० \u0926\u093f\u0928 \u0928\u093e\u0918\u0947\u0915\u094b', 'A young domain has a shorter track record.');
            else if (age > 730) positiveSignals.push({ id: 'domain_old', label: 'Domain registration is over 2 years old', labelNe: '\u0921\u094b\u092e\u0947\u0928 \u0926\u0930\u094d\u0924\u093e २ \u0935\u0930\u094d\u0937\u092d\u0928\u094d\u0926\u093e \u092a\u0941\u0930\u093e\u0928\u094b' });
          }
          if (rdap.hasPrivacyProtection) add('domain_reputation', 'rdap_privacy', S.RDAP_PRIVACY, 'WHOIS privacy protection enabled', 'WHOIS \u0917\u094b\u092a\u0928\u0940\u092f\u0924\u093e', 'Privacy protection is common for legitimate owners too. This is a weak signal only.');
        }
      } else {
        notChecked.push({ id: 'rdap', label: 'Domain registration (RDAP)', reason: 'Optional backend check is off' });
      }

      const tlsData = backend.tls || backend.ssl;
      if (tlsData) {
        if (tlsData.available === false) {
          notChecked.push({ id: 'tls', label: 'TLS certificate inspection', reason: tlsData.reason || 'Certificate could not be inspected' });
        } else {
          checked.push({ id: 'tls', label: 'TLS certificate inspection' });
          if (tlsData.isSelfSigned) add('transport', 'tls_self_signed', S.TLS_SELF_SIGNED, 'Certificate is self-signed', '\u0938\u094d\u0935\u092f\u0902 \u0938\u0939\u093f\u0924 \u092a\u094d\u0930\u092e\u093e\u0923\u092a\u0924\u094d\u0930', 'A self-signed certificate is not checked by a trusted authority.');
          if (tlsData.isExpired) add('transport', 'tls_expired', S.TLS_EXPIRED, 'Certificate has expired', '\u092a\u094d\u0930\u092e\u093e\u0923\u092a\u0924\u094d\u0930 \u0905\u0935\u0915\u093e\u0936 \u0938\u092e\u093e\u092a\u094d\u0924', 'An expired certificate means the secure connection is not maintained properly.');
          if (tlsData.isNotYetValid) add('transport', 'tls_not_yet_valid', S.TLS_NOT_YET_VALID, 'Certificate is not valid yet', '\u092a\u094d\u0930\u092e\u093e\u0923\u092a\u0924\u094d\u0930 \u0905\u091d\u0948 \u092e\u093e\u0928\u094d\u092f \u091b\u0948\u0928', 'A certificate outside its valid dates should not be trusted.');
          if (tlsData.hostnameMatch === false) add('transport', 'tls_hostname_mismatch', S.TLS_HOSTNAME_MISMATCH, 'Certificate is for a different domain', '\u092a\u094d\u0930\u092e\u093e\u0923\u092a\u0924\u094d\u0930 \u0905\u0930\u094d\u0915\u094b \u0921\u094b\u092e\u0947\u0928\u0915\u094b \u0932\u093e\u0917\u093f', 'The certificate does not match the address you opened.');
          if (tlsData.authorized === false && !tlsData.isSelfSigned && !tlsData.isExpired && tlsData.hostnameMatch !== false) add('transport', 'tls_untrusted_issuer', S.TLS_UNTRUSTED_ISSUER, 'Certificate issuer is not trusted', '\u092a\u094d\u0930\u092e\u093e\u0923\u092a\u0924\u094d\u0930 \u091c\u093e\u0930\u0940\u0915\u0930\u094d\u0924\u093e \u0935\u093f\u0936\u094d\u0935\u0938\u0928\u0940\u092f \u091b\u0948\u0928', 'The certificate was not issued by a trusted certificate authority.');
        }
      } else {
        notChecked.push({ id: 'tls', label: 'TLS certificate inspection', reason: 'Optional backend check is off' });
      }

      const redirects = backend.redirects;
      if (redirects) {
        if (redirects.available === false) {
          notChecked.push({ id: 'redirects', label: 'Redirect analysis', reason: redirects.reason || 'Redirect chain could not be followed' });
        } else {
          checked.push({ id: 'redirects', label: 'Redirect analysis' });
          if (redirects.httpsDowngrade) add('redirects', 'redirect_downgrade', S.REDIRECT_HTTPS_DOWNGRADE, 'Redirect drops HTTPS', '\u0930\u093f\u0921\u093e\u092f\u0930\u0947\u0915\u094d\u091f\u092e\u093e HTTPS \u091b\u094d\u091f\u094d\u092f\u093e\u0907\u0928\u094d\u091b', 'An HTTPS page that sends you to HTTP can expose your data.');
          if (redirects.crossDomain) add('redirects', 'redirect_cross_domain', S.REDIRECT_CROSS_DOMAIN, 'Redirect goes to another domain', '\u0930\u093f\u0921\u093e\u092f\u0930\u0947\u0915\u094d\u091f \u0905\u0930\u094d\u0915\u094b \u0921\u094b\u092e\u0947\u0928\u092e\u093e', 'Each extra domain in the chain makes it harder to know who receives your data.');
          if (redirects.hops > 2) add('redirects', 'redirect_many_hops', S.REDIRECT_MANY_HOPS, 'Long redirect chain', '\u0932\u093e\u092e\u094d\u092c\u094b \u0930\u093f\u0921\u093e\u092f\u0930\u0947\u0915\u094d\u091f \u091a\u0947\u0928', 'A chain of redirects can hide the final destination.');
        }
      } else {
        notChecked.push({ id: 'redirects', label: 'Redirect analysis', reason: 'Optional backend check is off' });
      }
    } else {
      notChecked.push({ id: 'backend', label: 'Threat databases, RDAP, TLS and redirect checks', reason: 'Optional backend is off or not reachable' });
    }

    // ---------------- Manipulation detector ----------------
    if (manipulation) {
      checked.push({ id: 'manipulation', label: 'Persuasion pressure language' });
      (manipulation.categories || []).forEach(function (cat) {
        add('manipulation', 'manipulation:' + cat.id, cat.weight, cat.label, cat.labelNe, cat.explanationEn);
      });
      if (manipulation.score === 0) positiveSignals.push({ id: 'no_manipulation', label: 'No common pressure phrases found in the visible text', labelNe: '\u0926\u0947\u0916\u093f\u0928\u0947 \u092a\u093e\u0920\u092e\u093e \u0926\u092c\u093e\u092c\u0915\u093e \u0935\u093e\u0915\u094d\u092f\u093e\u0902\u0936 \u092d\u0947\u091f\u093f\u090f\u0928' });
    } else {
      notChecked.push({ id: 'manipulation', label: 'Persuasion pressure language', reason: 'Page text was not analyzed yet' });
    }

    // ---------------- Intent firewall ----------------
    if (intent) {
      checked.push({ id: 'intent', label: 'Intent and authorization comparison' });
      (intent.riskIndicators || []).forEach(function (ind) {
        add('intent', ind.id, ind.points, ind.label, ind.labelNe, ind.explanation);
      });
      if (intent.authorization && intent.authorization.verdict === 'ok') {
        positiveSignals.push({ id: 'authorization_ok', label: 'Your confirmed purpose matches what this page asks for', labelNe: '\u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u092a\u0947\u091c\u0915\u094b \u0905\u0928\u0941\u0930\u094b\u0927\u0938\u0901\u0917 \u092e\u093f\u0932\u094d\u091b' });
      }
    } else {
      notChecked.push({ id: 'intent', label: 'Intent and authorization comparison', reason: 'Intent analysis did not run yet' });
    }

    // ---------------- Local AI advisory ----------------
    if (ai && ai.available) {
      checked.push({ id: 'ai_advisory', label: 'Local AI advisory (text patterns)' });
      if (typeof ai.probability === 'number' && ai.probability >= 0.65) {
        const pts = SHIVAXUtils.clamp(Math.round((ai.probability - 0.5) * 20), 1, 10);
        add('ai_advisory', 'ai_advisory', pts, 'Local AI advisory: wording looks like known scam patterns', '\u0938\u094d\u0925\u093e\u0928\u0940\u092f AI \u0938\u0932\u094d\u0932\u093e\u0939: \u0936\u092c\u094d\u0926 \u0920\u0917\u0928\u093e\u0915\u094b \u0922\u093e\u0901\u091a\u093e\u0938\u0901\u0917 \u092e\u093f\u0932\u094d\u091b', 'Advisory only: a small local model scored the visible wording. It adds a small capped weight and is never a verdict on its own.');
      }
    } else if (ai) {
      notChecked.push({ id: 'ai_advisory', label: 'Local AI advisory', reason: ai.reason || 'Model not available' });
    } else {
      notChecked.push({ id: 'ai_advisory', label: 'Local AI advisory', reason: 'Local AI model was not run for this check' });
    }

    // ---------------- Allocate capped points ----------------
    const groupsById = {};
    indicators.forEach(function (ind) {
      if (!groupsById[ind.group]) groupsById[ind.group] = { id: ind.group, label: cfg.GROUP_LABELS[ind.group] || ind.group, cap: cfg.GROUP_CAPS[ind.group] || 100, indicators: [], total: 0, capped: false };
      groupsById[ind.group].indicators.push(ind);
    });

    let score = 0;
    const groupList = Object.keys(groupsById).map(function (gid) {
      const g = groupsById[gid];
      g.indicators.sort(function (a, b) { return b.points - a.points; });
      let remaining = g.cap;
      g.indicators.forEach(function (ind) {
        const award = Math.min(ind.points, remaining);
        ind.awardedPoints = award;
        ind.capped = award < ind.points;
        remaining -= award;
        g.total += award;
      });
      g.capped = remaining === 0 && g.indicators.some(function (i) { return i.capped; });
      score += g.total;
      return g;
    });

    // Only keep indicators that received points, keep capped ones visible with award 0.
    const awardedIndicators = indicators.filter(function (i) { return i.awardedPoints > 0; });
    score = Math.max(0, Math.min(100, Math.round(score)));
    const band = this.getBand(score);

    let recommendedAction;
    if (intent && intent.authorization && intent.authorization.serious) {
      recommendedAction = {
        en: 'Cancel this request. Do not type or share a code, password or payment detail. Then open the official app or website yourself.',
        ne: '\u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0915\u094b\u0921, \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0935\u093e \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0935\u093f\u0935\u0930\u0923 \u0928\u0932\u0947\u0916\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u0928\u0938\u093e\u091f\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0924\u092a\u0938\u094d\u092a\u091b\u093f \u0906\u092b\u0948\u0902 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a \u0935\u093e \u0935\u0947\u092c\u0938\u093e\u0907\u091f \u0916\u094b\u0932\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    } else if (band.id === 'low') {
      recommendedAction = {
        en: 'No serious warning signs from the checks that ran. Check the address before you enter anything. Some checks did not run (see below).',
        ne: '\u091a\u0932\u0947\u0915\u093e \u091c\u093e\u0901\u091a\u0915\u093e \u0906\u0927\u093e\u0930\u092e\u093e \u0917\u092e\u094d\u092d\u0940\u0930 \u091a\u0947\u0924\u093e\u0935\u0928\u0940 \u091b\u0948\u0928\u0964 \u0915\u0947\u0939\u0940 \u0932\u0947\u0916\u094d\u0928\u0941 \u0905\u0918\u093f \u0920\u0947\u0917\u093e\u0928\u093e \u091c\u093e\u0901\u091a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0915\u0947\u0939\u0940 \u091c\u093e\u0901\u091a \u091a\u0932\u0947\u0928\u0928\u094d (\u0924\u0932 \u0939\u0947\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d)\u0964'
      };
    } else if (band.id === 'caution') {
      recommendedAction = {
        en: 'Slow down. Review the findings and confirm the website address before you continue. Do not share codes or passwords if anything looks wrong.',
        ne: '\u0938\u093e\u0935\u0927\u093e\u0928 \u0939\u0941\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0928\u0924\u093f\u091c\u093e \u0939\u0947\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u091c\u093e\u0930\u0940 \u0930\u093e\u0916\u094d\u0928\u0941 \u0905\u0918\u093f \u0935\u0947\u092c\u0938\u093e\u0907\u091f\u0915\u094b \u0920\u0947\u0917\u093e\u0928\u093e \u092a\u0941\u0937\u094d\u091f\u093f \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0915\u0947\u0939\u0940 \u0936\u0902\u0915\u093e\u0938\u094d\u092a\u0926 \u0932\u093e\u0917\u094d\u092f\u094b \u092d\u0928\u0947 \u0915\u094b\u0921 \u0935\u093e \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0928\u0938\u093e\u091f\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    } else if (band.id === 'high') {
      recommendedAction = {
        en: 'Do not enter passwords, codes or payment details. Cancel this request and go to the official app or website.',
        ne: '\u092a\u093e\u0938\u0935\u0930\u094d\u0921, \u0915\u094b\u0921 \u0935\u093e \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0935\u093f\u0935\u0930\u0923 \u0928\u0932\u0947\u0916\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u0947\u0930 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a \u0935\u093e \u0935\u0947\u092c\u0938\u093e\u0907\u091f\u092e\u093e \u091c\u093e\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    } else {
      recommendedAction = {
        en: 'Leave this page. Do not share codes, passwords or payment details. If you already shared a code or password, change it and call your bank or service using the official number.',
        ne: '\u092f\u094b \u092a\u0947\u091c \u091b\u094b\u0921\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0915\u094b\u0921, \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0935\u093e \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0935\u093f\u0935\u0930\u0923 \u0928\u0938\u093e\u091f\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u092f\u0926\u093f \u092a\u0939\u093f\u0932\u0947 \u0928\u0948 \u0915\u094b\u0921 \u0935\u093e \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0938\u093e\u091f\u094d\u0928\u0941\u092d\u090f\u0915\u094b \u091b \u092d\u0928\u0947 \u0924\u094d\u092f\u094b \u092c\u0926\u0932\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0928\u092e\u094d\u092c\u0930\u092e\u093e \u092c\u0948\u0902\u0915 \u0935\u093e \u0938\u0947\u0935\u093e \u092a\u094d\u0930\u093e\u092f\u0915\u0930\u094d\u0924\u093e\u0932\u093e\u0908 \u092b\u094b\u0928 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    }

    if (indicators.length === 0) {
      positiveSignals.push({ id: 'no_indicators', label: 'No risk indicators fired from the checks that ran', labelNe: '\u091a\u0932\u0947\u0915\u093e \u091c\u093e\u0901\u091a\u092e\u093e \u091c\u094b\u0916\u093f\u092e\u0915\u093e \u0938\u0902\u0915\u0947\u0924 \u092d\u0947\u091f\u093f\u090f\u0928' });
    }

    return {
      score: score,
      band: band,
      level: band.id,
      levelLabel: band.label,
      indicators: indicators,
      awardedIndicators: awardedIndicators,
      groups: groupList,
      checked: checked,
      notChecked: notChecked,
      positiveSignals: positiveSignals,
      recommendedAction: recommendedAction,
      summary: {
        en: band.label + ' (risk score ' + score + '/100). ' + awardedIndicators.length + ' indicator(s) contributed. ' + notChecked.length + ' check area(s) did not run.',
        ne: band.labelNe + ' (\u091c\u094b\u0916\u093f\u092e \u0938\u094d\u0915\u094b\u0930 ' + score + '/100)\u0964 ' + awardedIndicators.length + ' \u0938\u0902\u0915\u0947\u0924 \u092f\u094b\u0917\u0926\u093e\u0928 \u0917\u0930\u094d\u092f\u094b\u0964 ' + notChecked.length + ' \u091c\u093e\u0901\u091a \u0915\u094d\u0937\u0947\u0924\u094d\u0930 \u091a\u0932\u0947\u0928\u0928\u094d\u0964'
      }
    };
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXScanner;
}
