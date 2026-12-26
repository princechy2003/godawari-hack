const TrustLensScanner = {
  analyzeURL(url) {
    var results = {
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
      isKnownMalicious: false,
      isKnownSafe: false,
      details: []
    };

    var parsed;
    try {
      parsed = new URL(url);
    } catch (e) {
      results.details.push('Invalid URL');
      return results;
    }

    results.isHTTPS = parsed.protocol === 'https:';
    if (!results.isHTTPS) {
      results.details.push('Site does not use HTTPS encryption');
    }

    var hostname = parsed.hostname;

    // IP address
    var ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (ipPattern.test(hostname)) {
      results.isIP = true;
      results.details.push('URL uses IP address instead of domain name');
    }

    // Punycode
    if (hostname.split('.').some(function(l) { return l.indexOf('xn--') === 0; })) {
      results.isPunycode = true;
      results.details.push('Domain uses Punycode encoding (possible homograph attack)');
    }

    // Excessive subdomains
    var subdomains = hostname.split('.');
    if (subdomains.length > 4) {
      results.hasExcessiveSubdomains = true;
      results.details.push('Excessive subdomains (' + subdomains.length + ' levels)');
    }

    // Suspicious TLD
    var rootDomain = TrustLensUtils.getRootDomain(hostname);
    var tld = '.' + hostname.split('.').pop();
    if (TrustLensConfig.SUSPICIOUS_TLDS.indexOf(tld.toLowerCase()) !== -1) {
      results.hasSuspiciousTLD = true;
      results.details.push('Suspicious TLD: ' + tld);
    }

    // URL shortener
    if (TrustLensConfig.SHORTENERS.indexOf(rootDomain.toLowerCase()) !== -1) {
      results.isShortener = true;
      results.details.push('URL shortener: ' + rootDomain);
    }

    // Known malicious
    var lowerHost = hostname.toLowerCase();
    if (TrustLensConfig.KNOWN_MALICIOUS.indexOf(lowerHost) !== -1 ||
        TrustLensConfig.KNOWN_MALICIOUS.indexOf(rootDomain.toLowerCase()) !== -1) {
      results.isKnownMalicious = true;
      results.details.push('KNOWN MALICIOUS DOMAIN');
    }

    // Known safe
    if (TrustLensConfig.KNOWN_SAFE.indexOf(rootDomain.toLowerCase()) !== -1) {
      results.isKnownSafe = true;
    }

    // Suspicious keywords
    if (!results.isKnownSafe) {
      for (var i = 0; i < TrustLensConfig.SUSPICIOUS_HOST_KEYWORDS.length; i++) {
        var kw = TrustLensConfig.SUSPICIOUS_HOST_KEYWORDS[i];
        if (lowerHost.split(/[.-]/).indexOf(kw) !== -1) {
          results.hasSuspiciousKeywords = true;
          results.details.push('Suspicious keyword in domain: "' + kw + '"');
          break;
        }
      }
    }

    // Suspicious paths
    var fullPath = parsed.pathname + parsed.search;
    for (var j = 0; j < TrustLensConfig.SUSPICIOUS_PATHS.length; j++) {
      if (TrustLensConfig.SUSPICIOUS_PATHS[j].test(fullPath)) {
        results.hasSuspiciousPath = true;
        results.details.push('Suspicious URL path pattern');
        break;
      }
    }

    // Long URL
    if (url.length > 200) {
      results.isLong = true;
      results.details.push('Unusually long URL (' + url.length + ' chars)');
    }

    // Suspicious chars
    var suspiciousCharPattern = /[%@#^~`|\\{}[\]<>]/;
    if (suspiciousCharPattern.test(hostname)) {
      results.hasSuspiciousChars = true;
      results.details.push('Suspicious characters in domain');
    }

    var encodedCount = (url.match(/%[0-9a-fA-F]{2}/g) || []).length;
    if (encodedCount > 5) {
      results.hasSuspiciousChars = true;
      results.details.push('Excessive URL encoding (' + encodedCount + ' sequences)');
    }

    return results;
  },

  // The main weighted scoring function
  getWeightedScore(urlAnalysis, pageAnalysis, backendData) {
    var score;
    var reasons = [];
    var positiveSignals = [];

    // ===== BASE SCORE =====
    // KNOWN SAFE domains get high base, everything else gets lower base
    if (urlAnalysis.isKnownSafe) {
      score = TrustLensConfig.BASE_SCORE_KNOWN_SAFE;
      positiveSignals.push('Known trusted domain (base score: ' + score + ')');
    } else if (urlAnalysis.isKnownMalicious) {
      score = 5;
      reasons.push('KNOWN MALICIOUS DOMAIN');
    } else {
      // Unknown domains get a penalty - we do NOT assume they are safe
      score = TrustLensConfig.BASE_SCORE_UNKOWN;
    }

    // ===== THREAT INTELLIGENCE (HIGHEST PRIORITY) =====
    if (backendData && backendData.available !== false) {
      // Safe Browsing
      if (backendData.safeBrowsing) {
        var sb = backendData.safeBrowsing;
        if (sb.listed && sb.threats) {
          sb.threats.forEach(function(t) {
            if (t.type === 'MALWARE') {
              score -= TrustLensConfig.SCORE.SAFE_BROWSING_MALWARE;
              reasons.push('Google Safe Browsing: MALWARE DETECTED (-' + TrustLensConfig.SCORE.SAFE_BROWSING_MALWARE + ')');
            } else if (t.type === 'SOCIAL_ENGINEERING') {
              score -= TrustLensConfig.SCORE.SAFE_BROWSING_SOCIAL_ENGINEERING;
              reasons.push('Google Safe Browsing: SOCIAL ENGINEERING / PHISHING (-' + TrustLensConfig.SCORE.SAFE_BROWSING_SOCIAL_ENGINEERING + ')');
            } else if (t.type === 'UNWANTED_SOFTWARE') {
              score -= TrustLensConfig.SCORE.SAFE_BROWSING_UNWANTED;
              reasons.push('Google Safe Browsing: UNWANTED SOFTWARE (-' + TrustLensConfig.SCORE.SAFE_BROWSING_UNWANTED + ')');
            } else {
              score -= 35;
              reasons.push('Google Safe Browsing: THREAT DETECTED (-35)');
            }
          });
        }
      }

      // PhishTank
      if (backendData.phishTank && backendData.phishTank.listed) {
        score -= TrustLensConfig.SCORE.PHISHTANK_LISTED;
        reasons.push('PhishTank: CONFIRMED PHISHING (-' + TrustLensConfig.SCORE.PHISHTANK_LISTED + ')');
      }

      // URLhaus
      if (backendData.urlhaus && backendData.urlhaus.listed) {
        score -= TrustLensConfig.SCORE.URLHAUS_LISTED;
        reasons.push('URLhaus: MALWARE DISTRIBUTION URL (-' + TrustLensConfig.SCORE.URLHAUS_LISTED + ')');
      }

      // VirusTotal
      if (backendData.virusTotal && backendData.virusTotal.listed) {
        var vtScore = backendData.virusTotal.malicious || 0;
        if (vtScore >= 5) {
          score -= 55;
          reasons.push('VirusTotal: ' + vtScore + ' engines flag as malicious (-55)');
        } else if (vtScore >= 1) {
          score -= 35;
          reasons.push('VirusTotal: ' + vtScore + ' engine(s) flag as malicious (-35)');
        }
        if (backendData.virusTotal.suspicious > 0) {
          score -= 15;
          reasons.push('VirusTotal: ' + backendData.virusTotal.suspicious + ' engine(s) flag as suspicious (-15)');
        }
      }

      // SSL
      if (backendData.ssl && backendData.ssl.available) {
        if (backendData.ssl.isSelfSigned) {
          score -= TrustLensConfig.SCORE.SSL_SELF_SIGNED;
          reasons.push('Self-signed SSL certificate (-' + TrustLensConfig.SCORE.SSL_SELF_SIGNED + ')');
        }
        if (backendData.ssl.isExpired) {
          score -= TrustLensConfig.SCORE.SSL_EXPIRED;
          reasons.push('SSL certificate expired (-' + TrustLensConfig.SCORE.SSL_EXPIRED + ')');
        }
        if (backendData.ssl.hostnameMatch === false) {
          score -= TrustLensConfig.SCORE.SSL_HOSTNAME_MISMATCH;
          reasons.push('SSL hostname mismatch (-' + TrustLensConfig.SCORE.SSL_HOSTNAME_MISMATCH + ')');
        }
      }

      if (backendData.ssl && backendData.ssl.available && backendData.ssl.authorized === false && !backendData.ssl.isSelfSigned && !backendData.ssl.isExpired && backendData.ssl.hostnameMatch) {
        score -= TrustLensConfig.SCORE.SSL_ISSUER_UNTRUSTED;
        reasons.push('Untrusted certificate issuer (-' + TrustLensConfig.SCORE.SSL_ISSUER_UNTRUSTED + ')');
      }

      // Domain age
      if (backendData.whois && backendData.whois.available && backendData.whois.ageDays !== null) {
        var age = backendData.whois.ageDays;
        if (age < 1) {
          score -= TrustLensConfig.SCORE.DOMAIN_AGE_1D;
          reasons.push('Domain registered TODAY (-' + TrustLensConfig.SCORE.DOMAIN_AGE_1D + ')');
        } else if (age < 7) {
          score -= TrustLensConfig.SCORE.DOMAIN_AGE_7D;
          reasons.push('Domain less than 7 days old (-' + TrustLensConfig.SCORE.DOMAIN_AGE_7D + ')');
        } else if (age < 30) {
          score -= TrustLensConfig.SCORE.DOMAIN_AGE_30D;
          reasons.push('Domain less than 30 days old (-' + TrustLensConfig.SCORE.DOMAIN_AGE_30D + ')');
        } else if (age < 90) {
          score -= TrustLensConfig.SCORE.DOMAIN_AGE_90D;
          reasons.push('Domain less than 90 days old (-' + TrustLensConfig.SCORE.DOMAIN_AGE_90D + ')');
        } else if (age > 730) {
          score += 3;
          positiveSignals.push('Domain is over 2 years old (+3)');
        }
        if (backendData.whois.hasPrivacyProtection) {
          score -= TrustLensConfig.SCORE.PRIVACY_PROTECTED;
          reasons.push('WHOIS privacy protection enabled (-' + TrustLensConfig.SCORE.PRIVACY_PROTECTED + ')');
        }
      }
    } else {
      positiveSignals.push('Threat databases were not checked');
    }

    // ===== URL SIGNALS =====
    if (!urlAnalysis.isHTTPS) {
      score -= TrustLensConfig.SCORE.NO_HTTPS;
      reasons.push('No HTTPS encryption (-' + TrustLensConfig.SCORE.NO_HTTPS + ')');
    }
    if (urlAnalysis.isIP) {
      score -= TrustLensConfig.SCORE.IP_ADDRESS;
      reasons.push('IP address used instead of domain (-' + TrustLensConfig.SCORE.IP_ADDRESS + ')');
    }
    if (urlAnalysis.isPunycode) {
      score -= TrustLensConfig.SCORE.PUNYCODE;
      reasons.push('Punycode domain (possible homograph) (-' + TrustLensConfig.SCORE.PUNYCODE + ')');
    }
    if (urlAnalysis.hasExcessiveSubdomains) {
      score -= TrustLensConfig.SCORE.EXCESSIVE_SUBDOMAINS;
      reasons.push('Excessive subdomains (-' + TrustLensConfig.SCORE.EXCESSIVE_SUBDOMAINS + ')');
    }
    if (urlAnalysis.hasSuspiciousTLD) {
      score -= TrustLensConfig.SCORE.SUSPICIOUS_TLD;
      reasons.push('Suspicious TLD (-' + TrustLensConfig.SCORE.SUSPICIOUS_TLD + ')');
    }
    if (urlAnalysis.isLong) {
      score -= TrustLensConfig.SCORE.LONG_URL;
      reasons.push('Unusually long URL (-' + TrustLensConfig.SCORE.LONG_URL + ')');
    }
    if (urlAnalysis.hasSuspiciousChars) {
      score -= TrustLensConfig.SCORE.ENCODED_CHARS;
      reasons.push('Suspicious characters in URL (-' + TrustLensConfig.SCORE.ENCODED_CHARS + ')');
    }
    if (urlAnalysis.isShortener) {
      score -= TrustLensConfig.SCORE.SHORTENER;
      reasons.push('URL shortener masks real destination (-' + TrustLensConfig.SCORE.SHORTENER + ')');
    }
    if (urlAnalysis.hasSuspiciousKeywords) {
      score -= TrustLensConfig.SCORE.SUSPICIOUS_KEYWORDS;
      reasons.push('Suspicious keyword in domain (-' + TrustLensConfig.SCORE.SUSPICIOUS_KEYWORDS + ')');
    }
    if (urlAnalysis.hasSuspiciousPath) {
      score -= TrustLensConfig.SCORE.SUSPICIOUS_PATH;
      reasons.push('Suspicious URL path (-' + TrustLensConfig.SCORE.SUSPICIOUS_PATH + ')');
    }

    // ===== PAGE ANALYSIS =====
    if (pageAnalysis) {
      // Hidden iframes
      if (pageAnalysis.hiddenIframes && pageAnalysis.hiddenIframes.length > 0) {
        score -= TrustLensConfig.SCORE.HIDDEN_IFRAMES;
        reasons.push('Hidden iframes detected (-' + TrustLensConfig.SCORE.HIDDEN_IFRAMES + ')');
      }

      // Obfuscated JS
      if (pageAnalysis.obfuscatedJS && pageAnalysis.obfuscatedJS.length > 0) {
        score -= TrustLensConfig.SCORE.OBFUSCATED_JS;
        reasons.push('Obfuscated JavaScript (-' + TrustLensConfig.SCORE.OBFUSCATED_JS + ')');
      }

      // Clipboard hijacking
      if (pageAnalysis.clipboardHijack) {
        score -= TrustLensConfig.SCORE.CLIPBOARD_HIJACK;
        reasons.push('Clipboard hijacking attempt (-' + TrustLensConfig.SCORE.CLIPBOARD_HIJACK + ')');
      }

      // Crypto miners
      if (pageAnalysis.cryptoMiners && pageAnalysis.cryptoMiners.length > 0) {
        score -= TrustLensConfig.SCORE.CRYPTO_MINER;
        reasons.push('Cryptocurrency miner detected (-' + TrustLensConfig.SCORE.CRYPTO_MINER + ')');
      }

      // Data exfiltration
      if (pageAnalysis.dataExfil && pageAnalysis.dataExfil.length > 0) {
        score -= TrustLensConfig.SCORE.DATA_EXFIL;
        reasons.push('Data exfiltration patterns (-' + TrustLensConfig.SCORE.DATA_EXFIL + ')');
      }

      // External form actions
      if (pageAnalysis.externalFormActions && pageAnalysis.externalFormActions.length > 0) {
        score -= TrustLensConfig.SCORE.FORM_SUBMITS_EXTERNALLY;
        reasons.push('Form submits to external domain (-' + TrustLensConfig.SCORE.FORM_SUBMITS_EXTERNALLY + ')');
      }

      // Password field on non-HTTPS
      if (pageAnalysis.hasPasswordField && !urlAnalysis.isHTTPS) {
        score -= TrustLensConfig.SCORE.PASSWORD_FIELD_NO_HTTPS;
        reasons.push('Password field on non-HTTPS page (-' + TrustLensConfig.SCORE.PASSWORD_FIELD_NO_HTTPS + ')');
      }

      // Brand mismatch
      if (pageAnalysis.brandMismatch) {
        score -= TrustLensConfig.SCORE.BRAND_MISMATCH;
        reasons.push('Brand impersonation: ' + pageAnalysis.brandMismatch.brand + ' (-' + TrustLensConfig.SCORE.BRAND_MISMATCH + ')');
      }

      // === NEW DECEPTIVE PATTERN DETECTION ===

      // Fake login pages on non-standard domains
      if (pageAnalysis.fakeLoginIndicators && pageAnalysis.fakeLoginIndicators.length > 0 && pageAnalysis.brandMismatch && !urlAnalysis.isKnownSafe) {
        score -= TrustLensConfig.SCORE.FAKE_LOGIN_PAGE;
        reasons.push('Login page on unknown domain (-' + TrustLensConfig.SCORE.FAKE_LOGIN_PAGE + ')');
      }

      // Urgency language
      if (pageAnalysis.urgencyLanguage && pageAnalysis.urgencyLanguage.length > 1 && pageAnalysis.hasPasswordField && !urlAnalysis.isKnownSafe) {
        var urgencyCount = Math.min(pageAnalysis.urgencyLanguage.length, 3);
        score -= TrustLensConfig.SCORE.URGENCY_LANGUAGE * urgencyCount;
        reasons.push('Urgency/manipulation language (' + urgencyCount + ' instances) (-' + (TrustLensConfig.SCORE.URGENCY_LANGUAGE * urgencyCount) + ')');
      }

      // Fake security badges
      if (pageAnalysis.fakeSecurityBadges && pageAnalysis.fakeSecurityBadges.length > 0 && pageAnalysis.hasPasswordField && !urlAnalysis.isKnownSafe) {
        score -= TrustLensConfig.SCORE.FAKE_SECURITY_BADGE;
        reasons.push('Fake security badges detected (-' + TrustLensConfig.SCORE.FAKE_SECURITY_BADGE + ')');
      }

      // Download prompts
      if (pageAnalysis.downloadPrompts && pageAnalysis.downloadPrompts.length > 0) {
        score -= TrustLensConfig.SCORE.DOWNLOAD_PROMPT;
        reasons.push('Download prompt detected (-' + TrustLensConfig.SCORE.DOWNLOAD_PROMPT + ')');
      }

      // Suspicious redirects
      if (pageAnalysis.suspiciousRedirects && pageAnalysis.suspiciousRedirects.length > 0) {
        score -= TrustLensConfig.SCORE.REDIRECT_CHAIN;
        reasons.push('Redirect to external domain (-' + TrustLensConfig.SCORE.REDIRECT_CHAIN + ')');
      }

      // Overlay popups
      if (pageAnalysis.overlayElements > 2) {
        score -= TrustLensConfig.SCORE.OVERLAY_POPUP;
        reasons.push('Multiple overlay/popup elements (-' + TrustLensConfig.SCORE.OVERLAY_POPUP + ')');
      }

      // Crypto wallet requests
      if (pageAnalysis.cryptoWalletRequests && pageAnalysis.cryptoWalletRequests.length > 0) {
        score -= TrustLensConfig.SCORE.CRYPTO_WALLET_CONNECT;
        reasons.push('Crypto wallet connection request (-' + TrustLensConfig.SCORE.CRYPTO_WALLET_CONNECT + ')');
      }

      // Base tag hijack
      if (pageAnalysis.baseTagHijack) {
        score -= 20;
        reasons.push('Base tag hijack detected (-20)');
      }

      // Keypress loggers
      if (pageAnalysis.keypressLoggers > 2) {
        score -= 10;
        reasons.push('Excessive keypress event listeners (-10)');
      }
    }

    // ===== POSITIVE SIGNALS =====
    if (urlAnalysis.isKnownSafe) {
      score += 5;
      positiveSignals.push('Recognized trusted domain (+5)');
    }

    if (reasons.length === 0 && !urlAnalysis.isKnownSafe) {
      score += TrustLensConfig.SCORE.NO_SUSPICIOUS_INDICATORS;
      positiveSignals.push('No suspicious indicators (+' + TrustLensConfig.SCORE.NO_SUSPICIOUS_INDICATORS + ')');
    }

    // Clamp
    score = Math.max(0, Math.min(100, score));

    var level;
    if (score >= 90) level = 'VERY LOW RISK';
    else if (score >= 75) level = 'LOW RISK';
    else if (score >= 50) level = 'MODERATE RISK';
    else if (score >= 25) level = 'HIGH RISK';
    else level = 'CRITICAL RISK';

    return {
      score: score,
      level: level,
      reasons: reasons,
      positiveSignals: positiveSignals
    };
  }
};

if (typeof module !== 'undefined') {
  module.exports = TrustLensScanner;
}
