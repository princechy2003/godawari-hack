(() => {
  var els = {
    loading: document.getElementById('loading-state'),
    loadingDetail: document.getElementById('loading-detail'),
    error: document.getElementById('error-state'),
    errorMsg: document.getElementById('error-message'),
    result: document.getElementById('result-state'),
    domain: document.getElementById('domain-display'),
    scoreNumber: document.getElementById('score-number'),
    scoreCircle: document.getElementById('score-circle'),
    riskLevel: document.getElementById('risk-level'),
    checksList: document.getElementById('checks-list'),
    passwordSection: document.getElementById('password-section'),
    passwordList: document.getElementById('password-list'),
    deepfakeSection: document.getElementById('deepfake-section'),
    deepfakeList: document.getElementById('deepfake-list'),
    dnaSection: document.getElementById('dna-section'),
    dnaCard: document.getElementById('dna-card'),
    impersonationSection: document.getElementById('impersonation-section'),
    impersonationList: document.getElementById('impersonation-list'),
    positiveSection: document.getElementById('positive-signals-section'),
    positiveList: document.getElementById('positive-list'),
    recommendation: document.getElementById('recommendation-text'),
    fullContent: document.getElementById('full-analysis-content'),
    historyList: document.getElementById('history-list'),
    btnFull: document.getElementById('btn-full-analysis'),
    btnBack: document.getElementById('btn-back'),
    btnSettingsBack: document.getElementById('btn-settings-back'),
    btnClearHistory: document.getElementById('btn-clear-history'),
    screenOverview: document.getElementById('screen-overview'),
    screenFull: document.getElementById('screen-full'),
    screenSettings: document.getElementById('screen-settings'),
    bottomNav: document.getElementById('bottom-nav'),
    toggleAutoProtect: document.getElementById('toggle-autoprotect'),
    toggleTrackers: document.getElementById('toggle-trackers'),
    toggleHttps: document.getElementById('toggle-https'),
    toggleBackend: document.getElementById('toggle-backend'),
    toggleAlerts: document.getElementById('toggle-alerts'),
    toggleIntercept: document.getElementById('toggle-intercept'),
    togglePassword: document.getElementById('toggle-password'),
    toggleDeepfake: document.getElementById('toggle-deepfake'),
    statusDot: document.getElementById('status-dot'),
    statusText: document.getElementById('status-text')
  };

  var currentResult = null;
  var currentTabId = null;

  function showScreen(name) {
    document.querySelectorAll('.screen').forEach(function(s) { s.classList.remove('active'); });
    document.querySelectorAll('.nav-btn').forEach(function(b) { b.classList.remove('active'); });
    if (name === 'overview') {
      els.screenOverview.classList.add('active');
      els.bottomNav.querySelector('[data-screen="overview"]').classList.add('active');
    } else if (name === 'full') {
      els.screenFull.classList.add('active');
    } else if (name === 'settings') {
      els.screenSettings.classList.add('active');
      els.bottomNav.querySelector('[data-screen="settings"]').classList.add('active');
      loadHistory();
      chrome.runtime.sendMessage({ type: 'GET_EVENT_LOG' }, function(log) {
        var list = document.getElementById('event-list');
        list.textContent = (log && log.length) ? '' : 'No events';
        (log || []).slice(0, 10).forEach(function(ev) {
          var d = document.createElement('div');
          d.className = 'history-item';
          d.textContent = ev.message;
          list.appendChild(d);
        });
      });
    }
  }

  function showError(msg) {
    els.loading.classList.add('hidden');
    els.error.classList.remove('hidden');
    els.result.classList.add('hidden');
    if (msg) els.errorMsg.textContent = msg;
  }

  function showResult() {
    els.loading.classList.add('hidden');
    els.error.classList.add('hidden');
    els.result.classList.remove('hidden');
  }

  function setLoadingDetail(text) {
    if (els.loadingDetail) els.loadingDetail.textContent = text;
  }

  function setServerStatus(online) {
    els.statusDot.className = 'status-dot ' + (online ? 'online' : 'offline');
    els.statusText.textContent = online ? 'Server Online' : 'Local Mode';
  }

  function getScoreColor(score) {
    if (score >= 80) return 'var(--accent-green)';
    if (score >= 60) return 'var(--accent-cyan)';
    if (score >= 40) return 'var(--accent-yellow)';
    if (score >= 20) return 'var(--accent-orange)';
    return 'var(--accent-red)';
  }

  function getStrengthLevel(score) {
    if (score >= 80) return 'very-strong';
    if (score >= 60) return 'strong';
    if (score >= 40) return 'fair';
    if (score >= 20) return 'weak';
    return 'very-weak';
  }

  function renderChecks(urlAnalysis, pageAnalysis) {
    var checks = [];
    checks.push({ label: 'HTTPS Encryption', pass: urlAnalysis.isHTTPS });
    checks.push({ label: 'Known domain (not suspicious TLD)', pass: !urlAnalysis.hasSuspiciousTLD });
    checks.push({ label: 'Not a URL shortener', pass: !urlAnalysis.isShortener });
    checks.push({ label: 'Normal subdomain count', pass: !urlAnalysis.hasExcessiveSubdomains });

    if (pageAnalysis && pageAnalysis.supported) {
      checks.push({ label: 'No hidden iframes', pass: !pageAnalysis.hiddenIframes || pageAnalysis.hiddenIframes.length === 0 });
      checks.push({ label: 'No obfuscated JavaScript', pass: !pageAnalysis.obfuscatedJS || pageAnalysis.obfuscatedJS.length === 0 });
      checks.push({ label: 'No clipboard hijacking', pass: !pageAnalysis.clipboardHijack });
      checks.push({ label: 'No crypto miners', pass: !pageAnalysis.cryptoMiners || pageAnalysis.cryptoMiners.length === 0 });

      if (pageAnalysis.brandMismatch) {
        checks.push({ label: 'Brand identity matches domain', pass: false, warn: true, extra: pageAnalysis.brandMismatch.brand });
      } else {
        checks.push({ label: 'Brand identity matches domain', pass: true });
      }
    }

    els.checksList.innerHTML = '';
    checks.forEach(function(check) {
      var div = document.createElement('div');
      div.className = 'check-item';
      var iconClass = check.pass ? 'check-pass' : (check.warn ? 'check-warn' : 'check-fail');
      var icon = check.pass ? '\u2713' : (check.warn ? '\u26A0' : '\u2717');
      div.innerHTML = '<span class="' + iconClass + '">' + icon + '</span><span class="check-text">' + TrustLensUtils.sanitizeText(check.label) + (check.extra ? ' (' + TrustLensUtils.sanitizeText(check.extra) + ')' : '') + '</span>';
      els.checksList.appendChild(div);
    });
  }

  function renderPositiveSignals(signals) {
    if (!signals || signals.length === 0) { els.positiveSection.classList.add('hidden'); return; }
    els.positiveSection.classList.remove('hidden');
    els.positiveList.innerHTML = '';
    signals.forEach(function(s) {
      var div = document.createElement('div');
      div.className = 'check-item';
      div.innerHTML = '<span class="check-pass">\u2713</span><span class="check-text">' + TrustLensUtils.sanitizeText(s) + '</span>';
      els.positiveList.appendChild(div);
    });
  }

  function renderSiteDNA(dna) {
    if (!dna) { els.dnaSection.classList.add('hidden'); return; }
    els.dnaSection.classList.remove('hidden');
    var html = '';
    html += '<div class="dna-row"><span class="dna-label">Fingerprint</span><span class="dna-value dna-hash">' + TrustLensUtils.sanitizeText(dna.fingerprint || '-') + '</span></div>';
    html += '<div class="dna-row"><span class="dna-label">Elements</span><span class="dna-value">' + (dna.totalElements || 0) + '</span></div>';
    html += '<div class="dna-row"><span class="dna-label">Forms</span><span class="dna-value">' + (dna.formCount || 0) + '</span></div>';
    html += '<div class="dna-row"><span class="dna-label">Links</span><span class="dna-value">' + (dna.linkCount || 0) + '</span></div>';
    html += '<div class="dna-row"><span class="dna-label">Images</span><span class="dna-value">' + (dna.imageCount || 0) + '</span></div>';
    html += '<div class="dna-row"><span class="dna-label">Scripts</span><span class="dna-value">' + (dna.scriptCount || 0) + '</span></div>';
    html += '<div class="dna-row"><span class="dna-label">Layout</span><span class="dna-value">' +
      (dna.hasHeader ? 'Header ' : '') +
      (dna.hasNav ? 'Nav ' : '') +
      (dna.hasFooter ? 'Footer ' : '') +
      (dna.hasSidebar ? 'Sidebar' : 'Basic') + '</span></div>';
    html += '<div class="dna-row"><span class="dna-label">Language</span><span class="dna-value">' + TrustLensUtils.sanitizeText(dna.language || 'Not set') + '</span></div>';
    if (dna.ogSiteName) {
      html += '<div class="dna-row"><span class="dna-label">OG Site</span><span class="dna-value">' + TrustLensUtils.sanitizeText(dna.ogSiteName) + '</span></div>';
    }
    els.dnaCard.innerHTML = html;
  }

  function renderImpersonation(warnings) {
    if (!warnings || warnings.length === 0) { els.impersonationSection.classList.add('hidden'); return; }
    els.impersonationSection.classList.remove('hidden');
    els.impersonationList.innerHTML = '';
    warnings.forEach(function(w) {
      var div = document.createElement('div');
      div.className = 'check-item';
      var sevColor = w.severity === 'critical' ? 'var(--accent-red)' : w.severity === 'high' ? 'var(--accent-orange)' : 'var(--accent-yellow)';
      div.innerHTML = '<span class="check-warn">\u26A0</span><span class="check-text" style="color:' + sevColor + '">' + TrustLensUtils.sanitizeText(w.message) + '</span>';
      els.impersonationList.appendChild(div);
    });
  }

  // ---- Password Analysis Rendering ----
  function renderPasswordAnalysis(passwords) {
    if (!passwords || passwords.length === 0) { els.passwordSection.classList.add('hidden'); return; }
    els.passwordSection.classList.remove('hidden');
    els.passwordList.innerHTML = '';

    passwords.forEach(function(pw) {
      var div = document.createElement('div');
      div.className = 'password-item';
      var color = getScoreColor(pw.score);
      var level = pw.level || 'very-weak';
      var levelLabel = level.replace('-', ' ').toUpperCase();

      var html = '<div class="password-strength-bar">';
      html += '<div class="password-strength-label" style="color:' + color + '">' + TrustLensUtils.sanitizeText(pw.fieldName || 'Password') + ' - ' + levelLabel + '</div>';
      html += '<div class="password-bar-track"><div class="password-bar-fill" style="width:' + pw.score + '%;background:' + color + '"></div></div>';
      html += '<div class="password-meta">' + pw.entropy + ' bits entropy | ' + (pw.weaknesses ? pw.weaknesses.length : 0) + ' issues</div>';

      if (pw.pwned === null) {
        html += '<div class="password-hibp" style="color:var(--accent-yellow)">Could not check breach databases</div>';
      } else if (pw.pwned) {
        html += '<div class="password-hibp" style="color:var(--accent-red)">BREACHED: Seen ' + (pw.pwnedCount || 0).toLocaleString() + ' times in data breaches</div>';
      } else if (pw.pwned === false) {
        html += '<div class="password-hibp" style="color:var(--accent-green)">Not found in known breaches</div>';
      }

      if (pw.weaknesses && pw.weaknesses.length > 0) {
        html += '<div class="password-meta" style="margin-top:4px;">';
        pw.weaknesses.slice(0, 2).forEach(function(w) {
          html += '<div>- ' + TrustLensUtils.sanitizeText(w) + '</div>';
        });
        html += '</div>';
      }

      html += '</div>';
      div.innerHTML = html;
      els.passwordList.appendChild(div);
    });
  }

  // ---- Deepfake Analysis Rendering ----
  function renderDeepfakeAnalysis(deepfakeResult) {
    if (!deepfakeResult || deepfakeResult.flaggedCount === 0) { els.deepfakeSection.classList.add('hidden'); return; }
    els.deepfakeSection.classList.remove('hidden');
    els.deepfakeList.innerHTML = '';

    // Summary
    var summary = document.createElement('div');
    summary.className = 'deepfake-item';
    var riskColor = getScoreColor(100 - deepfakeResult.totalRisk);
    summary.innerHTML = '<div class="deepfake-icon" style="background:rgba(255,107,53,0.15);color:var(--accent-orange)">AI</div>' +
      '<div class="deepfake-info"><div class="deepfake-type">' + deepfakeResult.flaggedCount + ' AI content indicators found</div>' +
      '<div class="deepfake-detail">Risk score: ' + deepfakeResult.totalRisk + '/100' +
      (deepfakeResult.hasProvenance ? ' | C2PA provenance detected' : '') + '</div></div>';
    els.deepfakeList.appendChild(summary);

    // Individual items (show first 5)
    deepfakeResult.items.slice(0, 5).forEach(function(item) {
      var div = document.createElement('div');
      div.className = 'deepfake-item';
      var typeIcon = item.type === 'image' ? 'IMG' : item.type === 'video' ? 'VID' : item.type === 'iframe' ? 'IFR' : 'SRC';
      var bgColor = item.riskScore > 30 ? 'rgba(255,59,92,0.15)' : item.riskScore > 15 ? 'rgba(255,107,53,0.15)' : 'rgba(255,184,0,0.15)';
      var textColor = item.riskScore > 30 ? 'var(--accent-red)' : item.riskScore > 15 ? 'var(--accent-orange)' : 'var(--accent-yellow)';

      var detailText = item.flags.slice(0, 2).map(function(f) { return f.message; }).join('; ');

      div.innerHTML = '<div class="deepfake-icon" style="background:' + bgColor + ';color:' + textColor + ';font-size:9px;font-weight:600;">' + typeIcon + '</div>' +
        '<div class="deepfake-info"><div class="deepfake-type">' + TrustLensUtils.sanitizeText(detailText) + '</div>' +
        '<div class="deepfake-detail">Risk: ' + item.riskScore + ' | Flags: ' + item.flags.length + '</div></div>';
      els.deepfakeList.appendChild(div);
    });

    if (deepfakeResult.items.length > 5) {
      var more = document.createElement('div');
      more.className = 'deepfake-item';
      more.innerHTML = '<div class="deepfake-info"><div class="deepfake-detail" style="text-align:center;">+' + (deepfakeResult.items.length - 5) + ' more items</div></div>';
      els.deepfakeList.appendChild(more);
    }
  }

  function getRecommendation(score) {
    if (score >= 90) return 'This website shows very strong security indicators. Standard online safety practices still apply.';
    if (score >= 75) return 'This website appears trustworthy based on available checks. Minor concerns may exist but are not alarming.';
    if (score >= 50) return 'This website has moderate risk indicators. Review the details carefully before entering sensitive information.';
    if (score >= 25) return 'WARNING: This website has multiple serious warning signs. Do NOT enter passwords, payment info, or personal data. Consider leaving immediately.';
    return 'DANGER: This website has critical risk indicators strongly associated with phishing, malware, or fraud. Do NOT interact with this site. Leave immediately.';
  }

  function setScoreVisual(score) {
    var circumference = 2 * Math.PI * 52;
    var offset = circumference - (score / 100) * circumference;
    els.scoreCircle.style.strokeDasharray = circumference;
    els.scoreCircle.style.strokeDashoffset = offset;

    var color, riskClass;
    if (score >= 90) { color = 'var(--accent-green)'; riskClass = 'risk-very-low'; }
    else if (score >= 75) { color = 'var(--accent-green)'; riskClass = 'risk-low'; }
    else if (score >= 50) { color = 'var(--accent-yellow)'; riskClass = 'risk-moderate'; }
    else if (score >= 25) { color = 'var(--accent-orange)'; riskClass = 'risk-high'; }
    else { color = 'var(--accent-red)'; riskClass = 'risk-critical'; }

    els.scoreCircle.style.stroke = color;
    els.scoreNumber.textContent = score;
    els.scoreNumber.style.color = color;
    els.riskLevel.className = 'risk-level ' + riskClass;
    var levels = { 'risk-very-low': 'VERY LOW RISK', 'risk-low': 'LOW RISK', 'risk-moderate': 'MODERATE RISK', 'risk-high': 'HIGH RISK', 'risk-critical': 'CRITICAL RISK' };
    els.riskLevel.textContent = levels[riskClass] || 'UNKNOWN';
  }

  function renderFullAnalysis(data) {
    var urlAnalysis = data.local.urlAnalysis;
    var pageAnalysis = data.local.pageAnalysis;
    var riskResult = data.riskResult;
    var backend = data.backend;
    var html = '';

    // URL Analysis
    html += '<div class="analysis-section"><h4>URL Analysis</h4>';
    html += '<div class="analysis-row"><span class="analysis-label">URL</span><span class="analysis-value url-value">' + TrustLensUtils.sanitizeText(data.url || '') + '</span></div>';
    html += '<div class="analysis-row"><span class="analysis-label">Domain</span><span class="analysis-value">' + TrustLensUtils.sanitizeText(data.domain || '') + '</span></div>';
    html += '<div class="analysis-row"><span class="analysis-label">Root Domain</span><span class="analysis-value">' + TrustLensUtils.sanitizeText(TrustLensUtils.getRootDomain(data.domain || '')) + '</span></div>';
    html += '<div class="analysis-row"><span class="analysis-label">HTTPS</span><span class="analysis-value">' + (urlAnalysis.isHTTPS ? 'Yes' : 'No') + '</span></div>';
    html += '<div class="analysis-row"><span class="analysis-label">Known Safe</span><span class="analysis-value">' + (urlAnalysis.isKnownSafe ? 'Yes' : 'No') + '</span></div>';
    html += '<div class="analysis-row"><span class="analysis-label">Known Malicious</span><span class="analysis-value" style="' + (urlAnalysis.isKnownMalicious ? 'color:var(--accent-red)' : '') + '">' + (urlAnalysis.isKnownMalicious ? 'YES' : 'No') + '</span></div>';
    if (urlAnalysis.details.length > 0) {
      html += '<div style="margin-top:8px">';
      urlAnalysis.details.forEach(function(d) { html += '<div class="analysis-list-item">' + TrustLensUtils.sanitizeText(d) + '</div>'; });
      html += '</div>';
    }
    html += '</div>';

    // Backend Threat Intelligence
    if (backend && data.serverAvailable) {
      html += '<div class="analysis-section"><h4>Threat Intelligence</h4>';
      if (backend.safeBrowsing) {
        var sb = backend.safeBrowsing;
        if (sb.available === false) { html += '<div class="analysis-row"><span class="analysis-label">Safe Browsing</span><span class="analysis-value">Could not check</span></div>'; }
        else if (sb.listed) { html += '<div class="analysis-row"><span class="analysis-label">Safe Browsing</span><span class="analysis-value" style="color:var(--accent-red)">THREAT DETECTED</span></div>'; }
        else { html += '<div class="analysis-row"><span class="analysis-label">Safe Browsing</span><span class="analysis-value" style="color:var(--accent-green)">Clean</span></div>'; }
      }
      if (backend.phishTank) {
        var pt = backend.phishTank;
        if (pt.available === false) { html += '<div class="analysis-row"><span class="analysis-label">PhishTank</span><span class="analysis-value">Could not check</span></div>'; }
        else if (pt.listed) { html += '<div class="analysis-row"><span class="analysis-label">PhishTank</span><span class="analysis-value" style="color:var(--accent-red)">PHISHING CONFIRMED</span></div>'; }
        else { html += '<div class="analysis-row"><span class="analysis-label">PhishTank</span><span class="analysis-value" style="color:var(--accent-green)">Not listed</span></div>'; }
      }
      if (backend.urlhaus) {
        var uh = backend.urlhaus;
        if (uh.available === false) { html += '<div class="analysis-row"><span class="analysis-label">URLhaus</span><span class="analysis-value">Could not check</span></div>'; }
        else if (uh.listed) { html += '<div class="analysis-row"><span class="analysis-label">URLhaus</span><span class="analysis-value" style="color:var(--accent-red)">MALWARE URL</span></div>'; }
        else { html += '<div class="analysis-row"><span class="analysis-label">URLhaus</span><span class="analysis-value" style="color:var(--accent-green)">Clean</span></div>'; }
      }
      if (backend.virusTotal) {
        var vt = backend.virusTotal;
        if (vt.available === false) { html += '<div class="analysis-row"><span class="analysis-label">VirusTotal</span><span class="analysis-value">Could not check</span></div>'; }
        else if (vt.listed) { html += '<div class="analysis-row"><span class="analysis-label">VirusTotal</span><span class="analysis-value" style="color:var(--accent-red)">' + (vt.malicious || 0) + ' MALICIOUS</span></div>'; }
        else { html += '<div class="analysis-row"><span class="analysis-label">VirusTotal</span><span class="analysis-value" style="color:var(--accent-green)">Clean (' + (vt.totalEngines || '?') + ' engines)</span></div>'; }
      }
      if (backend.ssl && backend.ssl.available) {
        html += '<div class="analysis-row"><span class="analysis-label">SSL Issuer</span><span class="analysis-value">' + TrustLensUtils.sanitizeText(backend.ssl.issuer || 'Unknown') + '</span></div>';
        html += '<div class="analysis-row"><span class="analysis-label">SSL Valid</span><span class="analysis-value">' + (backend.ssl.valid ? 'Yes' : 'No') + '</span></div>';
      }
      if (backend.whois && backend.whois.available) {
        html += '<div class="analysis-row"><span class="analysis-label">Domain Age</span><span class="analysis-value">' + (backend.whois.ageYears !== null ? backend.whois.ageYears + ' years' : 'Unknown') + '</span></div>';
      }
      html += '</div>';
    } else {
      html += '<div class="analysis-section"><h4>Threat Intelligence</h4>';
      html += '<div class="analysis-critical">Backend not available. Deploy backend for full threat detection.</div>';
      html += '</div>';
    }

    // Page Analysis
    if (pageAnalysis && pageAnalysis.supported) {
      html += '<div class="analysis-section"><h4>Page Analysis</h4>';
      html += '<div class="analysis-row"><span class="analysis-label">Password Fields</span><span class="analysis-value">' + (pageAnalysis.hasPasswordField ? 'Detected' : 'None') + '</span></div>';
      html += '<div class="analysis-row"><span class="analysis-label">Login Form</span><span class="analysis-value">' + (pageAnalysis.hasLoginForm ? 'Detected' : 'None') + '</span></div>';
      html += '<div class="analysis-row"><span class="analysis-label">Hidden Iframes</span><span class="analysis-value">' + (pageAnalysis.hiddenIframes ? pageAnalysis.hiddenIframes.length : 0) + '</span></div>';
      html += '<div class="analysis-row"><span class="analysis-label">Obfuscated JS</span><span class="analysis-value">' + (pageAnalysis.obfuscatedJS ? pageAnalysis.obfuscatedJS.length : 0) + '</span></div>';
      if (pageAnalysis.brandMismatch) {
        html += '<div class="analysis-critical">Brand Impersonation: ' + TrustLensUtils.sanitizeText(pageAnalysis.brandMismatch.brand) + '</div>';
      }
      html += '</div>';
    }

    // Risk Assessment
    html += '<div class="analysis-section"><h4>Risk Assessment</h4>';
    html += '<div class="analysis-row"><span class="analysis-label">Score</span><span class="analysis-value score-final">' + riskResult.score + '/100</span></div>';
    html += '<div class="analysis-row"><span class="analysis-label">Level</span><span class="analysis-value">' + TrustLensUtils.sanitizeText(riskResult.level) + '</span></div>';
    if (riskResult.reasons.length > 0) {
      html += '<div style="margin-top:8px"><p style="color:var(--accent-red);font-size:10px;letter-spacing:1px;margin-bottom:4px;">RISK FACTORS (' + riskResult.reasons.length + ')</p>';
      riskResult.reasons.forEach(function(r) { html += '<div class="analysis-list-item">' + TrustLensUtils.sanitizeText(r) + '</div>'; });
      html += '</div>';
    }
    if (riskResult.positiveSignals && riskResult.positiveSignals.length > 0) {
      html += '<div style="margin-top:8px"><p style="color:var(--accent-green);font-size:10px;letter-spacing:1px;margin-bottom:4px;">POSITIVE SIGNALS</p>';
      riskResult.positiveSignals.forEach(function(s) { html += '<div class="analysis-list-item" style="color:var(--accent-green)">' + TrustLensUtils.sanitizeText(s) + '</div>'; });
      html += '</div>';
    }
    html += '</div>';

    // Recommendation
    html += '<div class="analysis-section"><h4>Recommended Action</h4>';
    html += '<p style="font-size:12px;color:var(--text-secondary);line-height:1.6">' + TrustLensUtils.sanitizeText(getRecommendation(riskResult.score)) + '</p>';
    html += '</div>';

    els.fullContent.innerHTML = html;
  }

  function saveToHistory(domain, score, level) {
    chrome.runtime.sendMessage({ type: 'SAVE_SCAN_RESULT', data: { domain: domain, score: score, level: level, timestamp: Date.now() } });
  }

  function updateBadge(score) {
    chrome.runtime.sendMessage({ type: 'UPDATE_BADGE', score: score });
  }

  function loadHistory() {
    chrome.runtime.sendMessage({ type: 'GET_SCAN_HISTORY' }, function(response) {
      if (!response || !response.success) return;
      var history = response.history || [];
      if (history.length === 0) { els.historyList.innerHTML = '<div class="empty-history">No recent scans</div>'; return; }
      els.historyList.innerHTML = '';
      history.slice(0, 10).forEach(function(entry) {
        var div = document.createElement('div');
        div.className = 'history-item';
        var c = 'var(--accent-green)';
        if (entry.score < 75) c = 'var(--accent-yellow)';
        if (entry.score < 50) c = 'var(--accent-orange)';
        if (entry.score < 25) c = 'var(--accent-red)';
        div.innerHTML = '<span class="history-domain">' + TrustLensUtils.sanitizeText(entry.domain) + '</span><span class="history-meta"><span class="history-score" style="color:' + c + '">' + entry.score + '</span><span class="history-time">' + TrustLensUtils.formatTimeAgo(entry.timestamp) + '</span></span>';
        els.historyList.appendChild(div);
      });
    });
  }

  async function runAnalysis(tabUrl, tabId) {
    try {
      var url = tabUrl;
      var domain = TrustLensUtils.extractDomain(url);
      if (!domain) { showError('Could not extract domain from this URL.'); return; }
      els.domain.textContent = domain;
      currentTabId = tabId;

      setLoadingDetail('Analyzing URL structure...');
      var urlAnalysis = TrustLensScanner.analyzeURL(url);

      setLoadingDetail('Analyzing page content...');
      var pageAnalysis = null;
      var siteDNA = null;
      var impersonationWarnings = null;
      var passwordResults = null;
      var deepfakeResult = null;

      if (tabId) {
        // Page analysis
        try {
          var response = await new Promise(function(resolve) {
            chrome.runtime.sendMessage({ type: 'ANALYZE_PAGE_IN_TAB', tabId: tabId }, function(resp) { resolve(resp); });
          });
          if (response && response.success) {
            var pageData = response.data;
            var brandWarnings = TrustLensAnalyzer.detectBrandMismatch(pageData.title, pageData.visibleText, domain);
            pageAnalysis = TrustLensAnalyzer.getPageAnalysis(pageData);
            if (brandWarnings.length > 0 && (pageAnalysis.hasPasswordField || pageAnalysis.hasPaymentField)) pageAnalysis.brandMismatch = brandWarnings[0];
          }
        } catch (e) {}

        // Site DNA
        setLoadingDetail('Generating Site DNA fingerprint...');
        try {
          var dnaResponse = await new Promise(function(resolve) {
            chrome.tabs.sendMessage(tabId, { type: 'GET_SITE_DNA' }, function(resp) { resolve(resp); });
          });
          if (dnaResponse && dnaResponse.success) {
            siteDNA = dnaResponse.dna;
            impersonationWarnings = dnaResponse.impersonation;
          }
        } catch (e) {}

        // Password analysis
        setLoadingDetail('Analyzing passwords...');
        try {
          var pwResponse = await new Promise(function(resolve) {
            chrome.runtime.sendMessage({ type: 'ANALYZE_PASSWORDS_IN_TAB', tabId: tabId }, function(resp) { resolve(resp); });
          });
          if (pwResponse && pwResponse.success) {
            passwordResults = pwResponse.passwords;
          }
        } catch (e) {}

        // Deepfake scan
        setLoadingDetail('Scanning for AI-generated content...');
        try {
          var dfResponse = await new Promise(function(resolve) {
            chrome.runtime.sendMessage({ type: 'SCAN_DEEPFAKE_IN_TAB', tabId: tabId }, function(resp) { resolve(resp); });
          });
          if (dfResponse && dfResponse.success) {
            deepfakeResult = dfResponse.result;
          }
        } catch (e) {}
      }

      setLoadingDetail('Checking threat databases...');
      var backendData = null;
      var serverAvailable = false;
      if (TrustLensConfig.ENABLE_BACKEND) {
        try {
          var apiResult = await TrustLensAPI.fullAnalysis(url, urlAnalysis, pageAnalysis);
          backendData = apiResult.backend;
          serverAvailable = apiResult.serverAvailable;
        } catch (e) {}
      }

      setServerStatus(serverAvailable);
      setLoadingDetail('Calculating risk score...');

      // Factor deepfake into risk score
      var riskResult = TrustLensScanner.getWeightedScore(urlAnalysis, pageAnalysis, backendData);
      if (deepfakeResult && deepfakeResult.totalRisk > 0) {
        riskResult.score = Math.max(0, riskResult.score - Math.floor(deepfakeResult.totalRisk / 5));
        if (deepfakeResult.totalRisk > 30) riskResult.reasons.push('AI-generated content detected on page (' + deepfakeResult.flaggedCount + ' items)');
      }
      if (passwordResults) {
        var breachedCount = passwordResults.filter(function(p) { return p.pwned; }).length;
        if (breachedCount > 0) {
          riskResult.score = Math.max(0, riskResult.score - (breachedCount * 10));
          riskResult.reasons.push(breachedCount + ' password(s) found in data breaches');
        }
      }

      currentResult = { url: url, domain: domain, local: { urlAnalysis: urlAnalysis, pageAnalysis: pageAnalysis }, backend: backendData, serverAvailable: serverAvailable, riskResult: riskResult };

      setScoreVisual(riskResult.score);
      renderChecks(urlAnalysis, pageAnalysis);
      renderPasswordAnalysis(passwordResults);
      renderDeepfakeAnalysis(deepfakeResult);
      renderSiteDNA(siteDNA);
      renderImpersonation(impersonationWarnings);
      renderPositiveSignals(riskResult.positiveSignals);
      els.recommendation.textContent = getRecommendation(riskResult.score);
      renderFullAnalysis(currentResult);
      saveToHistory(domain, riskResult.score, riskResult.level);
      updateBadge(riskResult.score);

      if (riskResult.score < 50 && tabId) {
        try {
          var alertEnabled = await new Promise(function(resolve) { chrome.storage.local.get({ showAlerts: true }, function(r) { resolve(r.showAlerts); }); });
          if (alertEnabled) {
            chrome.runtime.sendMessage({ type: 'INJECT_WARNING', tabId: tabId, score: riskResult.score, reasons: riskResult.reasons, url: url });
          }
        } catch (e) {}
      }

      showResult();
    } catch (err) {
      showError('Analysis failed: ' + err.message);
    }
  }

  // ---- Event Listeners ----
  els.btnFull.addEventListener('click', function() { showScreen('full'); });
  els.btnBack.addEventListener('click', function() { showScreen('overview'); });
  els.btnSettingsBack.addEventListener('click', function() { showScreen('overview'); });
  els.btnClearHistory.addEventListener('click', function() { chrome.runtime.sendMessage({ type: 'CLEAR_HISTORY' }, function() { loadHistory(); }); });

  document.querySelectorAll('.nav-btn').forEach(function(btn) {
    btn.addEventListener('click', function() { showScreen(btn.dataset.screen); });
  });

  // Toggle handlers
  els.toggleAutoProtect.addEventListener('change', function() {
    chrome.storage.local.set({ autoProtect: els.toggleAutoProtect.checked });
  });
  els.toggleTrackers.addEventListener('change', function() { chrome.storage.local.set({ blockTrackers: els.toggleTrackers.checked }); });
  els.toggleHttps.addEventListener('change', function() { chrome.storage.local.set({ httpsUpgrade: els.toggleHttps.checked }); });
  els.toggleBackend.addEventListener('change', function() { TrustLensConfig.ENABLE_BACKEND = els.toggleBackend.checked; chrome.storage.local.set({ enableBackend: els.toggleBackend.checked }); });
  els.toggleAlerts.addEventListener('change', function() { chrome.storage.local.set({ showAlerts: els.toggleAlerts.checked }); });
  els.toggleIntercept.addEventListener('change', function() {
    chrome.storage.local.set({ interceptEnabled: els.toggleIntercept.checked });
  });
  els.togglePassword.addEventListener('change', function() {
    chrome.storage.local.set({ passwordShieldEnabled: els.togglePassword.checked });
  });
  els.toggleDeepfake.addEventListener('change', function() {
    chrome.storage.local.set({ deepfakeEnabled: els.toggleDeepfake.checked });
  });

  // Load saved settings
  chrome.storage.local.get({
    autoProtect: true, blockTrackers: false, httpsUpgrade: false,
    enableBackend: false, showAlerts: true, interceptEnabled: true,
    passwordShieldEnabled: true, deepfakeEnabled: true
  }, function(result) {
    els.toggleAutoProtect.checked = result.autoProtect;
    els.toggleTrackers.checked = result.blockTrackers;
    els.toggleHttps.checked = result.httpsUpgrade;
    els.toggleBackend.checked = result.enableBackend;
    els.toggleAlerts.checked = result.showAlerts;
    els.toggleIntercept.checked = result.interceptEnabled;
    els.togglePassword.checked = result.passwordShieldEnabled;
    els.toggleDeepfake.checked = result.deepfakeEnabled;
    TrustLensConfig.ENABLE_BACKEND = result.enableBackend;
    if (result.enableBackend) TrustLensAPI.checkServerHealth().then(setServerStatus);
    else setServerStatus(false);
    init();
  });

  function init() {
    var params = new URLSearchParams(window.location.search);
    var scanUrl = params.get('scan');
    if (scanUrl) {
      runAnalysis(scanUrl, null);
    } else {
      chrome.runtime.sendMessage({ type: 'GET_TAB_INFO' }, function(response) {
        if (!response || !response.success || !response.tab || !response.tab.url) { showError('Could not detect the current tab.'); return; }
        var url = response.tab.url;
        var tabId = response.tab.id;
        if (url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('about:') || url.startsWith('file://') || url.startsWith('edge://') || url.startsWith('brave://')) { showError('This page cannot be analyzed.'); return; }
        runAnalysis(url, tabId);
      });
    }
  }
})();
