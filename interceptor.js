(() => {
  // ===== PRE-SUBMIT FORM INTERCEPTOR =====
  // Unique feature: Intercepts form submissions and shows user exactly
  // where their data will be sent BEFORE it leaves the browser.

  var INTERCEPT_ENABLED = true;
  var interceptedCount = 0;
  var approved = new WeakSet();

  chrome.storage.local.get({ interceptEnabled: true }, function(r) { INTERCEPT_ENABLED = r.interceptEnabled; });
  chrome.storage.onChanged.addListener(function(c) { if (c.interceptEnabled) INTERCEPT_ENABLED = c.interceptEnabled.newValue; });

  function getDataTypes(form) {
    var types = [];
    var inputs = form.querySelectorAll('input, textarea, select');
    inputs.forEach(function(input) {
      var type = (input.type || '').toLowerCase();
      // split camelCase, snake_case and kebab-case into whole words
      var name = (input.name || '').replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
      var has = function(w) { return TrustLensUtils.hasWord(name, w); };
      var autocomplete = (input.autocomplete || '').toLowerCase();
      var placeholder = (input.placeholder || '').toLowerCase();

      if (type === 'password') types.push({ type: 'password', label: 'Password', risk: 'critical' });
      else if (type === 'email' || name.indexOf('email') !== -1 || autocomplete.indexOf('email') !== -1) types.push({ type: 'email', label: 'Email', risk: 'high' });
      else if (type === 'tel' || name.indexOf('phone') !== -1 || name.indexOf('mobile') !== -1) types.push({ type: 'phone', label: 'Phone Number', risk: 'high' });
      else if (['card', 'credit', 'cc-number', 'cc-exp', 'cc-csc', 'cvv', 'expiry'].some(function(k) { return name.indexOf(k) !== -1 || autocomplete.indexOf(k) !== -1; })) types.push({ type: 'payment', label: 'Payment Info', risk: 'critical' });
      else if (has('ssn') || has('social security') || has('social-security') || has('sin')) types.push({ type: 'ssn', label: 'SSN / National ID', risk: 'critical' });
      else if (has('address') || has('street') || has('city') || has('zip')) types.push({ type: 'address', label: 'Address', risk: 'medium' });
      else if (name.indexOf('name') !== -1 || name.indexOf('first') !== -1 || name.indexOf('last') !== -1) types.push({ type: 'name', label: 'Name', risk: 'low' });
      else if (type === 'text' || type === 'number') types.push({ type: 'text', label: 'Text Input', risk: 'low' });
    });
    return types;
  }

  function getDestinationInfo(form, submitter) {
    var attr = function(n) { return (submitter && submitter.getAttribute('form' + n)) || form.getAttribute(n); };
    var action = attr('action') || window.location.href;
    var method = (attr('method') || 'GET').toUpperCase();
    var target = form.target || '_self';

    try {
      var destUrl = new URL(action, window.location.href);
      var sameDomain = TrustLensUtils.getRootDomain(destUrl.hostname) === TrustLensUtils.getRootDomain(window.location.hostname);
      var isHTTPS = destUrl.protocol === 'https:';
      var isExternal = !sameDomain;

      return {
        url: destUrl.href,
        hostname: destUrl.hostname,
        pathname: destUrl.pathname,
        method: method,
        isHTTPS: isHTTPS,
        sameDomain: sameDomain,
        isExternal: isExternal,
        target: target,
        protocol: destUrl.protocol
      };
    } catch (e) {
      return { url: action, method: method, sameDomain: true, isHTTPS: false, isExternal: false, error: true };
    }
  }

  function assessFormRisk(destInfo, dataTypes) {
    var riskScore = 0;
    var reasons = [];

    // External destination is risky
    if (destInfo.isExternal) {
      riskScore += 40;
      reasons.push('Data sent to external domain: ' + destInfo.hostname);
    }

    // Not HTTPS
    if (!destInfo.isHTTPS) {
      riskScore += 30;
      reasons.push('Destination not using HTTPS (data sent unencrypted)');
    }

    // Sensitive data types
    var hasPassword = dataTypes.some(function(t) { return t.type === 'password'; });
    var hasPayment = dataTypes.some(function(t) { return t.type === 'payment'; });
    var hasSSN = dataTypes.some(function(t) { return t.type === 'ssn'; });
    var hasEmail = dataTypes.some(function(t) { return t.type === 'email'; });

    if (hasPassword) { riskScore += 20; reasons.push('Password field included'); }
    if (hasPayment) { riskScore += 25; reasons.push('Payment information included'); }
    if (hasSSN) { riskScore += 30; reasons.push('National ID / SSN included'); }

    // Password to external domain = very risky
    if (hasPassword && destInfo.isExternal) {
      riskScore += 20;
      reasons.push('CRITICAL: Password being sent to external domain');
    }

    // Password over HTTP = extremely risky
    if (hasPassword && !destInfo.isHTTPS) {
      riskScore += 25;
      reasons.push('CRITICAL: Password sent over unencrypted connection');
    }

    // Method check
    if (destInfo.method === 'GET') {
      riskScore += 10;
      reasons.push('Form uses GET (data visible in URL)');
    }

    var level;
    if (riskScore >= 60) level = 'critical';
    else if (riskScore >= 35) level = 'high';
    else if (riskScore >= 15) level = 'moderate';
    else level = 'low';

    return { score: riskScore, level: level, reasons: reasons };
  }

  function createInterceptModal(form, destInfo, dataTypes, risk, submitter) {
    // Remove existing modal
    var existing = document.getElementById('trustlens-intercept');
    if (existing) existing.remove();

    var modal = document.createElement('div');
    modal.id = 'trustlens-intercept';

    var riskColors = { low: '#00ff88', moderate: '#ffb800', high: '#ff6b35', critical: '#ff3b5c' };
    var riskLabels = { low: 'LOW RISK', moderate: 'MODERATE RISK', high: 'HIGH RISK', critical: 'CRITICAL RISK' };
    var riskColor = riskColors[risk.level];
    var riskLabel = riskLabels[risk.level];

    var html = '';
    html += '<div class="tl-modal-overlay">';
    html += '<div class="tl-modal">';
    html += '<div class="tl-modal-header">';
    html += '<div class="tl-modal-icon" style="color:' + riskColor + '">&#x1f512;</div>';
    html += '<h2 class="tl-modal-title">TRUSTLENS Form Interceptor</h2>';
    html += '<p class="tl-modal-subtitle">A form submission was intercepted</p>';
    html += '</div>';

    // Destination info
    html += '<div class="tl-modal-section">';
    html += '<div class="tl-modal-label">DESTINATION</div>';
    html += '<div class="tl-modal-card">';
    html += '<div class="tl-modal-row"><span class="tl-modal-key">URL</span><span class="tl-modal-value tl-url">' + escapeHtml(destInfo.url) + '</span></div>';
    html += '<div class="tl-modal-row"><span class="tl-modal-key">Domain</span><span class="tl-modal-value">' + escapeHtml(destInfo.hostname) + '</span></div>';
    html += '<div class="tl-modal-row"><span class="tl-modal-key">Method</span><span class="tl-modal-value">' + destInfo.method + '</span></div>';
    html += '<div class="tl-modal-row"><span class="tl-modal-key">Encrypted</span><span class="tl-modal-value" style="color:' + (destInfo.isHTTPS ? '#00ff88' : '#ff3b5c') + '">' + (destInfo.isHTTPS ? 'Yes (HTTPS)' : 'No (HTTP)') + '</span></div>';
    html += '<div class="tl-modal-row"><span class="tl-modal-key">Same Domain</span><span class="tl-modal-value" style="color:' + (destInfo.sameDomain ? '#00ff88' : '#ff3b5c') + '">' + (destInfo.sameDomain ? 'Yes' : 'NO - External') + '</span></div>';
    html += '</div></div>';

    // Data types being sent
    html += '<div class="tl-modal-section">';
    html += '<div class="tl-modal-label">DATA BEING SENT (' + dataTypes.length + ' fields)</div>';
    html += '<div class="tl-modal-data-list">';
    dataTypes.forEach(function(dt) {
      var dtColor = dt.risk === 'critical' ? '#ff3b5c' : dt.risk === 'high' ? '#ff6b35' : dt.risk === 'medium' ? '#ffb800' : '#8b949e';
      html += '<div class="tl-modal-data-item">';
      html += '<span class="tl-modal-data-dot" style="background:' + dtColor + '"></span>';
      html += '<span class="tl-modal-data-label">' + escapeHtml(dt.label) + '</span>';
      html += '</div>';
    });
    html += '</div></div>';

    // Risk assessment
    html += '<div class="tl-modal-section">';
    html += '<div class="tl-modal-label">RISK ASSESSMENT</div>';
    html += '<div class="tl-modal-risk" style="border-color:' + riskColor + '">';
    html += '<div class="tl-modal-risk-score" style="color:' + riskColor + '">' + riskLabel + '</div>';
    if (risk.reasons.length > 0) {
      html += '<div class="tl-modal-reasons">';
      risk.reasons.forEach(function(r) {
        html += '<div class="tl-modal-reason">' + escapeHtml(r) + '</div>';
      });
      html += '</div>';
    }
    html += '</div></div>';

    // Action buttons
    html += '<div class="tl-modal-actions">';
    html += '<button class="tl-modal-btn tl-btn-cancel" id="tl-cancel-submit">Cancel</button>';
    html += '<button class="tl-modal-btn tl-btn-approve" id="tl-approve-submit">Approve & Submit</button>';
    html += '</div>';

    html += '</div></div>';

    modal.innerHTML = html;
    document.body.appendChild(modal);

    // Add styles
    var style = document.createElement('style');
    style.textContent = getModalStyles();
    document.head.appendChild(style);

    // Event handlers
    document.getElementById('tl-cancel-submit').addEventListener('click', function() {
      modal.remove();
      style.remove();
    });

    document.getElementById('tl-approve-submit').addEventListener('click', function() {
      modal.remove();
      style.remove();
      // requestSubmit runs the site's own submit handlers and validation
      approved.add(form);
      HTMLFormElement.prototype.requestSubmit.call(form, submitter && submitter.isConnected ? submitter : undefined);
    });

    // Close on overlay click
    modal.querySelector('.tl-modal-overlay').addEventListener('click', function(e) {
      if (e.target === this) {
        modal.remove();
        style.remove();
      }
    });
  }

  function escapeHtml(text) {
    var div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

  function getModalStyles() {
    return '' +
      '#trustlens-intercept { position: fixed; top: 0; left: 0; right: 0; bottom: 0; z-index: 2147483647; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }' +
      '.tl-modal-overlay { position: absolute; inset: 0; background: rgba(10,14,23,0.95); display: flex; align-items: center; justify-content: center; padding: 20px; }' +
      '.tl-modal { background: #111820; border: 1px solid #1e2d3d; border-radius: 16px; max-width: 520px; width: 100%; max-height: 90vh; overflow-y: auto; box-shadow: 0 0 80px rgba(0,0,0,0.5); }' +
      '.tl-modal-header { padding: 28px 28px 20px; text-align: center; border-bottom: 1px solid #1e2d3d; }' +
      '.tl-modal-icon { font-size: 40px; margin-bottom: 12px; }' +
      '.tl-modal-title { color: #e6edf3; font-size: 18px; font-weight: 700; margin: 0 0 4px; }' +
      '.tl-modal-subtitle { color: #8b949e; font-size: 12px; margin: 0; }' +
      '.tl-modal-section { padding: 16px 28px; }' +
      '.tl-modal-label { font-size: 9px; letter-spacing: 2px; color: #484f58; font-weight: 600; margin-bottom: 10px; }' +
      '.tl-modal-card { background: #0a0e17; border: 1px solid #1e2d3d; border-radius: 8px; padding: 12px; }' +
      '.tl-modal-row { display: flex; justify-content: space-between; align-items: center; padding: 6px 0; border-bottom: 1px solid #1e2d3d20; }' +
      '.tl-modal-row:last-child { border-bottom: none; }' +
      '.tl-modal-key { color: #8b949e; font-size: 12px; }' +
      '.tl-modal-value { color: #e6edf3; font-size: 12px; font-weight: 500; text-align: right; max-width: 60%; word-break: break-all; }' +
      '.tl-url { font-size: 10px; color: #00d4ff; }' +
      '.tl-modal-data-list { display: flex; flex-wrap: wrap; gap: 6px; }' +
      '.tl-modal-data-item { display: flex; align-items: center; gap: 6px; background: #0a0e17; border: 1px solid #1e2d3d; border-radius: 6px; padding: 6px 10px; }' +
      '.tl-modal-data-dot { width: 6px; height: 6px; border-radius: 50%; }' +
      '.tl-modal-data-label { color: #e6edf3; font-size: 11px; }' +
      '.tl-modal-risk { background: #0a0e17; border: 1px solid; border-radius: 8px; padding: 12px; }' +
      '.tl-modal-risk-score { font-size: 14px; font-weight: 700; letter-spacing: 1px; margin-bottom: 8px; }' +
      '.tl-modal-reasons { display: flex; flex-direction: column; gap: 4px; }' +
      '.tl-modal-reason { color: #8b949e; font-size: 11px; padding-left: 10px; position: relative; }' +
      '.tl-modal-reason::before { content: "\\2022"; position: absolute; left: 0; color: #ff3b5c; }' +
      '.tl-modal-actions { padding: 16px 28px 24px; display: flex; gap: 12px; justify-content: flex-end; }' +
      '.tl-modal-btn { padding: 10px 24px; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer; border: none; transition: all 0.2s; }' +
      '.tl-btn-cancel { background: transparent; color: #8b949e; border: 1px solid #1e2d3d; }' +
      '.tl-btn-cancel:hover { background: #1a2233; }' +
      '.tl-btn-approve { background: #00d4ff; color: #0a0e17; }' +
      '.tl-btn-approve:hover { background: #00b8e6; }';
  }

  // Intercept all form submissions
  document.addEventListener('submit', function(e) {
    if (!INTERCEPT_ENABLED) return;

    var form = e.target;
    if (!form || form.tagName !== 'FORM') return;

    if (approved.has(form)) { approved.delete(form); return; }

    // Don't intercept the extension's own forms
    if (form.closest('#trustlens-intercept')) return;

    var destInfo = getDestinationInfo(form, e.submitter);
    var dataTypes = getDataTypes(form);
    var risk = assessFormRisk(destInfo, dataTypes);

    // Always intercept if there are sensitive fields or external destination
    var hasSensitive = dataTypes.some(function(t) { return t.risk === 'critical' || t.risk === 'high'; });
    var shouldIntercept = hasSensitive || destInfo.isExternal || risk.score >= 15;

    if (shouldIntercept) {
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      interceptedCount++;
      createInterceptModal(form, destInfo, dataTypes, risk, e.submitter);
      return false;
    }
  }, true); // Use capture phase to intercept before other handlers

  // Listen for toggle messages
  chrome.runtime.onMessage.addListener(function(message, sender, sendResponse) {
    if (message.type === 'TOGGLE_INTERCEPT') {
      INTERCEPT_ENABLED = message.enabled;
      sendResponse({ enabled: INTERCEPT_ENABLED });
    }
    if (message.type === 'GET_INTERCEPT_STATUS') {
      sendResponse({ enabled: INTERCEPT_ENABLED, intercepted: interceptedCount });
    }
    return true;
  });
})();
