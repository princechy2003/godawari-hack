(() => {
  // ===== PASSWORD STRENGTH ANALYZER =====
  // Detects password fields, shows inline tooltip with strength meter,
  // suggestions, and HIBP breach check. All analysis LOCAL — only
  // 5-char SHA-1 prefix leaves the device for breach check.

  var ENABLED = true;
  var activeTooltip = null;
  var activeField = null;
  var debounceTimer = null;

  chrome.storage.local.get({ passwordShieldEnabled: true }, function(r) { ENABLED = r.passwordShieldEnabled; });
  chrome.storage.onChanged.addListener(function(c) {
    if (!c.passwordShieldEnabled) return;
    ENABLED = c.passwordShieldEnabled.newValue;
    if (!ENABLED) removeTooltip(); else attachToFields();
  });

  function randomInt(n) {
    var buf = new Uint32Array(1), limit = Math.floor(4294967296 / n) * n;
    do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
    return buf[0] % n;
  }

  // ---- Common passwords / patterns ----
  var COMMON_PASSWORDS = [
    'password', '123456', '12345678', 'qwerty', 'abc123', 'monkey', 'master',
    'dragon', '111111', 'baseball', 'iloveyou', 'trustno1', 'sunshine',
    'princess', 'football', 'charlie', 'shadow', 'michael', 'password1',
    'letmein', 'welcome', 'admin', 'login', 'passw0rd', 'p@ssword',
    'pass123', 'test', 'guest', 'master', 'hello', 'qwerty123',
    '1234567', '123456789', '1234567890', '000000', 'abc', 'access'
  ];

  var KEYBOARD_SEQUENCES = [
    'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'qazwsx', 'edcrfv',
    '1234567890', '0987654321', 'abcdefghijklmnop'
  ];

  var LEET_MAP = { '4': 'a', '@': 'a', '8': 'b', '(': 'c', '3': 'e',
    '6': 'g', '9': 'g', '#': 'h', '1': 'l', '!': 'i', '0': 'o',
    '5': 's', '$': 's', '7': 't', '+': 't', '2': 'z' };

  // ---- Entropy calculation ----
  function calculateEntropy(password) {
    if (!password) return 0;
    var poolSize = 0;
    if (/[a-z]/.test(password)) poolSize += 26;
    if (/[A-Z]/.test(password)) poolSize += 26;
    if (/[0-9]/.test(password)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 33;
    if (poolSize === 0) return 0;
    return Math.floor(password.length * Math.log2(poolSize));
  }

  function deLeet(str) {
    var result = '';
    for (var i = 0; i < str.length; i++) {
      result += LEET_MAP[str[i]] || str[i];
    }
    return result;
  }

  // ---- Strength analysis ----
  function analyzePassword(password) {
    if (!password) return { score: 0, level: 'none', entropy: 0, weaknesses: [], suggestions: [] };

    var weaknesses = [];
    var suggestions = [];
    var score = 0;
    var entropy = calculateEntropy(password);
    var lower = password.toLowerCase();
    var deleet = deLeet(lower);

    // Length checks
    if (password.length < 8) { weaknesses.push('Too short (less than 8 characters)'); suggestions.push('Use at least 12 characters'); score -= 25; }
    else if (password.length < 12) { weaknesses.push('Could be longer (less than 12 characters)'); suggestions.push('Use 12+ characters for better security'); score -= 10; }
    else { score += 15; }

    // Character variety
    if (!/[a-z]/.test(password)) { weaknesses.push('No lowercase letters'); suggestions.push('Add lowercase letters (a-z)'); score -= 10; }
    if (!/[A-Z]/.test(password)) { weaknesses.push('No uppercase letters'); suggestions.push('Add uppercase letters (A-Z)'); score -= 10; }
    else { score += 5; }
    if (!/[0-9]/.test(password)) { weaknesses.push('No numbers'); suggestions.push('Add numbers (0-9)'); score -= 10; }
    else { score += 5; }
    if (!/[^a-zA-Z0-9]/.test(password)) { weaknesses.push('No special characters'); suggestions.push('Add special characters (!@#$%^&*)'); score -= 10; }
    else { score += 10; }

    // Common password check
    if (COMMON_PASSWORDS.indexOf(lower) !== -1) { weaknesses.push('This is a commonly used password'); suggestions.push('Use a unique, randomly generated password'); score -= 40; }
    if (COMMON_PASSWORDS.indexOf(deleet) !== -1) { weaknesses.push('Common password with character substitution'); suggestions.push('Avoid simple substitutions of common passwords'); score -= 35; }

    // Keyboard sequences
    for (var i = 0; i < KEYBOARD_SEQUENCES.length; i++) {
      if (lower.indexOf(KEYBOARD_SEQUENCES[i]) !== -1) { weaknesses.push('Contains keyboard sequence'); suggestions.push('Avoid sequential keyboard patterns'); score -= 15; break; }
    }

    // Repeated characters
    if (/(.)\1{2,}/.test(password)) { weaknesses.push('Contains repeated characters'); suggestions.push('Avoid repeating the same character 3+ times'); score -= 10; }

    // Sequential characters
    var sequential = 0;
    for (var j = 0; j < password.length - 2; j++) {
      var c1 = password.charCodeAt(j);
      var c2 = password.charCodeAt(j + 1);
      var c3 = password.charCodeAt(j + 2);
      if (c2 === c1 + 1 && c3 === c2 + 1) sequential++;
    }
    if (sequential > 0) { weaknesses.push('Contains sequential characters (abc, 123)'); suggestions.push('Avoid sequential patterns'); score -= 10; }

    // All same character
    if (/^(.)\1+$/.test(password)) { weaknesses.push('All characters are the same'); suggestions.push('Use a mix of different characters'); score -= 40; }

    // Entropy bonus
    if (entropy >= 60) score += 15;
    else if (entropy >= 40) score += 10;
    else if (entropy >= 25) score += 5;

    // Length bonus
    if (password.length >= 16) score += 10;
    else if (password.length >= 20) score += 15;

    // Clamp score
    score = Math.max(0, Math.min(100, 50 + score));

    // Determine level
    var level;
    if (score >= 80) level = 'very-strong';
    else if (score >= 60) level = 'strong';
    else if (score >= 40) level = 'fair';
    else if (score >= 20) level = 'weak';
    else level = 'very-weak';

    // Generate strong password suggestion
    var suggestion = generateStrongPassword(password.length < 12 ? 16 : password.length + 4);

    return { score: score, level: level, entropy: entropy, weaknesses: weaknesses, suggestions: suggestions, suggestion: suggestion };
  }

  function generateStrongPassword(length) {
    var upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    var lower = 'abcdefghijklmnopqrstuvwxyz';
    var digits = '0123456789';
    var special = '!@#$%^&*_+-=';
    var all = upper + lower + digits + special;
    var password = '';

    // Ensure at least one of each type
    password += upper[randomInt(upper.length)];
    password += lower[randomInt(lower.length)];
    password += digits[randomInt(digits.length)];
    password += special[randomInt(special.length)];

    for (var i = password.length; i < length; i++) {
      password += all[randomInt(all.length)];
    }

    // Shuffle
    var arr = password.split('');
    for (var j = arr.length - 1; j > 0; j--) {
      var k = randomInt(j + 1);
      var temp = arr[j];
      arr[j] = arr[k];
      arr[k] = temp;
    }
    return arr.join('');
  }

  // ---- SHA-1 for HIBP ----
  async function sha1Hash(str) {
    var buffer = new TextEncoder().encode(str);
    var hashBuffer = await crypto.subtle.digest('SHA-1', buffer);
    var hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(function(b) { return b.toString(16).padStart(2, '0'); }).join('').toUpperCase();
  }

  async function checkHIBP(password) {
    try {
      var hash = await sha1Hash(password);
      var prefix = hash.substring(0, 5);
      var suffix = hash.substring(5);
      var response = await new Promise(function(resolve) {
        chrome.runtime.sendMessage({ type: 'CHECK_HIBP', prefix: prefix, suffix: suffix }, function(resp) { resolve(resp); });
      });
      return response || { pwned: null, error: true };
    } catch (e) {
      return { pwned: null, error: true };
    }
  }

  // ---- Tooltip rendering ----
  function getLevelColor(level) {
    var colors = { 'very-weak': '#ff3b5c', 'weak': '#ff6b35', 'fair': '#ffb800', 'strong': '#00d4ff', 'very-strong': '#00ff88', 'none': '#484f58' };
    return colors[level] || '#484f58';
  }

  function getLevelLabel(level) {
    var labels = { 'very-weak': 'VERY WEAK', 'weak': 'WEAK', 'fair': 'FAIR', 'strong': 'STRONG', 'very-strong': 'VERY STRONG', 'none': 'EMPTY' };
    return labels[level] || 'UNKNOWN';
  }

  function createTooltip(field) {
    removeTooltip();

    var wrapper = document.createElement('div');
    wrapper.id = 'tl-password-tooltip';
    wrapper.style.cssText = 'position:absolute;z-index:2147483647;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;pointer-events:auto;';

    var rect = field.getBoundingClientRect();
    wrapper.style.left = Math.min(rect.right + 8, window.innerWidth - 320) + 'px';
    wrapper.style.top = rect.top + window.scrollY + 'px';

    var tooltip = document.createElement('div');
    tooltip.style.cssText = 'background:#111820;border:1px solid #1e2d3d;border-radius:12px;padding:16px;width:300px;box-shadow:0 8px 32px rgba(0,0,0,0.5);';

    tooltip.innerHTML = buildTooltipHTML({ score: 0, level: 'none', entropy: 0, weaknesses: [], suggestions: [], pwned: false, pwnedCount: 0, checking: false });

    wrapper.appendChild(tooltip);
    document.body.appendChild(wrapper);
    activeTooltip = wrapper;

    // Reposition on scroll/resize
    var reposition = function() {
      if (!activeTooltip || !field) return;
      var r = field.getBoundingClientRect();
      activeTooltip.style.left = Math.min(r.right + 8, window.innerWidth - 320) + 'px';
      activeTooltip.style.top = r.top + window.scrollY + 'px';
    };
    window.addEventListener('scroll', reposition);
    window.addEventListener('resize', reposition);
  }

  function buildTooltipHTML(analysis) {
    var color = getLevelColor(analysis.level);
    var label = getLevelLabel(analysis.level);
    var html = '';

    // Header
    html += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;">';
    html += '<div style="width:8px;height:8px;border-radius:50%;background:' + color + ';flex-shrink:0;"></div>';
    html += '<div style="color:#e6edf3;font-size:13px;font-weight:600;">TRUSTLENS Password Shield</div>';
    html += '</div>';

    // Strength bar
    html += '<div style="margin-bottom:10px;">';
    html += '<div style="display:flex;justify-content:space-between;margin-bottom:4px;">';
    html += '<span style="color:#8b949e;font-size:10px;letter-spacing:1px;">STRENGTH</span>';
    html += '<span style="color:' + color + ';font-size:10px;font-weight:600;letter-spacing:1px;">' + label + '</span>';
    html += '</div>';
    html += '<div style="height:4px;background:#1e2d3d;border-radius:2px;overflow:hidden;">';
    html += '<div style="height:100%;width:' + (analysis.score || 0) + '%;background:' + color + ';border-radius:2px;transition:width 0.3s;"></div>';
    html += '</div>';
    html += '<div style="display:flex;justify-content:space-between;margin-top:3px;">';
    html += '<span style="color:#484f58;font-size:9px;">0</span>';
    html += '<span style="color:#8b949e;font-size:9px;">Entropy: ' + (analysis.entropy || 0) + ' bits</span>';
    html += '<span style="color:#484f58;font-size:9px;">100</span>';
    html += '</div>';
    html += '</div>';

    // HIBP status
    if (analysis.checking) {
      html += '<div style="display:flex;align-items:center;gap:6px;padding:8px 10px;background:#0a0e17;border:1px solid #1e2d3d;border-radius:6px;margin-bottom:10px;">';
      html += '<div style="width:12px;height:12px;border:2px solid #484f58;border-top-color:#00d4ff;border-radius:50%;animation:tl-spin 0.8s linear infinite;"></div>';
      html += '<span style="color:#8b949e;font-size:11px;">Checking breach databases...</span>';
      html += '</div>';
    } else if (analysis.pwned) {
      html += '<div style="padding:8px 10px;background:rgba(255,59,92,0.1);border:1px solid rgba(255,59,92,0.3);border-radius:6px;margin-bottom:10px;">';
      html += '<div style="color:#ff3b5c;font-size:11px;font-weight:600;">BREACH WARNING</div>';
      html += '<div style="color:#ff6b7a;font-size:10px;margin-top:2px;">Seen ' + (analysis.pwnedCount || 0).toLocaleString() + ' times in data breaches</div>';
      html += '</div>';
    } else if (analysis.checked && analysis.pwned === null) {
      html += '<div style="color:#ffb800;font-size:11px;margin-bottom:10px;">Could not check breach databases</div>';
    } else if (analysis.checked && analysis.pwned === false) {
      html += '<div style="padding:8px 10px;background:rgba(0,255,136,0.1);border:1px solid rgba(0,255,136,0.3);border-radius:6px;margin-bottom:10px;">';
      html += '<div style="color:#00ff88;font-size:11px;font-weight:600;">Not found in known breaches</div>';
      html += '</div>';
    }

    // Weaknesses
    if (analysis.weaknesses && analysis.weaknesses.length > 0) {
      html += '<div style="margin-bottom:10px;">';
      html += '<div style="color:#ff6b35;font-size:9px;letter-spacing:1px;margin-bottom:4px;">ISSUES (' + analysis.weaknesses.length + ')</div>';
      analysis.weaknesses.slice(0, 4).forEach(function(w) {
        html += '<div style="color:#8b949e;font-size:10px;padding:2px 0;">- ' + w + '</div>';
      });
      html += '</div>';
    }

    // Suggestion
    if (analysis.suggestion) {
      html += '<div style="padding:8px 10px;background:#0a0e17;border:1px solid #1e2d3d;border-radius:6px;margin-bottom:8px;">';
      html += '<div style="color:#00d4ff;font-size:9px;letter-spacing:1px;margin-bottom:4px;">SUGGESTED PASSWORD</div>';
      html += '<div style="display:flex;align-items:center;gap:6px;">';
      html += '<code id="tl-suggested-pw" style="color:#e6edf3;font-size:11px;font-family:monospace;word-break:break-all;flex:1;">' + analysis.suggestion + '</code>';
      html += '<button id="tl-copy-suggestion" style="background:#00d4ff;color:#0a0e17;border:none;border-radius:4px;padding:4px 8px;font-size:10px;font-weight:600;cursor:pointer;flex-shrink:0;">Copy</button>';
      html += '</div>';
      html += '</div>';
    }

    // Animation keyframe
    html += '<style>@keyframes tl-spin{to{transform:rotate(360deg)}}</style>';

    return html;
  }

  function updateTooltip(analysis) {
    if (!activeTooltip) return;
    var inner = activeTooltip.querySelector('div');
    if (!inner) return;

    var pwned = analysis.pwned;
    var pwnedCount = analysis.pwnedCount || 0;

    inner.innerHTML = buildTooltipHTML({
      score: analysis.score,
      level: analysis.level,
      entropy: analysis.entropy,
      weaknesses: analysis.weaknesses,
      suggestions: analysis.suggestions,
      suggestion: analysis.suggestion,
      pwned: pwned,
      pwnedCount: pwnedCount,
      checked: analysis.checked,
      checking: false
    });

    // Copy button
    var copyBtn = document.getElementById('tl-copy-suggestion');
    if (copyBtn && analysis.suggestion) {
      copyBtn.addEventListener('click', function() {
        navigator.clipboard.writeText(analysis.suggestion).then(function() {
          copyBtn.textContent = 'Copied!';
          setTimeout(function() { copyBtn.textContent = 'Copy'; }, 1500);
        });
      });
    }
  }

  function showChecking() {
    if (!activeTooltip) return;
    var inner = activeTooltip.querySelector('div');
    if (!inner) return;
    var checkDiv = document.createElement('div');
    checkDiv.id = 'tl-hibp-checking';
    checkDiv.style.cssText = 'display:flex;align-items:center;gap:6px;padding:8px 10px;background:#0a0e17;border:1px solid #1e2d3d;border-radius:6px;margin-bottom:10px;';
    checkDiv.innerHTML = '<div style="width:12px;height:12px;border:2px solid #484f58;border-top-color:#00d4ff;border-radius:50%;animation:tl-spin 0.8s linear infinite;"></div><span style="color:#8b949e;font-size:11px;">Checking breach databases...</span>';
    var existing = document.getElementById('tl-hibp-checking');
    if (!existing) {
      var firstSection = inner.children[2];
      if (firstSection) inner.insertBefore(checkDiv, firstSection);
      else inner.appendChild(checkDiv);
    }
  }

  function removeTooltip() {
    if (activeTooltip) {
      activeTooltip.remove();
      activeTooltip = null;
    }
    activeField = null;
  }

  // ---- Event handlers ----
  function handleFocus(e) {
    if (!ENABLED) return;
    var field = e.target;
    if (!field || field.tagName !== 'INPUT') return;
    var type = (field.type || '').toLowerCase();
    var name = (field.name || '').toLowerCase();
    var autocomplete = (field.autocomplete || '').toLowerCase();
    var isPassword = type === 'password' || name.indexOf('pass') !== -1 || name.indexOf('pwd') !== -1 || autocomplete.indexOf('password') !== -1;
    if (!isPassword) return;

    activeField = field;
    createTooltip(field);

    // Initial analysis
    var value = field.value;
    if (value) {
      var analysis = analyzePassword(value);
      updateTooltip(analysis);

      // HIBP check
      if (value.length >= 4) {
        showChecking();
        checkHIBP(value).then(function(result) {
          analysis.pwned = result.pwned;
          analysis.checked = true;
          analysis.pwnedCount = result.count;
          updateTooltip(analysis);
        });
      }
    }
  }

  function handleInput(e) {
    if (!ENABLED || !activeTooltip) return;
    var field = e.target;
    if (field !== activeField) return;

    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(function() {
      var value = field.value;
      var analysis = analyzePassword(value);
      updateTooltip(analysis);

      // HIBP check with longer debounce
      if (value.length >= 4) {
        showChecking();
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(function() {
          checkHIBP(value).then(function(result) {
            analysis.pwned = result.pwned;
          analysis.checked = true;
            analysis.pwnedCount = result.count;
            updateTooltip(analysis);
          });
        }, 500);
      }
    }, 150);
  }

  function handleBlur(e) {
    setTimeout(function() {
      if (activeTooltip && !activeTooltip.contains(document.activeElement)) {
        removeTooltip();
      }
    }, 200);
  }

  // ---- Attach to existing and new password fields ----
  function attachToFields() {
    var fields = document.querySelectorAll('input[type="password"]');
    fields.forEach(function(field) {
      if (field.dataset.tlAttached) return;
      field.dataset.tlAttached = 'true';
      field.addEventListener('focus', handleFocus);
      field.addEventListener('input', handleInput);
      field.addEventListener('blur', handleBlur);
    });
  }

  // MutationObserver for dynamically added password fields
  var observer = new MutationObserver(function(mutations) {
    if (!ENABLED) return;
    var needsAttach = false;
    mutations.forEach(function(m) {
      m.addedNodes.forEach(function(node) {
        if (node.nodeType === 1) {
          if (node.tagName === 'INPUT' && (node.type === 'password' || (node.name && node.name.toLowerCase().indexOf('pass') !== -1))) {
            needsAttach = true;
          }
          if (node.querySelectorAll) {
            var pwFields = node.querySelectorAll('input[type="password"]');
            if (pwFields.length > 0) needsAttach = true;
          }
        }
      });
    });
    if (needsAttach) attachToFields();
  });

  // ---- Popup request handler ----
  async function analyzeAllPasswords() {
    var fields = document.querySelectorAll('input[type="password"]');
    var results = [];
    fields.forEach(function(field, i) {
      var value = field.value || '';
      var analysis = analyzePassword(value);
      analysis.fieldIndex = i;
      analysis.fieldName = field.name || field.id || ('field_' + i);
      results.push(analysis);
    });
    await Promise.all(results.map(async function(a, i) {
      if (!fields[i].value) return;
      var r = await checkHIBP(fields[i].value);
      a.pwned = r.pwned;
      a.pwnedCount = r.count;
    }));
    return results;
  }

  chrome.runtime.onMessage.addListener(function(message, sender, sendResponse) {
    if (message.type === 'TOGGLE_PASSWORD_SHIELD') {
      ENABLED = message.enabled;
      if (!ENABLED) removeTooltip();
      sendResponse({ enabled: ENABLED });
    }
    if (message.type === 'GET_PASSWORD_STATUS') {
      sendResponse({ enabled: ENABLED });
    }
    if (message.type === 'ANALYZE_PASSWORDS') {
      analyzeAllPasswords().then(function(results) { sendResponse({ success: true, passwords: results }); });
    }
    return true;
  });

  // ---- Init ----
  observer.observe(document.documentElement, { childList: true, subtree: true });
  attachToFields();
})();
