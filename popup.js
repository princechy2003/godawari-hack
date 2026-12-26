// SHIVAX popup logic.
(() => {
  const DEFAULTS = {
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
  };

  const I18N = {
    en: {
      intentFirewall: 'INTENT FIREWALL', analyzing: 'Checking this page locally…', errorHint: 'Open a normal website and try again.',
      currentDomain: 'CURRENT DOMAIN', scanned: 'Scan complete', intentFirewallTitle: 'INTENT FIREWALL', keyFindings: 'KEY FINDINGS',
      positiveObservations: 'POSITIVE OBSERVATIONS', recommendedAction: 'RECOMMENDED ACTION', scanAgain: 'Scan again', viewFullAnalysis: 'View full analysis',
      fullAnalysis: 'Full Analysis', scamReplay: 'Scam Replay', historyTitle: 'History', clearHistory: 'Clear history',
      historyPolicy: 'History is off by default. When you turn it on, SHIVAX stores only the domain, risk score, inferred action, kind and time. It never stores page text, passwords, codes or payment data.',
      settingsTitle: 'Settings', languageTitle: 'LANGUAGE', labelLanguage: 'Warning language', voiceTitle: 'VOICE ASSISTANT',
      muteVoice: 'Mute automatic voice', voiceMode: 'When to speak', warningOnly: 'Warnings only', everySite: 'Every site summary',
      siteSummary: 'Speak a short summary on low-risk sites',
      voiceDesc: "Uses your browser's speech voices and bundled offline audio. It never opens the microphone and never accepts a voice command as approval.",
      testVoice: 'Test voice', protectionTitle: 'PROTECTION', autoProtect: 'Automatic site scan', pageAlerts: 'Show on-page warnings',
      intentFirewallSetting: 'Intent Firewall', beforeType: 'Stop before you type (sensitive fields)', submitReview: 'Review before submit',
      beforeTypeDesc: 'Normal logins on low-risk pages are not interrupted. SHIVAX reads field metadata only, never what you type.',
      backendTitle: 'OPTIONAL BACKEND', backendEnrichment: 'Backend enrichment',
      backendDesc: 'Off by default. When on, the full page address is sent to your SHIVAX backend for RDAP, TLS certificate and redirect observations, plus Safe Browsing if configured. The extension works without it.',
      privacyTitle: 'PRIVACY AND LEARNING', historyOptIn: 'Save scan and replay history (opt-in)',
      privacyDesc: 'Everything runs locally by default. SHIVAX never stores passwords, OTPs, card numbers, private messages or field values. History is limited to 50 entries and can be cleared at any time.',
      clearAllData: 'Clear all SHIVAX data', aboutTitle: 'ABOUT SHIVAX',
      aboutText: 'SHIVAX Intent Firewall helps you see when a website asks you to authorize something different from what you intended. It works fully offline after installation.',
      aboutDisclaimer: 'Risk scores are heuristic indicators, not measured probabilities. The local AI model is advisory. SHIVAX does not guarantee that a site is safe.',
      navOverview: 'Overview', navFull: 'Analysis', navReplay: 'Replay', navHistory: 'History', navSettings: 'Settings'
    },
    ne: {
      intentFirewall: 'इन्टेन्ट फायरवाल', analyzing: 'यो पेज स्थानीय रूपमा जाँच हुँदैछ…', errorHint: 'सामान्य वेबसाइट खोलेर फेरि प्रयास गर्नुहोस्।',
      currentDomain: 'हालको डोमेन', scanned: 'स्क्यान पूरा', intentFirewallTitle: 'इन्टेन्ट फायरवाल', keyFindings: 'मुख्य संकेत',
      positiveObservations: 'सकारात्मक अवलोकन', recommendedAction: 'सुझाइएको कदम', scanAgain: 'फेरि जाँच्नुहोस्', viewFullAnalysis: 'पूरा विश्लेषण हेर्नुहोस्',
      fullAnalysis: 'पूरा विश्लेषण', scamReplay: 'स्क्याम रिप्ले', historyTitle: 'इतिहास', clearHistory: 'इतिहास मेट्नुहोस्',
      historyPolicy: 'इतिहास सुरुमा बन्द हुन्छ। सक्रिय गर्दा SHIVAX ले डोमेन, जोखिम स्कोर, अनुमानित काम, प्रकार र समय मात्र राख्छ। पेजको पाठ, पासवर्ड, कोड वा भुक्तानी विवरण कदापि राख्दैन।',
      settingsTitle: 'सेटिङ', languageTitle: 'भाषा', labelLanguage: 'चेतावनी भाषा', voiceTitle: 'आवाज सहायक',
      muteVoice: 'स्वचालित आवाज बन्द गर्नुहोस्', voiceMode: 'कहिले बोल्ने', warningOnly: 'चेतावनी मात्र', everySite: 'हरेक साइटको सारांश',
      siteSummary: 'कम जोखिम भएका साइटमा छोटो सारांश बोल्नुहोस्',
      voiceDesc: 'ब्राउजरको आवाज र बन्डल गरिएको अफलाइन अडियो प्रयोग गर्छ। माइक्रोफोन कहिल्यै खोल्दैन र आवाज आदेशलाई स्वीकृति मान्दैन।',
      testVoice: 'आवाज परीक्षण', protectionTitle: 'सुरक्षा', autoProtect: 'स्वचालित साइट स्क्यान', pageAlerts: 'पेजमा चेतावनी देखाउनुहोस्',
      intentFirewallSetting: 'इन्टेन्ट फायरवाल', beforeType: 'टाइप गर्नु अघि रोक्नुहोस् (संवेदनशील फाँट)', submitReview: 'पेश गर्नु अघि समीक्षा',
      beforeTypeDesc: 'कम जोखिम भएका पेजमा सामान्य लगइन रोकिँदैन। SHIVAX ले फाँटको मेटाडाटा मात्र पढ्छ, तपाईंले लेखेको कदापि पढ्दैन।',
      backendTitle: 'वैकल्पिक ब्याकएन्ड', backendEnrichment: 'ब्याकएन्ड समृद्धि',
      backendDesc: 'सुरुमा बन्द। सक्रिय गर्दा पूरा पेज ठेगाना तपाईंको SHIVAX ब्याकएन्डमा RDAP, TLS प्रमाणपत्र र रिडाइरेक्ट जाँचका लागि पठाइन्छ। ब्याकएन्ड बिना पनि एक्सटेन्सन चल्छ।',
      privacyTitle: 'गोपनीयता र सिकाइ', historyOptIn: 'स्क्यान र रिप्ले इतिहास राख्नुहोस् (वैकल्पिक)',
      privacyDesc: 'सबै काम सुरुमा स्थानीय रूपमा चल्छ। SHIVAX ले पासवर्ड, OTP, कार्ड नम्बर, निजी सन्देश वा फाँटको मान कदापि राख्दैन। इतिहास ५० प्रविष्टिमा सीमित हुन्छ र जहिले पनि मेटाउन सकिन्छ।',
      clearAllData: 'SHIVAX को सबै डाटा मेट्नुहोस्', aboutTitle: 'SHIVAX बारे',
      aboutText: 'SHIVAX इन्टेन्ट फायरवालले वेबसाइटले तपाईंले चाहेको कामभन्दा फरक कुरा अधिकृत गर्न मागिरहेको छ कि छैन देखाउन मद्दत गर्छ। इन्स्टल गरेपछि पूरा अफलाइन चल्छ।',
      aboutDisclaimer: 'जोखिम स्कोर अनुमानित संकेत हुन्, नापिएको सम्भावना होइनन्। स्थानीय AI मोडेल सल्लाह मात्र हो। SHIVAX ले साइट सुरक्षित छ भन्ने ग्यारेन्टी गर्दैन।',
      navOverview: 'सिंहावलोकन', navFull: 'विश्लेषण', navReplay: 'रिप्ले', navHistory: 'इतिहास', navSettings: 'सेटिङ'
    }
  };

  const state = {
    tab: null,
    analysis: null,
    context: null,
    backend: null,
    backendInfo: { enabled: false, available: null, reason: null },
    lang: 'en',
    replay: null,
    replayIndex: 0,
    historyEnabled: false,
    history: [],
    clearArmed: false,
    activeScreen: 'overview',
    running: false
  };
  let settings = Object.assign({}, DEFAULTS);

  const $ = (id) => document.getElementById(id);
  const esc = (s) => SHIVAXUtils.escapeHtml(String(s == null ? '' : s));
  const t = (key) => (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
  const ne = () => state.lang === 'ne';
  const pick = (obj, lang) => (lang === 'ne' ? (obj.ne || obj.en || '') : (obj.en || obj.ne || ''));

  function sendMessage(msg) {
    return new Promise(function (resolve) {
      try {
        chrome.runtime.sendMessage(msg, function (resp) {
          if (chrome.runtime.lastError) resolve({ success: false, error: chrome.runtime.lastError.message });
          else resolve(resp);
        });
      } catch (e) {
        resolve({ success: false, error: e && e.message ? e.message : 'Message failed' });
      }
    });
  }

  // ------------------------------------------------------------------ language
  function applyLanguage() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll('[data-i18n]').forEach(function (el) {
      const key = el.getAttribute('data-i18n');
      if (key) el.textContent = t(key);
    });
    $('lang-toggle').textContent = ne() ? 'English' : 'नेपाली';
    $('lang-toggle').setAttribute('aria-label', ne() ? 'Switch to English' : 'नेपालीमा हेर्नुहोस्');
    $('version-text').textContent = (ne() ? 'संस्करण ' : 'Version ') + (SHIVAXConfig.VERSION || '0.1.0');
    $('backend-status-detail').textContent = backendStatusText();
    if (state.analysis) {
      renderOverview();
      renderFullAnalysis();
      renderReplay();
    }
  }

  // ------------------------------------------------------------------ screens
  function showScreen(name) {
    state.activeScreen = name;
    document.querySelectorAll('.screen').forEach(function (s) { s.classList.remove('active'); });
    const screen = $('screen-' + name);
    if (screen) screen.classList.add('active');
    document.querySelectorAll('.nav-btn').forEach(function (b) {
      const active = b.getAttribute('data-screen') === name;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
      b.setAttribute('tabindex', active ? '0' : '-1');
    });
    if (name === 'history') loadHistory();
    const main = $('main-content');
    if (main && main.scrollIntoView) main.scrollIntoView({ block: 'start' });
  }

  function showLoading() {
    $('loading-state').classList.remove('hidden');
    $('error-state').classList.add('hidden');
    $('result-state').classList.add('hidden');
  }
  function showError(msg) {
    $('loading-state').classList.add('hidden');
    $('result-state').classList.add('hidden');
    $('error-state').classList.remove('hidden');
    if (msg) $('error-message').textContent = msg;
  }
  function showResult() {
    $('loading-state').classList.add('hidden');
    $('error-state').classList.add('hidden');
    $('result-state').classList.remove('hidden');
  }

  // ------------------------------------------------------------------ server UI
  function backendStatusText() {
    const b = state.backendInfo;
    if (!b.enabled) return ne() ? 'वैकल्पिक ब्याकएन्ड बन्द छ। स्थानीय मोडमा चलिरहेको छ।' : 'Optional backend is off. Running in local mode.';
    if (b.available === true) return ne() ? 'ब्याकएन्ड जडान भयो।' : 'Backend connected.';
    if (b.available === false) return (ne() ? 'ब्याकएन्ड उपलब्ध छैन: ' : 'Backend unavailable: ') + (b.reason || 'unknown reason');
    return ne() ? 'ब्याकएन्ड जाँच हुँदैछ…' : 'Checking backend…';
  }

  function updateServerUI() {
    const dot = $('status-dot');
    const text = $('status-text');
    const b = state.backendInfo;
    dot.className = 'status-dot';
    if (!b.enabled) { text.textContent = ne() ? 'स्थानीय मोड' : 'Local mode'; }
    else if (b.available === true) { dot.classList.add('online'); text.textContent = ne() ? 'ब्याकएन्ड जडान' : 'Backend online'; }
    else if (b.available === false) { dot.classList.add('error'); text.textContent = ne() ? 'ब्याकएन्ड बन्द' : 'Backend unavailable'; }
    else { dot.classList.add('offline'); text.textContent = ne() ? 'ब्याकएन्ड जाँच' : 'Checking backend'; }
    $('backend-status-detail').textContent = backendStatusText();
  }

  // ------------------------------------------------------------------ overview
  function intentActionLabel(ia) {
    const intent = ia.intent || {};
    if (!intent.expectedLabel && !intent.expectedLabelNe) return ne() ? 'काम स्पष्ट छैन' : 'Action not clear yet';
    return ne() ? intent.expectedLabelNe : intent.expectedLabel;
  }

  function confidenceLabel(ia) {
    const intent = ia.intent || {};
    if (intent.confirmed) return ne() ? 'तपाईंले पुष्टि गरेको' : 'confirmed by you';
    const map = {
      en: { high: 'high confidence', medium: 'medium confidence', low: 'low confidence' },
      ne: { high: 'उच्च विश्वस्तता', medium: 'मध्यम विश्वस्तता', low: 'कम विश्वस्तता' }
    };
    return (map[state.lang] || map.en)[intent.confidence] || (ne() ? 'अज्ञात' : 'unknown');
  }

  function renderAuthAlert(auth, compact) {
    if (!auth || !auth.headline) return '';
    const verdict = auth.verdict || 'ok';
    let cls = 'alert-info';
    if (verdict === 'critical' || verdict === 'high') cls = 'alert-critical';
    else if (verdict === 'caution') cls = 'alert-warn';
    else if (verdict === 'ok' && auth.established) cls = 'alert-ok';
    const parts = [];
    parts.push('<div class="alert-title">' + esc(pick(auth.headline, state.lang)) + '</div>');
    const expl = pick(auth.explanation || {}, state.lang);
    if (expl) parts.push('<p>' + esc(expl) + '</p>');
    if (!compact) {
      const cons = pick(auth.consequence || {}, state.lang);
      if (cons) parts.push('<p><strong>' + (ne() ? 'सम्भावित परिणाम: ' : 'Potential consequence: ') + '</strong>' + esc(cons) + '</p>');
      const rec = pick(auth.recommendation || {}, state.lang);
      if (rec) parts.push('<p><strong>' + (ne() ? 'सुझाव: ' : 'Recommended: ') + '</strong>' + esc(rec) + '</p>');
    }
    if (auth.serious) parts.push('<p class="muted">' + (ne() ? 'यो सम्भावित परिणाम हो, निश्चित भविष्यवाणी होइन।' : 'This is a potential outcome, not a certain prediction.') + '</p>');
    return '<div class="alert ' + cls + '">' + parts.join('') + '</div>';
  }

  function renderOverview() {
    const a = state.analysis;
    if (!a) return;
    const risk = a.risk;
    const ia = a.intentAnalysis;
    const auth = a.authorization;

    $('domain-display').textContent = (state.tab && SHIVAXUtils.extractDomain(state.tab.url)) || a.context.hostname || '-';
    $('scan-status').textContent = t('scanned');

    const circumference = 2 * Math.PI * 52;
    const offset = circumference - (risk.score / 100) * circumference;
    const circle = $('risk-circle');
    circle.style.strokeDasharray = String(circumference);
    circle.style.strokeDashoffset = String(offset);
    circle.style.stroke = risk.band.color;
    $('risk-score').textContent = String(risk.score);
    $('risk-score').style.color = risk.band.color;
    const badge = $('risk-level');
    badge.className = 'risk-badge badge-' + risk.level;
    badge.textContent = ne() ? risk.band.labelNe : risk.band.label;
    $('risk-summary').textContent = pick(risk.summary, state.lang);

    // Intent Firewall summary
    let ib = '';
    ib += '<p class="body-text"><strong>' + (ne() ? 'काम: ' : 'Action: ') + esc(intentActionLabel(ia)) + '</strong> <span class="muted">(' + esc(confidenceLabel(ia)) + ')</span></p>';
    if (ia.asksFor && ia.asksFor.length) {
      ib += '<div class="chips">' + ia.asksFor.map(function (c) {
        return '<span class="chip chip-' + esc(c.risk) + '">' + esc(ne() ? c.labelNe : c.label) + '</span>';
      }).join('') + '</div>';
    } else {
      ib += '<p class="body-text muted">' + (ne() ? 'पहिचान भएको संवेदनशील फाँट भेटिएन।' : 'No supported sensitive field found.') + '</p>';
    }
    if (ia.promises && ia.promises.length) {
      ib += '<p class="body-text" style="margin-top:6px"><span class="muted">' + (ne() ? 'पेजको दाबा: ' : 'Page claim: ') + '</span>' + ia.promises.slice(0, 2).map(function (p) { return '“' + esc(p.text) + '”'; }).join(' · ') + '</p>';
    }
    if (ia.manipulation && ia.manipulation.categories && ia.manipulation.categories.length) {
      ib += '<div class="chips">' + ia.manipulation.categories.slice(0, 6).map(function (c) {
        return '<span class="chip chip-medium">' + esc(ne() ? c.labelNe : c.label) + '</span>';
      }).join('') + '</div>';
    }
    if (ia.asksForOtp) {
      const q = (ia.prompts && ia.prompts.otpQuestion) || { en: 'What does your verification message say this code is for?', ne: 'तपाईंको सत्यापन सन्देशले यो कोड कसका लागि हो भन्छ?' };
      const note = (ia.prompts && ia.prompts.otpPrivacyNote) || { en: 'Never type the code here.', ne: 'यहाँ कोड नलेख्नुहोस्।' };
      ib += '<div class="alert alert-info"><div class="alert-title">' + esc(pick(q, state.lang)) + '</div><p>' + (ne()
        ? 'SHIVAX ले यो प्रश्न पेजको चेतावनी वा समीक्षामा सोध्छ। '
        : 'SHIVAX asks this question in the on-page warning or review. ') + esc(pick(note, state.lang)) + '</p></div>';
    }
    if (auth && (auth.established || auth.serious)) ib += renderAuthAlert(auth, true);
    if (!auth || !auth.established) {
      ib += '<p class="body-text muted" style="margin-top:6px">' + (ne()
        ? 'कृपया पेजमै चेतावनी खोलेर तपाईं के गर्दै हुनुहुन्छ र कोड कसका लागि हो पुष्टि गर्नुहोस्।'
        : 'Open the warning on the page to confirm what you are doing and what the code is for.') + '</p>';
    }
    $('intent-body').innerHTML = ib;

    // Key findings
    const findings = (risk.awardedIndicators || []).slice(0, 6);
    if (!findings.length) {
      $('findings-list').innerHTML = '<div class="empty-note">' + (ne() ? 'चलेका जाँचमा जोखिमका संकेत भेटिएनन्।' : 'No risk indicators fired from the checks that ran.') + '</div>';
    } else {
      $('findings-list').innerHTML = findings.map(function (ind) {
        return '<div class="finding"><span class="dot ' + (ind.points >= 20 ? 'dot-bad' : 'dot-warn') + '"></span><div><strong>' + esc(ne() ? ind.labelNe : ind.label) + '</strong><span class="finding-pts">+' + ind.awardedPoints + '</span><span class="finding-explain">' + esc(ind.explanation) + (ind.capped ? ' ' + (ne() ? '(समूह सीमाका कारण घटाइयो)' : '(reduced by group cap)') : '') + '</span></div></div>';
      }).join('');
    }

    // Positive observations
    const positives = risk.positiveSignals || [];
    if (!positives.length) {
      $('positive-section').classList.add('hidden');
    } else {
      $('positive-section').classList.remove('hidden');
      $('positive-list').innerHTML = positives.map(function (p) {
        return '<div class="finding"><span class="dot dot-ok"></span><div>' + esc(ne() ? (p.labelNe || p.label) : p.label) + '</div></div>';
      }).join('');
    }

    $('recommendation-text').textContent = pick(risk.recommendedAction, state.lang);
  }

  // ------------------------------------------------------------------ full analysis
  function kv(key, value, tone) {
    return '<div class="kv"><span class="kv-key">' + esc(key) + '</span><span class="kv-val ' + (tone || '') + '">' + esc(value) + '</span></div>';
  }

  function renderBackendSection(a) {
    const b = state.backend;
    const info = state.backendInfo;
    let html = '<div class="analysis-card"><h4>' + (ne() ? 'खतरा सूचना र वैकल्पिक ब्याकएन्ड' : 'Threat intelligence and optional backend') + '</h4>';
    if (!info.enabled) {
      html += '<p class="body-text muted">' + (ne()
        ? 'वैकल्पिक ब्याकएन्ड बन्द छ। RDAP, TLS प्रमाणपत्र, रिडाइरेक्ट र Safe Browsing जाँच चलेनन्। यी अज्ञात मानिन्छन्।'
        : 'Optional backend is off. RDAP, TLS certificate, redirect and Safe Browsing checks did not run. These are shown as unknown.') + '</p></div>';
      return html;
    }
    if (info.available === false) {
      html += '<div class="alert alert-warn"><div class="alert-title">' + (ne() ? 'ब्याकएन्ड उपलब्ध छैन' : 'Backend unavailable') + '</div><p>' + esc(info.reason || 'unknown') + '</p><p>' + (ne() ? 'त्यसैले यी जाँच अज्ञात हुन्।' : 'Those checks are shown as unknown.') + '</p></div></div>';
      return html;
    }
    const sb = b.safeBrowsing;
    if (!sb) html += kv('Safe Browsing', ne() ? 'जाँच भएन' : 'Not checked', 'unknown');
    else if (sb.available === false) html += kv('Safe Browsing', (ne() ? 'अज्ञात — ' : 'Unknown — ') + (sb.reason || ''), 'unknown');
    else if (sb.listed) html += kv('Safe Browsing', ne() ? 'खतरा भेटियो' : 'Threat listed', 'bad');
    else html += kv('Safe Browsing', ne() ? 'रिपोर्ट छैन' : 'No report', 'ok');

    const rdap = b.rdap;
    if (!rdap) html += kv('RDAP', ne() ? 'जाँच भएन' : 'Not checked', 'unknown');
    else if (rdap.available === false) html += kv('RDAP', (ne() ? 'अज्ञात — ' : 'Unknown — ') + (rdap.reason || ''), 'unknown');
    else {
      html += kv('RDAP age', rdap.ageDays === null || rdap.ageDays === undefined ? (ne() ? 'अज्ञात' : 'Unknown') : rdap.ageDays + (ne() ? ' दिन' : ' days'), rdap.ageDays !== null && rdap.ageDays < 30 ? 'bad' : '');
      if (rdap.registrar) html += kv('RDAP registrar', rdap.registrar, '');
      html += kv('WHOIS privacy', rdap.hasPrivacyProtection === true ? (ne() ? 'छ (कमजोर संकेत)' : 'Yes (weak signal)') : (ne() ? 'छैन' : 'No'), '');
    }
    const tls = b.tls;
    if (!tls) html += kv('TLS certificate', ne() ? 'जाँच भएन' : 'Not checked', 'unknown');
    else if (tls.available === false) html += kv('TLS certificate', (ne() ? 'अज्ञात — ' : 'Unknown — ') + (tls.reason || ''), 'unknown');
    else {
      html += kv('TLS valid', tls.valid ? (ne() ? 'हो' : 'Yes') : (ne() ? 'होइन' : 'No'), tls.valid ? 'ok' : 'bad');
      html += kv('TLS issuer', tls.issuer || (ne() ? 'अज्ञात' : 'Unknown'), '');
      if (typeof tls.daysLeft === 'number') html += kv('TLS days left', String(tls.daysLeft), tls.daysLeft < 15 ? 'warn' : '');
    }
    const red = b.redirects;
    if (!red) html += kv('Redirects', ne() ? 'जाँच भएन' : 'Not checked', 'unknown');
    else if (red.available === false) html += kv('Redirects', (ne() ? 'अज्ञात — ' : 'Unknown — ') + (red.reason || ''), 'unknown');
    else {
      html += kv('Redirect hops', String(red.hops || 0), red.hops > 2 ? 'warn' : '');
      html += kv('Cross-domain redirect', red.crossDomain ? (ne() ? 'छ' : 'Yes') : (ne() ? 'छैन' : 'No'), red.crossDomain ? 'warn' : 'ok');
      html += kv('HTTPS downgrade', red.httpsDowngrade ? (ne() ? 'छ' : 'Yes') : (ne() ? 'छैन' : 'No'), red.httpsDowngrade ? 'bad' : 'ok');
    }
    html += '</div>';
    return html;
  }

  function renderFullAnalysis() {
    const a = state.analysis;
    const c = $('full-analysis-content');
    if (!a) { c.innerHTML = '<div class="empty-note">' + (ne() ? 'विश्लेषण उपलब्ध छैन।' : 'No analysis available.') + '</div>'; return; }
    const risk = a.risk;
    const ia = a.intentAnalysis;
    const pa = a.pageAnalysis;
    const urlA = a.urlAnalysis;
    const html = [];

    // URL analysis
    let urlHtml = '<div class="analysis-card"><h4>' + (ne() ? 'वेब ठेगाना विश्लेषण' : 'Web address analysis') + '</h4>';
    urlHtml += kv('URL', SHIVAXDestination.sanitizeUrl(a.context.url || ''), '');
    urlHtml += kv(ne() ? 'डोमेन' : 'Domain', a.context.hostname || '-', '');
    urlHtml += kv(ne() ? 'मूल डोमेन' : 'Root domain', SHIVAXUtils.getRootDomain(a.context.hostname || ''), '');
    urlHtml += kv('HTTPS', urlA.isHTTPS ? (ne() ? 'छ' : 'Yes') : (ne() ? 'छैन' : 'No'), urlA.isHTTPS ? 'ok' : 'bad');
    urlHtml += kv(ne() ? 'विश्वसनीय सूचीमा' : 'Recognized trusted list', urlA.isKnownSafe ? (ne() ? 'छ' : 'Yes') : (ne() ? 'छैन' : 'No'), '');
    urlHtml += kv(ne() ? 'ज्ञात दुर्भावनापूर्ण सूचीमा' : 'Demo malicious list', urlA.isKnownMalicious ? (ne() ? 'छ' : 'YES') : (ne() ? 'छैन' : 'No'), urlA.isKnownMalicious ? 'bad' : '');
    if (urlA.details && urlA.details.length) {
      urlHtml += '<h5>' + (ne() ? 'ठेगाना संकेत' : 'Address observations') + '</h5><ul class="bullet-list">' + urlA.details.map(function (d) { return '<li>' + esc(d) + '</li>'; }).join('') + '</ul>';
    }
    urlHtml += '</div>';
    html.push(urlHtml);

    // Backend
    html.push(renderBackendSection(a));

    // Page analysis
    let pageHtml = '<div class="analysis-card"><h4>' + (ne() ? 'पेज विश्लेषण' : 'Page analysis') + '</h4>';
    if (pa && pa.supported) {
      pageHtml += kv(ne() ? 'पासवर्ड फाँट' : 'Password field', pa.hasPasswordField ? (ne() ? 'छ' : 'Detected') : (ne() ? 'छैन' : 'None'), pa.hasPasswordField ? 'warn' : '');
      pageHtml += kv(ne() ? 'भुक्तानी फाँट' : 'Payment field', pa.hasPaymentField ? (ne() ? 'छ' : 'Detected') : (ne() ? 'छैन' : 'None'), pa.hasPaymentField ? 'warn' : '');
      pageHtml += kv(ne() ? 'लगइन फारम' : 'Login form', pa.hasLoginForm ? (ne() ? 'छ' : 'Detected') : (ne() ? 'छैन' : 'None'), '');
      pageHtml += kv(ne() ? 'लुकाइएका आइफ्रेम' : 'Hidden iframes', String((pa.hiddenIframes || []).length), (pa.hiddenIframes || []).length ? 'warn' : '');
      pageHtml += kv(ne() ? 'अस्पष्ट JS' : 'Obfuscated JS hints', String((pa.obfuscatedJS || []).length), (pa.obfuscatedJS || []).length ? 'warn' : '');
      pageHtml += kv(ne() ? 'बाह्य फारम गन्तव्य' : 'External form actions', String((pa.externalFormActions || []).length), (pa.externalFormActions || []).length ? 'bad' : '');
      pageHtml += kv(ne() ? 'क्लिपबोर्ड हुक' : 'Clipboard handlers', pa.clipboardHijack ? (ne() ? 'छ' : 'Yes') : (ne() ? 'छैन' : 'No'), pa.clipboardHijack ? 'warn' : '');
      pageHtml += kv(ne() ? 'क्रिप्टो माइनर' : 'Crypto miner hints', String((pa.cryptoMiners || []).length), (pa.cryptoMiners || []).length ? 'bad' : '');
      pageHtml += kv(ne() ? 'ओभरले तत्व' : 'Overlay elements', String(pa.overlayElements || 0), (pa.overlayElements || 0) > 2 ? 'warn' : '');
      if (pa.brandMismatch) {
        pageHtml += '<div class="alert alert-critical"><div class="alert-title">' + esc(ne() ? (pa.brandMismatch.messageNe || pa.brandMismatch.message) : pa.brandMismatch.message) + '</div></div>';
      }
    } else {
      pageHtml += '<p class="body-text muted">' + (ne() ? 'पेज सामग्री उपलब्ध थिएन।' : 'Page content was not available.') + '</p>';
    }
    pageHtml += '</div>';
    html.push(pageHtml);

    // Manipulation
    let manHtml = '<div class="analysis-card"><h4>' + (ne() ? 'मनोवैज्ञानिक हेरफेर विश्लेषण' : 'Psychological manipulation analysis') + '</h4>';
    if (ia.manipulation.categories.length) {
      ia.manipulation.categories.forEach(function (cat) {
        const ev = ia.manipulation.matches.filter(function (m) { return m.category === cat.id; }).slice(0, 2);
        manHtml += '<h5>' + esc(ne() ? cat.labelNe : cat.label) + '</h5><p class="body-text">' + esc(ne() ? cat.explanationNe : cat.explanationEn) + '</p>' +
          ev.map(function (m) { return '<div class="evidence">“' + esc(m.evidence) + '” <span class="muted">(' + esc(m.language) + ')</span></div>'; }).join('');
      });
      manHtml += '<p class="disclaimer" style="margin-top:8px">' + esc(pick({ en: ia.manipulation.noteEn, ne: ia.manipulation.noteNe }, state.lang)) + '</p>';
    } else {
      manHtml += '<p class="body-text muted">' + (ne() ? 'देखिने पाठमा सामान्य दबाबका वाक्यांश भेटिएनन्।' : 'No common pressure phrases were found in the visible text.') + '</p>';
    }
    manHtml += '</div>';
    html.push(manHtml);

    // Intent firewall
    let intentHtml = '<div class="analysis-card"><h4>' + (ne() ? 'इन्टेन्ट फायरवाल विश्लेषण' : 'Intent Firewall analysis') + '</h4>';
    intentHtml += kv(ne() ? 'अनुमानित काम' : 'Inferred action', intentActionLabel(ia) + ' (' + confidenceLabel(ia) + ')', '');
    intentHtml += kv(ne() ? 'कोड मागिएको' : 'Verification code requested', ia.asksForOtp ? (ne() ? 'हो' : 'Yes') : (ne() ? 'छैन' : 'No'), ia.asksForOtp ? 'warn' : '');
    if (ia.asksFor.length) {
      intentHtml += '<h5>' + (ne() ? 'मागिएको जानकारी' : 'Requested information') + '</h5><div class="chips">' + ia.asksFor.map(function (c) {
        return '<span class="chip chip-' + esc(c.risk) + '">' + esc(ne() ? c.labelNe : c.label) + ' (' + esc(c.risk) + ')</span>';
      }).join('') + '</div>';
    }
    if (ia.promises.length) {
      intentHtml += '<h5>' + (ne() ? 'पेजका दाबा र अनुरोध' : 'Promises and requests on the page') + '</h5><ul class="bullet-list">' + ia.promises.map(function (p) {
        return '<li>' + esc(String(p.type).replace(/_/g, ' ')) + ': “' + esc(p.text) + '”</li>';
      }).join('') + '</ul>';
    }
    if (ia.asksForOtp && !ia.authorization.otpEstablished) {
      const q = (ia.prompts && ia.prompts.otpQuestion) || { en: 'What does your verification message say this code is for?', ne: 'तपाईंको सत्यापन सन्देशले यो कोड कसका लागि हो भन्छ?' };
      intentHtml += '<div class="alert alert-info"><div class="alert-title">' + esc(pick(q, state.lang)) + '</div><p>' + (ne()
        ? 'कोडको उद्देश्य अझै पुष्टि भएको छैन। SHIVAX ले यो प्रश्न पेजमै सोध्छ र कहिल्यै वास्तविक OTP माग्दैन।'
        : 'The code purpose is not established yet. SHIVAX asks this question on the page and never requests the actual OTP.') + '</p></div>';
    }
    if (ia.authorization && (ia.authorization.established || ia.authorization.serious)) intentHtml += renderAuthAlert(ia.authorization, false);
    if (ia.riskIndicators.length) {
      intentHtml += '<h5>' + (ne() ? 'उद्देश्य संकेत' : 'Intent indicators') + '</h5><ul class="bullet-list">' + ia.riskIndicators.map(function (r) {
        return '<li class="bad"><strong>' + esc(ne() ? r.labelNe : r.label) + '</strong> (+' + r.points + ')<span class="finding-explain">' + esc(r.explanation) + '</span></li>';
      }).join('') + '</ul>';
    }
    intentHtml += '</div>';
    html.push(intentHtml);

    // Destination
    html.push('<div class="analysis-card"><h4>' + (ne() ? 'जानकारीको गन्तव्य' : 'Data destination') + '</h4>' + SHIVAXDestination.renderFlowHTML(a.destination, state.lang) + '</div>');

    // Risk breakdown
    let riskHtml = '<div class="analysis-card"><h4>' + (ne() ? 'जोखिम स्कोरको व्याख्या' : 'Risk score breakdown') + '</h4>';
    riskHtml += '<div class="score-line"><span class="big" style="color:' + esc(risk.band.color) + '">' + risk.score + '</span><span class="muted">/100 · ' + esc(ne() ? risk.band.labelNe : risk.band.label) + '</span></div>';
    riskHtml += '<p class="disclaimer">' + (ne() ? 'स्कोर हेउरिस्टिक संकेत हो, नापिएको सम्भावना होइन। एउटै कुरालाई दोहोरो गणना नगर्न समूह सीमा लगाइएको छ।' : 'The score is a heuristic indicator, not a measured probability. Group caps stop correlated signals from being counted twice.') + '</p>';
    if (risk.awardedIndicators.length) {
      riskHtml += '<h5>' + (ne() ? 'योगदान गर्ने संकेत' : 'Contributing indicators') + '</h5><ul class="bullet-list">' + risk.awardedIndicators.map(function (ind) {
        return '<li class="bad"><strong>' + esc(ne() ? ind.labelNe : ind.label) + '</strong> (+' + ind.awardedPoints + (ind.capped ? (ne() ? ', समूह सीमाले घटाइयो' : ', reduced by group cap') : '') + ')<span class="finding-explain">' + esc(ind.explanation) + '</span></li>';
      }).join('') + '</ul>';
    }
    riskHtml += '<h5>' + (ne() ? 'जाँच गरिएका कुरा' : 'What was checked') + '</h5><p class="body-text">' + esc(risk.checked.map(function (x) { return x.label; }).join(', ') || (ne() ? 'कुनै छैन' : 'None')) + '</p>';
    riskHtml += '<h5>' + (ne() ? 'जाँच नगरिएका / अज्ञात' : 'What could not be checked (unknown)') + '</h5>';
    if (risk.notChecked.length) {
      riskHtml += '<ul class="bullet-list">' + risk.notChecked.map(function (x) {
        return '<li>' + esc(x.label) + ' — ' + esc(x.reason) + '</li>';
      }).join('') + '</ul>';
    } else {
      riskHtml += '<p class="body-text">' + (ne() ? 'सबै योजना गरिएका जाँच चले।' : 'All planned checks ran.') + '</p>';
    }
    if (risk.positiveSignals.length) {
      riskHtml += '<h5>' + (ne() ? 'सकारात्मक संकेत' : 'Positive signals') + '</h5><ul class="bullet-list">' + risk.positiveSignals.map(function (p) {
        return '<li class="ok">' + esc(ne() ? (p.labelNe || p.label) : p.label) + '</li>';
      }).join('') + '</ul>';
    }
    riskHtml += '</div>';
    html.push(riskHtml);

    // AI advisory
    let aiHtml = '<div class="analysis-card"><h4>' + (ne() ? 'स्थानीय AI सल्लाह' : 'Local AI advisory') + '</h4>';
    const ai = a.ai;
    if (ai && ai.available) {
      aiHtml += '<p class="body-text"><strong>' + Math.round(ai.probability * 100) + '%</strong> ' + (ne() ? 'स्क्याम ढाँचा स्कोर (सल्लाह मात्र)' : 'scam-pattern score (advisory only)') + '</p>';
      aiHtml += kv(ne() ? 'मोडेल' : 'Model', (ai.modelName || 'shivax-intent-ai') + ' v' + (ai.modelVersion || ''), '');
      aiHtml += kv(ne() ? 'अनुमान समय' : 'Inference time', (ai.inferenceMs !== undefined ? ai.inferenceMs : '?') + ' ms', '');
      if (ai.contributions && ai.contributions.length) {
        aiHtml += '<h5>' + (ne() ? 'सबैभन्दा प्रभावशाली शब्दांश' : 'Top contributing tokens') + '</h5><div class="chips">' + ai.contributions.slice(0, 6).map(function (c) {
          const label = c.feature.replace(/^w:/, '').replace(/^c:/, '').replace(/\^|\$/g, '');
          return '<span class="chip ' + (c.weight > 0 ? 'chip-high' : 'chip-low') + '">' + esc(label) + ' ' + (c.weight > 0 ? '+' : '') + c.weight.toFixed(2) + '</span>';
        }).join('') + '</div>';
      }
      aiHtml += '<p class="disclaimer" style="margin-top:6px">' + (ne()
        ? 'यो सल्लाहकारी स्थानीय मोडेलको नतिजा हो। यो निर्णय होइन र वास्तविक ठगीको नापिएको सम्भावना होइन।'
        : 'This is an advisory local model output. It is not a verdict and not a measured probability of fraud.') + '</p>';
    } else {
      aiHtml += '<p class="body-text muted">' + (ne() ? 'स्थानीय AI मोडेल यो जाँचका लागि चलेन।' : 'The local AI model did not run for this check.') + '</p>';
    }
    aiHtml += '</div>';
    html.push(aiHtml);

    html.push('<p class="disclaimer">' + esc(a.disclaimer || '') + '</p>');
    c.innerHTML = html.join('');
  }

  // ------------------------------------------------------------------ replay
  function ensureReplay() {
    if (!state.analysis) return null;
    if (!state.replay || state.replay.language !== state.lang) {
      state.replay = SHIVAXReplay.build({
        intentAnalysis: state.analysis.intentAnalysis,
        risk: state.analysis.risk,
        destination: state.analysis.destination
      }, state.lang);
    }
    return state.replay;
  }

  function renderReplay() {
    const box = $('popup-replay');
    if (!state.analysis) {
      box.innerHTML = '<div class="empty-note">' + (ne() ? 'रिप्ले देखाउन पहिले कुनै पेज जाँच्नुहोस्।' : 'Open a website first. Scam Replay uses the live analysis of the current page.') + '</div>';
      return;
    }
    const replay = ensureReplay();
    state.replayIndex = Math.max(0, Math.min(state.replayIndex, replay.stages.length - 1));
    const idx = state.replayIndex;
    const stage = replay.stages[idx];
    const c = replay.controls;
    const isLast = idx === replay.stages.length - 1;
    let html = '<div class="replay-stepper" role="tablist" aria-label="' + esc(replay.title) + '">' + replay.stages.map(function (s, i) {
      const cls = i === idx ? 'active' : (i < idx ? 'done' : '');
      return '<button type="button" class="replay-step ' + cls + '" data-replay="step" data-step="' + i + '" aria-current="' + (i === idx ? 'step' : 'false') + '">' + (i + 1) + ' · ' + esc(ne() ? 'चरण' : 'Step') + '</button>';
    }).join('') + '</div>';
    html += '<div class="replay-card">';
    html += '<h3 class="replay-title">' + esc((ne() ? 'चरण ' : 'Stage ') + stage.step + ' · ' + stage.title) + '</h3>';
    html += '<p class="replay-body">' + esc(stage.body) + '</p>';
    html += '<ul class="bullet-list">' + stage.bullets.map(function (b) {
      const cls = stage.tone === 'bad' ? 'bad' : (stage.tone === 'ok' ? 'ok' : '');
      return '<li class="' + cls + '">' + esc(ne() ? b.ne : b.en) + '</li>';
    }).join('') + '</ul>';
    html += '</div>';
    html += '<div class="replay-disclaimer">' + esc(stage.disclaimer || replay.disclaimer) + '</div>';
    html += '<div class="replay-actions">';
    html += '<button type="button" class="btn btn-secondary" data-replay="prev"' + (idx === 0 ? ' disabled' : '') + '>' + esc(c.previous) + '</button>';
    html += '<button type="button" class="btn btn-secondary" data-replay="restart">' + esc(c.replay) + '</button>';
    html += '<button type="button" class="btn btn-primary" data-replay="listen">' + esc(c.listen) + '</button>';
    html += '<button type="button" class="btn btn-secondary" data-replay="open-page">' + (ne() ? 'पेजमा रिप्ले खोल्नुहोस्' : 'Open on page') + '</button>';
    if (!isLast) html += '<button type="button" class="btn btn-primary" data-replay="next">' + esc(c.next) + '</button>';
    html += '</div>';
    html += '<p class="replay-note">' + (ne()
      ? 'यो शैक्षिक अनुकरण हो। वास्तविक कारोबार हुँदैन। प्रत्यक्ष अनुरोध रोक्न पेजको SHIVAX चेतावनी प्रयोग गर्नुहोस्।'
      : 'This is an educational simulation. No real transaction happens. To cancel a live request, use the SHIVAX warning on the page.') + '</p>';
    box.innerHTML = html;
  }

  function onReplayClick(e) {
    const btn = e.target && e.target.closest ? e.target.closest('[data-replay]') : null;
    if (!btn || btn.disabled) return;
    const action = btn.getAttribute('data-replay');
    const replay = ensureReplay();
    if (!replay) return;
    if (action === 'step') { state.replayIndex = Number(btn.getAttribute('data-step')) || 0; renderReplay(); return; }
    if (action === 'next') { state.replayIndex = Math.min(replay.stages.length - 1, state.replayIndex + 1); renderReplay(); return; }
    if (action === 'prev') { state.replayIndex = Math.max(0, state.replayIndex - 1); renderReplay(); return; }
    if (action === 'restart') { state.replayIndex = 0; renderReplay(); return; }
    if (action === 'listen') {
      const stage = replay.stages[state.replayIndex];
      SHIVAXVoice.speak({
        key: 'popup-replay:' + state.replayIndex + ':' + state.lang,
        en: stage.title + '. ' + stage.body + ' ' + stage.bullets.map(function (b) { return b.en; }).join(' '),
        ne: stage.title + '। ' + stage.body + ' ' + stage.bullets.map(function (b) { return b.ne; }).join(' '),
        type: state.replayIndex === 3 ? 'mismatch' : 'warning',
        lang: state.lang,
        force: true
      });
      return;
    }
    if (action === 'open-page') {
      if (!state.tab || !state.tab.id) return;
      sendMessage({ type: 'REQUEST_OPEN_REPLAY', tabId: state.tab.id }).then(function (resp) {
        if (!resp || !resp.success) {
          const note = document.querySelector('#popup-replay .replay-note');
          if (note) note.textContent = ne() ? 'यो पेजमा रिप्ले खोल्न सकिएन (पेज स्क्रिप्ट उपलब्ध छैन)।' : 'Could not open the replay on this page (page script not available).';
        }
      });
    }
  }

  // ------------------------------------------------------------------ history
  function loadHistory() {
    sendMessage({ type: 'GET_HISTORY' }).then(function (resp) {
      if (!resp || !resp.success) return;
      state.history = resp.history || [];
      state.historyEnabled = !!resp.enabled;
      renderHistory();
    });
  }

  function renderHistory() {
    $('toggle-history').checked = !!settings.historyEnabled;
    const list = $('history-list');
    if (!settings.historyEnabled) {
      list.innerHTML = '<div class="empty-note">' + (ne()
        ? 'इतिहास बन्द छ (वैकल्पिक)। सेटिङमा सक्रिय गर्नुहोस्।'
        : 'History is off (opt-in). Turn it on in Settings to keep scan and replay records on this device.') + '</div>';
      return;
    }
    if (!state.history.length) {
      list.innerHTML = '<div class="empty-note">' + (ne() ? 'अहिलेसम्म कुनै प्रविष्टि छैन।' : 'No history entries yet.') + '</div>';
      return;
    }
    list.innerHTML = state.history.map(function (entry) {
      const band = SHIVAXScanner.getBand(entry.score);
      const intent = SHIVAXIntentRules.getIntent(entry.intentId);
      const intentLabel = intent ? (ne() ? intent.labelNe : intent.label) : (entry.intentId === 'uncertain' ? (ne() ? 'अनिश्चित' : 'uncertain') : entry.intentId);
      return '<div class="history-item"><div style="min-width:0;flex:1"><span class="history-domain">' + esc(entry.domain) + '</span><span class="history-intent">' + esc(intentLabel) + '</span></div><div class="history-meta"><span class="history-kind">' + esc(entry.kind) + '</span><span class="history-score" style="color:' + esc(band.color) + '">' + esc(String(entry.score)) + '</span><span class="history-time">' + esc(SHIVAXUtils.formatTimeAgo(entry.timestamp)) + '</span></div></div>';
    }).join('');
  }

  // ------------------------------------------------------------------ analysis flow
  function emptyContext(url) {
    let hostname = '';
    let protocol = '';
    try { const u = new URL(url); hostname = u.hostname.toLowerCase(); protocol = u.protocol; } catch (e) {}
    return {
      url: url, hostname: hostname, protocol: protocol, title: '', headings: [], buttons: [], labels: [],
      textSample: '', sensitiveFields: [], sensitiveCategories: [], forms: [], declaredDestinations: [],
      metaRefresh: [], signals: {}
    };
  }

  function applySettingsToControls() {
    $('select-language').value = state.lang;
    $('toggle-voice-muted').checked = !!settings.voiceMuted;
    $('select-voice-mode').value = settings.voiceMode || 'warning-only';
    $('toggle-site-summary').checked = !!settings.voiceSiteSummary;
    $('toggle-autoprotect').checked = !!settings.autoProtect;
    $('toggle-alerts').checked = !!settings.showAlerts;
    $('toggle-firewall').checked = !!settings.intentFirewallEnabled;
    $('toggle-beforetype').checked = !!settings.beforeTypeProtection;
    $('toggle-submit').checked = !!settings.submitReviewEnabled;
    $('toggle-backend').checked = !!settings.enableBackend;
    $('toggle-history').checked = !!settings.historyEnabled;
  }

  function configureVoice() {
    SHIVAXVoice.configure({
      muted: !!settings.voiceMuted,
      language: state.lang,
      mode: settings.voiceMode || 'warning-only',
      siteSummary: !!settings.voiceSiteSummary,
      audioBase: ''
    });
  }

  async function refreshAnalysis() {
    if (state.running) return;
    state.running = true;
    $('btn-rescan').disabled = true;
    showLoading();
    setLoadingDetail(ne() ? 'पेज सामग्री पढ्दै…' : 'Reading page structure and labels…');
    try {
      if (!state.tab || !state.tab.url) { showError(ne() ? 'सक्रिय ट्याब फेला परेन।' : 'Could not find the active tab.'); return; }
      let context = null;
      if (state.tab.id) {
        const resp = await sendMessage({ type: 'ANALYZE_PAGE_IN_TAB', tabId: state.tab.id });
        if (resp && resp.success && resp.context) context = resp.context;
      }
      if (!context) context = emptyContext(state.tab.url);

      state.backendInfo = { enabled: !!settings.enableBackend, available: null, reason: null };
      let backend = null;
      if (settings.enableBackend) {
        setLoadingDetail(ne() ? 'वैकल्पिक ब्याकएन्डसँग जाँच्दै…' : 'Checking optional backend…');
        const result = await SHIVAXAPI.analyzeURL(state.tab.url);
        if (result && result.available) {
          backend = result;
          state.backendInfo.available = true;
        } else {
          state.backendInfo.available = false;
          state.backendInfo.reason = (result && (result.reason || result.error)) || 'Backend not reachable';
        }
      }
      updateServerUI();

      setLoadingDetail(ne() ? 'स्थानीय रूपमा जोखिम गणना गर्दै…' : 'Comparing intent locally…');
      const analysis = SHIVAXIntentEngine.analyzeContext(context, { includeDemoBrands: false, backend: backend });
      state.context = context;
      state.backend = backend;
      state.analysis = analysis;
      state.replay = SHIVAXReplay.build({ intentAnalysis: analysis.intentAnalysis, risk: analysis.risk, destination: analysis.destination }, state.lang);
      state.replayIndex = 0;

      renderOverview();
      renderFullAnalysis();
      renderReplay();
      showResult();

      if (settings.historyEnabled) {
        sendMessage({
          type: 'SAVE_HISTORY',
          data: {
            domain: context.hostname || SHIVAXUtils.extractDomain(state.tab.url) || '',
            score: analysis.risk.score,
            level: analysis.risk.level,
            intentId: (analysis.intentAnalysis.intent && analysis.intentAnalysis.intent.expectedId) || 'uncertain',
            kind: 'scan'
          }
        });
      }
    } catch (err) {
      showError((ne() ? 'विश्लेषण असफल: ' : 'Analysis failed: ') + (err && err.message ? err.message : 'unknown error'));
    } finally {
      state.running = false;
      $('btn-rescan').disabled = false;
    }
  }

  function setLoadingDetail(text) {
    $('loading-detail').textContent = text || '';
  }

  // ------------------------------------------------------------------ events
  function bindEvents() {
    // nav
    document.querySelectorAll('.nav-btn').forEach(function (btn, i, all) {
      btn.addEventListener('click', function () { showScreen(btn.getAttribute('data-screen')); });
      btn.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          const nextIndex = (i + (e.key === 'ArrowRight' ? 1 : -1) + all.length) % all.length;
          all[nextIndex].focus();
          showScreen(all[nextIndex].getAttribute('data-screen'));
        }
      });
    });

    $('btn-full-analysis').addEventListener('click', function () { showScreen('full'); });
    $('btn-rescan').addEventListener('click', function () { refreshAnalysis(); });
    $('popup-replay').addEventListener('click', onReplayClick);
    $('btn-clear-history').addEventListener('click', function () {
      sendMessage({ type: 'CLEAR_HISTORY' }).then(function () { state.history = []; renderHistory(); });
    });

    // language toggle
    $('lang-toggle').addEventListener('click', function () {
      state.lang = state.lang === 'ne' ? 'en' : 'ne';
      settings.language = state.lang;
      chrome.storage.local.set({ language: state.lang });
      configureVoice();
      state.replay = null;
      applyLanguage();
      renderHistory();
      updateServerUI();
    });

    $('select-language').addEventListener('change', function () {
      state.lang = $('select-language').value === 'ne' ? 'ne' : 'en';
      settings.language = state.lang;
      chrome.storage.local.set({ language: state.lang });
      $('lang-toggle').textContent = ne() ? 'English' : 'नेपाली';
      configureVoice();
      state.replay = null;
      applyLanguage();
      renderHistory();
      updateServerUI();
    });

    const toggleMap = {
      'toggle-voice-muted': 'voiceMuted',
      'toggle-site-summary': 'voiceSiteSummary',
      'toggle-autoprotect': 'autoProtect',
      'toggle-alerts': 'showAlerts',
      'toggle-firewall': 'intentFirewallEnabled',
      'toggle-beforetype': 'beforeTypeProtection',
      'toggle-submit': 'submitReviewEnabled',
      'toggle-history': 'historyEnabled'
    };
    Object.keys(toggleMap).forEach(function (id) {
      const key = toggleMap[id];
      $(id).addEventListener('change', function () {
        settings[key] = $(id).checked;
        const obj = {}; obj[key] = settings[key];
        chrome.storage.local.set(obj);
        if (key === 'voiceMuted' || key === 'voiceSiteSummary') configureVoice();
        if (key === 'historyEnabled') {
          if (!settings.historyEnabled) { state.history = []; }
          renderHistory();
        }
      });
    });

    $('select-voice-mode').addEventListener('change', function () {
      settings.voiceMode = $('select-voice-mode').value;
      chrome.storage.local.set({ voiceMode: settings.voiceMode });
      configureVoice();
    });

    $('toggle-backend').addEventListener('change', function () {
      settings.enableBackend = $('toggle-backend').checked;
      chrome.storage.local.set({ enableBackend: settings.enableBackend });
      refreshAnalysis();
    });

    $('btn-test-voice').addEventListener('click', function () {
      configureVoice();
      SHIVAXVoice.speak({
        key: 'test:' + Date.now(),
        en: 'SHIVAX voice test. You are receiving cashback, but the verification code you described is for resetting your password. I recommend cancelling this request.',
        ne: 'SHIVAX आवाज परीक्षण। तपाईं क्यासब्याक पाउन खोज्दै हुनुहुन्छ, तर तपाईंले बताउनुभएको सत्यापन कोड पासवर्ड रिसेट गर्नको लागि हो। म यो अनुरोध रद्द गर्न सिफारिस गर्छु।',
        type: 'mismatch',
        lang: state.lang,
        force: true
      });
    });

    $('btn-clear-all').addEventListener('click', function () {
      if (!state.clearArmed) {
        state.clearArmed = true;
        $('btn-clear-all').textContent = ne() ? 'पक्का हो? फेरि थिच्नुहोस्' : 'Confirm: click again to clear';
        return;
      }
      state.clearArmed = false;
      try {
        chrome.storage.local.clear(function () {
          settings = Object.assign({}, DEFAULTS);
          state.lang = settings.language;
          state.history = [];
          state.replay = null;
          applySettingsToControls();
          configureVoice();
          applyLanguage();
          renderHistory();
          updateServerUI();
        });
      } catch (e) {}
    });
  }

  // ------------------------------------------------------------------ boot
  function boot() {
    try {
      if (typeof SHIVAXAI !== 'undefined') SHIVAXAI.load();
    } catch (e) {}
    bindEvents();
    chrome.storage.local.get(DEFAULTS, function (stored) {
      settings = Object.assign({}, DEFAULTS, stored || {});
      state.lang = settings.language === 'ne' ? 'ne' : 'en';
      applySettingsToControls();
      configureVoice();
      applyLanguage();
      updateServerUI();
      sendMessage({ type: 'GET_TAB_INFO' }).then(function (response) {
        if (!response || !response.success || !response.tab || !response.tab.url) {
          showError(ne() ? 'सक्रिय ट्याब पत्ता लगाउन सकिएन।' : 'Could not detect the current tab.');
          return;
        }
        const url = response.tab.url;
        if (!/^https?:\/\//i.test(url)) {
          showError(ne() ? 'यो पेज विश्लेषण गर्न मिल्दैन।' : 'This page cannot be analyzed.');
          return;
        }
        state.tab = response.tab;
        refreshAnalysis();
      });
      loadHistory();
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true });
  else boot();
})();
