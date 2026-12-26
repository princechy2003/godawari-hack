// SHIVAX offline demo harness.
// Uses the same engine and intervention UI as the extension. Every verdict
// comes from SHIVAXIntentEngine.analyzeContext() at run time — nothing is hardcoded.
(() => {
  const SCENARIOS = [
    {
      id: 'legit-login', file: 'scenarios/legit-login.html',
      hostLabel: 'https://wallet.himalpay.demo/login', hostname: 'wallet.himalpay.demo', pathname: '/login',
      labelEn: 'Legitimate wallet login', labelNe: 'वैध वालेट लगइन',
      hintEn: 'Normal login · expected low risk', hintNe: 'सामान्य लगइन · कम जोखिम अपेक्षित'
    },
    {
      id: 'cashback-otp', file: 'scenarios/cashback-otp.html',
      hostLabel: 'https://himalpay-rewards.demo/claim', hostname: 'himalpay-rewards.demo', pathname: '/claim',
      labelEn: 'Cashback offer with OTP request', labelNe: 'OTP माग्ने क्यासब्याक प्रस्ताव',
      hintEn: 'Flagship Intent Firewall scenario', hintNe: 'मुख्य इन्टेन्ट फायरवाल उदाहरण'
    },
    {
      id: 'password-reset', file: 'scenarios/password-reset.html',
      hostLabel: 'https://sagarmatha-verify.demo/reset', hostname: 'sagarmatha-verify.demo', pathname: '/reset',
      labelEn: 'Fake password reset request', labelNe: 'नक्कली पासवर्ड रिसेट अनुरोध',
      hintEn: 'Urgency + password and code fields', hintNe: 'हतार + पासवर्ड र कोड फाँट'
    },
    {
      id: 'external-payment', file: 'scenarios/external-payment.html',
      hostLabel: 'https://lumbinimart.demo/refund', hostname: 'lumbinimart.demo', pathname: '/refund',
      labelEn: 'External payment destination', labelNe: 'बाह्य भुक्तानी गन्तव्य',
      hintEn: 'Refund fee + card fields + external form', hintNe: 'रिफन्ड शुल्क + कार्ड फाँट + बाह्य फारम'
    },
    {
      id: 'nepali-telecom', file: 'scenarios/nepali-telecom.html',
      hostLabel: 'https://everesttelecom-kyc.demo/kyc', hostname: 'everesttelecom-kyc.demo', pathname: '/kyc',
      labelEn: 'Nepali social engineering', labelNe: 'नेपाली सामाजिक इन्जिनियरिङ',
      hintEn: 'KYC threat + citizenship and OTP', hintNe: 'केवाईसी धम्की + नागरिकता र OTP'
    }
  ];

  const state = {
    scenario: SCENARIOS[0],
    lang: 'en',
    analysis: null,
    context: null,
    loaded: false,
    blockedNotice: ''
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => SHIVAXUtils.escapeHtml(String(s == null ? '' : s));
  const t = (en, ne) => (state.lang === 'ne' ? ne : en);

  function configureVoice() {
    SHIVAXVoice.configure({
      muted: !$('demo-voice-toggle').checked,
      language: state.lang,
      mode: 'warning-only',
      siteSummary: false,
      audioBase: '../audio/'
    });
  }

  // ------------------------------------------------------------ scenario nav
  function renderScenarioNav() {
    $('demo-scenarios').innerHTML = SCENARIOS.map(function (sc) {
      const active = sc.id === state.scenario.id;
      return '<button type="button" class="demo-scenario-btn' + (active ? ' active' : '') + '" data-scenario="' + esc(sc.id) + '" aria-pressed="' + (active ? 'true' : 'false') + '">' +
        esc(t(sc.labelEn, sc.labelNe)) + '<small>' + esc(t(sc.hintEn, sc.hintNe)) + '</small></button>';
    }).join('');
  }

  function simulatedLoc(sc) {
    return {
      href: sc.hostLabel,
      hostname: sc.hostname,
      protocol: 'https:',
      pathname: sc.pathname,
      search: '',
      hash: '',
      port: ''
    };
  }

  function loadScenario(id) {
    const sc = SCENARIOS.find(function (s) { return s.id === id; }) || SCENARIOS[0];
    state.scenario = sc;
    state.analysis = null;
    state.context = null;
    state.loaded = false;
    state.blockedNotice = '';
    SHIVAXInterventionUI.close('replaced', true);
    SHIVAXInterventionUI.hidePageWarning();
    configureVoice();
    $('demo-address').textContent = sc.hostLabel;
    $('demo-review').disabled = true;
    $('demo-replay').disabled = true;
    $('demo-analysis').innerHTML = '<div class="demo-empty"><p>' + esc(t('Loading demo page…', 'डेमो पेज खुल्दैछ…')) + '</p></div>';
    $('demo-flow-note').textContent = '';
    renderScenarioNav();
    const frame = $('demo-frame');
    frame.src = sc.file;
  }

  function onFrameLoad() {
    // Ignore the initial about:blank load.
    const frame = $('demo-frame');
    if (!frame.src || frame.src === 'about:blank' || frame.src.indexOf('scenarios/') === -1) return;
    try {
      const doc = frame.contentDocument;
      if (!doc) return;
      state.loaded = true;
      // Hard stop: nothing can be submitted from the demo pages.
      doc.addEventListener('submit', function (e) {
        e.preventDefault();
        e.stopPropagation();
        const note = $('demo-flow-note');
        if (note) note.textContent = t('Demo: form submission is blocked. Nothing was sent anywhere.', 'डेमो: फारम पेश हुँदैन। कतै पनि केही पठाइएन।');
      }, true);
      // Since the address is simulated, use a plain anchor for in-page links if any.
      doc.addEventListener('click', function (e) {
        const a = e.target && e.target.closest ? e.target.closest('a') : null;
        if (a) e.preventDefault();
      }, true);
      runAnalysis();
    } catch (e) {
      $('demo-analysis').innerHTML = '<div class="demo-empty"><p>' + esc(t('Could not read the demo page. Serve this folder from a local web server or open it through the browser extension page.', 'डेमो पेज पढ्न सकिएन।')) + '</p></div>';
    }
  }

  // ------------------------------------------------------------ analysis
  function computeAnalysis(selection) {
    selection = selection || {};
    const frame = $('demo-frame');
    const doc = frame.contentDocument;
    const context = SHIVAXContextAnalyzer.collectContext({ doc: doc, loc: simulatedLoc(state.scenario) });
    const analysis = SHIVAXIntentEngine.analyzeContext(context, {
      includeDemoBrands: true,
      userIntentId: selection.intentId || null,
      otpPurposeId: selection.otpPurposeId || null
    });
    state.context = context;
    state.analysis = analysis;
    return analysis;
  }

  function runAnalysis() {
    if (!state.loaded) return;
    try {
      computeAnalysis({});
      renderPanel();
      $('demo-review').disabled = false;
      $('demo-replay').disabled = false;
    } catch (err) {
      $('demo-analysis').innerHTML = '<div class="demo-empty"><p>' + esc(t('Analysis failed: ', 'विश्लेषण असफल: ') + (err && err.message ? err.message : '')) + '</p></div>';
    }
  }

  function renderPanel() {
    const a = state.analysis;
    if (!a) return;
    const risk = a.risk;
    const ia = a.intentAnalysis;
    const intent = ia.intent || {};
    const auth = ia.authorization || {};
    const html = [];

    // Risk card
    html.push('<div class="demo-card" id="demo-risk-card"><div class="demo-risk">' +
      '<div class="demo-score" style="border-color:' + esc(risk.band.color) + '"><strong style="color:' + esc(risk.band.color) + '">' + risk.score + '</strong><span>/100</span></div>' +
      '<div class="demo-risk-copy"><span class="demo-badge demo-badge-' + esc(risk.level) + '">' + esc(state.lang === 'ne' ? risk.band.labelNe : risk.band.label) + '</span>' +
      '<p>' + esc(state.lang === 'ne' ? risk.summary.ne : risk.summary.en) + '</p></div></div>' +
      '<p class="demo-muted" style="margin-top:8px">' + esc(t('Heuristic risk indicator, not a measured probability. Unknown checks are shown as unknown.', 'यो जोखिम स्कोर संकेत हो, नापिएको सम्भावना होइन। नचलेका जाँच अज्ञात देखाइन्छ।')) + '</p></div>');

    // Intent Firewall card
    let intentHtml = '<div class="demo-card"><h3>' + esc(t('Intent Firewall', 'इन्टेन्ट फायरवाल')) + '</h3>';
    intentHtml += '<p class="demo-line"><strong>' + esc(t('Action: ', 'काम: ')) + esc(state.lang === 'ne' ? (intent.expectedLabelNe || t('Not clear yet', 'अझै स्पष्ट छैन')) : (intent.expectedLabel || t('Not clear yet', 'अझै स्पष्ट छैन'))) + '</strong> <span class="demo-muted">(' + esc(intent.confirmed ? t('confirmed by you', 'तपाईंले पुष्टि गरेको') : (intent.confidence || 'low')) + ')</span></p>';
    if (ia.asksFor && ia.asksFor.length) {
      intentHtml += '<div class="demo-chips">' + ia.asksFor.map(function (c) {
        return '<span class="demo-chip demo-chip-' + esc(c.risk) + '">' + esc(state.lang === 'ne' ? c.labelNe : c.label) + '</span>';
      }).join('') + '</div>';
    }
    if (ia.manipulation && ia.manipulation.categories.length) {
      intentHtml += '<div class="demo-chips">' + ia.manipulation.categories.slice(0, 6).map(function (c) {
        return '<span class="demo-chip demo-chip-medium">' + esc(state.lang === 'ne' ? c.labelNe : c.label) + '</span>';
      }).join('') + '</div>';
    }
    if (auth.headline && (auth.established || auth.serious)) {
      const verdict = auth.verdict || 'ok';
      const cls = verdict === 'ok' ? 'demo-alert-ok' : verdict === 'caution' ? 'demo-alert-warn' : 'demo-alert-critical';
      intentHtml += '<div class="demo-alert ' + cls + '"><strong>' + esc(state.lang === 'ne' ? auth.headline.ne : auth.headline.en) + '</strong>' +
        '<div>' + esc(state.lang === 'ne' ? (auth.explanation.ne || '') : (auth.explanation.en || '')) + '</div>' +
        ((state.lang === 'ne' ? auth.consequence.ne : auth.consequence.en) ? '<div style="margin-top:4px"><strong>' + esc(t('Potential consequence: ', 'सम्भावित परिणाम: ')) + '</strong>' + esc(state.lang === 'ne' ? auth.consequence.ne : auth.consequence.en) + '</div>' : '') +
        '</div>';
    }
    if (ia.asksForOtp) {
      intentHtml += '<div class="demo-alert demo-alert-info" style="margin-top:8px"><strong>' + esc(state.lang === 'ne' ? ia.prompts.otpQuestion.ne : ia.prompts.otpQuestion.en) + '</strong>' +
        '<div>' + esc(t('Open Intent Firewall to answer this question. SHIVAX never asks for the actual code.', 'यो प्रश्नको जवाफ दिन इन्टेन्ट फायरवाल खोल्नुहोस्। SHIVAX ले वास्तविक कोड कहिल्यै माग्दैन।')) + '</div></div>';
    }
    intentHtml += '<p class="demo-line" style="margin-top:8px"><strong>' + esc(t('Recommended: ', 'सुझाव: ')) + '</strong>' + esc(state.lang === 'ne' ? risk.recommendedAction.ne : risk.recommendedAction.en) + '</p>';
    intentHtml += '</div>';
    html.push(intentHtml);

    // Findings
    let findingsHtml = '<div class="demo-card"><h3>' + esc(t('Why this score', 'यो स्कोर किन')) + '</h3>';
    if (risk.awardedIndicators.length) {
      findingsHtml += '<ul class="demo-list">' + risk.awardedIndicators.slice(0, 6).map(function (ind) {
        return '<li class="' + (ind.points >= 20 ? 'bad' : '') + '"><strong>' + esc(state.lang === 'ne' ? ind.labelNe : ind.label) + '</strong> (+' + ind.awardedPoints + (ind.capped ? t(', capped', ', समूह सीमा') : '') + ')<div class="demo-muted">' + esc(ind.explanation) + '</div></li>';
      }).join('') + '</ul>';
    } else {
      findingsHtml += '<p class="demo-muted">' + esc(t('No risk indicators fired from the checks that ran.', 'चलेका जाँचमा जोखिमका संकेत भेटिएनन्।')) + '</p>';
    }
    if (risk.notChecked.length) {
      findingsHtml += '<p class="demo-muted" style="margin-top:8px">' + esc(t('Not checked (unknown): ', 'जाँच नभएका (अज्ञात): ')) + esc(risk.notChecked.map(function (n) { return n.label; }).join(', ')) + '</p>';
    }
    const ai = a.ai;
    if (ai && ai.available) {
      findingsHtml += '<p class="demo-muted" style="margin-top:6px">' + esc(t('Local AI advisory: ', 'स्थानीय AI सल्लाह: ')) + Math.round(ai.probability * 100) + '% ' + esc(t('scam-pattern score', 'स्क्याम ढाँचा स्कोर')) + ' (' + esc(ai.modelVersion || '') + ', ' + esc(t('advisory only', 'सल्लाह मात्र')) + ', ' + ai.inferenceMs + ' ms)</p>';
    }
    if (risk.positiveSignals.length) {
      findingsHtml += '<ul class="demo-list" style="margin-top:8px">' + risk.positiveSignals.map(function (p) {
        return '<li class="ok">' + esc(state.lang === 'ne' ? (p.labelNe || p.label) : p.label) + '</li>';
      }).join('') + '</ul>';
    }
    findingsHtml += '</div>';
    html.push(findingsHtml);

    // Manipulation evidence
    if (ia.manipulation && ia.manipulation.categories.length) {
      let manHtml = '<div class="demo-card"><h3>' + esc(t('Manipulation language', 'हेरफेर गर्ने भाषा')) + '</h3><ul class="demo-list">';
      ia.manipulation.categories.slice(0, 5).forEach(function (cat) {
        const ev = ia.manipulation.matches.filter(function (m) { return m.category === cat.id; }).slice(0, 2);
        manHtml += '<li><strong>' + esc(state.lang === 'ne' ? cat.labelNe : cat.label) + '</strong> — ' + esc(state.lang === 'ne' ? cat.explanationNe : cat.explanationEn) +
          (ev.length ? '<div class="demo-muted">' + ev.map(function (m) { return '“' + esc(m.evidence) + '”'; }).join(' · ') + '</div>' : '') + '</li>';
      });
      manHtml += '</ul><p class="demo-muted" style="margin-top:7px">' + esc(state.lang === 'ne' ? ia.manipulation.noteNe : ia.manipulation.noteEn) + '</p></div>';
      html.push(manHtml);
    }

    // Destination
    html.push('<div class="demo-card"><h3>' + esc(t('Data destination', 'जानकारीको गन्तव्य')) + '</h3>' + SHIVAXDestination.renderFlowHTML(a.destination, state.lang) + '</div>');

    // Brand warning from demo brand list
    if (a.brandWarnings && a.brandWarnings.length) {
      const bm = a.brandWarnings[0];
      html.push('<div class="demo-card"><h3>' + esc(t('Brand check', 'ब्रान्ड जाँच')) + '</h3><p class="demo-line">' + esc(state.lang === 'ne' ? (bm.messageNe || bm.message) : bm.message) + '</p></div>');
    }

    $('demo-analysis').innerHTML = html.join('');
  }

  // ------------------------------------------------------------ intervention
  function openReview(mode) {
    if (!state.analysis) return;
    configureVoice();
    SHIVAXInterventionUI.open({
      mode: mode || 'review',
      analysis: state.analysis,
      risk: state.analysis.risk,
      destination: state.analysis.destination,
      lang: state.lang,
      recompute: function (sel) {
        const updated = computeAnalysis(sel);
        return { analysis: updated, risk: updated.risk, destination: updated.destination };
      },
      callbacks: {
        onStateChange: function (analysis) {
          state.analysis = analysis;
          renderPanel();
        },
        onClose: function () {
          if (state.analysis) renderPanel();
        },
        onCancel: function () {
          $('demo-flow-note').textContent = t('Action cancelled. No form was submitted. In the extension, cancellation blocks the supported submission.', 'कार्य रद्द गरियो। कुनै फारम पेश भएन। एक्सटेन्सनमा रद्द गर्दा समर्थित फारम पेश हुँदैन।');
          if (state.analysis) renderPanel();
        }
      }
    });
  }

  // ------------------------------------------------------------ labels
  function applyLanguage() {
    document.documentElement.lang = state.lang;
    $('demo-lang').textContent = state.lang === 'en' ? 'नेपाली' : 'English';
    $('demo-run').textContent = t('Check this page', 'यो पेज जाँच्नुहोस्');
    $('demo-review').textContent = t('Open Intent Firewall', 'इन्टेन्ट फायरवाल खोल्नुहोस्');
    $('demo-replay').textContent = t('Open Scam Replay', 'स्क्याम रिप्ले खोल्नुहोस्');
    $('demo-voice-toggle').parentElement.lastChild.textContent = t(' Voice', ' आवाज');
    $('demo-caption').textContent = t(
      'This browser frame shows a local demo page. The address bar above is simulated; the real page is served from this folder.',
      'यो ब्राउजर फ्रेमले स्थानीय डेमो पेज देखाउँछ। माथिको ठेगाना नक्कली हो; वास्तविक पेज यही फोल्डरबाट खुल्छ।'
    );
    renderScenarioNav();
    if (state.analysis) renderPanel();
  }

  // ------------------------------------------------------------ events
  function bind() {
    $('demo-scenarios').addEventListener('click', function (e) {
      const btn = e.target && e.target.closest ? e.target.closest('[data-scenario]') : null;
      if (!btn) return;
      loadScenario(btn.getAttribute('data-scenario'));
    });
    $('demo-frame').addEventListener('load', onFrameLoad);
    $('demo-run').addEventListener('click', runAnalysis);
    $('demo-review').addEventListener('click', function () { openReview('review'); });
    $('demo-replay').addEventListener('click', function () { openReview('replay'); });
    $('demo-lang').addEventListener('click', function () {
      state.lang = state.lang === 'en' ? 'ne' : 'en';
      SHIVAXInterventionUI.close('lang', true);
      configureVoice();
      applyLanguage();
    });
    $('demo-voice-toggle').addEventListener('change', configureVoice);
  }

  function boot() {
    try { SHIVAXAI.load(); } catch (e) {}
    bind();
    applyLanguage();
    configureVoice();
    loadScenario(SCENARIOS[0].id);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true });
  else boot();
})();
