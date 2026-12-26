// SHIVAX Intent Firewall engine.
// Runs the whole local analysis on a page context: manipulation, inferred
// intent, authorization comparison, destination model and unified risk score.
const SHIVAXIntentEngine = {
  gatherSources(context) {
    const sources = [];
    if (!context) return sources;
    if (context.title) sources.push({ source: 'title', text: context.title });
    (context.headings || []).forEach(function (t) { sources.push({ source: 'heading', text: t }); });
    (context.buttons || []).forEach(function (t) { sources.push({ source: 'button', text: t }); });
    (context.labels || []).forEach(function (t) { sources.push({ source: 'label', text: t }); });
    if (context.textSample) sources.push({ source: 'text', text: context.textSample });
    return sources;
  },

  _countMatches(text, regex) {
    const re = new RegExp(regex.source, regex.flags.indexOf('g') === -1 ? regex.flags + 'g' : regex.flags);
    let count = 0;
    let m;
    while ((m = re.exec(text)) !== null && count < 3) {
      count++;
      if (m.index === re.lastIndex) re.lastIndex++;
    }
    return count;
  },

  inferIntents(context) {
    const parts = []
      .concat(context && context.title ? [context.title, context.title] : [])
      .concat((context && context.headings) || [])
      .concat((context && context.buttons) || [])
      .concat((context && context.labels) || [])
      .concat([(context && context.textSample) || '']);
    const text = SHIVAXUtils.normalizeText(parts.join(' \n '));
    const candidates = [];
    SHIVAXIntentRules.INTENTS.forEach(function (intent) {
      let score = 0;
      const signals = [];
      (intent.patterns || []).forEach(function (re) {
        const count = SHIVAXIntentEngine._countMatches(text, re);
        if (count > 0) {
          score += 2 * count;
          signals.push(re.source.slice(0, 60));
        }
      });
      if (score > 0) {
        candidates.push({
          id: intent.id,
          label: intent.label,
          labelNe: intent.labelNe,
          score: score,
          signals: signals
        });
      }
    });
    candidates.sort(function (a, b) { return b.score - a.score; });
    const top = candidates[0] || null;
    const second = candidates[1] || null;
    let confidence = 'low';
    let uncertain = true;
    if (top && top.score >= 2) {
      const clearLead = !second || top.score > second.score;
      if (top.score >= 4 && clearLead) { confidence = 'high'; uncertain = false; }
      else if (clearLead) { confidence = 'medium'; uncertain = false; }
      else { confidence = 'low'; uncertain = true; }
    }
    return {
      candidates: candidates,
      selected: uncertain ? null : top,
      topCandidate: top,
      confidence: confidence,
      uncertain: uncertain
    };
  },

  detectPromises(context) {
    const text = SHIVAXUtils.normalizeText([
      context && context.title,
      ((context && context.headings) || []).join(' '),
      ((context && context.buttons) || []).join(' '),
      (context && context.textSample) || ''
    ].join(' '));
    const promises = [];
    const add = function (type, regex) {
      const m = regex.exec(text);
      if (m) promises.push({ type: type, text: SHIVAXUtils.truncate(m[0], 100) });
    };
    add('cashback', /\bcash[\s-]?back\b|\u0915\u094d\u092f\u093e\u0938\u092c\u094d\u092f\u093e\u0915/gi);
    add('prize', /\b(you('ve| have)? won|congratulations|lottery|prize|jackpot)\b|\u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930|\u0932\u091f\u0930\u0940|\u092c\u0927\u093e\u0908/gi);
    add('refund', /\brefund\b|\u0930\u093f\u092b\u0928\u094d\u0921|\u0930\u0915\u092e \u092b\u093f\u0930\u094d\u0924\u093e/gi);
    add('payment_request', /\b(pay|payment of|processing fee|service charge|delivery charge)\b|\u0936\u0941\u0932\u094d\u0915|\u092a\u0948\u0938\u093e \u092a\u0920\u093e\u0909\u0928\u0941\u0939\u094b\u0938\u094d/gi);
    add('money_received', /\b(sent you|receive|accept the transfer)\b.{0,20}\b(rs\.?|npr|money|amount|transfer)\b|\u092a\u0948\u0938\u093e \u092a\u094d\u0930\u093e\u092a\u094d\u0924/gi);
    add('account_threat', /\b(account (will be |is )?(suspended|locked|blocked)|suspended in)\b|\u0928\u093f\u0932\u092e\u094d\u092c\u0928|\u092c\u0928\u094d\u0926 \u0939\u0941\u0928\u0947\u091b/gi);
    return promises;
  },

  _buildPageAnalysis(context, brandWarnings) {
    const cats = context.sensitiveCategories || [];
    const s = context.signals || {};
    const forms = context.forms || [];
    const brandMismatch = brandWarnings && brandWarnings.length ? brandWarnings[0] : null;
    return SHIVAXAnalyzer.getPageAnalysis({
      title: context.title || '',
      hasPasswordField: cats.indexOf('password') !== -1,
      hasEmailField: cats.indexOf('email') !== -1,
      hasPaymentField: cats.indexOf('payment_card') !== -1 || cats.indexOf('cvv') !== -1,
      hasLoginForm: !!s.hasLoginForm,
      formCount: forms.length,
      hiddenIframes: (s.hiddenIframeList || []).map(function (x) { return { src: x.src }; }),
      obfuscatedJS: s.obfuscatedJS || [],
      clipboardHijack: !!s.clipboardHijack,
      cryptoMiners: s.cryptoMiners || [],
      dataExfil: s.dataExfil || [],
      externalFormActions: forms.filter(function (f) { return f.destination && f.destination.isExternal; }).map(function (f) {
        return { action: f.actionDeclared || '', target: f.destination.hostname, method: f.method };
      }),
      passwordFieldNoHttps: false,
      brandMismatch: brandMismatch,
      fakeSecurityBadges: s.fakeSecurityBadges || [],
      overlayElements: s.overlayElements || 0,
      baseTagHijack: !!s.baseTagHijack,
      suspiciousRedirects: context.metaRefresh || [],
      cryptoWalletRequests: s.cryptoWalletRequests || [],
      keypressLoggers: s.keypressLoggers || 0
    });
  },

  // Step 1: textual analysis. Returns the intent analysis without the unified risk score.
  analyze(context, options) {
    options = options || {};
    context = context || { sensitiveCategories: [], forms: [], title: '', textSample: '' };
    const cats = context.sensitiveCategories || (context.sensitiveFields || []).map(function (f) { return f.category; });
    const categories = SHIVAXUtils.uniq(cats);
    const asksForOtp = categories.indexOf('otp') !== -1;
    const beforeTypingSensitive = categories.some(function (c) {
      const meta = SHIVAXIntentRules.getSensitive(c);
      return meta && meta.beforeTyping;
    });

    const sources = this.gatherSources(context);
    const manipulation = SHIVAXManipulationDetector.analyze(sources, {
      requestsOtp: asksForOtp,
      hasSensitiveFields: beforeTypingSensitive
    });

    const inference = this.inferIntents(context);
    const userIntentId = options.userIntentId || null;
    let confirmedIntent = userIntentId ? SHIVAXIntentRules.getIntent(userIntentId) : null;
    // The review UI offers "Something else". It confirms the user's goal without
    // asserting that any page pattern matched, so it never gets an automatic 'ok'.
    if (userIntentId === 'other' && !confirmedIntent) {
      confirmedIntent = { id: 'other', label: 'Doing something else', labelNe: 'अरु केही गर्दै' };
    }
    const expectedIntent = confirmedIntent || inference.selected;
    const expectedIntentId = expectedIntent ? expectedIntent.id : null;

    // OTP authorization: only a user-selected purpose establishes what the code is for.
    let otp = null;
    if (asksForOtp || options.otpPurposeId) {
      otp = SHIVAXAuthorization.evaluateOtp(expectedIntentId, options.otpPurposeId || null);
    }

    // Sensitive data expectations (context-based, no user confirmation needed for the page request itself).
    const sensitiveMismatches = expectedIntentId ? SHIVAXAuthorization.evaluateSensitive(expectedIntentId, categories) : [];
    const worstSensitive = sensitiveMismatches[0] || null;

    const otpVerdict = otp ? otp.verdict : 'ok';
    const sensitiveVerdict = worstSensitive ? worstSensitive.verdict : 'ok';
    const verdict = SHIVAXAuthorization.VERDICT_RANK[otpVerdict] >= SHIVAXAuthorization.VERDICT_RANK[sensitiveVerdict] ? otpVerdict : sensitiveVerdict;
    const otpSerious = !!(otp && otp.established && otp.serious);
    const sensitiveSerious = !!(worstSensitive && worstSensitive.serious && expectedIntentId);
    const serious = otpSerious || sensitiveSerious;

    // Build intent risk indicators (capped by scanner's intent group cap).
    const riskIndicators = [];
    if (otp && otp.established && otp.points > 0) {
      riskIndicators.push({
        id: 'otp_purpose_mismatch',
        points: otp.points,
        label: otp.serious ? 'Intent mismatch: code purpose does not match your action' : 'Code purpose is unusual for this action',
        labelNe: otp.serious ? '\u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u092e\u093f\u0932\u0928\u094d\u0928\u0924\u093e: \u0915\u094b\u0921\u0915\u094b \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0915\u093e\u092e\u0938\u0901\u0917 \u092e\u093f\u0932\u094d\u0926\u0948\u0928' : '\u0915\u094b\u0921\u0915\u094b \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u092f\u094b \u0915\u093e\u092e\u0915\u093e \u0932\u093e\u0917\u093f \u0905\u0938\u093e\u092e\u093e\u0928\u094d\u092f \u091b',
        explanation: otp.explanation.en + ' ' + otp.consequence.en
      });
    }

    const intentLabel = expectedIntent ? expectedIntent.label : null;
    const intentLabelNe = expectedIntent ? expectedIntent.labelNe : null;
    if (worstSensitive) {
      const isOtpOnly = worstSensitive.category === 'otp';
      if (otp && otp.established && (isOtpOnly || !worstSensitive.serious)) {
        // Already counted through the OTP comparison.
      } else {
        let points = worstSensitive.points;
        if (isOtpOnly && !(otp && otp.established)) points = Math.min(points, 30);
        const cat = SHIVAXIntentRules.getSensitive(worstSensitive.category);
        riskIndicators.push({
          id: isOtpOnly ? 'otp_for_unusual_action' : 'sensitive_data_mismatch',
          points: points,
          label: isOtpOnly
            ? 'Verification code requested while the page presents "' + intentLabel + '"'
            : 'Page asks for ' + cat.label.toLowerCase() + ' while you are ' + intentLabel.toLowerCase(),
          labelNe: isOtpOnly
            ? '\u092a\u0947\u091c\u0932\u0947 "' + intentLabelNe + '" \u0926\u0947\u0916\u093e\u0909\u0901\u0926\u093e \u0938\u0924\u094d\u092f\u093e\u092a\u0928 \u0915\u094b\u0921 \u092e\u093e\u0917\u094d\u092f\u094b'
            : '\u092a\u0947\u091c\u0932\u0947 ' + cat.labelNe + ' \u092e\u093e\u0917\u094d\u092f\u094b, \u0924\u0930 \u0924\u092a\u093e\u0908\u0902 ' + intentLabelNe + ' \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b',
          explanation: isOtpOnly
            ? 'A "' + intentLabel + '" action normally does not need a verification code. Confirm what the code is for before you type it. ' + (worstSensitive.serious ? 'Do not share the code until you know its purpose.' : '')
            : 'A page that presents "' + intentLabel + '" asking for ' + cat.label.toLowerCase() + ' does not match the usual flow of this action. ' + (worstSensitive.serious ? 'Confirm the request in the official app before you continue.' : '')
        });
      }
    }

    // Destination info needed for confirmation logic.
    const forms = context.forms || [];
    const hasExternalDestination = forms.some(function (f) { return f.destination && f.destination.isExternal; });

    // Confirmation is requested when context is uncertain or suspicious.
    const suspiciousContext = manipulation.score >= 6 || hasExternalDestination || !!(context.signals && (context.signals.hasPasswordField && context.signals.brandClaim)) || (options.brandMismatch === true);
    const needsConfirmation = !!(asksForOtp || (beforeTypingSensitive && (manipulation.score > 0 || hasExternalDestination || inference.uncertain)));

    // Authorization summary for the UI and risk engine.
    const otpEstablished = !!(otp && otp.established);
    const primaryHeadline = otpEstablished ? otp.headline
      : worstSensitive
        ? {
            en: 'This page asks for information that does not match the action it presents.',
            ne: '\u092f\u094b \u092a\u0947\u091c\u0932\u0947 \u0926\u0947\u0916\u093e\u0909\u0901\u0926\u0948\u0915\u094b \u0915\u093e\u092e\u0938\u0901\u0917 \u0928\u092e\u093f\u0932\u094d\u0928\u0947 \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u092e\u093e\u0917\u094d\u092f\u094b\u0964'
          }
        : {
            en: otp ? otp.headline.en : 'No intent mismatch established yet.',
            ne: otp ? otp.headline.ne : '\u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u092e\u093f\u0932\u0928\u094d\u0924\u093e \u0905\u091d\u0948 \u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924 \u092d\u090f\u0915\u094b \u091b\u0948\u0928\u0964'
          };

    const authorization = {
      verdict: verdict,
      serious: serious,
      established: otpEstablished || !!(worstSensitive && expectedIntentId),
      otpEstablished: otpEstablished,
      otpQuestionAsked: asksForOtp,
      otp: otp,
      sensitive: sensitiveMismatches,
      worstSensitive: worstSensitive,
      headline: primaryHeadline,
      explanation: otpEstablished ? otp.explanation : (worstSensitive ? {
        en: 'The action presented by this page is "' + intentLabel + '", but it asks for ' + (SHIVAXIntentRules.getSensitive(worstSensitive.category) || {}).label + '.',
        ne: '\u092f\u094b \u092a\u0947\u091c\u0932\u0947 \u0926\u0947\u0916\u093e\u0909\u0901\u0926\u0948\u0915\u094b \u0915\u093e\u092e "' + intentLabelNe + '" \u0939\u094b, \u0924\u0930 \u092f\u094b ' + (SHIVAXIntentRules.getSensitive(worstSensitive.category) || {}).labelNe + ' \u092e\u093e\u0917\u094d\u092f\u094b\u0964'
      } : {
        en: otp ? otp.explanation.en : 'SHIVAX has not confirmed what you are trying to do or what the code is for.',
        ne: otp ? otp.explanation.ne : 'SHIVAX \u0932\u0947 \u0924\u092a\u093e\u0908\u0902 \u0915\u0947 \u0917\u0930\u094d\u0926\u0948 \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b \u0935\u093e \u0915\u094b\u0921 \u0915\u0938\u0915\u093e \u0932\u093e\u0917\u093f \u0939\u094b \u092a\u0941\u0937\u094d\u091f\u093f \u0917\u0930\u0947\u0915\u094b \u091b\u0948\u0928\u0964'
      }),
      consequence: otpEstablished ? otp.consequence : (worstSensitive ? {
        en: 'Sensitive information shared for the wrong purpose could lead to account compromise, unauthorized access or financial harm.',
        ne: '\u0917\u0932\u0924 \u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f\u0915\u093e \u0932\u093e\u0917\u093f \u0938\u093e\u091f\u093f\u090f\u0915\u094b \u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u091c\u093e\u0928\u0915\u093e\u0930\u0940\u0932\u0947 \u0916\u093e\u0924\u093e \u0915\u092c\u094d\u091c\u093e, \u0905\u0928\u093e\u0927\u093f\u0915\u0943\u0924 \u092a\u0939\u0941\u0901\u091a \u0935\u093e \u0906\u0930\u094d\u0925\u093f\u0915 \u0915\u094d\u0937\u0924\u093f \u0928\u093f\u092e\u094d\u0924\u094d\u092f\u093e\u0909\u0928 \u0938\u0915\u094d\u091b\u0964'
      } : { en: '', ne: '' }),
      recommendation: otpEstablished ? otp.recommendation : (serious ? {
        en: 'Do not type the requested information. Cancel this request and use the official app or website.',
        ne: '\u092e\u093e\u0917\u093f\u090f\u0915\u094b \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u0928\u0932\u0947\u0916\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u0947\u0930 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a \u0935\u093e \u0935\u0947\u092c\u0938\u093e\u0907\u091f \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      } : {
        en: 'Answer the question on this screen first. SHIVAX will explain any mismatch after you confirm what you are doing.',
        ne: '\u092a\u0939\u093f\u0932\u0947 \u092f\u094b \u0938\u094d\u0915\u094d\u0930\u093f\u0928\u0915\u094b \u092a\u094d\u0930\u0936\u094d\u0928\u0915\u094b \u091c\u0935\u093e\u092b \u0926\u093f\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0915\u093e\u092e \u092a\u0941\u0937\u094d\u091f\u093f \u092d\u090f\u092a\u091b\u093f SHIVAX \u0932\u0947 \u092e\u093f\u0932\u0928\u094d\u0928\u0924\u093e \u092c\u0941\u091d\u093e\u0909\u0928\u0947\u091b\u0964'
      })
    };
    if (otp && otp.established && otp.voice) authorization.voice = otp.voice;

    // Voice script
    const catLabels = categories.map(function (c) {
      const s = SHIVAXIntentRules.getSensitive(c);
      return { en: s ? s.label.toLowerCase() : c, ne: s ? s.labelNe : c };
    });
    let voice;
    if (authorization.voice) {
      voice = authorization.voice;
    } else if (serious && expectedIntent) {
      voice = {
        en: 'You are ' + intentLabel.toLowerCase() + ', but this page asks for ' + catLabels.map(function (c) { return c.en; }).join(' and ') + '. That does not match your action. I recommend cancelling this request.',
        ne: '\u0924\u092a\u093e\u0908\u0902 ' + intentLabelNe + ' \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b, \u0924\u0930 \u092f\u094b \u092a\u0947\u091c\u0932\u0947 ' + catLabels.map(function (c) { return c.ne; }).join(' \u0930 ') + ' \u092e\u093e\u0917\u094d\u092f\u094b\u0964 \u092f\u094b \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0915\u093e\u092e\u0938\u0901\u0917 \u092e\u093f\u0932\u094d\u0926\u0948\u0928\u0964 \u092e \u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u094d\u0928 \u0938\u093f\u092b\u093e\u0930\u093f\u0938 \u0917\u0930\u094d\u091b\u0941\u0964'
      };
    } else if (needsConfirmation || manipulation.score >= 6) {
      voice = {
        en: 'Be careful. This page asks for ' + (catLabels.length ? catLabels.map(function (c) { return c.en; }).join(' and ') : 'sensitive information') + '. Check what you are trying to do before you type anything.',
        ne: '\u0938\u093e\u0935\u0927\u093e\u0928 \u0939\u0941\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u092f\u094b \u092a\u0947\u091c\u0932\u0947 ' + (catLabels.length ? catLabels.map(function (c) { return c.ne; }).join(' \u0930 ') : '\u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u091c\u093e\u0928\u0915\u093e\u0930\u0940') + ' \u092e\u093e\u0917\u094d\u092f\u094b\u0964 \u0915\u0947\u0939\u0940 \u0932\u0947\u0916\u094d\u0928\u0941 \u0905\u0917\u093f \u0924\u092a\u093e\u0908\u0902 \u0915\u0947 \u0917\u0930\u094d\u0926\u0948 \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b \u091c\u093e\u0901\u091a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    } else {
      voice = null;
    }

    const promises = this.detectPromises(context);
    const paymentRequests = promises.filter(function (p) { return p.type === 'payment_request' || p.type === 'refund' || p.type === 'account_threat'; });

    const titlePart = context.title ? '"' + SHIVAXUtils.truncate(context.title, 70) + '"' : (context.hostname || 'This page');
    const summaryEn = [
      titlePart + (expectedIntent ? ' presents ' + intentLabel.toLowerCase() + '.' : ' has no clear action.'),
      categories.length ? 'It asks for ' + categories.map(function (c) { const s = SHIVAXIntentRules.getSensitive(c); return s ? s.label.toLowerCase() : c; }).join(', ') + '.' : 'It asks for no supported sensitive data.',
      manipulation.distinctCategories ? 'Persuasion pressure: ' + manipulation.categories.map(function (c) { return c.label.toLowerCase(); }).join(', ') + '.' : ''
    ].filter(Boolean).join(' ');
    const summaryNe = [
      titlePart + (expectedIntent ? ' \u0932\u0947 ' + intentLabelNe + ' \u0926\u0947\u0916\u093e\u0909\u0901\u091b\u0964' : ' \u0915\u094b \u0938\u094d\u092a\u0937\u094d\u091f \u0915\u093e\u092e \u091b\u0948\u0928\u0964'),
      categories.length ? '\u092f\u093e\u0938\u0932\u0947 ' + categories.map(function (c) { const s = SHIVAXIntentRules.getSensitive(c); return s ? s.labelNe : c; }).join(', ') + ' \u092e\u093e\u0917\u094d\u091b\u0964' : '\u092f\u093e\u0938\u0932\u0947 \u092a\u0939\u093f\u091a\u093e\u0928\u093f\u090f\u0915\u094b \u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u092e\u093e\u0917\u094d\u0926\u0948\u0928\u0964',
      manipulation.distinctCategories ? '\u0926\u092c\u093e\u092c\u0915\u093e \u0924\u0930\u093f\u0915\u093e: ' + manipulation.categories.map(function (c) { return c.labelNe; }).join(', ') + '\u0964' : ''
    ].filter(Boolean).join(' ');

    return {
      context: {
        url: context.url || '',
        hostname: context.hostname || '',
        title: context.title || '',
        https: /^https:/i.test(context.url || '')
      },
      intent: {
        selected: inference.selected,
        topCandidate: inference.topCandidate,
        candidates: inference.candidates,
        confidence: confirmedIntent ? 'confirmed' : inference.confidence,
        uncertain: confirmedIntent ? false : inference.uncertain,
        confirmed: !!confirmedIntent,
        userIntentId: userIntentId,
        userIntent: confirmedIntent ? { id: confirmedIntent.id, label: confirmedIntent.label, labelNe: confirmedIntent.labelNe } : null,
        expectedId: expectedIntentId,
        expectedLabel: intentLabel,
        expectedLabelNe: intentLabelNe
      },
      asksFor: categories.map(function (c) {
        const s = SHIVAXIntentRules.getSensitive(c) || { id: c, label: c, labelNe: c, risk: 'medium' };
        return { id: s.id, label: s.label, labelNe: s.labelNe, risk: s.risk };
      }),
      asksForOtp: asksForOtp,
      promises: promises,
      paymentRequests: paymentRequests,
      manipulation: manipulation,
      authorization: authorization,
      riskIndicators: riskIndicators,
      needsConfirmation: needsConfirmation,
      suspiciousContext: suspiciousContext,
      prompts: {
        intentQuestion: { en: 'What are you trying to do?', ne: '\u0924\u092a\u093e\u0908\u0902 \u0915\u0947 \u0917\u0930\u094d\u0928 \u0916\u094b\u091c\u094d\u0926\u0948 \u0939\u0941\u0928\u0941\u0939\u0941\u0928\u094d\u091b?' },
        otpQuestion: { en: 'What does your verification message say this code is for?', ne: '\u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0938\u0924\u094d\u092f\u093e\u092a\u0928 \u0938\u0902\u0926\u0947\u0936\u0932\u0947 \u092f\u094b \u0915\u094b\u0921 \u0915\u0938\u0915\u093e \u0932\u093e\u0917\u093f \u0939\u094b \u092d\u0928\u094d\u091b?' },
        otpPrivacyNote: { en: 'Never type the code here. SHIVAX never asks for your OTP or password.', ne: '\u092f\u0939\u093e\u0901 \u0915\u094b\u0921 \u0915\u0926\u093e\u092a\u093f \u0928\u0932\u0947\u0916\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 SHIVAX \u0932\u0947 \u0915\u0926\u093e\u092a\u093f OTP \u0935\u093e \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u092e\u093e\u0917\u094d\u0926\u0948\u0928\u0964' }
      },
      summary: { en: summaryEn, ne: summaryNe },
      voice: voice
    };
  },

  // Step 2: full analysis: intent + destination + local AI + unified risk.
  analyzeContext(context, options) {
    options = options || {};
    context = context || {};
    const includeDemoBrands = !!options.includeDemoBrands;
    const brandList = SHIVAXAnalyzer.detectBrandMismatch(
      context.title || '',
      (context.title || '') + ' ' + (context.textSample || '') + ' ' + ((context.headings || []).join(' ')),
      context.hostname || '',
      { includeDemoBrands: includeDemoBrands }
    );

    const intentAnalysis = this.analyze(context, {
      userIntentId: options.userIntentId,
      otpPurposeId: options.otpPurposeId,
      brandMismatch: brandList.length > 0
    });
    const pageAnalysis = this._buildPageAnalysis(context, brandList);
    const urlAnalysis = options.urlAnalysis || SHIVAXScanner.analyzeURL(context.url || '');

    // Local AI advisory on the visible page wording.
    let ai = options.ai;
    if (ai === undefined) {
      if (typeof SHIVAXAI !== 'undefined' && SHIVAXAI) {
        const aiText = [
          context.title || '',
          (context.headings || []).join(' '),
          (context.buttons || []).join(' '),
          (context.labels || []).join(' '),
          (context.textSample || '').slice(0, 1200)
        ].join(' ').slice(0, 1500);
        ai = SHIVAXAI.predict(aiText);
      } else {
        ai = null;
      }
    }

    const risk = SHIVAXScanner.getRiskScore({
      url: context.url,
      urlAnalysis: urlAnalysis,
      pageAnalysis: pageAnalysis,
      backend: options.backend || null,
      manipulation: intentAnalysis.manipulation,
      intent: { riskIndicators: intentAnalysis.riskIndicators, authorization: intentAnalysis.authorization },
      ai: ai
    });

    const destination = SHIVAXDestination.build({
      url: context.url,
      hostname: context.hostname,
      https: /^https:/i.test(context.url || ''),
      claimedBrands: brandList,
      sensitiveCategories: (intentAnalysis.asksFor || []).map(function (a) { return a.id; }),
      forms: context.forms || [],
      intentId: intentAnalysis.intent.expectedId
    });

    return {
      context: context,
      urlAnalysis: urlAnalysis,
      pageAnalysis: pageAnalysis,
      brandWarnings: brandList,
      intentAnalysis: intentAnalysis,
      manipulation: intentAnalysis.manipulation,
      authorization: intentAnalysis.authorization,
      destination: destination,
      ai: ai,
      risk: risk,
      analyzedAt: Date.now(),
      disclaimer: 'Scores are heuristic risk indicators, not measured probabilities. AI output is advisory.'
    };
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXIntentEngine;
}
