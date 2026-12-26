// SHIVAX Scam Replay: a 5-stage educational simulation built from the live analysis.
// Every consequence is worded as a potential outcome (simulation). Nothing here
// performs or claims a real financial transaction.
const SHIVAXReplay = {
  build(analysis, lang) {
    lang = lang === 'ne' ? 'ne' : 'en';
    const ne = lang === 'ne';
    const ia = (analysis && analysis.intentAnalysis) || {};
    const risk = (analysis && analysis.risk) || { score: 0, band: { label: 'Low observed risk', labelNe: '\u0915\u092e \u091c\u094b\u0916\u093f\u092e' }, recommendedAction: { en: '', ne: '' } };
    const dest = (analysis && analysis.destination) || null;
    const auth = ia.authorization || {};
    const intent = ia.intent || {};
    const cats = ia.asksFor || [];
    const promises = ia.promises || [];
    const manip = ia.manipulation || { categories: [] };
    const bandLabel = ne ? risk.band.labelNe : risk.band.label;

    const t = function (en, nep) { return ne ? nep : en; };

    // Stage 1: The Promise
    const promiseBullets = [];
    if (intent.expectedLabel) {
      promiseBullets.push({
        en: 'What the page appears to offer: ' + intent.expectedLabel.toLowerCase() + '.',
        ne: '\u092a\u0947\u091c\u0932\u0947 \u0926\u0947\u0916\u093e\u0909\u0901\u0926\u0948\u0915\u094b: ' + intent.expectedLabelNe + '\u0964'
      });
    }
    promises.slice(0, 3).forEach(function (p) {
      promiseBullets.push({
        en: 'Claim on the page: "' + p.text + '" (' + p.type.replace(/_/g, ' ') + ').',
        ne: '\u092a\u0947\u091c\u092e\u093e \u0926\u093e\u0935\u093e: "' + p.text + '" (' + p.type.replace(/_/g, ' ') + ')\u0964'
      });
    });
    if (manip.categories.length) {
      promiseBullets.push({
        en: 'Pressure language detected: ' + manip.categories.map(function (c) { return c.label.toLowerCase(); }).join(', ') + '.',
        ne: '\u0926\u092c\u093e\u092c\u0915\u093e \u0935\u093e\u0915\u094d\u092f\u093e\u0902\u0936: ' + manip.categories.map(function (c) { return c.labelNe; }).join(', ') + '\u0964'
      });
    }
    promiseBullets.push({
      en: 'This is what the page claims. It has not been verified by anyone.',
      ne: '\u092f\u094b \u092a\u0947\u091c\u0915\u094b \u0926\u093e\u0935\u093e \u092e\u093e\u0924\u094d\u0930 \u0939\u094b\u0964 \u0915\u0938\u0948\u0932\u0947 \u092a\u0941\u0937\u094d\u091f\u093f \u0917\u0930\u0947\u0915\u094b \u091b\u0948\u0928\u0964'
    });

    const stage1 = {
      id: 'promise',
      step: 1,
      title: t('The Promise', '\u092a\u094d\u0930\u0938\u094d\u0924\u093e\u0935'),
      body: t(
        promises.length
          ? 'The page makes an offer to get your attention.'
          : 'The page does not show a clear reward. It still has an action it wants you to take.',
        promises.length
          ? '\u092a\u0947\u091c\u0932\u0947 \u0927\u094d\u092f\u093e\u0928 \u0924\u093e\u0928\u094d\u0928 \u0915\u0941\u0928\u0948 \u092a\u094d\u0930\u0938\u094d\u0924\u093e\u0935 \u0917\u0930\u094d\u091b\u0964'
          : '\u092a\u0947\u091c\u092e\u093e \u0938\u094d\u092a\u0937\u094d\u091f \u092a\u0941\u0930\u0938\u094d\u0915\u093e\u0930 \u0926\u0947\u0916\u093f\u090f\u0915\u094b \u091b\u0948\u0928\u0964 \u0924\u0948\u092a\u0928\u093f \u092f\u093e\u0938\u0932\u0947 \u0924\u092a\u093e\u0908\u0902\u0932\u093e\u0908 \u0915\u0941\u0928\u0948 \u0915\u093e\u092e \u0917\u0930\u093e\u0909\u0928 \u091a\u093e\u0939\u0928\u094d\u091b\u0964'
      ),
      bullets: promiseBullets,
      tone: manip.categories.length ? 'warn' : 'neutral'
    };

    // Stage 2: The Request
    const requestBullets = cats.map(function (c) {
      const label = ne ? c.labelNe : c.label;
      return {
        en: 'Requested: ' + c.label + ' (' + c.risk + ' sensitivity).',
        ne: '\u0905\u0928\u0941\u0930\u094b\u0927\u093f\u0924: ' + label + ' (' + c.risk + ')\u0964'
      };
    });
    if (ia.asksForOtp) {
      requestBullets.push({
        en: 'A verification code (OTP) is requested. SHIVAX asks what the code is for and never asks you to type the code in its own screen.',
        ne: '\u0938\u0924\u094d\u092f\u093e\u092a\u0928 \u0915\u094b\u0921 (OTP) \u092e\u093e\u0917\u093f\u090f\u0915\u094b \u091b\u0964 SHIVAX \u0932\u0947 \u0915\u094b\u0921 \u0915\u0938\u0915\u093e \u0932\u093e\u0917\u093f \u0939\u094b \u092e\u093e\u0924\u094d\u0930 \u0938\u094b\u0927\u094d\u091b \u0930 \u0906\u092b\u094d\u0928\u094b \u0938\u094d\u0915\u094d\u0930\u093f\u0928\u092e\u093e \u0915\u094b\u0921 \u0932\u0947\u0916\u094d\u0928 \u0915\u0926\u093e\u092a\u093f \u092e\u093e\u0917\u094d\u0926\u0948\u0928\u0964'
      });
    }
    if (!requestBullets.length) {
      requestBullets.push({
        en: 'No supported sensitive field was found on this page.',
        ne: '\u092f\u094b \u092a\u0947\u091c\u092e\u093e \u092a\u0939\u093f\u091a\u093e\u0928\u093f\u090f\u0915\u094b \u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u092b\u093e\u0901\u091f \u092d\u0947\u091f\u093f\u090f\u0928\u0964'
      });
    }
    const stage2 = {
      id: 'request',
      step: 2,
      title: t('The Request', '\u0905\u0928\u0941\u0930\u094b\u0927'),
      body: t(
        cats.length ? 'The page asks for information that could unlock an account or money.' : 'No sensitive request was detected in the form fields on this page.',
        cats.length ? '\u092a\u0947\u091c\u0932\u0947 \u0916\u093e\u0924\u093e \u0935\u093e \u092a\u0948\u0938\u093e\u0938\u0901\u0917 \u091c\u094b\u0921\u093f\u0928\u0947 \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u092e\u093e\u0917\u094d\u092f\u094b\u0964' : '\u092b\u093e\u0930\u092e \u092b\u093e\u0901\u091f\u092e\u093e \u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u0905\u0928\u0941\u0930\u094b\u0927 \u092d\u0947\u091f\u093f\u090f\u0928\u0964'
      ),
      bullets: requestBullets,
      tone: cats.some(function (c) { return c.risk === 'critical'; }) ? 'bad' : 'warn'
    };

    // Stage 3: The Destination
    const destBullets = [];
    if (dest) {
      destBullets.push({
        en: 'Current website: ' + dest.currentWebsite.host + ' (' + (dest.currentWebsite.https ? 'HTTPS' : 'HTTP') + ').',
        ne: '\u0939\u093e\u0932\u0915\u094b \u0935\u0947\u092c\u0938\u093e\u0907\u091f: ' + dest.currentWebsite.host + ' (' + (dest.currentWebsite.https ? 'HTTPS' : 'HTTP') + ')\u0964'
      });
      if (dest.claimedOrganization.name) {
        destBullets.push({
          en: 'Claimed organization: ' + dest.claimedOrganization.name + ' (not verified).',
          ne: '\u0926\u093e\u0935\u093e \u0917\u0930\u093f\u090f\u0915\u094b \u0938\u0902\u0938\u094d\u0925\u093e: ' + dest.claimedOrganization.name + ' (\u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924 \u091b\u0948\u0928)\u0964'
        });
      }
      destBullets.push({
        en: 'Declared recipient of the form: ' + dest.declaredRecipient.host + (dest.declaredRecipient.isExternal ? ' (external to this website)' : ' (same website)') + ', ' + dest.declaredRecipient.transport.toUpperCase() + '.',
        ne: '\u092b\u093e\u0930\u092e\u0915\u094b \u0918\u094b\u0937\u093f\u0924 \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e: ' + dest.declaredRecipient.host + (dest.declaredRecipient.isExternal ? ' (\u092f\u094b \u0938\u093e\u0907\u091f\u092c\u093e\u0939\u093f\u0930) ' : ' (\u092f\u0939\u0940 \u0938\u093e\u0907\u091f) ') + ', ' + dest.declaredRecipient.transport.toUpperCase() + '\u0964'
      });
      destBullets.push({
        en: 'This destination is declared in the page markup. The actual network request was not observed.',
        ne: '\u092f\u094b \u0917\u0928\u094d\u0924\u0935\u094d\u092f \u092a\u0947\u091c\u0915\u094b \u0939\u093e\u0930\u094d\u0921\u0915\u094b\u0921\u092e\u093e \u0918\u094b\u0937\u093f\u0924 \u091b\u0964 \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u0928\u0947\u091f\u0935\u0930\u094d\u0915 \u0905\u0928\u0941\u0930\u094b\u0927 \u0939\u0947\u0930\u093f\u090f\u0915\u094b \u091b\u0948\u0928\u0964'
      });
    } else {
      destBullets.push({ en: 'No destination information is available.', ne: '\u0917\u0928\u094d\u0924\u0935\u094d\u092f\u0915\u094b \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u0909\u092a\u0932\u092c\u094d\u0927 \u091b\u0948\u0928\u0964' });
    }
    const stage3 = {
      id: 'destination',
      step: 3,
      title: t('The Destination', '\u0917\u0928\u094d\u0924\u0935\u094d\u092f'),
      body: t(
        'Where the requested information is declared to go.',
        '\u0905\u0928\u0941\u0930\u094b\u0927\u093f\u0924 \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u091c\u093e\u0928 \u092d\u0928\u093f\u090f\u0915\u094b \u0920\u093e\u0909\u0901\u0964'
      ),
      bullets: destBullets,
      tone: dest && dest.declaredRecipient.isExternal ? 'bad' : 'neutral'
    };

    // Stage 4: The Consequence (potential outcome / simulation)
    const consequenceBullets = [];
    if (auth.headline) {
      consequenceBullets.push({
        en: 'Intent check: ' + (ne ? auth.headline.ne : auth.headline.en),
        ne: '\u0909\u0926\u094d\u0926\u0947\u0936\u094d\u092f \u091c\u093e\u0901\u091a: ' + auth.headline.ne
      });
    }
    if (auth.explanation && ((ne ? auth.explanation.ne : auth.explanation.en) || '').trim()) {
      consequenceBullets.push({
        en: auth.explanation.en,
        ne: auth.explanation.ne
      });
    }
    if (auth.consequence && ((ne ? auth.consequence.ne : auth.consequence.en) || '').trim()) {
      consequenceBullets.push({
        en: 'Potential outcome: ' + auth.consequence.en,
        ne: '\u0938\u092e\u094d\u092d\u093e\u0935\u093f\u0924 \u092a\u0930\u093f\u0923\u093e\u092e: ' + auth.consequence.ne
      });
    }
    if (dest) {
      consequenceBullets.push({
        en: 'Potential outcome: ' + dest.consequence.en,
        ne: '\u0938\u092e\u094d\u092d\u093e\u0935\u093f\u0924 \u092a\u0930\u093f\u0923\u093e\u092e: ' + dest.consequence.ne
      });
    }
    consequenceBullets.push({
      en: 'Potential outcomes include account compromise, unauthorized access or financial harm. These are possibilities, not measured results.',
      ne: '\u0938\u092e\u094d\u092d\u093e\u0935\u093f\u0924 \u092a\u0930\u093f\u0923\u093e\u092e\u092e\u093e \u0916\u093e\u0924\u093e \u0915\u092c\u094d\u091c\u093e, \u0905\u0928\u093e\u0927\u093f\u0915\u0943\u0924 \u092a\u0939\u0941\u0901\u091a \u0935\u093e \u0906\u0930\u094d\u0925\u093f\u0915 \u0915\u094d\u0937\u0924\u093f \u092a\u0930\u094d\u0928 \u0938\u0915\u094d\u091b\u0928\u094d\u0964 \u092f\u0940 \u0938\u092e\u094d\u092d\u093e\u0935\u0928\u093e \u092e\u093e\u0924\u094d\u0930 \u0939\u0941\u0928\u094d, \u0928\u093e\u092a\u093f\u090f\u0915\u093e \u0928\u0924\u093f\u091c\u093e \u0939\u094b\u0907\u0928\u0928\u094d\u0964'
    });
    const stage4 = {
      id: 'consequence',
      step: 4,
      title: t('The Consequence (Potential Outcome)', '\u092a\u0930\u093f\u0923\u093e\u092e (\u0938\u092e\u094d\u092d\u093e\u0935\u093f\u0924)'),
      body: t(
        'What could happen if someone else receives this information. This is a simulation, not a real transaction.',
        '\u092f\u094b \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u0905\u0930\u094d\u0915\u094b\u0938\u0902\u0917 \u0917\u092f\u094b \u092d\u0928\u0947 \u0915\u0947 \u0939\u0941\u0928 \u0938\u0915\u094d\u091b\u0964 \u092f\u094b \u0905\u0928\u0941\u0915\u0930\u0923 \u0939\u094b, \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u0915\u093e\u0930\u094b\u092c\u093e\u0930 \u0939\u094b\u0907\u0928\u0964'
      ),
      bullets: consequenceBullets,
      tone: 'bad',
      disclaimer: t('Simulation: potential outcomes only. No money is moved and no real account is touched.', '\u0905\u0928\u0941\u0915\u0930\u0923: \u0938\u092e\u094d\u092d\u093e\u0935\u093f\u0924 \u092a\u0930\u093f\u0923\u093e\u092e \u092e\u093e\u0924\u094d\u0930\u0964 \u0915\u094b\u0939\u0940 \u092a\u0948\u0938\u093e \u0938\u0930\u094d\u0926\u0948\u0928 \u0930 \u0915\u0941\u0928\u0948 \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u0916\u093e\u0924\u093e \u091b\u094b\u0907\u0902\u0926\u0948\u0928\u0964')
    };

    // Stage 5: The Recovery
    const recoveryBullets = [];
    if (ia.authorization && ia.authorization.recommendation) {
      recoveryBullets.push({ en: ia.authorization.recommendation.en, ne: ia.authorization.recommendation.ne });
    }
    recoveryBullets.push({
      en: 'Cancel this request. Do not type or share the code, password or payment details.',
      ne: '\u092f\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u0930\u0926\u094d\u0926 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0915\u094b\u0921, \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0935\u093e \u092d\u0941\u0915\u094d\u0924\u093e\u0928\u0940 \u0935\u093f\u0935\u0930\u0923 \u0928\u0932\u0947\u0916\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u0928\u0938\u093e\u091f\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
    });
    recoveryBullets.push({
      en: 'Close this page. Open the official app or type the official website address yourself.',
      ne: '\u092f\u094b \u092a\u0947\u091c \u092c\u0928\u094d\u0926 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964 \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u090f\u092a \u0916\u094b\u0932\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0935\u093e \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0935\u0947\u092c\u0938\u093e\u0907\u091f\u0915\u094b \u0920\u0947\u0917\u093e\u0928\u093e \u0906\u092b\u0948\u0902 \u091f\u093e\u0907\u092a \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
    });
    recoveryBullets.push({
      en: 'If you already shared a code or password, change the password and call your bank or service on the official number printed on your card or app.',
      ne: '\u092f\u0926\u093f \u092a\u0939\u093f\u0932\u0947 \u0928\u0948 \u0915\u094b\u0921 \u0935\u093e \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u0938\u093e\u091f\u094d\u0928\u0941\u092d\u090f\u0915\u094b \u091b \u092d\u0928\u0947 \u092a\u093e\u0938\u0935\u0930\u094d\u0921 \u092c\u0926\u0932\u094d\u0928\u0941\u0939\u094b\u0938\u094d \u0930 \u0915\u093e\u0930\u094d\u0921 \u0935\u093e \u090f\u092a\u092e\u093e \u092d\u090f\u0915\u094b \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0928\u092e\u094d\u092c\u0930\u092e\u093e \u092c\u0948\u0902\u0915 \u0935\u093e \u0938\u0947\u0935\u093e \u092a\u094d\u0930\u093e\u092f\u0915\u0930\u094d\u0924\u093e\u0932\u093e\u0908 \u092b\u094b\u0928 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
    });
    const stage5 = {
      id: 'recovery',
      step: 5,
      title: t('The Recovery', '\u0938\u0941\u0930\u0915\u094d\u0937\u093f\u0924 \u092c\u093e\u091f\u094b'),
      body: t(
        'Safer steps you can take right now.',
        '\u0905\u0939\u093f\u0932\u0947 \u091a\u093e\u0932\u094d\u0928 \u0938\u0915\u093f\u0928\u0947 \u0938\u0941\u0930\u0915\u094d\u0937\u093f\u0924 \u0915\u0926\u092e\u0964'
      ),
      bullets: recoveryBullets,
      tone: 'ok'
    };

    return {
      title: t('SHIVAX Scam Replay', 'SHIVAX \u0938\u094d\u0915\u094d\u092f\u093e\u092e \u0930\u093f\u092a\u094d\u0932\u0947'),
      subtitle: t(
        'Animated walkthrough of what this page is asking and what could happen. Risk score ' + risk.score + '/100: ' + bandLabel + '.',
        '\u092f\u094b \u092a\u0947\u091c\u0932\u0947 \u0915\u0947 \u092e\u093e\u0917\u094d\u092f\u094b \u0930 \u0915\u0947 \u0939\u0941\u0928 \u0938\u0915\u094d\u091b \u092d\u0928\u094d\u0928\u0947 \u091a\u093f\u0924\u094d\u0930\u0923\u0964 \u091c\u094b\u0916\u093f\u092e \u0938\u094d\u0915\u094b\u0930 ' + risk.score + '/100: ' + bandLabel + '\u0964'
      ),
      language: lang,
      stages: [stage1, stage2, stage3, stage4, stage5],
      disclaimer: t(
        'Educational simulation. Outcomes are potential, not measured. No real transaction is made.',
        '\u0936\u0948\u0915\u094d\u0937\u093f\u0915 \u0905\u0928\u0941\u0915\u0930\u0923\u0964 \u092a\u0930\u093f\u0923\u093e\u092e \u0938\u092e\u094d\u092d\u093e\u0935\u093f\u0924 \u0939\u0941\u0928\u094d, \u0928\u093e\u092a\u093f\u090f\u0915\u093e \u0939\u094b\u0907\u0928\u0928\u094d\u0964 \u0915\u094b\u0939\u0940 \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u0915\u093e\u0930\u094b\u092c\u093e\u0930 \u0939\u0941\u0901\u0926\u0948\u0928\u0964'
      ),
      controls: {
        next: t('Next', '\u0905\u0930\u094d\u0915\u094b'),
        previous: t('Previous', '\u0905\u0918\u093f\u0932\u094d\u0932\u094b'),
        replay: t('Replay', '\u092a\u0941\u0928\u0903 \u0926\u0947\u0916\u093e\u0909\u0928\u0941\u0939\u094b\u0938\u094d'),
        cancelSubmission: t('Cancel submission', '\u092a\u0947\u0938 \u0930\u0926\u094d\u0926 \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d'),
        returnToSafety: t('Return to safety', '\u0938\u0941\u0930\u0915\u094d\u0937\u093f\u0924 \u0920\u093e\u0909\u0901 \u092b\u0930\u094d\u0915\u0928\u0941\u0939\u094b\u0938\u094d'),
        listen: t('Listen to explanation', '\u0935\u094d\u092f\u093e\u0916\u094d\u092f\u093e \u0938\u0941\u0928\u094d\u0928\u0941\u0939\u094b\u0938\u094d'),
        switchLanguage: t('\u0928\u0947\u092a\u093e\u0932\u0940', 'English'),
        overrideLabel: t('I understand this may send my information to a risky destination.', '\u092f\u0938\u0932\u0947 \u092e\u0947\u0930\u094b \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u091c\u094b\u0916\u093f\u092e\u092a\u0942\u0930\u094d\u0923 \u0917\u0928\u094d\u0924\u0935\u094d\u092f\u092e\u093e \u092a\u0920\u093e\u0909\u0928 \u0938\u0915\u094d\u091b \u092d\u0928\u094d\u0928\u0947 \u092e\u0932\u093e\u0908 \u092c\u0941\u091d \u091b\u0964'),
        overrideConfirm: t('Continue anyway', '\u091c\u093e\u0930\u0940 \u0930\u093e\u0916\u094d\u0928\u0941\u0939\u094b\u0938\u094d')
      }
    };
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXReplay;
}
