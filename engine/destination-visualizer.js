// SHIVAX data destination visualizer.
// Shows where information is DECLARED to go. It distinguishes that from a
// verified network request (which this extension intentionally does not observe).
const SHIVAXDestination = {
  sanitizeUrl(url) {
    try {
      const u = new URL(url);
      // Only web addresses are meaningful destinations. Reject javascript:, data: and similar.
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
      const path = u.pathname && u.pathname !== '/' ? SHIVAXUtils.truncate(u.pathname, 60) : '';
      return u.protocol + '//' + u.hostname + path;
    } catch (e) {
      return '';
    }
  },

  isRecognizedProcessor(host) {
    const root = SHIVAXUtils.getRootDomain(host || '');
    return SHIVAXConfig.RECOGNIZED_PAYMENT_PROCESSORS.indexOf(root) !== -1;
  },

  // input: { url, hostname, https, claimedBrands, sensitiveCategories, forms, intentId }
  build(input) {
    input = input || {};
    const url = input.url || '';
    let hostname = input.hostname || '';
    if (!hostname) {
      try { hostname = new URL(url).hostname; } catch (e) {}
    }
    const isHttps = typeof input.https === 'boolean' ? input.https : /^https:/i.test(url);
    const categories = input.sensitiveCategories || [];
    const forms = input.forms || [];

    // Pick the form that carries sensitive data, preferring an external destination.
    let primaryForm = null;
    forms.forEach(function (f) {
      const hasFields = f.fieldCategories && f.fieldCategories.length > 0;
      if (!hasFields) return;
      if (!primaryForm) primaryForm = f;
      if (f.destination && f.destination.isExternal && !primaryForm.destination.isExternal) primaryForm = f;
    });

    let recipient;
    if (primaryForm && primaryForm.destination && primaryForm.destination.valid) {
      const d = primaryForm.destination;
      recipient = {
        host: d.hostname,
        path: d.pathname,
        method: d.method,
        transport: d.isHTTPS ? 'https' : 'http',
        isHTTPS: d.isHTTPS,
        sameSite: d.sameSite,
        isExternal: d.isExternal,
        recognizedPaymentProcessor: this.isRecognizedProcessor(d.hostname),
        source: 'declared_form_action',
        urlSanitized: this.sanitizeUrl(d.url)
      };
    } else {
      recipient = {
        host: hostname,
        path: '',
        method: 'same page',
        transport: isHttps ? 'https' : 'http',
        isHTTPS: isHttps,
        sameSite: true,
        isExternal: false,
        recognizedPaymentProcessor: this.isRecognizedProcessor(hostname),
        source: 'page_default',
        urlSanitized: this.sanitizeUrl(url)
      };
    }

    const claimedBrands = input.claimedBrands || [];
    const claimedOrg = claimedBrands.length > 0
      ? {
          name: claimedBrands[0].brand,
          verified: false,
          note: { en: 'The page mentions ' + claimedBrands[0].brand + ', but this domain does not belong to it.', ne: '\u092a\u0947\u091c\u0932\u0947 ' + claimedBrands[0].brand + ' \u0915\u094b \u0928\u093e\u092e \u0932\u093f\u090f\u0915\u094b \u091b, \u0924\u0930 \u092f\u094b \u0921\u094b\u092e\u0947\u0928 \u0924\u094d\u092f\u0938\u0915\u094b \u0939\u094b\u0907\u0928\u0964' }
        }
      : { name: null, verified: null, note: { en: 'No organization claim detected on this page.', ne: '\u092f\u094b \u092a\u0947\u091c\u092e\u093e \u0938\u0902\u0938\u094d\u0925\u093e\u0915\u094b \u0926\u093e\u0935\u093e \u092d\u0947\u091f\u093f\u090f\u0928\u0964' } };

    const requestedInformation = SHIVAXUtils.uniq(categories).map(function (c) {
      const cat = SHIVAXIntentRules.getSensitive(c) || { id: c, label: c, labelNe: c, risk: 'medium' };
      return { id: cat.id, label: cat.label, labelNe: cat.labelNe, risk: cat.risk };
    });

    const riskIndicators = [];
    if (recipient.isExternal) riskIndicators.push({ id: 'external_recipient', en: 'Form declares a recipient outside this website: ' + recipient.host, ne: '\u092b\u093e\u0930\u092e\u0932\u0947 \u092f\u094b \u0935\u0947\u092c\u0938\u093e\u0907\u091f \u092c\u093e\u0939\u093f\u0930\u0915\u094b \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e \u0926\u093f\u090f\u0915\u094b \u091b: ' + recipient.host });
    if (!recipient.isHTTPS) riskIndicators.push({ id: 'recipient_http', en: 'Declared recipient uses plain HTTP (not encrypted)', ne: '\u0918\u094b\u0937\u093f\u0924 \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e HTTP \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u094d\u091b (\u090f\u0928\u094d\u0915\u094d\u0930\u093f\u092a\u094d\u091f\u0947\u0921 \u091b\u0948\u0928)' });
    if (claimedBrands.length > 0) riskIndicators.push({ id: 'claimed_brand_mismatch', en: 'Organization claim does not match the domain', ne: '\u0928\u093f\u0915\u093e\u092f\u0915\u094b \u0926\u093e\u0935\u093e \u0930 \u0921\u094b\u092e\u0947\u0928 \u092e\u093f\u0932\u094d\u0926\u0948\u0928' });
    if (recipient.recognizedPaymentProcessor) riskIndicators.push({ id: 'recognized_processor', en: 'Recipient is a recognized payment processor. This is informational only, not proof of safety.', ne: '\u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e \u091a\u093f\u0928\u093e\u0930\u0940\u0915\u0943\u0924 \u092a\u0947\u092e\u0947\u0928\u094d\u091f \u092a\u094d\u0930\u094b\u0938\u0947\u0938\u0930 \u0939\u094b\u0964 \u092f\u094b \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u092e\u093e\u0924\u094d\u0930 \u0939\u094b, \u0938\u0941\u0930\u0915\u094d\u0937\u093e\u0915\u094b \u092a\u094d\u0930\u092e\u093e\u0923 \u0939\u094b\u0907\u0928\u0964' });

    // Potential consequence, clearly stated as a possibility.
    let consequence;
    if (requestedInformation.length === 0) {
      consequence = {
        en: 'No sensitive information request was detected in the form fields on this page.',
        ne: '\u092f\u094b \u092a\u0947\u091c\u0915\u093e \u092b\u093e\u0930\u092e \u092b\u093e\u0901\u091f\u092e\u093e \u0938\u0902\u0935\u0947\u0926\u0928\u0936\u0940\u0932 \u091c\u093e\u0928\u0915\u093e\u0930\u0940\u0915\u094b \u0905\u0928\u0941\u0930\u094b\u0927 \u092d\u0947\u091f\u093f\u090f\u0928\u0964'
      };
    } else if (recipient.isExternal) {
      consequence = {
        en: 'The requested information could be sent to ' + recipient.host + ', which is outside the website you are viewing. If that recipient is not honest, the information could be used for account access or financial harm.',
        ne: '\u0905\u0928\u0941\u0930\u094b\u0927\u093f\u0924 \u091c\u093e\u0928\u0915\u093e\u0930\u0940 ' + recipient.host + ' \u092e\u093e \u092a\u0920\u093e\u0907\u0928 \u0938\u0915\u094d\u091b, \u091c\u094b \u0924\u092a\u093e\u0908\u0902\u0932\u0947 \u0939\u0947\u0930\u094d\u0926\u0948 \u0939\u0941\u0928\u0941\u092d\u090f\u0915\u094b \u0935\u0947\u092c\u0938\u093e\u0907\u091f \u092c\u093e\u0939\u093f\u0930 \u091b\u0964 \u0924\u094d\u092f\u094b \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e \u0907\u092e\u093e\u0928\u094d\u0926\u093e\u0930 \u0928\u092d\u090f \u092f\u094b \u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u0916\u093e\u0924\u093e \u092a\u0939\u0941\u0901\u091a \u0935\u093e \u0906\u0930\u094d\u0925\u093f\u0915 \u0915\u094d\u0937\u0924\u093f\u0915\u093e \u0932\u093e\u0917\u093f \u092a\u094d\u0930\u092f\u094b\u0917 \u0939\u0941\u0928 \u0938\u0915\u094d\u091b\u0964'
      };
    } else {
      consequence = {
        en: 'The requested information could go to ' + recipient.host + '. Check that this is the organization you mean to use before you continue.',
        ne: '\u0905\u0928\u0941\u0930\u094b\u0927\u093f\u0924 \u091c\u093e\u0928\u0915\u093e\u0930\u0940 ' + recipient.host + ' \u092e\u093e \u091c\u093e\u0928 \u0938\u0915\u094d\u091b\u0964 \u091c\u093e\u0930\u0940 \u0930\u093e\u0916\u094d\u0928\u0941 \u0905\u0918\u093f \u092f\u094b \u0924\u092a\u093e\u0908\u0902\u0915\u094b \u091a\u093e\u0939\u0947\u0915\u094b \u0938\u0902\u0938\u094d\u0925\u093e \u0939\u094b \u092d\u0928\u0947 \u092a\u0941\u0937\u094d\u091f\u093f \u0917\u0930\u094d\u0928\u0941\u0939\u094b\u0938\u094d\u0964'
      };
    }

    return {
      currentWebsite: {
        host: hostname,
        urlSanitized: this.sanitizeUrl(url),
        https: isHttps
      },
      claimedOrganization: claimedOrg,
      requestedInformation: requestedInformation,
      declaredRecipient: recipient,
      networkVerification: {
        status: 'not_verified',
        note: {
          en: 'This is the destination declared in the page markup. SHIVAX does not observe the actual network request, so the real receiver could differ.',
          ne: '\u092f\u094b \u092a\u0947\u091c\u0915\u094b \u0939\u093e\u0930\u094d\u0921\u0915\u094b\u0921\u092e\u093e \u0918\u094b\u0937\u093f\u0924 \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e \u0939\u094b\u0964 SHIVAX \u0932\u0947 \u0935\u093e\u0938\u094d\u0924\u0935\u093f\u0915 \u0928\u0947\u091f\u0935\u0930\u094d\u0915 \u0905\u0928\u0941\u0930\u094b\u0927 \u0939\u0947\u0930\u094d\u0926\u0948\u0928, \u0924\u0938\u094d\u092e\u093e\u0924\u094d \u0938\u091a\u094d\u091a\u0947 \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e \u092b\u0930\u0915 \u0939\u0941\u0928 \u0938\u0915\u094d\u091b\u0964'
        }
      },
      riskIndicators: riskIndicators,
      consequence: consequence,
      flow: ['user', 'requested', 'current', 'recipient', 'consequence']
    };
  },

  _step(icon, labelEn, labelNe, valueHtml, tone, captionEn, captionNe, lang) {
    const ne = lang === 'ne';
    return '<div class="shivax-flow-step shivax-tone-' + (tone || 'neutral') + '">' +
      '<div class="shivax-flow-icon" aria-hidden="true">' + icon + '</div>' +
      '<div class="shivax-flow-label">' + SHIVAXUtils.escapeHtml(ne ? labelNe : labelEn) + '</div>' +
      '<div class="shivax-flow-value">' + valueHtml + '</div>' +
      (captionEn ? '<div class="shivax-flow-caption" lang="' + (ne ? 'ne' : 'en') + '">' + SHIVAXUtils.escapeHtml(ne ? captionNe : captionEn) + '</div>' : '') +
      '</div>';
  },

  renderFlowHTML(model, lang) {
    if (!model) return '';
    lang = lang === 'ne' ? 'ne' : 'en';
    const esc = SHIVAXUtils.escapeHtml;
    const info = model.requestedInformation.length
      ? model.requestedInformation.map(function (c) {
          return '<span class="shivax-chip shivax-chip-' + esc(c.risk) + '">' + esc(lang === 'ne' ? c.labelNe : c.label) + '</span>';
        }).join('')
      : '<span class="shivax-muted">' + (lang === 'ne' ? '\u0915\u0941\u0928\u0948 \u092d\u0947\u091f\u093f\u090f\u0928' : 'None detected') + '</span>';

    const org = model.claimedOrganization.name
      ? esc(model.claimedOrganization.name) + ' <span class="shivax-badge shivax-badge-warn">' + (lang === 'ne' ? '\u092a\u094d\u0930\u092e\u093e\u0923\u093f\u0924 \u091b\u0948\u0928' : 'not verified') + '</span>'
      : '<span class="shivax-muted">' + (lang === 'ne' ? '\u0905\u091c\u094d\u091e\u093e\u0924' : 'Unknown') + '</span>';

    const recipient = model.declaredRecipient;
    const recipientValue = '<strong>' + esc(recipient.host || (lang === 'ne' ? '\u0905\u091c\u094d\u091e\u093e\u0924' : 'Unknown')) + '</strong>' +
      (recipient.path ? '<span class="shivax-flow-path">' + esc(recipient.path) + '</span>' : '') +
      '<div class="shivax-flow-tags">' +
      '<span class="shivax-badge ' + (recipient.transport === 'https' ? 'shivax-badge-ok' : 'shivax-badge-bad') + '">' + esc(recipient.transport.toUpperCase()) + '</span>' +
      '<span class="shivax-badge ' + (recipient.isExternal ? 'shivax-badge-bad' : 'shivax-badge-ok') + '">' + (lang === 'ne' ? (recipient.isExternal ? '\u092c\u093e\u0939\u093f\u0930\u0915\u094b' : '\u092f\u0939\u0940 \u0938\u093e\u0907\u091f') : (recipient.isExternal ? 'External' : 'Same site')) + '</span>' +
      (recipient.recognizedPaymentProcessor ? '<span class="shivax-badge shivax-badge-info">' + (lang === 'ne' ? '\u091a\u093f\u0928\u093e\u0930\u0940\u0915\u0943\u0924 \u092a\u094d\u0930\u094b\u0938\u0947\u0938\u0930' : 'Recognized processor') + '</span>' : '') +
      '</div>';

    const steps = [
      this._step('\u{1F464}', 'You', '\u0924\u092a\u093e\u0908\u0902', (lang === 'ne' ? '\u0924\u092a\u093e\u0908\u0902\u0915\u094b \u0915\u093e\u092e' : 'Your intended action'), 'neutral', '', '', lang),
      this._step('\u{1F4DD}', 'Requested information', '\u0905\u0928\u0941\u0930\u094b\u0927\u093f\u0924 \u091c\u093e\u0928\u0915\u093e\u0930\u0940', info, 'neutral', '', '', lang),
      this._step('\u{1F310}', 'Current website', '\u0939\u093e\u0932\u0915\u094b \u0935\u0947\u092c\u0938\u093e\u0907\u091f', '<strong>' + esc(model.currentWebsite.host || 'Unknown') + '</strong><div class="shivax-flow-tags"><span class="shivax-badge ' + (model.currentWebsite.https ? 'shivax-badge-ok' : 'shivax-badge-bad') + '">' + (model.currentWebsite.https ? 'HTTPS' : 'HTTP') + '</span><span class="shivax-badge ' + (model.claimedOrganization.name ? 'shivax-badge-warn' : 'shivax-badge-info') + '">' + (lang === 'ne' ? '\u0926\u093e\u0935\u093e: ' : 'Claims: ') + org + '</span></div>', model.claimedOrganization.name ? 'warn' : 'neutral', '', '', lang),
      this._step('\u{1F4E4}', 'Declared recipient', '\u0918\u094b\u0937\u093f\u0924 \u092a\u094d\u0930\u093e\u092a\u094d\u0924\u0915\u0930\u094d\u0924\u093e', recipientValue, recipient.isExternal ? 'bad' : 'ok', recipient.source === 'declared_form_action' ? 'Declared in form markup' : 'Page default', recipient.source === 'declared_form_action' ? '\u092b\u093e\u0930\u092e \u0939\u093e\u0930\u094d\u0921\u0915\u094b\u0921\u092e\u093e \u0918\u094b\u0937\u093f\u0924' : '\u092a\u0947\u091c \u0921\u093f\u092b\u093e\u0932\u094d\u091f', lang),
      this._step('\u26A0\uFE0F', 'Potential consequence', '\u0938\u092e\u094d\u092d\u093e\u0935\u093f\u0924 \u092a\u0930\u093f\u0923\u093e\u092e', '<span class="shivax-flow-consequence">' + esc(lang === 'ne' ? model.consequence.ne : model.consequence.en) + '</span>', recipient.isExternal ? 'bad' : 'neutral', '', '', lang)
    ];

    const indicators = model.riskIndicators.length
      ? '<ul class="shivax-flow-risks">' + model.riskIndicators.map(function (r) {
          return '<li>' + esc(lang === 'ne' ? r.ne : r.en) + '</li>';
        }).join('') + '</ul>'
      : '';

    return '<div class="shivax-flow" role="group" aria-label="' + (lang === 'ne' ? '\u091c\u093e\u0928\u0915\u093e\u0930\u0940 \u0917\u0928\u094d\u0924\u0935\u094d\u092f' : 'Data destination flow') + '">' +
      steps.join('<div class="shivax-flow-arrow" aria-hidden="true">\u2193</div>') +
      '</div>' +
      '<p class="shivax-flow-note">' + esc(lang === 'ne' ? model.networkVerification.note.ne : model.networkVerification.note.en) + '</p>' +
      indicators;
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXDestination;
}
