// SHIVAX brand impersonation and page-analysis helpers.
const SHIVAXAnalyzer = {
  // Returns warnings when the page claims an organization that does not own this domain.
  detectBrandMismatch(pageTitle, pageText, domain, options) {
    options = options || {};
    const brands = Object.assign({}, SHIVAXConfig.BRANDS, options.includeDemoBrands ? SHIVAXConfig.DEMO_BRANDS : {});
    const host = String(domain || '').toLowerCase();
    const rootDomain = SHIVAXUtils.getRootDomain(host);
    const title = String(pageTitle || '').toLowerCase();
    const body = String(pageText || '').toLowerCase();
    const warnings = [];
    const hostTokens = host.split(/[.\-_]+/).filter(Boolean);

    Object.keys(brands).forEach(function (key) {
      const brand = brands[key];
      if (brand.fictional && !options.includeDemoBrands) return;
      let isOwnDomain = false;
      for (let j = 0; j < brand.domains.length; j++) {
        const d = brand.domains[j];
        if (rootDomain === d || host === d || host.endsWith('.' + d)) { isOwnDomain = true; break; }
      }
      if (isOwnDomain) return;

      // 1) The page text or title claims to be the brand.
      let claim = null;
      for (let i = 0; i < brand.keywords.length; i++) {
        const kw = brand.keywords[i];
        const inTitle = SHIVAXUtils.hasWord(title, kw);
        const inBody = kw.indexOf(' ') !== -1 && SHIVAXUtils.hasWord(body, kw);
        if (inTitle || inBody) { claim = kw; break; }
      }

      if (claim) {
        warnings.push({
          type: 'claim_mismatch',
          brand: brand.name,
          brandKey: key,
          keyword: claim,
          domain: host,
          severity: 'high',
          message: 'Page references "' + brand.name + '" but the domain (' + host + ') does not belong to ' + brand.name,
          messageNe: '\u092a\u0947\u091c\u0932\u0947 "' + brand.name + '" \u092d\u0928\u0947\u091b \u0924\u0930 \u092e\u093e\u0932\u093f\u0915 \u0921\u094b\u092e\u0947\u0928 (' + host + ') ' + brand.name + ' \u0915\u094b \u0939\u094b\u0907\u0928\u0964'
        });
        return;
      }

      // 2) The domain itself uses the brand name as a label but is not the official domain.
      const brandToken = key.replace(/bank|pay|telecom|mart/g, '') || key;
      const brandNameLower = brand.name.toLowerCase();
      const looksLikeBrand = hostTokens.indexOf(brandNameLower) !== -1 ||
        hostTokens.indexOf(brandToken) !== -1 ||
        (brandNameLower.indexOf(' ') !== -1 && host.indexOf(brandNameLower.replace(/\s+/g, '')) !== -1);
      if (looksLikeBrand) {
        warnings.push({
          type: 'domain_lookalike',
          brand: brand.name,
          brandKey: key,
          domain: host,
          severity: 'high',
          message: 'The domain "' + host + '" uses the name ' + brand.name + ' but is not an official ' + brand.name + ' domain',
          messageNe: '\u0921\u094b\u092e\u0947\u0928 "' + host + '" \u0932\u0947 ' + brand.name + ' \u0915\u094b \u0928\u093e\u092e \u092a\u094d\u0930\u092f\u094b\u0917 \u0917\u0930\u094d\u092f\u094b \u0924\u0930 \u092f\u094b \u0906\u0927\u093f\u0915\u093e\u0930\u093f\u0915 \u0921\u094b\u092e\u0947\u0928 \u0939\u094b\u0907\u0928\u0964'
        });
      }
    });

    return warnings;
  },

  getPageAnalysis(data) {
    if (!data || typeof data !== 'object') return { supported: false };
    return Object.assign({}, data, {
      supported: true,
      hasPasswordField: !!data.hasPasswordField,
      hasEmailField: !!data.hasEmailField,
      hasPaymentField: !!data.hasPaymentField,
      hasLoginForm: !!data.hasLoginForm,
      formCount: data.formCount || 0,
      title: data.title || '',
      brandMismatch: data.brandMismatch || null,
      hiddenIframes: data.hiddenIframes || [],
      obfuscatedJS: data.obfuscatedJS || [],
      externalFormActions: data.externalFormActions || [],
      clipboardHijack: !!data.clipboardHijack,
      cryptoMiners: data.cryptoMiners || [],
      dataExfil: data.dataExfil || [],
      suspiciousRedirects: data.suspiciousRedirects || []
    });
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXAnalyzer;
}
