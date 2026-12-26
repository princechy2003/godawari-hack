const TrustLensAnalyzer = {
  detectBrandMismatch(pageTitle, pageText, domain) {
    var brands = TrustLensConfig.BRANDS;
    var rootDomain = this._getRootDomain(domain);
    var title = (pageTitle || '').toLowerCase();
    var body = (pageText || '').toLowerCase();
    var warnings = [];

    for (var key in brands) {
      if (!brands.hasOwnProperty(key)) continue;
      var brand = brands[key];

      for (var i = 0; i < brand.keywords.length; i++) {
        var kw = brand.keywords[i];
        // single words count only in the title, so footer links do not match
        if (TrustLensUtils.hasWord(title, kw) || (kw.indexOf(' ') !== -1 && TrustLensUtils.hasWord(body, kw))) {
          var isOwnDomain = false;
          for (var j = 0; j < brand.domains.length; j++) {
            if (rootDomain === brand.domains[j] || domain.endsWith('.' + brand.domains[j])) {
              isOwnDomain = true;
              break;
            }
          }

          if (!isOwnDomain) {
            warnings.push({
              brand: brand.name,
              keyword: brand.keywords[i],
              domain: domain,
              message: 'Page references "' + brand.name + '" but the domain (' + domain + ') does not belong to ' + brand.name
            });
          }
          break; // One warning per brand max
        }
      }
    }

    return warnings;
  },

  _getRootDomain(hostname) {
    if (!hostname) return '';
    var parts = hostname.split('.');
    if (parts.length <= 2) return hostname;
    return parts.slice(-2).join('.');
  },

  getPageAnalysis(data) {
    if (!data) return { supported: false };

    return Object.assign({}, data, {
      supported: true,
      hasPasswordField: !!data.hasPasswordField,
      hasEmailField: !!data.hasEmailField,
      hasPaymentField: !!data.hasPaymentField,
      hasLoginForm: !!data.hasLoginForm,
      formCount: data.formCount || 0,
      title: data.title || '',
      brandMismatch: data.brandMismatch || null,
      externalLinks: data.externalLinks || 0,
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

if (typeof module !== 'undefined') {
  module.exports = TrustLensAnalyzer;
}
