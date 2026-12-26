(() => {
  // ===== SITE DNA FINGERPRINTING =====
  // Creates a unique fingerprint of a website's visual structure.
  // Detects impersonation by comparing the current site's "DNA"
  // against known legitimate sites.

  function generateSiteDNA() {
    var dna = {
      // Structural DNA
      title: document.title || '',
      metaDescription: '',
      metaKeywords: '',
      canonicalUrl: '',
      faviconDomain: '',

      // Layout DNA
      totalElements: 0,
      formCount: 0,
      inputTypes: [],
      buttonCount: 0,
      linkCount: 0,
      imageCount: 0,
      iframeCount: 0,
      scriptCount: 0,

      // Visual DNA
      bodyClasses: document.body ? document.body.className : '',
      mainContainerId: '',
      hasHeader: false,
      hasFooter: false,
      hasNav: false,
      hasSidebar: false,

      // Content DNA
      headings: [],
      bodyTextPreview: '',
      uniqueWords: 0,
      language: document.documentElement.lang || '',

      // Asset DNA
      stylesheets: [],
      externalScripts: [],
      fontFamilies: [],

      // Identity DNA
      ogSiteName: '',
      ogTitle: '',
      ogDescription: '',
      ogImage: '',
      twitterSite: '',

      // Hash of all the above
      fingerprint: ''
    };

    try {
      // Meta tags
      var metaDesc = document.querySelector('meta[name="description"]');
      if (metaDesc) dna.metaDescription = metaDesc.getAttribute('content') || '';

      var metaKw = document.querySelector('meta[name="keywords"]');
      if (metaKw) dna.metaKeywords = metaKw.getAttribute('content') || '';

      var canonical = document.querySelector('link[rel="canonical"]');
      if (canonical) dna.canonicalUrl = canonical.getAttribute('href') || '';

      // Favicon domain
      var favicon = document.querySelector('link[rel="icon"], link[rel="shortcut icon"]');
      if (favicon) {
        try {
          var favUrl = new URL(favicon.getAttribute('href'), window.location.href);
          dna.faviconDomain = favUrl.hostname;
        } catch (e) {}
      }

      // Layout counts
      dna.totalElements = document.querySelectorAll('*').length;
      dna.formCount = document.querySelectorAll('form').length;
      dna.buttonCount = document.querySelectorAll('button, input[type="submit"]').length;
      dna.linkCount = document.querySelectorAll('a[href]').length;
      dna.imageCount = document.querySelectorAll('img').length;
      dna.iframeCount = document.querySelectorAll('iframe').length;
      dna.scriptCount = document.querySelectorAll('script').length;

      // Input types
      var inputTypes = {};
      document.querySelectorAll('input').forEach(function(inp) {
        var t = inp.type || 'text';
        inputTypes[t] = (inputTypes[t] || 0) + 1;
      });
      dna.inputTypes = inputTypes;

      // Structural elements
      dna.hasHeader = document.querySelectorAll('header, [role="banner"], .header, #header').length > 0;
      dna.hasFooter = document.querySelectorAll('footer, [role="contentinfo"], .footer, #footer').length > 0;
      dna.hasNav = document.querySelectorAll('nav, [role="navigation"], .nav, .navbar').length > 0;
      dna.hasSidebar = document.querySelectorAll('aside, [role="complementary"], .sidebar, #sidebar').length > 0;

      // Main container
      var main = document.querySelector('main, [role="main"], .main, #main, .content, #content');
      if (main) dna.mainContainerId = main.id || main.className.substring(0, 50);

      // Headings
      document.querySelectorAll('h1, h2, h3').forEach(function(h) {
        dna.headings.push(h.tagName + ': ' + (h.textContent || '').substring(0, 50));
      });

      // Body text preview (first 500 chars)
      var bodyText = document.body ? document.body.innerText : '';
      dna.bodyTextPreview = bodyText.substring(0, 500);

      // Unique word count
      var words = bodyText.toLowerCase().split(/\s+/).filter(function(w) { return w.length > 3; });
      var uniqueWords = {};
      words.forEach(function(w) { uniqueWords[w] = true; });
      dna.uniqueWords = Object.keys(uniqueWords).length;

      // Stylesheets
      document.querySelectorAll('link[rel="stylesheet"]').forEach(function(link) {
        try {
          var url = new URL(link.href);
          dna.stylesheets.push(url.hostname);
        } catch (e) {}
      });

      // External scripts
      document.querySelectorAll('script[src]').forEach(function(s) {
        try {
          var url = new URL(s.src);
          if (url.hostname !== window.location.hostname) {
            dna.externalScripts.push(url.hostname);
          }
        } catch (e) {}
      });

      // Open Graph tags
      var ogSite = document.querySelector('meta[property="og:site_name"]');
      if (ogSite) dna.ogSiteName = ogSite.getAttribute('content') || '';

      var ogTitle = document.querySelector('meta[property="og:title"]');
      if (ogTitle) dna.ogTitle = ogTitle.getAttribute('content') || '';

      var ogDesc = document.querySelector('meta[property="og:description"]');
      if (ogDesc) dna.ogDescription = ogDesc.getAttribute('content') || '';

      var twSite = document.querySelector('meta[name="twitter:site"]');
      if (twSite) dna.twitterSite = twSite.getAttribute('content') || '';

      // Generate fingerprint hash
      var fingerprintStr = [
        dna.title,
        dna.metaDescription,
        dna.ogSiteName,
        dna.ogTitle,
        dna.totalElements,
        dna.formCount,
        dna.buttonCount,
        dna.linkCount,
        dna.hasHeader,
        dna.hasFooter,
        dna.hasNav,
        dna.headings.join('|'),
        dna.stylesheets.sort().join('|'),
        JSON.stringify(dna.inputTypes),
        dna.language
      ].join('::');

      dna.fingerprint = simpleHash(fingerprintStr);

    } catch (e) {
      dna.error = e.message;
    }

    return dna;
  }

  function simpleHash(str) {
    var hash = 0;
    for (var i = 0; i < str.length; i++) {
      var char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32-bit integer
    }
    return Math.abs(hash).toString(36);
  }

  // Known legitimate site DNA profiles
  var KNOWN_SITE_DNA = {
    'google.com': {
      expectedTitle: /\bgoogle\b/i,
      expectedOgSite: /\bgoogle\b/i,
      minElements: 50,
      maxElements: 500,
      hasNav: true,
      hasForms: true
    },
    'facebook.com': {
      expectedTitle: /\bfacebook\b/i,
      expectedOgSite: /\bfacebook\b/i,
      minElements: 100,
      maxElements: 2000,
      hasNav: true,
      hasForms: true
    },
    'microsoft.com': {
      expectedTitle: /\bmicrosoft\b/i,
      expectedOgSite: /\bmicrosoft\b/i,
      minElements: 100,
      maxElements: 1500,
      hasNav: true,
      hasForms: true
    },
    'apple.com': {
      expectedTitle: /\bapple\b/i,
      expectedOgSite: /\bapple\b/i,
      minElements: 100,
      maxElements: 1500,
      hasNav: true,
      hasForms: false
    },
    'amazon.com': {
      expectedTitle: /\bamazon\b/i,
      expectedOgSite: /\bamazon\b/i,
      minElements: 200,
      maxElements: 3000,
      hasNav: true,
      hasForms: true
    },
    'paypal.com': {
      expectedTitle: /\bpaypal\b/i,
      expectedOgSite: /\bpaypal\b/i,
      minElements: 50,
      maxElements: 800,
      hasNav: true,
      hasForms: true
    }
  };

  function detectImpersonation(dna, currentDomain) {
    var rootDomain = TrustLensUtils.getRootDomain(currentDomain);
    var warnings = [];

    // Check if page claims to be a known brand but isn't on that domain
    var title = (dna.title || '').toLowerCase();
    var ogSite = (dna.ogSiteName || '').toLowerCase();
    var ogTitle = (dna.ogTitle || '').toLowerCase();
    var combined = title + ' ' + ogSite;

    for (var knownDomain in KNOWN_SITE_DNA) {
      if (rootDomain === knownDomain) continue; // Same domain, skip

      var profile = KNOWN_SITE_DNA[knownDomain];
      var brandName = knownDomain.split('.')[0];

      // Check if title/OG mentions this brand
      if (profile.expectedTitle && profile.expectedTitle.test(combined)) {
        warnings.push({
          type: 'title_mismatch',
          brand: brandName,
          message: 'Page title references "' + brandName + '" but domain is ' + currentDomain,
          severity: 'high'
        });
      }

      if (profile.expectedOgSite && profile.expectedOgSite.test(ogSite)) {
        warnings.push({
          type: 'og_mismatch',
          brand: brandName,
          message: 'Open Graph site_name claims "' + dna.ogSiteName + '" but domain is ' + currentDomain,
          severity: 'critical'
        });
      }
    }

    // Structural anomalies
    if (dna.formCount === 0 && combined.indexOf('sign in') !== -1) {
      warnings.push({
        type: 'structural_anomaly',
        message: 'Login page has no forms - possible fake UI',
        severity: 'high'
      });
    }

    if (dna.iframeCount > 3) {
      warnings.push({
        type: 'iframe_heavy',
        message: 'Page has ' + dna.iframeCount + ' iframes - possible hidden content',
        severity: 'moderate'
      });
    }

    // Favicon doesn't match domain
    if (dna.faviconDomain && dna.faviconDomain !== currentDomain && !dna.faviconDomain.includes(rootDomain.split('.')[0])) {
      warnings.push({
        type: 'favicon_mismatch',
        message: 'Favicon hosted on ' + dna.faviconDomain + ' (not ' + currentDomain + ')',
        severity: 'low'
      });
    }

    return warnings;
  }

  // Listen for messages from popup
  chrome.runtime.onMessage.addListener(function(message, sender, sendResponse) {
    if (message.type === 'GET_SITE_DNA') {
      try {
        var dna = generateSiteDNA();
        var domain = window.location.hostname;
        var impersonation = detectImpersonation(dna, domain);
        sendResponse({
          success: true,
          dna: dna,
          impersonation: impersonation
        });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    }
    return true;
  });
})();
