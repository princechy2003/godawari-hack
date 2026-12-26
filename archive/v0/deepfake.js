(() => {
  // ===== DEEPFAKE DETECTION =====
  // Analyzes images, videos, and page sources for AI-generated content
  // indicators. Shows inline warning badges on suspicious media.

  var ENABLED = true;
  var flaggedItems = [];
  var badged = new WeakSet();
  var badges = [];

  function clearBadges() {
    badges.forEach(function(b) { b.remove(); });
    badges = []; badged = new WeakSet();
  }
  chrome.storage.local.get({ deepfakeEnabled: true }, function(r) { ENABLED = r.deepfakeEnabled; if (!ENABLED) clearBadges(); });
  chrome.storage.onChanged.addListener(function(c) {
    if (!c.deepfakeEnabled) return;
    ENABLED = c.deepfakeEnabled.newValue;
    if (ENABLED) scanPage(); else clearBadges();
  });

  function onDeepfakeHost(src) {
    try {
      return new URL(src).hostname.split('.').some(function(l) { return DEEPFAKE_DOMAINS.indexOf(l) !== -1; });
    } catch (e) { return false; }
  }

  // Known AI generation platforms and tools
  var AI_PLATFORMS = [
    'craiyon.com', 'midjourney.com', 'openai.com', 'dall-e',
    'stability.ai', 'stablediffusion', 'leonardo.ai', 'playground.ai',
    'nightcafe.studio', 'dreamstudio', 'artbreeder', 'deepai.org',
    'deepfake', 'thispersondoesnotexist', 'generated.photos',
    'facefusion', 'roop', 'deepfacelab', 'faceswap'
  ];

  // AI metadata keywords in image EXIF/properties
  var AI_METADATA_KEYWORDS = [
    'stable diffusion', 'midjourney', 'dall-e', 'dalle', 'openai',
    'dreamstudio', 'stability ai', 'automatic1111', 'comfyui',
    'negative prompt', 'steps:', 'cfg scale:', 'sampler:',
    'generationai', 'artificial intelligence', 'ai generated',
    'machine learning', 'neural network', 'deep learning',
    'synthetic', 'gan ', 'generative adversarial'
  ];

  // Hostname labels of known deepfake services
  var DEEPFAKE_DOMAINS = ['deepnude', 'deepfakes', 'faceswap', 'pornpen', 'undress', 'clotheoff'];

  // C2PA / content provenance standards
  var PROVENANCE_MARKERS = [
    'c2pa', 'content.credentials', 'content-credentials',
    'assertion:org.c2pa', 'claim.signing-time'
  ];

  // ---- Image Analysis ----
  function analyzeImage(img) {
    var flags = [];
    var riskScore = 0;

    var src = (img.src || '').toLowerCase();
    var alt = (img.alt || '').toLowerCase();
    var title = (img.title || '').toLowerCase();
    var dataSrc = (img.dataset && img.dataset.src || '').toLowerCase();
    var allText = src + ' ' + alt + ' ' + title + ' ' + dataSrc;

    // Check URL for AI platform indicators
    AI_PLATFORMS.forEach(function(platform) {
      if (TrustLensUtils.hasWord(allText, platform)) {
        flags.push({ type: 'ai_source', message: 'Image from AI platform: ' + platform, severity: 'high' });
        riskScore += 30;
      }
    });

    // Check for suspicious filename patterns
    var filename = src.split('/').pop().split('?')[0].toLowerCase();
    if (filename.indexOf('generated') !== -1 || filename.indexOf('ai_') !== -1 || filename.indexOf('_ai') !== -1) {
      flags.push({ type: 'ai_filename', message: 'Filename suggests AI generation: ' + filename, severity: 'moderate' });
      riskScore += 15;
    }

    // Check for "thispersondoesnotexist" style
    if (src.indexOf('thispersondoesnotexist') !== -1 || src.indexOf('thiscatdoesnotexist') !== -1 || src.indexOf('thisartworkdoesnotexist') !== -1) {
      flags.push({ type: 'ai_generated_site', message: 'Image from AI-generated content site', severity: 'critical' });
      riskScore += 50;
    }

    // Visual anomaly checks (size-based heuristics)
    var width = img.naturalWidth || img.width;
    var height = img.naturalHeight || img.height;

    // Perfect square images of specific sizes are common AI output
    if (width === height && (width === 512 || width === 1024 || width === 768 || width === 256)) {
      flags.push({ type: 'ai_dimensions', message: 'Image dimensions (' + width + 'x' + height + ') match common AI output sizes', severity: 'moderate' });
      riskScore += 10;
    }

    // Very large face images with no context
    if (width > 400 && height > 400) {
      var isPortrait = Math.abs(width - height) < 100;
      if (isPortrait && (alt.indexOf('face') !== -1 || alt.indexOf('portrait') !== -1 || alt.indexOf('person') !== -1)) {
        flags.push({ type: 'portrait_anomaly', message: 'Large portrait image - verify authenticity', severity: 'low' });
        riskScore += 5;
      }
    }

    return { flags: flags, riskScore: riskScore };
  }

  // ---- Video Analysis ----
  function analyzeVideo(video) {
    var flags = [];
    var riskScore = 0;

    var src = (video.src || '').toLowerCase();
    var poster = (video.poster || '').toLowerCase();
    var allText = src + ' ' + poster;

    // Check video source for AI platforms
    AI_PLATFORMS.forEach(function(platform) {
      if (TrustLensUtils.hasWord(allText, platform)) {
        flags.push({ type: 'ai_video_source', message: 'Video from AI platform: ' + platform, severity: 'high' });
        riskScore += 35;
      }
    });

    // Check for deepfake video domains
    DEEPFAKE_DOMAINS.forEach(function(domain) {
      if (domain === DEEPFAKE_DOMAINS[0] && onDeepfakeHost(src)) {
        flags.push({ type: 'deepfake_domain', message: 'Video from known deepfake domain', severity: 'critical' });
        riskScore += 50;
      }
    });

    // Check poster image
    if (poster) {
      var posterAnalysis = analyzeImage({ src: poster, alt: '', title: '', dataset: {} });
      if (posterAnalysis.flags.length > 0) {
        flags.push({ type: 'suspicious_poster', message: 'Video poster image has AI indicators', severity: 'moderate' });
        riskScore += 15;
      }
    }

    return { flags: flags, riskScore: riskScore };
  }

  // ---- Iframe/Embed Analysis ----
  function analyzeIframe(iframe) {
    var flags = [];
    var riskScore = 0;

    var src = (iframe.src || '').toLowerCase();

    // Check for embedded AI content
    AI_PLATFORMS.forEach(function(platform) {
      if (TrustLensUtils.hasWord(src, platform)) {
        flags.push({ type: 'ai_embed', message: 'Embedded AI content from: ' + platform, severity: 'high' });
        riskScore += 30;
      }
    });

    // Check for suspicious video embeds
    DEEPFAKE_DOMAINS.forEach(function(domain) {
      if (domain === DEEPFAKE_DOMAINS[0] && onDeepfakeHost(src)) {
        flags.push({ type: 'deepfake_embed', message: 'Embedded content from deepfake domain', severity: 'critical' });
        riskScore += 50;
      }
    });

    return { flags: flags, riskScore: riskScore };
  }

  // ---- Page Source Analysis ----
  function analyzePageSource() {
    var flags = [];
    var riskScore = 0;

    var html = document.documentElement.innerHTML.toLowerCase();
    // only generator metadata counts; an article mentioning AI is not a signal
    var meta = Array.from(document.querySelectorAll('meta[name="generator"]')).map(function(m) { return m.content; }).join(' ');
    AI_METADATA_KEYWORDS.forEach(function(keyword) {
      if (TrustLensUtils.hasWord(meta, keyword)) {
        flags.push({ type: 'ai_page_source', message: 'Page generator: ' + keyword, severity: 'moderate' });
        riskScore += 10;
      }
    });
    var hasProvenance = PROVENANCE_MARKERS.some(function(m) { return html.indexOf(m) !== -1; });

    return { flags: flags, riskScore: riskScore, hasProvenance: hasProvenance };
  }

  // ---- Inline Badge System ----
  function addWarningBadge(element, analysis) {
    if (!ENABLED) return;
    if (badged.has(element)) return;
    badged.add(element);

    var maxSeverity = 'low';
    analysis.flags.forEach(function(f) {
      if (f.severity === 'critical') maxSeverity = 'critical';
      else if (f.severity === 'high' && maxSeverity !== 'critical') maxSeverity = 'high';
      else if (f.severity === 'moderate' && maxSeverity !== 'critical' && maxSeverity !== 'high') maxSeverity = 'moderate';
    });

    var colors = { critical: '#ff3b5c', high: '#ff6b35', moderate: '#ffb800', low: '#8b949e' };
    var icons = { critical: '\u26A0', high: '\u26A0', moderate: '?', low: 'i' };
    var color = colors[maxSeverity];
    var icon = icons[maxSeverity];

    var badge = document.createElement('div');
    badge.className = 'tl-deepfake-badge';
    badge.dataset.tlBadge = 'true';
    badge.style.cssText = 'position:absolute;top:4px;right:4px;z-index:10000;background:' + color + ';color:#fff;border-radius:50%;width:22px;height:22px;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;box-shadow:0 2px 8px rgba(0,0,0,0.5);cursor:pointer;pointer-events:auto;line-height:1;';
    badge.textContent = icon;
    badge.title = analysis.flags.map(function(f) { return f.message; }).join('\n');

    // Tooltip on hover
    badge.addEventListener('mouseenter', function(e) {
      var tooltip = document.createElement('div');
      tooltip.id = 'tl-deepfake-tooltip';
      tooltip.style.cssText = 'position:fixed;top:' + (e.clientY + 10) + 'px;left:' + (e.clientX + 10) + 'px;z-index:2147483647;background:#111820;border:1px solid ' + color + ';border-radius:8px;padding:10px;max-width:280px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;';
      var html = '<div style="color:' + color + ';font-size:10px;font-weight:600;letter-spacing:1px;margin-bottom:6px;">AI CONTENT DETECTED</div>';
      analysis.flags.forEach(function(f) {
        html += '<div style="color:#8b949e;font-size:10px;padding:2px 0;">- ' + TrustLensUtils.sanitizeText(f.message) + '</div>';
      });
      tooltip.innerHTML = html;
      document.body.appendChild(tooltip);
    });
    badge.addEventListener('mouseleave', function() {
      var t = document.getElementById('tl-deepfake-tooltip');
      if (t) t.remove();
    });

    // the badge sits over the media: <img>, <video> and <iframe> cannot show children
    var rect = element.getBoundingClientRect();
    badge.style.top = (rect.top + window.scrollY + 4) + 'px';
    badge.style.left = (rect.right + window.scrollX - 26) + 'px';
    badge.style.right = 'auto';
    document.body.appendChild(badge);
    badges.push(badge);
  }

  // ---- Scan Page ----
  function scanPage() {
    if (!ENABLED) return;

    flaggedItems = [];
    var totalRisk = 0;

    // Analyze images
    var images = document.querySelectorAll('img');
    images.forEach(function(img) {
      if (img.width < 50 || img.height < 50) return; // Skip tiny images
      var analysis = analyzeImage(img);
      if (analysis.flags.length > 0) {
        flaggedItems.push({ type: 'image', src: img.src, flags: analysis.flags, riskScore: analysis.riskScore });
        totalRisk += analysis.riskScore;
        addWarningBadge(img, analysis);
      }
    });

    // Analyze videos
    var videos = document.querySelectorAll('video');
    videos.forEach(function(video) {
      var analysis = analyzeVideo(video);
      if (analysis.flags.length > 0) {
        flaggedItems.push({ type: 'video', src: video.src, flags: analysis.flags, riskScore: analysis.riskScore });
        totalRisk += analysis.riskScore;
        addWarningBadge(video, analysis);
      }
    });

    // Analyze iframes
    var iframes = document.querySelectorAll('iframe');
    iframes.forEach(function(iframe) {
      var analysis = analyzeIframe(iframe);
      if (analysis.flags.length > 0) {
        flaggedItems.push({ type: 'iframe', src: iframe.src, flags: analysis.flags, riskScore: analysis.riskScore });
        totalRisk += analysis.riskScore;
        addWarningBadge(iframe, analysis);
      }
    });

    // Analyze page source
    var sourceAnalysis = analyzePageSource();
    if (sourceAnalysis.flags.length > 0) {
      flaggedItems.push({ type: 'page', flags: sourceAnalysis.flags, riskScore: sourceAnalysis.riskScore });
      totalRisk += sourceAnalysis.riskScore;
    }

    return {
      flaggedCount: flaggedItems.length,
      totalRisk: Math.min(100, totalRisk),
      items: flaggedItems,
      hasProvenance: sourceAnalysis ? sourceAnalysis.hasProvenance : false,
      pageFlags: sourceAnalysis ? sourceAnalysis.flags : []
    };
  }

  // ---- Message handler ----
  chrome.runtime.onMessage.addListener(function(message, sender, sendResponse) {
    if (message.type === 'TOGGLE_DEEPFAKE') {
      ENABLED = message.enabled;
      sendResponse({ enabled: ENABLED });
    }
    if (message.type === 'GET_DEEPFAKE_STATUS') {
      sendResponse({ enabled: ENABLED });
    }
    if (message.type === 'SCAN_DEEPFAKE') {
      var result = scanPage();
      sendResponse({ success: true, result: result });
    }
    if (message.type === 'GET_DEEPFAKE_RESULTS') {
      sendResponse({ success: true, items: flaggedItems });
    }
    return true;
  });

  // ---- Init: scan on page load ----
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() {
      setTimeout(scanPage, 1000);
    });
  } else {
    setTimeout(scanPage, 1000);
  }

  // Re-scan on significant DOM changes
  var scanTimeout = null;
  var rescanObserver = new MutationObserver(function(mutations) {
    var ours = function(n) { return n.id === 'tl-deepfake-tooltip' || n.className === 'tl-deepfake-badge'; };
    var relevant = mutations.some(function(m) { return Array.from(m.addedNodes).some(function(n) { return !ours(n); }); });
    if (!ENABLED || !relevant) return;
    clearTimeout(scanTimeout);
    scanTimeout = setTimeout(scanPage, 2000);
  });
  rescanObserver.observe(document.body || document.documentElement, { childList: true, subtree: true });
})();
