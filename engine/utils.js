// SHIVAX shared utilities. Used by the extension, the popup, the offline demo and Node tests.
const SHIVAXUtils = {
  extractDomain(url) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch (e) {
      return null;
    }
  },

  getRootDomain(hostname) {
    if (!hostname) return '';
    const host = String(hostname).toLowerCase().replace(/\.$/, '');
    if (/^[\d.]+$/.test(host) || host.indexOf(':') !== -1) return host;
    const parts = host.split('.');
    const two = parts.slice(-2).join('.');
    // Common second-level suffixes (co.uk, com.np, com.au ...)
    const multi = /^(co|com|org|net|gov|edu|ac|mil|gob|nic)\.[a-z]{2}$/.test(two);
    const n = multi ? 3 : 2;
    return parts.slice(-n).join('.');
  },

  hasWord(text, term) {
    const t = String(term || '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (!t) return false;
    return new RegExp('(^|[^a-z0-9\\u0900-\\u097F])' + t + '($|[^a-z0-9\\u0900-\\u097F])', 'i').test(String(text || ''));
  },

  findWordIndex(text, term) {
    const t = String(term || '').trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (!t) return -1;
    const re = new RegExp('(^|[^a-z0-9\\u0900-\\u097F])' + t + '($|[^a-z0-9\\u0900-\\u097F])', 'i');
    const m = re.exec(String(text || ''));
    return m ? m.index + (m[1] ? m[1].length : 0) : -1;
  },

  formatTimeAgo(timestamp) {
    const seconds = Math.floor((Date.now() - timestamp) / 1000);
    if (seconds < 60) return 'Just now';
    if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago';
    if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago';
    return Math.floor(seconds / 86400) + 'd ago';
  },

  sanitizeText(text) {
    if (typeof text !== 'string') return '';
    return text.replace(/[<>&"']/g, function (c) {
      return { '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[c];
    });
  },

  escapeHtml(text) {
    return SHIVAXUtils.sanitizeText(String(text == null ? '' : text));
  },

  truncate(text, max) {
    const s = String(text == null ? '' : text).replace(/\s+/g, ' ').trim();
    if (s.length <= max) return s;
    return s.slice(0, Math.max(0, max - 1)) + '\u2026';
  },

  normalizeText(text) {
    return String(text == null ? '' : text).replace(/\s+/g, ' ').trim();
  },

  hashString(str) {
    // FNV-1a 32-bit. Deterministic across browsers and Node.
    let h = 0x811c9dc5;
    const s = String(str == null ? '' : str);
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return (h >>> 0).toString(16).padStart(8, '0');
  },

  isValidUrl(string) {
    try {
      const url = new URL(string);
      return url.protocol === 'http:' || url.protocol === 'https:';
    } catch (e) {
      return false;
    }
  },

  clamp(n, min, max) {
    return Math.max(min, Math.min(max, n));
  },

  uniq(arr) {
    const seen = Object.create(null);
    const out = [];
    (arr || []).forEach(function (x) {
      const k = String(x);
      if (!seen[k]) { seen[k] = true; out.push(x); }
    });
    return out;
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXUtils;
}
