const TrustLensUtils = {
  extractDomain(url) {
    try {
      const u = new URL(url);
      return u.hostname;
    } catch {
      return null;
    }
  },

  getRootDomain(hostname) {
    if (!hostname) return '';
    if (/^[\d.]+$/.test(hostname)) return hostname;
    const parts = hostname.toLowerCase().split('.');
    const two = parts.slice(-2).join('.');
    const n = /^(co|com|org|net|gov|edu|ac)\.[a-z]{2}$/.test(two) ? 3 : 2;
    return parts.slice(-n).join('.');
  },

  hasWord(text, term) {
    const t = term.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp('(^|[^a-z0-9])' + t + '($|[^a-z0-9])', 'i').test(text || '');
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
    return text.replace(/[<>&"']/g, c => ({
      '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;'
    }[c]));
  },

  isValidUrl(string) {
    try {
      const url = new URL(string);
      return url.protocol === 'http:' || url.protocol === 'https:';
    } catch {
      return false;
    }
  }
};

if (typeof module !== 'undefined') {
  module.exports = TrustLensUtils;
}
