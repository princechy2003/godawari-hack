// SHIVAX optional backend client.
// The extension works fully without the backend. When enabled in Settings,
// the full page address is sent to the SHIVAX backend for:
//   - RDAP domain registration observations
//   - TLS certificate inspection
//   - Redirect analysis
//   - Optional Google Safe Browsing check (if the backend has a key)
const SHIVAXAPI = {
  _workingUrl: null,
  _checkedAt: 0,

  async _findWorkingServer(force) {
    if (this._workingUrl && !force) return this._workingUrl;
    const urls = SHIVAXConfig.API_URLS || [];
    for (let i = 0; i < urls.length; i++) {
      try {
        const response = await fetch(urls[i] + '/health', { signal: AbortSignal.timeout(3000) });
        const data = await response.json();
        if (data && data.status === 'ok' && data.service === 'shivax') {
          this._workingUrl = urls[i];
          this._checkedAt = Date.now();
          return urls[i];
        }
      } catch (e) { /* try next URL */ }
    }
    this._workingUrl = null;
    return null;
  },

  async checkServerHealth() {
    const url = await this._findWorkingServer(true);
    return { available: !!url, url: url || null };
  },

  // Returns { available: true, safeBrowsing, rdap, tls, redirects, cached? }
  // or { available: false, error, reason }
  async analyzeURL(url) {
    try {
      if (!SHIVAXUtils.isValidUrl(url)) return { available: false, error: 'Invalid URL', reason: 'Invalid URL' };
      const serverUrl = await this._findWorkingServer(false);
      if (!serverUrl) return { available: false, error: 'Backend not reachable', reason: 'Backend not reachable' };
      const response = await fetch(serverUrl + '/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url }),
        signal: AbortSignal.timeout(15000)
      });
      if (!response.ok) {
        return { available: false, error: 'Backend error ' + response.status, reason: 'Backend returned status ' + response.status };
      }
      const data = await response.json();
      return Object.assign({ available: true }, data);
    } catch (err) {
      return { available: false, error: err && err.message ? err.message : 'Request failed', reason: 'Backend request failed' };
    }
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = SHIVAXAPI;
}
