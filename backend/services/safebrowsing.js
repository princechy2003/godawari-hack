// Optional Google Safe Browsing lookup. Only active when SAFE_BROWSING_API_KEY is set.
const { fetchWithTimeout } = require('./net.js');

async function checkSafeBrowsing(url, options) {
  options = options || {};
  const key = options.apiKey || process.env.SAFE_BROWSING_API_KEY;
  if (!key) {
    return { available: false, listed: false, reason: 'Not configured (SAFE_BROWSING_API_KEY is not set)' };
  }
  try {
    const response = await fetchWithTimeout('https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(key), {
      method: 'POST',
      timeoutMs: options.timeoutMs || 6000,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'shivax-intent-firewall', clientVersion: '0.1.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url: url }]
        }
      })
    });
    if (!response.ok) {
      return { available: false, listed: false, reason: 'Safe Browsing returned status ' + response.status };
    }
    const data = await response.json();
    const matches = Array.isArray(data.matches) ? data.matches : [];
    return {
      available: true,
      listed: matches.length > 0,
      threats: matches.map(function (m) { return { threatType: m.threatType, platformType: m.platformType }; }),
      note: 'Absence from this list does not mean the site is safe.'
    };
  } catch (err) {
    return { available: false, listed: false, reason: 'Safe Browsing request failed' };
  }
}

module.exports = { checkSafeBrowsing };
