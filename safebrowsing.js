const fetch = require('node-fetch');

const SAFE_BROWSING_API = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';

async function checkSafeBrowsing(url) {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_KEY;
  if (!apiKey) {
    return { available: false, reason: 'GOOGLE_SAFE_BROWSING_KEY not set in .env', listed: false };
  }

  try {
    const body = {
      client: { clientId: 'trustlens', clientVersion: '2.0.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url }]
      }
    };

    const response = await fetch(`${SAFE_BROWSING_API}?key=${apiKey}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      timeout: 5000
    });

    if (!response.ok) {
      return { available: false, reason: 'API returned ' + response.status, listed: false };
    }

    const data = await response.json();
    const matches = data.matches || [];

    if (matches.length === 0) {
      return { available: true, listed: false };
    }

    return {
      available: true,
      listed: true,
      threats: matches.map(m => ({
        type: m.threatType,
        platform: m.platformType,
        confidence: m.threatEntryType
      }))
    };
  } catch (err) {
    return { available: false, reason: err.message, listed: false };
  }
}

module.exports = { checkSafeBrowsing };
