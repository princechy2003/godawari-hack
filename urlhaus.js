const fetch = require('node-fetch');

const URLHAUS_API = 'https://urlhaus-api.abuse.ch/v1/';

async function checkURLhaus(url) {
  const key = process.env.URLHAUS_AUTH_KEY;
  if (!key) return { available: false, reason: 'URLHAUS_AUTH_KEY not set' };

  try {
    const response = await fetch(`${URLHAUS_API}url/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Auth-Key': key },
      body: `url=${encodeURIComponent(url)}`,
      timeout: 8000
    });

    if (!response.ok) {
      return { available: false, reason: 'API error' };
    }

    const data = await response.json();

    if (data.query_status === 'no_results') {
      return { listed: false };
    }

    if (data.query_status === 'ok' && data.urls && data.urls.length > 0) {
      const entry = data.urls[0];
      return {
        listed: true,
        threat: entry.threat || 'malware',
        tags: entry.tags || [],
        dateAdded: entry.date_added,
        status: entry.status,
        userAgent: entry.user_agent
      };
    }

    return { available: false, reason: 'Unexpected response: ' + data.query_status };
  } catch (err) {
    return { available: false, reason: err.message };
  }
}

module.exports = { checkURLhaus };
