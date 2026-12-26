const fetch = require('node-fetch');

// Single-URL lookup. New PhishTank registrations are closed, so most people have no key.
async function checkPhishTank(url) {
  const apiKey = process.env.PHISHTANK_API_KEY;
  if (!apiKey) return { available: false, reason: 'API key not configured' };

  try {
    const response = await fetch('https://checkurl.phishtank.com/checkurl/', {
      method: 'POST',
      headers: { 'User-Agent': 'phishtank/trustlens' },
      body: new URLSearchParams({ url, format: 'json', app_key: apiKey }),
      timeout: 8000
    });
    if (!response.ok) return { available: false, reason: 'API error' };
    const r = (await response.json()).results || {};
    const yes = v => v === true || v === 'y' || v === 'true';
    return { listed: yes(r.in_database) && yes(r.valid), verified: yes(r.verified), phishId: r.phish_id };
  } catch (err) {
    return { available: false, reason: err.message };
  }
}

module.exports = { checkPhishTank };
