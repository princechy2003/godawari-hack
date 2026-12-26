const fetch = require('node-fetch');

async function checkVirusTotal(domain) {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) {
    return { available: false, reason: 'VIRUSTOTAL_API_KEY not set in .env', listed: false };
  }

  try {
    // VirusTotal API v3 - domain report
    const response = await fetch(`https://www.virustotal.com/api/v3/domains/${domain}`, {
      headers: { 'x-apikey': apiKey },
      timeout: 8000
    });

    if (response.status === 404) {
      return { available: true, listed: false, reason: 'Domain not found in VT database' };
    }

    if (!response.ok) {
      return { available: false, reason: 'API returned ' + response.status, listed: false };
    }

    const data = await response.json();
    const attrs = data.data ? data.data.attributes : {};
    const stats = attrs.last_analysis_stats || {};

    const maliciousCount = stats.malicious || 0;
    const suspiciousCount = stats.suspicious || 0;
    const totalEngines = Object.values(stats).reduce((a, b) => a + b, 0);

    return {
      available: true,
      listed: maliciousCount > 0 || suspiciousCount > 0,
      malicious: maliciousCount,
      suspicious: suspiciousCount,
      totalEngines,
      reputation: attrs.reputation || 0,
      categories: attrs.categories || {},
      creationDate: attrs.creation_date || null
    };
  } catch (err) {
    return { available: false, reason: err.message, listed: false };
  }
}

module.exports = { checkVirusTotal };
