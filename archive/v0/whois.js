let whoiser;
try {
  whoiser = require('whoiser');
} catch {
  whoiser = null;
}

async function checkWhois(domain) {
  if (!whoiser) {
    return { available: false, reason: 'WHOIS module not installed' };
  }

  try {
    const result = await whoiser.domain(domain, { follow: 1, timeout: 8000 });

    // whoiser returns an object keyed by WHOIS server
    const keys = Object.keys(result);
    if (keys.length === 0) {
      return { available: false, reason: 'No WHOIS data found' };
    }

    const data = result[keys[0]];
    if (!data) {
      return { available: false, reason: 'No WHOIS data found' };
    }

    const creationDate = data['Created Date'] || data['Creation Date'] || data['Registered On'];
    const registrar = data['Registrar'] || data['Registrant Organization'] || 'Unknown';
    const registrantCountry = data['Registrant Country'] || data['Country'] || '';

    let ageDays = null;
    let ageYears = null;
    if (creationDate) {
      const created = new Date(creationDate);
      if (!isNaN(created.getTime())) {
        ageDays = Math.floor((Date.now() - created.getTime()) / (1000 * 60 * 60 * 24));
        ageYears = (ageDays / 365).toFixed(1);
      }
    }

    // Check for privacy protection
    const registrant = JSON.stringify(data).toLowerCase();
    const hasPrivacy = registrant.includes('privacy') ||
                       registrant.includes('whoisguard') ||
                       registrant.includes('domains by proxy') ||
                       registrant.includes('contactprivacy');

    return {
      available: true,
      creationDate: creationDate || null,
      ageDays,
      ageYears: ageYears ? parseFloat(ageYears) : null,
      registrar: typeof registrar === 'string' ? registrar : JSON.stringify(registrar),
      registrantCountry,
      hasPrivacyProtection: hasPrivacy,
      raw: undefined // never send raw WHOIS to extension
    };
  } catch (err) {
    return { available: false, reason: err.message };
  }
}

module.exports = { checkWhois };
