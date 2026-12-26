const express = require('express');
const { validateAnalyzeInput } = require('../middleware/validate');
const { checkSafeBrowsing } = require('./safebrowsing');
const { checkPhishTank } = require('./phishtank');
const { checkURLhaus } = require('./urlhaus');
const { checkSSL } = require('./ssl');
const { checkWhois } = require('./whois');
const { checkVirusTotal } = require('./virustotal');

module.exports = function(cache) {
  const router = express.Router();

  router.post('/', validateAnalyzeInput, async (req, res) => {
    try {
      const { url } = req.body;

      const parsed = new URL(url);

      const domain = parsed.hostname;
      const cacheKey = `analyze:${parsed.href}`;
      const cached = cache.get(cacheKey);
      if (cached) {
        return res.json({ ...cached, cached: true });
      }

      // Run all checks in parallel
      const [safeBrowsing, phishTank, urlhaus, ssl, whois, virusTotal] = await Promise.allSettled([
        checkSafeBrowsing(url),
        checkPhishTank(url),
        checkURLhaus(url),
        checkSSL(domain),
        checkWhois(domain),
        checkVirusTotal(domain)
      ]);

      const result = {
        url,
        domain,
        timestamp: Date.now(),
        safeBrowsing: safeBrowsing.status === 'fulfilled' ? safeBrowsing.value : { available: false, reason: 'Check failed' },
        phishTank: phishTank.status === 'fulfilled' ? phishTank.value : { available: false, reason: 'Check failed' },
        urlhaus: urlhaus.status === 'fulfilled' ? urlhaus.value : { available: false, reason: 'Check failed' },
        ssl: ssl.status === 'fulfilled' ? ssl.value : { available: false, reason: 'Check failed' },
        whois: whois.status === 'fulfilled' ? whois.value : { available: false, reason: 'Check failed' },
        virusTotal: virusTotal.status === 'fulfilled' ? virusTotal.value : { available: false, reason: 'Check failed' }
      };

      // Cache for 1 hour, but not results where a check failed
      const failed = Object.values(result).some(v => v && v.reason === 'Check failed');
      if (!failed) cache.set(cacheKey, result, 60 * 60 * 1000);

      res.json(result);
    } catch (err) {
      console.error('Analyze error:', err.message);
      res.status(500).json({ error: 'Analysis failed' });
    }
  });

  // Status endpoint - shows which services are configured
  router.get('/status', (req, res) => {
    res.json({
      services: {
        safeBrowsing: !!process.env.GOOGLE_SAFE_BROWSING_KEY,
        phishTank: !!process.env.PHISHTANK_API_KEY,
        urlhaus: true, // No key required
        virusTotal: !!process.env.VIRUSTOTAL_API_KEY,
        ssl: true, // Uses native TLS
        whois: true // Uses whoiser module
      }
    });
  });

  return router;
};
