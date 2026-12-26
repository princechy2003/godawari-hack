// SHIVAX optional backend.
// Provides supplemental intelligence that the extension cannot gather locally:
// RDAP registration data, TLS certificate details, redirect chains and optional
// Safe Browsing. The extension works without this server.
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const { validateAnalyzeRequest } = require('./middleware/validate');
const { TTLCache } = require('./cache/cache');
const { lookupRdap } = require('./services/rdap');
const { inspectTls } = require('./services/tls');
const { analyzeRedirects } = require('./services/redirects');
const { checkSafeBrowsing } = require('./services/safebrowsing');

const VERSION = '0.1.0';

function createApp(options) {
  options = options || {};
  const app = express();
  const cache = options.cache || new TTLCache({
    ttlMs: Number(process.env.CACHE_TTL_MS || 300000),
    maxEntries: 500
  });
  const services = Object.assign({
    lookupRdap: lookupRdap,
    inspectTls: inspectTls,
    analyzeRedirects: analyzeRedirects,
    checkSafeBrowsing: checkSafeBrowsing
  }, options.services || {});
  const requestTimeoutMs = Number(process.env.REQUEST_TIMEOUT_MS || 6000);

  app.disable('x-powered-by');
  app.use(helmet());
  app.use(express.json({ limit: '4kb' }));

  const extraOrigins = String(process.env.ALLOWED_ORIGINS || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
  app.use(cors({
    origin: function (origin, callback) {
      // Tools without an Origin header (curl, tests) and browser extensions are allowed.
      if (!origin || origin.indexOf('chrome-extension://') === 0 || origin.indexOf('moz-extension://') === 0 || extraOrigins.indexOf(origin) !== -1) {
        return callback(null, true);
      }
      return callback(null, false);
    },
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type']
  }));

  const limiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Try again in a minute.' }
  });

  app.get('/health', function (req, res) {
    res.json({ status: 'ok', service: 'shivax', version: VERSION, time: new Date().toISOString() });
  });

  app.post('/api/analyze', limiter, validateAnalyzeRequest({ skipDnsCheck: options.skipDnsCheck === true }), async function (req, res) {
    const target = req.target;
    const cacheKey = target.url;
    const cached = cache.get(cacheKey);
    if (cached) {
      return res.json(Object.assign({}, cached, { cached: true }));
    }

    const tasks = [
      Promise.resolve().then(function () { return services.lookupRdap(target.hostname, { timeoutMs: requestTimeoutMs }); }),
      Promise.resolve().then(function () { return services.inspectTls(target.hostname, { timeoutMs: requestTimeoutMs }); }),
      Promise.resolve().then(function () { return services.analyzeRedirects(target.url, { timeoutMs: requestTimeoutMs }); }),
      Promise.resolve().then(function () { return services.checkSafeBrowsing(target.url, { timeoutMs: requestTimeoutMs }); })
    ];
    const settled = await Promise.allSettled(tasks);
    function value(i, name) {
      if (settled[i].status === 'fulfilled' && settled[i].value) return settled[i].value;
      return { available: false, reason: name + ' check failed' };
    }
    const payload = {
      available: true,
      url: target.url,
      hostname: target.hostname,
      rdap: value(0, 'RDAP'),
      tls: value(1, 'TLS'),
      redirects: value(2, 'Redirect'),
      safeBrowsing: value(3, 'Safe Browsing'),
      checkedAt: new Date().toISOString(),
      cached: false,
      note: 'Supplemental observations only. Unknown or unavailable results are reported as such.'
    };
    cache.set(cacheKey, payload);
    return res.json(payload);
  });

  app.use(function (req, res) {
    res.status(404).json({ error: 'Not found' });
  });

  // eslint-disable-next-line no-unused-vars
  app.use(function (err, req, res, next) {
    if (err && err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request body is too large' });
    }
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Request body is not valid JSON' });
    }
    return res.status(500).json({ error: 'Unexpected server error' });
  });

  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  createApp().listen(port, function () {
    console.log('SHIVAX optional backend listening on port ' + port);
  });
}

module.exports = { createApp, VERSION };
