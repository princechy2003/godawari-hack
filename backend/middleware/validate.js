// Request validation and SSRF protection for the SHIVAX backend.
// The backend never fetches arbitrary private or internal addresses.
const dns = require('dns').promises;
const net = require('net');

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.azure.internal'
]);

function ipv4ToInt(ip) {
  return ip.split('.').reduce(function (acc, part) { return (acc << 8) + Number(part); }, 0) >>> 0;
}

function isPrivateIPv4(ip) {
  const n = ipv4ToInt(ip);
  const ranges = [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
    ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
    ['224.0.0.0', 4], ['240.0.0.0', 4]
  ];
  return ranges.some(function (range) {
    const base = ipv4ToInt(range[0]);
    const mask = range[1] === 0 ? 0 : (0xFFFFFFFF << (32 - range[1])) >>> 0;
    return (n & mask) === (base & mask);
  });
}

function isPrivateIPv6(ip) {
  const s = ip.toLowerCase();
  if (s === '::' || s === '::1') return true;
  if (s.indexOf('::ffff:') === 0) {
    const rest = s.slice(7);
    if (net.isIPv4(rest)) return isPrivateIPv4(rest);
    // WHATWG URL normalizes IPv4-mapped addresses to hex, e.g. [::ffff:7f00:1].
    const parts = rest.split(':');
    if (parts.length === 2) {
      const hi = parseInt(parts[0], 16);
      const lo = parseInt(parts[1], 16);
      if (!isNaN(hi) && !isNaN(lo)) {
        return isPrivateIPv4([(hi >> 8) & 255, hi & 255, (lo >> 8) & 255, lo & 255].join('.'));
      }
    }
    return true;
  }
  if (/^f[cd]/.test(s)) return true; // unique local fc00::/7
  if (/^fe[89ab]/.test(s)) return true; // link local fe80::/10
  if (/^ff/.test(s)) return true; // multicast
  return false;
}

function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);
  if (net.isIPv6(ip)) return isPrivateIPv6(ip);
  return true;
}

// Returns { ok: true, url, hostname } or { ok: false, status, error }.
async function inspectUrl(rawUrl, options) {
  options = options || {};
  if (typeof rawUrl !== 'string') return { ok: false, status: 400, error: 'URL must be a string' };
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return { ok: false, status: 400, error: 'URL length is invalid' };

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (e) {
    return { ok: false, status: 400, error: 'URL is not valid' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, status: 400, error: 'Only http and https URLs are supported' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, status: 400, error: 'URLs with embedded credentials are rejected' };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!hostname) return { ok: false, status: 400, error: 'URL hostname is missing' };
  if (BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.localhost') || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    return { ok: false, status: 400, error: 'Local and internal hostnames are not allowed' };
  }

  // If the hostname is a literal IP, check it directly.
  const literal = net.isIP(hostname);
  if (literal) {
    if (isPrivateAddress(hostname)) return { ok: false, status: 400, error: 'Private and reserved IP addresses are not allowed' };
  } else {
    // Resolve the hostname and reject any private resolved address (DNS rebinding guard).
    if (options.skipDnsCheck !== true) {
      try {
        const records = await dns.lookup(hostname, { all: true, verbatim: true });
        if (!records || !records.length) return { ok: false, status: 400, error: 'Hostname did not resolve' };
        for (const record of records) {
          if (isPrivateAddress(record.address)) {
            return { ok: false, status: 400, error: 'Hostname resolves to a private address' };
          }
        }
      } catch (e) {
        return { ok: false, status: 400, error: 'Hostname could not be resolved' };
      }
    }
  }

  return { ok: true, url: parsed.href, hostname: hostname, parsed: parsed };
}

// Express middleware: validates req.body.url and stores req.target.
function validateAnalyzeRequest(options) {
  return async function (req, res, next) {
    try {
      if (!req.body || typeof req.body !== 'object') {
        return res.status(400).json({ error: 'Request body must be JSON with a url field' });
      }
      const result = await inspectUrl(req.body.url, options);
      if (!result.ok) return res.status(result.status).json({ error: result.error });
      req.target = { url: result.url, hostname: result.hostname, parsed: result.parsed };
      return next();
    } catch (e) {
      return res.status(400).json({ error: 'Invalid request' });
    }
  };
}

module.exports = { inspectUrl, validateAnalyzeRequest, isPrivateAddress };
