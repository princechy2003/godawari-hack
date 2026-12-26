// TLS certificate inspection (optional intelligence).
// Opens a short-lived TLS connection and reads the presented certificate.
// It does not send any HTTP request and does not mark a site as safe.
const tls = require('tls');
const net = require('net');

function normalizeName(name) {
  return String(name || '').trim().toLowerCase().replace(/\.$/, '');
}

function matchesPattern(host, pattern) {
  const h = normalizeName(host);
  const p = normalizeName(pattern);
  if (!h || !p) return false;
  if (p === h) return true;
  if (p.indexOf('*.') === 0) {
    const suffix = p.slice(1); // '.example.com'
    if (!h.endsWith(suffix)) return false;
    const left = h.slice(0, h.length - suffix.length);
    return left.length > 0 && left.indexOf('.') === -1;
  }
  return false;
}

function hostnameMatches(hostname, cert) {
  const host = normalizeName(hostname);
  if (!cert) return false;
  const alt = String(cert.subjectaltname || '');
  const dnsNames = alt.split(',').map(function (part) {
    const s = part.trim();
    return s.toUpperCase().indexOf('DNS:') === 0 ? s.slice(4).trim() : null;
  }).filter(Boolean);
  if (dnsNames.some(function (name) { return matchesPattern(host, name); })) return true;
  const cn = cert.subject && cert.subject.CN;
  if (cn && matchesPattern(host, cn)) return true;
  // IP address certificate: compare against IP SAN entries.
  if (net.isIP(host) && alt.toUpperCase().indexOf('IP ADDRESS:') !== -1) {
    const ips = alt.split(',').map(function (part) {
      const s = part.trim();
      return s.toUpperCase().indexOf('IP ADDRESS:') === 0 ? s.slice(11).trim() : null;
    }).filter(Boolean);
    return ips.indexOf(host) !== -1;
  }
  return false;
}

function inspectTls(hostname, options) {
  options = options || {};
  const host = normalizeName(hostname).replace(/^\[|\]$/g, '');
  const port = Number(options.port || 443);
  const timeoutMs = Number(options.timeoutMs || 6000);
  const isIp = !!net.isIP(host);

  return new Promise(function (resolve) {
    let settled = false;
    function finish(result) {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch (e) {}
      resolve(result);
    }

    let socket;
    try {
      socket = tls.connect({
        host: host,
        port: port,
        servername: isIp ? undefined : host,
        rejectUnauthorized: false,
        timeout: timeoutMs
      }, function () {
        const cert = socket.getPeerCertificate(true);
        if (!cert || !cert.valid_to) {
          return finish({ available: false, reason: 'No certificate was presented' });
        }
        const validFrom = Date.parse(cert.valid_from);
        const validTo = Date.parse(cert.valid_to);
        const now = Date.now();
        const daysLeft = isNaN(validTo) ? null : Math.round((validTo - now) / 86400000);
        const issuer = (cert.issuer && (cert.issuer.O || cert.issuer.CN)) || 'Unknown';
        finish({
          available: true,
          valid: !!socket.authorized && !isNaN(validTo) && validTo > now && (!validFrom || validFrom <= now),
          authorized: !!socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
          hostnameMatch: hostnameMatches(host, cert),
          issuer: String(issuer),
          subject: (cert.subject && (cert.subject.CN || cert.subject.O)) || null,
          validFrom: isNaN(validFrom) ? null : new Date(validFrom).toISOString(),
          validTo: isNaN(validTo) ? null : new Date(validTo).toISOString(),
          daysLeft: daysLeft,
          protocol: socket.getProtocol ? socket.getProtocol() : null,
          selfSigned: !!(cert.issuer && cert.subject && JSON.stringify(cert.issuer) === JSON.stringify(cert.subject)),
          note: 'A valid certificate only shows the connection is encrypted. It does not show the site is honest.'
        });
      });
    } catch (err) {
      return finish({ available: false, reason: 'TLS connection failed' });
    }

    socket.on('timeout', function () { finish({ available: false, reason: 'TLS connection timed out' }); });
    socket.on('error', function (err) {
      const code = err && err.code ? ' (' + err.code + ')' : '';
      finish({ available: false, reason: 'TLS connection failed' + code });
    });
  });
}

module.exports = { inspectTls, hostnameMatches, matchesPattern };
