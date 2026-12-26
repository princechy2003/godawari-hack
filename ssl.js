const tls = require('tls');
const { publicAddress } = require('../middleware/validate');

async function checkSSL(domain) {
  // connect to the address that was checked, so DNS cannot switch it afterwards
  const address = await publicAddress(domain).catch(() => null);
  if (!address) return { available: false, reason: 'Host is not publicly reachable' };
  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      resolve({ available: false, reason: 'Connection timeout' });
    }, 8000);

    try {
      const options = {
        host: address,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: 5000
      };

      const socket = tls.connect(options, () => {
        const cert = socket.getPeerCertificate();
        clearTimeout(timeout);

        if (!cert || !cert.subject) {
          socket.destroy();
          return resolve({ valid: false, reason: 'No certificate presented' });
        }

        const now = new Date();
        const expiry = new Date(cert.valid_to);
        const issued = new Date(cert.valid_from);
        const daysLeft = Math.floor((expiry - now) / (1000 * 60 * 60 * 24));
        const domainAgeDays = Math.floor((now - issued) / (1000 * 60 * 60 * 24));

        // Check for hostname mismatch
        const hostnameMatch = !tls.checkServerIdentity(domain, cert);

        // Determine issuer trust
        const issuer = cert.issuer ? (cert.issuer.O || cert.issuer.CN || 'Unknown') : 'Unknown';
        const isSelfSigned = socket.authorizationError === 'DEPTH_ZERO_SELF_SIGNED_CERT';
        const authorized = socket.authorized;
        const protocol = socket.getProtocol();
        const isExpired = expiry < now;
        const isNotYetValid = issued > now;

        // Check for weak signature
        const sigAlg = cert.sigAlg || '';

        socket.destroy();

        resolve({
          available: true,
          valid: authorized && !isExpired && !isNotYetValid && hostnameMatch,
          authorized,
          issuer,
          subject: cert.subject ? cert.subject.CN : domain,
          issued: cert.valid_from,
          expiry: cert.valid_to,
          daysLeft,
          isExpired,
          isNotYetValid,
          isSelfSigned,
          hostnameMatch,
          serialNumber: cert.serialNumber,
          fingerprint: cert.fingerprint,
          sigAlg,
          protocol
        });
      });

      socket.on('error', (err) => {
        clearTimeout(timeout);
        resolve({ available: false, reason: err.message });
      });

      socket.on('timeout', () => {
        clearTimeout(timeout);
        socket.destroy();
        resolve({ available: false, reason: 'Connection timeout' });
      });
    } catch (err) {
      clearTimeout(timeout);
      resolve({ available: false, reason: err.message });
    }
  });
}

module.exports = { checkSSL };
