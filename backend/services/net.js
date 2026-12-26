// Shared network helpers for backend services.
async function fetchWithTimeout(url, options) {
  options = options || {};
  const controller = new AbortController();
  const timeoutMs = Number(options.timeoutMs || 6000);
  const timer = setTimeout(function () { controller.abort(); }, timeoutMs);
  try {
    return await fetch(url, {
      method: options.method || 'GET',
      headers: options.headers || {},
      body: options.body,
      redirect: options.redirect || 'follow',
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
}

function safeRootDomain(hostname) {
  try {
    const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
    if (!h || /^[\d.]+$/.test(h) || h.indexOf(':') !== -1) return '';
    // Local copy of the root-domain rule (engine/utils.js is usable from Node).
    if (typeof SHIVAXUtils !== 'undefined') return SHIVAXUtils.getRootDomain(h);
    const parts = h.split('.');
    const two = parts.slice(-2).join('.');
    const multi = /^(co|com|org|net|gov|edu|ac|mil|gob|nic)\.[a-z]{2}$/.test(two);
    return parts.slice(-(multi ? 3 : 2)).join('.');
  } catch (e) {
    return '';
  }
}

module.exports = { fetchWithTimeout, safeRootDomain };
