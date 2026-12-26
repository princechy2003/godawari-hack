// Redirect chain analysis (optional intelligence).
// Follows a small number of redirects without reading page bodies.
const { fetchWithTimeout, safeRootDomain } = require('./net.js');

async function analyzeRedirects(url, options) {
  options = options || {};
  const timeoutMs = Number(options.timeoutMs || 6000);
  const maxHops = Number(options.maxHops || 5);
  const chain = [];
  let current = url;
  let error = null;

  for (let hop = 0; hop <= maxHops; hop++) {
    let response;
    try {
      response = await fetchWithTimeout(current, {
        method: 'GET',
        redirect: 'manual',
        timeoutMs: timeoutMs,
        headers: { 'User-Agent': 'SHIVAX-Backend/0.1 (redirect observation)' }
      });
    } catch (err) {
      error = err && err.name === 'AbortError' ? 'Request timed out' : 'Request failed';
      break;
    }
    // Do not download the body; only status and headers matter.
    try { if (response.body && response.body.cancel) await response.body.cancel(); } catch (e) {}
    chain.push({ url: current, status: response.status });
    const location = response.headers.get('location');
    if (response.status >= 300 && response.status < 400 && location) {
      if (hop === maxHops) {
        error = 'Too many redirects (limit ' + maxHops + ')';
        break;
      }
      try {
        const next = new URL(location, current).href;
        if (next === current) break;
        current = next;
      } catch (e) {
        error = 'Redirect target was not a valid URL';
        break;
      }
    } else {
      break;
    }
  }

  if (!chain.length) {
    return { available: false, reason: error || 'Redirect check failed' };
  }

  const first = new URL(chain[0].url);
  const last = new URL(chain[chain.length - 1].url);
  const firstRoot = safeRootDomain(first.hostname);
  const lastRoot = safeRootDomain(last.hostname);
  const crossDomain = firstRoot !== lastRoot;
  let httpsDowngrade = false;
  for (let i = 1; i < chain.length; i++) {
    if (new URL(chain[i - 1].url).protocol === 'https:' && new URL(chain[i].url).protocol === 'http:') httpsDowngrade = true;
  }

  return {
    available: true,
    hops: chain.length - 1,
    chain: chain,
    finalUrl: last.href,
    finalHostname: last.hostname,
    crossDomain: crossDomain,
    httpsDowngrade: httpsDowngrade,
    error: error,
    note: 'The backend followed redirects from its own network. Your browser may receive a different response.'
  };
}

module.exports = { analyzeRedirects };
