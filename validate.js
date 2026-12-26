const dns = require('dns').promises;
const net = require('net');

const blocked = new net.BlockList();
[['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
 ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]
  .forEach(([a, p]) => blocked.addSubnet(a, p, 'ipv4'));

// Returns a public address for the host, or null. IPv6 is allowed only in 2000::/3.
async function publicAddress(host) {
  const list = await dns.lookup(host.replace(/^\[|\]$/g, ''), { all: true });
  const ok = list.every(({ address, family }) =>
    family === 4 ? !blocked.check(address, 'ipv4') : /^[23]/.test(address) && !address.startsWith('2002:'));
  return ok && list.length ? list[0].address : null;
}

async function validateAnalyzeInput(req, res, next) {
  const { url } = req.body || {};
  if (!url || typeof url !== 'string' || url.length > 2048) {
    return res.status(400).json({ error: 'A URL of up to 2048 characters is required' });
  }
  try {
    const parsed = new URL(url);
    if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('protocol');
    if (!(await publicAddress(parsed.hostname))) throw new Error('private');
  } catch {
    return res.status(400).json({ error: 'URL is invalid or not publicly reachable' });
  }
  next();
}

module.exports = { validateAnalyzeInput, publicAddress };
