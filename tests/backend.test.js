// Optional backend tests: request validation and SSRF guard, health contract,
// analysis aggregation, caching, service failure handling and helper logic.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const { createApp } = require('../backend/server.js');
const { inspectUrl } = require('../backend/middleware/validate.js');
const { TTLCache } = require('../backend/cache/cache.js');
const { hostnameMatches, matchesPattern } = require('../backend/services/tls.js');
const { inspectTls } = require('../backend/services/tls.js');
const { analyzeRedirects } = require('../backend/services/redirects.js');
const { checkSafeBrowsing } = require('../backend/services/safebrowsing.js');
const { findEvent, findRegistrar, hasRedactedRegistrant } = require('../backend/services/rdap.js');

function listen(app) {
  return new Promise(function (resolve) {
    const server = app.listen(0, '127.0.0.1', function () {
      resolve({ server: server, port: server.address().port });
    });
  });
}
function close(server) {
  return new Promise(function (resolve) { server.close(resolve); });
}

function stubServices(calls) {
  return {
    lookupRdap: async function (host) {
      calls.rdap++;
      return { available: true, source: 'rdap.org', domain: host, ageDays: 3, registrar: 'Test Registrar', hasPrivacyProtection: true };
    },
    inspectTls: async function (host) {
      calls.tls++;
      return { available: true, valid: true, hostnameMatch: true, issuer: 'Test CA', daysLeft: 60 };
    },
    analyzeRedirects: async function (url) {
      calls.redirects++;
      return { available: true, hops: 0, crossDomain: false, httpsDowngrade: false, chain: [{ url: url, status: 200 }] };
    },
    checkSafeBrowsing: async function () {
      calls.sb++;
      return { available: false, listed: false, reason: 'Not configured (SAFE_BROWSING_API_KEY is not set)' };
    }
  };
}

test('URL validation: only public http(s) URLs are accepted (SSRF guard)', async function () {
  const blocked = [
    'http://localhost/', 'http://localhost:3000/health', 'http://127.0.0.1/', 'http://127.0.0.2/',
    'http://10.0.0.1/', 'http://172.16.5.4/', 'http://172.31.255.255/', 'http://192.168.1.1/',
    'http://100.64.0.1/', 'http://169.254.169.254/latest/meta-data', 'http://0.0.0.0/',
    'http://[::1]/', 'http://[::]/', 'http://[fc00::1]/', 'http://[fe80::1]/', 'http://[::ffff:127.0.0.1]/',
    'http://metadata.google.internal/', 'http://printer.local/', 'http://foo.internal/',
    'file:///etc/passwd', 'ftp://example.com/', 'javascript:alert(1)', 'data:text/html,hi',
    'https://user:pass@example.com/', 'not a url', '', 'https://example.com/' + 'a'.repeat(2100)
  ];
  for (const url of blocked) {
    const res = await inspectUrl(url, { skipDnsCheck: true });
    assert.equal(res.ok, false, 'should reject: ' + url.slice(0, 60));
    assert.equal(res.status, 400);
    assert.ok(res.error);
  }
  const publicIp = await inspectUrl('https://93.184.216.34/login', { skipDnsCheck: true });
  assert.equal(publicIp.ok, true);
  assert.equal(publicIp.hostname, '93.184.216.34');
  const domain = await inspectUrl('https://example.com/path?q=1', { skipDnsCheck: true });
  assert.equal(domain.ok, true);
  assert.equal(domain.url, 'https://example.com/path?q=1');
  const notString = await inspectUrl({ url: 'https://example.com' }, { skipDnsCheck: true });
  assert.equal(notString.ok, false);
  // DNS guard resolves names and rejects private answers (localhost names are blocked before DNS).
  const dnsBlocked = await inspectUrl('http://localhost.example.com/', {});
  assert.equal(dnsBlocked.ok, false);
});

test('cache: TTL expiry and max entries', async function () {
  const cache = new TTLCache({ ttlMs: 25, maxEntries: 2 });
  cache.set('a', { v: 1 });
  cache.set('b', { v: 2 });
  assert.deepEqual(cache.get('a'), { v: 1 });
  cache.set('c', { v: 3 });
  assert.equal(cache.size, 2);
  assert.equal(cache.get('b'), null, 'least recently used entry is evicted');
  assert.deepEqual(cache.get('a'), { v: 1 });
  await new Promise(function (r) { setTimeout(r, 45); });
  assert.equal(cache.get('a'), null, 'expired entries are dropped');
});

test('TLS helpers: wildcard matching and hostname checks', function () {
  assert.equal(matchesPattern('a.example.com', '*.example.com'), true);
  assert.equal(matchesPattern('example.com', '*.example.com'), false);
  assert.equal(matchesPattern('a.b.example.com', '*.example.com'), false);
  assert.equal(matchesPattern('EXAMPLE.COM.', 'example.com'), true);
  assert.equal(hostnameMatches('wallet.example.com', { subjectaltname: 'DNS:*.example.com, DNS:example.org' }), true);
  assert.equal(hostnameMatches('example.org', { subjectaltname: 'DNS:*.example.com, DNS:example.org' }), true);
  assert.equal(hostnameMatches('evil-example.org', { subjectaltname: 'DNS:*.example.com, DNS:example.org' }), false);
  assert.equal(hostnameMatches('example.net', { subjectaltname: 'DNS:*.example.com', subject: { CN: 'example.com' } }), false);
  assert.equal(hostnameMatches('bank.example.com', { subject: { CN: 'bank.example.com' } }), true);
  // An IP host needs an IP SAN, a DNS wildcard never matches it.
  assert.equal(hostnameMatches('93.184.216.34', { subjectaltname: 'DNS:*.example.com' }), false);
  assert.equal(hostnameMatches('93.184.216.34', { subjectaltname: 'IP Address:93.184.216.34' }), true);
});

test('RDAP helpers parse events, registrars and redacted registrants', function () {
  const events = [{ eventAction: 'registration', eventDate: '2020-01-02T00:00:00Z' }, { eventAction: 'expiration', eventDate: '2030-01-02T00:00:00Z' }];
  assert.equal(findEvent(events, 'registration'), Date.parse('2020-01-02T00:00:00Z'));
  assert.equal(findEvent(events, 'expiration'), Date.parse('2030-01-02T00:00:00Z'));
  assert.equal(findEvent(events, 'last changed'), null);
  const entities = [
    { roles: ['registrar'], vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Example Registrar Inc.']]] },
    { roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'REDACTED FOR PRIVACY']]] }
  ];
  assert.equal(findRegistrar(entities), 'Example Registrar Inc.');
  assert.equal(hasRedactedRegistrant(entities), true);
  assert.equal(hasRedactedRegistrant([{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Jane Doe']]] }]), false);
  assert.equal(hasRedactedRegistrant([{ roles: ['registrar'] }]), null);
});

test('redirect analysis follows a real local redirect chain and detects cross-domain', async function () {
  let baseB = '';
  const serverB = http.createServer(function (req, res) {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('final page body that must not be stored');
  });
  // A different hostname gives a different registrable domain for the cross-domain check.
  await new Promise(function (r) { serverB.listen(0, r); });
  baseB = 'http://localhost:' + serverB.address().port;
  const serverA = http.createServer(function (req, res) {
    if (req.url === '/start') { res.writeHead(302, { Location: baseB + '/final' }); res.end(); return; }
    if (req.url === '/loop') { res.writeHead(302, { Location: '/loop2' }); res.end(); return; }
    if (req.url === '/loop2') { res.writeHead(302, { Location: '/loop' }); res.end(); return; }
    if (req.url === '/same') { res.writeHead(302, { Location: '/done' }); res.end(); return; }
    res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('ok');
  });
  await new Promise(function (r) { serverA.listen(0, '127.0.0.1', r); });
  const baseA = 'http://127.0.0.1:' + serverA.address().port;
  try {
    const cross = await analyzeRedirects(baseA + '/start', { timeoutMs: 4000, maxHops: 5 });
    assert.equal(cross.available, true);
    assert.equal(cross.hops, 1);
    assert.equal(cross.chain.length, 2);
    assert.equal(cross.crossDomain, true);
    assert.equal(cross.httpsDowngrade, false);
    assert.equal(cross.finalHostname, 'localhost');
    assert.ok(!JSON.stringify(cross).includes('final page body'), 'redirect check does not store page bodies');

    const same = await analyzeRedirects(baseA + '/same', { timeoutMs: 4000, maxHops: 5 });
    assert.equal(same.hops, 1);
    assert.equal(same.crossDomain, false);

    const loop = await analyzeRedirects(baseA + '/loop', { timeoutMs: 4000, maxHops: 2 });
    assert.equal(loop.available, true);
    assert.equal(loop.hops, 2);
    assert.match(loop.error, /Too many redirects/);
  } finally {
    await close(serverA);
    await close(serverB);
  }
});

test('Safe Browsing is reported as unknown when no key is configured', async function () {
  const old = process.env.SAFE_BROWSING_API_KEY;
  delete process.env.SAFE_BROWSING_API_KEY;
  try {
    const res = await checkSafeBrowsing('https://example.com/', {});
    assert.equal(res.available, false);
    assert.equal(res.listed, false);
    assert.match(res.reason, /Not configured/);
  } finally {
    if (old !== undefined) process.env.SAFE_BROWSING_API_KEY = old;
  }
});

test('TLS inspection reports unavailable for a closed port instead of guessing', async function () {
  const res = await inspectTls('127.0.0.1', { port: 1, timeoutMs: 1500 });
  assert.equal(res.available, false);
  assert.ok(res.reason);
});

test('server: health contract, analyze aggregation, caching, error handling and CORS', async function () {
  const calls = { rdap: 0, tls: 0, redirects: 0, sb: 0 };
  const app = createApp({ skipDnsCheck: true, services: stubServices(calls) });
  const { server, port } = await listen(app);
  const base = 'http://127.0.0.1:' + port;
  try {
    const health = await fetch(base + '/health');
    assert.equal(health.status, 200);
    const h = await health.json();
    assert.equal(h.status, 'ok');
    assert.equal(h.service, 'shivax');
    assert.ok(h.version);

    const noBody = await fetch(base + '/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(noBody.status, 400);
    const ssrf = await fetch(base + '/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'http://127.0.0.1:3000/health' }) });
    assert.equal(ssrf.status, 400);
    assert.match((await ssrf.json()).error, /Private and reserved|Local and internal/);
    const badJson = await fetch(base + '/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{oops' });
    assert.equal(badJson.status, 400);
    const tooBig = await fetch(base + '/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'https://example.com/' + 'a'.repeat(5000) }) });
    assert.equal(tooBig.status, 413);
    const notFound = await fetch(base + '/nope');
    assert.equal(notFound.status, 404);
    assert.equal(notFound.headers.get('x-powered-by'), null);
    assert.equal(notFound.headers.get('x-content-type-options'), 'nosniff');

    const target = 'https://93.184.216.34/login';
    const first = await fetch(base + '/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: target }) });
    assert.equal(first.status, 200);
    const data = await first.json();
    assert.equal(data.available, true);
    assert.equal(data.hostname, '93.184.216.34');
    assert.equal(data.rdap.available, true);
    assert.equal(data.rdap.ageDays, 3);
    assert.equal(data.tls.valid, true);
    assert.equal(data.redirects.hops, 0);
    assert.equal(data.safeBrowsing.available, false);
    assert.equal(data.safeBrowsing.listed, false);
    assert.match(data.safeBrowsing.reason, /Not configured/);
    assert.equal(data.cached, false);
    assert.equal(calls.rdap, 1);
    assert.equal(calls.tls, 1);
    assert.equal(calls.redirects, 1);
    assert.equal(calls.sb, 1);

    const second = await fetch(base + '/api/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: target }) });
    const cached = await second.json();
    assert.equal(cached.cached, true);
    assert.equal(cached.rdap.ageDays, 3);
    assert.equal(calls.rdap, 1, 'second identical request is served from cache');
    assert.equal(calls.tls, 1);

    // Extension origin is allowed; an unrelated web origin is not granted CORS.
    const ext = await fetch(base + '/health', { headers: { Origin: 'chrome-extension://abcdefghijklmnop' } });
    assert.equal(ext.headers.get('access-control-allow-origin'), 'chrome-extension://abcdefghijklmnop');
    const web = await fetch(base + '/health', { headers: { Origin: 'https://evil.example' } });
    assert.equal(web.headers.get('access-control-allow-origin'), null);
  } finally {
    await close(server);
  }
});

test('server: a failing upstream is reported as unavailable, other results still return', async function () {
  const services = stubServices({ rdap: 0, tls: 0, redirects: 0, sb: 0 });
  services.inspectTls = async function () { throw new Error('boom'); };
  services.lookupRdap = async function () { return { available: false, reason: 'RDAP lookup timed out' }; };
  const app = createApp({ skipDnsCheck: true, services: services });
  const { server, port } = await listen(app);
  try {
    const res = await fetch('http://127.0.0.1:' + port + '/api/analyze', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: 'https://93.184.216.34/' })
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.available, true);
    assert.equal(data.rdap.available, false);
    assert.match(data.rdap.reason, /timed out/);
    assert.equal(data.tls.available, false);
    assert.match(data.tls.reason, /failed/);
    assert.equal(data.redirects.available, true, 'other checks still return');
    assert.equal(data.tls.valid, undefined, 'an unavailable result does not claim validity');
  } finally {
    await close(server);
  }
});
