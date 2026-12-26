// RDAP domain registration lookup (optional intelligence).
// Uses the public bootstrap service rdap.org. No API key is required.
const SHIVAXUtils = require('../../engine/utils.js');
const { fetchWithTimeout, safeRootDomain } = require('./net.js');

function findEvent(events, action) {
  if (!Array.isArray(events)) return null;
  const ev = events.find(function (e) { return String(e.eventAction || '').toLowerCase() === action; });
  if (!ev || !ev.eventDate) return null;
  const time = Date.parse(ev.eventDate);
  return isNaN(time) ? null : time;
}

function findRegistrar(entities) {
  if (!Array.isArray(entities)) return null;
  for (const entity of entities) {
    const roles = Array.isArray(entity.roles) ? entity.roles.map(function (r) { return String(r).toLowerCase(); }) : [];
    const vcard = Array.isArray(entity.vcardArray) && entity.vcardArray[1] ? entity.vcardArray[1] : [];
    let name = null;
    vcard.forEach(function (item) {
      if (Array.isArray(item) && item[0] === 'fn' && item[3]) name = String(item[3]);
    });
    if ((roles.indexOf('registrar') !== -1 || (entity.handle && /registrar/i.test(String(entity.handle)))) && name) {
      return name;
    }
    if (entity.entities) {
      const nested = findRegistrar(entity.entities);
      if (nested) return nested;
    }
  }
  return null;
}

function hasRedactedRegistrant(entities) {
  if (!Array.isArray(entities)) return null;
  let sawRegistrant = false;
  for (const entity of entities) {
    const roles = Array.isArray(entity.roles) ? entity.roles.map(function (r) { return String(r).toLowerCase(); }) : [];
    if (roles.indexOf('registrant') !== -1) {
      sawRegistrant = true;
      const vcard = Array.isArray(entity.vcardArray) && entity.vcardArray[1] ? entity.vcardArray[1] : [];
      for (const item of vcard) {
        if (Array.isArray(item) && item[0] === 'fn' && item[3]) {
          const value = String(item[3]);
          if (!/redacted|privacy|proxy|not disclosed|gdpr/i.test(value)) return false;
        }
      }
    }
  }
  return sawRegistrant ? true : null;
}

async function lookupRdap(hostname, options) {
  options = options || {};
  const root = safeRootDomain(hostname);
  if (!root || !/^[a-z0-9.-]+$/.test(root)) {
    return { available: false, reason: 'No registrable domain name' };
  }
  try {
    const response = await fetchWithTimeout('https://rdap.org/domain/' + encodeURIComponent(root), {
      headers: { Accept: 'application/rdap+json, application/json' },
      timeoutMs: options.timeoutMs || 6000
    });
    if (response.status === 404) {
      return { available: false, reason: 'No RDAP record for this domain', domain: root };
    }
    if (!response.ok) {
      return { available: false, reason: 'RDAP service returned status ' + response.status, domain: root };
    }
    const data = await response.json();
    const created = findEvent(data.events, 'registration');
    const expires = findEvent(data.events, 'expiration');
    const changed = findEvent(data.events, 'last changed');
    const now = Date.now();
    return {
      available: true,
      source: 'rdap.org',
      domain: root,
      registrar: findRegistrar(data.entities) || (data.port43 ? String(data.port43) : null),
      createdAt: created ? new Date(created).toISOString() : null,
      ageDays: created ? Math.max(0, Math.round((now - created) / 86400000)) : null,
      expiresAt: expires ? new Date(expires).toISOString() : null,
      expiresInDays: expires ? Math.round((expires - now) / 86400000) : null,
      lastChangedAt: changed ? new Date(changed).toISOString() : null,
      statuses: Array.isArray(data.status) ? data.status.slice(0, 8) : [],
      hasPrivacyProtection: hasRedactedRegistrant(data.entities),
      note: 'Registration age and registrar are observations, not proof of legitimacy or fraud.'
    };
  } catch (err) {
    return { available: false, reason: err && err.name === 'AbortError' ? 'RDAP lookup timed out' : 'RDAP lookup failed', domain: root };
  }
}

module.exports = { lookupRdap, findEvent, findRegistrar, hasRedactedRegistrant };
