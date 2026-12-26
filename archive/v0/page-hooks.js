// Runs in the page's own context, so it can see the page's API calls.
// A hostile page can bypass or fake these events: they are hints, not protection.
(() => {
  const seen = new Set();
  function report(type, label) {
    if (seen.has(label)) return;
    seen.add(label);
    document.dispatchEvent(new CustomEvent('trustlens-event', { detail: JSON.stringify({ type, label }) }));
  }
  function wrap(obj, key, type, label) {
    if (!obj || typeof obj[key] !== 'function') return;
    const original = obj[key];
    try {
      Object.defineProperty(obj, key, { configurable: true, writable: true, value: function () {
        report(type, label);
        return original.apply(this, arguments);
      } });
    } catch (e) {}
  }
  ['read', 'readText', 'write', 'writeText'].forEach(k => wrap(navigator.clipboard, k, 'clipboard', 'Clipboard ' + k + '()'));
  wrap(navigator.mediaDevices, 'getUserMedia', 'permission', 'Camera or microphone requested');
  wrap(navigator.geolocation, 'getCurrentPosition', 'permission', 'Location requested');
  wrap(navigator.geolocation, 'watchPosition', 'permission', 'Location tracking requested');
})();
