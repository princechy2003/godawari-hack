# Privacy and data handling

SHIVAX is designed to work locally. This document lists what it reads, what it stores
and what can leave the browser.

## 1. What SHIVAX never does

- It never reads, stores or sends passwords, OTPs, card numbers, CVV values, PINs or
  other field values.
- It never reads SMS or private messages.
- It never opens the microphone or camera. It uses no speech recognition.
- It never asks for an actual OTP or password in its own UI.
- It never assumes an authorization purpose that the user has not established.
- It never sells or shares data. There is no analytics and no tracking.
- It never shows fabricated results. Missing checks are shown as unknown.

The static test suite scans the active code for forbidden APIs: `getUserMedia`,
`mediaDevices`, `SpeechRecognition`, `document.cookie`, `localStorage`, `sessionStorage`,
`indexedDB`, `eval`, `new Function`, `sendBeacon`, `WebSocket`, `XMLHttpRequest`,
`chrome.history`, `chrome.cookies` and `chrome.tabs.executeScript`.

Browser tests typed a sentinel secret into a page, saved history, and confirmed the
string never appeared in extension storage. They also confirmed the content-script
engine is not reachable from page scripts (`window.SHIVAXIntentEngine` is undefined).

## 2. What the content script reads

Only page metadata and visible wording needed for the analysis:

- URL, title, visible headings, button labels, form labels, a limited visible text sample
  (up to 6000 characters), and form action/method/target attributes.
- For sensitive fields: tag, type, name, id, autocomplete, label text, placeholder,
  `aria-label`, `maxlength`, `inputmode`, form index and whether the field is required.
- Lightweight page-code signals: counts of hidden iframes, overlay elements, external
  form actions and meta refreshes.

It does **not** read `.value`, `.checked` or typed content. `tests/extension.test.js`
checks that `context-analyzer.js` has no `.value` read (button labels via
`button.value` for submit buttons are text, not secrets) and that `interceptor.js` only
writes `el.value = ''` to clear a locked field on cancel.

## 3. Local storage (`chrome.storage.local`)

Settings (defaults shown):

| Key | Default | Meaning |
| --- | --- | --- |
| `autoProtect` | `true` | Automatic site scan |
| `showAlerts` | `true` | On-page warnings |
| `intentFirewallEnabled` | `true` | Intent comparison and dialog |
| `beforeTypeProtection` | `true` | Stop before typing in sensitive fields |
| `submitReviewEnabled` | `true` | Review before submit |
| `language` | `en` | Warning language |
| `voiceMuted` | `false` | Mute automatic voice |
| `voiceMode` | `warning-only` | `warning-only` or `every-site` |
| `voiceSiteSummary` | `false` | Short summary on low-risk sites |
| `enableBackend` | `false` | Optional backend enrichment |
| `historyEnabled` | `false` | Opt-in history |
| `history` | absent or `[]` | Saved entries when opted in |

### History (opt-in)

- Off by default. Nothing is saved until the user turns it on in Settings.
- Each entry has exactly six fields: `domain`, `score`, `level`, `intentId`, `kind`
  (`scan` or `replay`), `timestamp`.
- The domain is bound to the sender tab by the background, and each field is
  allow-listed or clamped.
- Maximum 50 entries. The oldest entries are dropped.
- Clear with **Clear history** (History tab) or **Clear all SHIVAX data** (Settings,
  two clicks).
- The browser test types a sentinel string into the page, enables history, triggers
  saves and confirms the string never appears in storage.

History is learning data for the user, not for SHIVAX. It stays on the device.

## 4. Messages between extension parts

- Messages are validated: sender extension id, sender type, integer tab ids, allow-listed
  values and length limits.
- Page scripts cannot send extension messages. `GET_TAB_INFO`, `ANALYZE_PAGE_IN_TAB`,
  `REQUEST_OPEN_REPLAY`, `GET_HISTORY` and `CLEAR_HISTORY` are accepted only from SHIVAX
  extension pages.
- The page summary sent to the background contains no page text and no field values.
  It contains page-analysis flags, manipulation category ids and weights, intent
  indicator labels, authorization verdict and the AI score.
- The background message handlers do not trust page data.

## 5. Network access

### Default (local mode)

- No third-party network requests. In the browser test, all requests from the popup and
  the test pages were recorded: 37 requests occurred, all to the local test hosts
  (`*.test` resolved to 127.0.0.1) or to the extension's own package (31 requests).
  External requests: 0. Extension storage contained no URLs.
- Bundled voice fallback audio and the bundled font load from the extension package
  (web-accessible resources: `audio/*.mp3`, `fonts/*.woff2`).

### Optional backend (off by default)

When the user turns on **Backend enrichment**:

- The popup and the background send the full page URL to the configured SHIVAX backend
  (`engine/config.js` → `API_URLS`).
- The backend performs RDAP, TLS, redirect and (if configured) Safe Browsing lookups.
- The backend keeps results in memory for 5 minutes. It does not keep page content or
  field values.
- The backend operator can see requested URLs in server logs. Run your own backend if
  URL privacy matters.
- If the backend fails, the popup shows "Backend unavailable" and the local checks keep
  working.

### Permissions

| Permission | Why it is needed |
| --- | --- |
| `storage` | Settings and opt-in history |
| `webNavigation` | Start the URL scan when a page finishes navigating (no popup needed) |
| `notifications` | System notification for high and critical risk pages |
| Host `http://*/*`, `https://*/*` | Run the content script on web pages and read the active tab address |

SHIVAX does not request `tabs`, `activeTab`, `cookies`, `history`, `downloads`,
`declarativeNetRequest`, `webRequest` or any other permission.

## 6. Page isolation and UI safety

- The engine runs in the content-script isolated world. Page scripts cannot read or call it.
- The dialog, replay and warning use a shadow root so page styles cannot change the
  layout.
- All actions check `event.isTrusted`. Page scripts cannot press approve, cancel or leave.
- The intervention UI adds one `<style id="shivax-font-style">` element to the page for
  the bundled Devanagari font and mounts `#shivax-ui-host` / `#shivax-page-warning-host`
  while a dialog or warning is visible. These are the only DOM changes SHIVAX makes.

## 7. Voice

- Speech uses the browser's `speechSynthesis` with text only. No microphone access.
- If no voice is available, a bundled English MP3 clip is played. Nepali text is always
  on screen.
- No speech recognition exists, so voice cannot authorize a submission or typing.

## 8. CORS and data minimization on the backend

- CORS allows `chrome-extension://` origins and configured origins only.
- Request bodies are limited to 4 KB. The only accepted field is `url`.
- URL validation blocks credentials, non-http(s) schemes, private and reserved IPv4/IPv6
  ranges (including IPv4-mapped IPv6), `.local`, `.internal`, `localhost` and DNS
  answers that resolve to private addresses.
- Rate limit: 60 requests per minute per IP.
- Redirect analysis does not store page bodies.

## 9. Clearing data

- **Clear history**: removes the history list.
- **Clear all SHIVAX data**: `chrome.storage.local.clear()` after two clicks. Settings
  return to defaults.
- Removing the extension deletes its storage.
