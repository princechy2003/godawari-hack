# SecureBrowse (ShieldBrowse) — Function, Workflow & Feature Breakdown

Source analyzed: `Securebrowse-main.zip` (project name inside the code is **ShieldBrowse**,
"Browse the Internet. Not Its Threats.") — a Manifest V3 Chrome extension + Express
backend, built as a cybersecurity hackathon MVP.

This document is added into the **TRUSTLENS** codebase as a reference/roadmap: it lists
every function and workflow SecureBrowse implements, flags what TrustLens **already has**,
and lists what TrustLens is **missing** and could adopt.

---

## 1. High-Level Architecture

```
USER → CHROME → SHIELDBROWSE
                     │
      [Local Risk Rules + Content Monitors]   (extension/src/security, content.ts)
                     │
        [Backend Reputation API]              (backend/src, Express)
                     │
                 INTERNET
```

Four layers:
1. **Popup UI** (React + Vite) — risk score, tools, settings.
2. **Background Service Worker** — orchestrates analysis, per-tab state, badges, DNR rules.
3. **Content Script** — runs at `document_start` on every page; DOM/API monitoring + on-page warnings.
4. **Backend Express Server** — deterministic URL scoring + optional Google Safe Browsing reputation + IP check.

---

## 2. Backend (`backend/src`)

### `services/risk-service.ts` — `analyzeUrl(url)`
Deterministic, weighted (0–100) scoring engine. Starts at 100, applies weighted deltas:

| Signal | Weight |
|---|---|
| Known malicious domain (demo list) | −60 |
| Known phishing domain (demo list) | −50 |
| Lookalike/typosquat domain (Levenshtein distance vs. brand list) | −35 |
| Not HTTPS | −25 |
| Suspicious redirect | −15 |
| Suspicious URL structure (raw IP host, >4 subdomains, `@` in URL, punycode `xn--`, open-redirect param) | −10 |
| Unknown reputation | −5 |
| Known reputable domain | +5 |
| HTTPS enabled | +2 |

Risk levels: `high` (<30), `suspicious` (<60), `moderate` (<80), `low` (≥80).
Uses a hand-rolled Levenshtein distance function and `registrableDomain()` (last two labels)
for brand-lookalike detection against a hardcoded brand list (PayPal, Google, Amazon, Microsoft, Apple, Facebook, Netflix, Bank of America, Chase, Instagram, GitHub, LinkedIn).

### `services/reputation-service.ts` — `checkReputation(domain)`
1. Checks local demo malicious/phishing/reputable sets first.
2. Falls back to **Google Safe Browsing v4** (`threatMatches:find`) if `SAFE_BROWSING_API_KEY` is set.
3. Returns `{ domain, reputation, source, confidence }`.

### `services/proxy-service.ts` + `routes/proxy.ts` — `GET /api/ip`
Reports the **backend server's own public IP** (not a real traffic proxy) so the extension
can sanity-check that a configured proxy/VPN is reachable. Explicitly documented as NOT
proxying arbitrary user traffic.

### `routes/analyze.ts` — `GET /api/analyze?url=`
- Zod-validated input (only `http/https`, blocks `file://`/`data://` — SSRF prevention).
- Runs `analyzeUrl()`, then non-blockingly layers in `checkReputation()` and adjusts score/level.

### `routes/reputation.ts` — `GET /api/reputation?domain=`
Standalone reputation lookup, regex-validated domain input.

### `server.ts`
- Express hardening: 10kb body limit, strict CORS (chrome-extension:// + localhost only),
  60 req/min rate limiter, `x-powered-by` disabled, generic error handler (no stack leaks).
- `GET /api/health` — status/version/timestamp.
- `POST /api/security-event` — logs only `{type, severity}` metadata, never content.
- **Demo pages** (`/demo/safe`, `/demo/suspicious`, `/demo/clipboard-test`, `/demo/script-test`,
  `/demo/permission-test`, `/demo/redirect-test`, `/demo/download-test`) — self-contained HTML
  test pages with buttons that trigger each detector, for safe hackathon demonstration without
  visiting real malware.

---

## 3. Extension — Background Service Worker (`background/service-worker.ts`)

Responsibilities (per its own doc comment):
1. Detect navigation → trigger risk analysis.
2. Maintain per-tab security state (`TabSecurityState`).
3. Badge/icon updates per risk tier.
4. Message routing between popup/content script.
5. Manage `declarativeNetRequest` dynamic rules.
6. Track blocked requests / third-party domains.
7. Proxy/IP status checks.

Key functions:
- `setBadge(tabId, score, scanning)` — ✓ green (≥80), ~ yellow (≥60), ! orange (≥30), ✕ red (<30); "…" while scanning.
- `analyzeTab(tabId, url)` — skips internal URLs, respects a global `protectionEnabled` toggle,
  sets "scanning" badge immediately, calls `analyzeWebsite()`, saves state, re-badges, **pushes
  the result to the content script** (`chrome.tabs.sendMessage`) so on-page warnings appear
  automatically, and fires a `chrome.notifications` system toast for score < 30.
- `verifyProxy(settings)` — pings `https://api.ipify.org?format=json` to confirm outbound
  connectivity/IP when "IP Protection" is enabled in settings.
- `chrome.webNavigation.onCommitted` — main-frame only; records a `redirect` event on
  `server_redirect` transitions, then re-analyzes the tab.
- `chrome.webNavigation.onErrorOccurred` / `chrome.tabs.onRemoved` — clear state/badge.
- `chrome.runtime.onMessage` router — handles `GET_TAB_STATE`, `ANALYZE_TAB`, `GET_SETTINGS`,
  `UPDATE_SETTINGS`, `SECURITY_EVENT`, `CONTENT_SECURITY_EVENT`, `CLEAR_EVENTS`, `GET_PROXY_STATUS`.
- `installBlockingRules()` — builds `declarativeNetRequest` **dynamic** rules on install/startup:
  - Blocks a hardcoded list of ad/tracking/exfiltration domains (Google Analytics, DoubleClick,
    Facebook `/tr`, ScorecardResearch, Quantserve, Criteo, Taboola, Outbrain, Hotjar) plus the
    demo malicious domains, across MAIN_FRAME/SUB_FRAME/SCRIPT/XHR/IMAGE/OTHER resource types.
  - Adds an **HTTP→HTTPS upgrade-scheme rule** for all non-localhost HTTP navigation
    (mini "SSL-strip" / open-Wi-Fi protection).

---

## 4. Extension — Content Script (`content/content.ts`, injected at `document_start`)

Nine independent monitors, all reporting via `reportEvent()` → `CONTENT_SECURITY_EVENT` message:

1. **On-page auto-warning system** (`getWarningConfig`, `injectWarning`) — the "crown feature".
   Translates score/risk-level/reasons into **plain-English** (no jargon) messaging and renders
   into a **closed Shadow DOM** host (`#shieldbrowse-warning-host`, z-index max) so the page
   cannot restyle or hide it:
   - **HIGH RISK / Safe-Browsing-flagged** → full-page **blocking overlay** with tailored
     copy for phishing / malware / lookalike-domain / no-HTTPS scenarios, "Go Back" and
     "Continue Anyway" actions.
   - **SUSPICIOUS** → non-blocking top banner.
   - **MODERATE + no-HTTPS** → small dismissible ribbon.
   - Safe pages → no warning injected.
   - `requestAnalysisAndWarn()` asks the service worker for current tab state on load
     (covers the case where the content script loads before the SW's push arrives).

2. **Clipboard monitoring & interception** — listens for `copy`/`cut`/`paste` DOM events,
   *and* patches `navigator.clipboard.readText/read/write/writeText` via `Object.defineProperty`
   to detect (and where feasible, block) programmatic clipboard access by the page.

3. **Permission monitoring** — patches `navigator.permissions.query`,
   `navigator.mediaDevices.getUserMedia`, and `navigator.geolocation.getCurrentPosition` to
   detect when a page requests camera/microphone/location access, and reports an event
   (actual hardware blocking is Chrome's own permission dialog — the extension only warns).

4. **Dynamic script-injection monitoring** — a `MutationObserver` watching the whole document
   for added `<script>` nodes; flags any `src` matching a suspicious/known-malicious domain
   list (`isSuspiciousScriptUrl`).

5. **Existing-script audit** (`auditExistingScripts`) — runs once on `DOMContentLoaded` to catch
   scripts already present in the initial HTML (not just ones injected later).

6. **JS/client-side redirect detection** — a `MutationObserver` on `document.childList` that
   diffs `location.href` and reports a `redirect` event when it changes without a full navigation.

7. **Download monitoring + real-time click interception** — a capturing `click` listener flags
   `<a download>` clicks, and separately logs cross-origin navigations for visibility.

8. **Keylogger / honeypot protection** — on `focusin` of any `input[type=password]`, attaches
   `stopPropagation` shields to `keydown/keyup/keypress` (lets the user type normally into the
   field but stops the keystrokes from bubbling to a page-level/window keylogger listener), shows
   a floating "🛡️ Keylogger Protection Active" pill positioned under the field, and removes the
   shield on `focusout`.

9. **Brand-spoofing / phishing heuristic** (`checkBrandSpoofing`) — reads `document.title` and
   all `<h1>` text; if the page **claims** to be a protected brand (PayPal, Facebook, Apple,
   Google, Microsoft, Amazon, Netflix) but the hostname doesn't match that brand's real domain,
   it immediately reports a `high/blocked` event and force-injects the full blocking overlay
   locally (doesn't wait for the backend round-trip).

---

## 5. Extension — Local Risk Engine (`security/risk-engine.ts`, `security/rules.ts`, `security/threat-detector.ts`)

- `rules.ts` / `analyzeUrl()` — a **client-side mirror** of the backend's `risk-service.ts`
  (same weights, same brand-lookalike Levenshtein check) so the popup's manual **URL Scanner**
  can score a pasted link instantly with zero network round-trip.
- `risk-engine.ts` / `analyzeWebsite(url)` — used by the background worker; combines local
  rules with (when reachable) the backend `/api/analyze` call.
- `threat-detector.ts` — `createEvent()`, `isSuspiciousScriptUrl()`, `auditExistingScripts()`
  helpers shared by the content script.

---

## 6. Extension — Popup UI (`popup/App.tsx` + components)

- **Main risk view**: badge-colored risk score, plain-English label/subline
  (`riskClass`, `riskLabel`, `riskSubline`), scanning state, "View Security Details" and
  "Go back to previous safe page" actions, protection on/off toggle.
- **Security Tools tab** (`toolTab: "password" | "url"`):
  - **`PasswordChecker.tsx`** — standalone password-breach checker using the
    **HaveIBeenPwned k-anonymity** model: SHA-1 hash computed locally via Web Crypto, only the
    5-char hash **prefix** sent to `api.pwnedpasswords.com/range/{prefix}`, full match done
    locally client-side — password never leaves the device. Also computes a local strength
    score (length tiers + character classes + common-password blocklist) with a visual bar.
  - **`UrlScanner.tsx`** — paste-any-link scanner. Layer 1: instant local `analyzeUrl()`
    scoring. Layer 2: optional **Google Safe Browsing v4** direct call from the popup (using a
    user-supplied API key in settings) for a "Google Clean / Google Threat / No API Key" badge.
    Shows HTTPS badge, numeric score, and up to 3 negative-weight risk signals.
- **`SecurityDetails.tsx` / `ThreatList.tsx` / `SecurityStatus.tsx` / `ProtectionRow.tsx`** —
  expandable breakdown of every signal that contributed to the score, and a running event log
  (clipboard blocks, script blocks, permission requests, redirects, downloads).
- **Settings** — protection on/off, IP-protection toggle, Safe Browsing API key field.

---

## 7. Storage & Privacy Model (`utils/storage.ts`, `utils/url.ts`)

- All settings/events kept in `chrome.storage.local` only — **no browsing history stored**,
  data is ephemeral and scoped to the active tab.
- Backend never receives page content, passwords, or clipboard data — only the URL (and only
  when Protection/reputation checks are enabled; can be disabled entirely in Settings).
- `isInternalUrl()` skips `chrome://`, `chrome-extension://`, `about:`, `data:` pages.

## 8. Manifest / Permissions (MV3)

`storage`, `tabs`, `activeTab`, `scripting`, `webNavigation`, `declarativeNetRequest`,
`declarativeNetRequestWithHostAccess`, `notifications`; `host_permissions: <all_urls>`;
content script at `document_start`, main frame only; a static `rules/block_rules.json` DNR
ruleset in addition to the dynamically-installed rules above; `warning.html` exposed as a
web-accessible resource; strict extension-page CSP.

## 9. Honestly-documented limitations (from its own README)
- Can't intercept raw `document.execCommand('copy')` without breaking normal copy/paste.
- Can only *warn* about camera/mic — Chrome's native dialog is the real gate.
- Can't read TLS certificate chains from an extension (no full cert validation).
- Doesn't scan downloaded files for malware (defers to OS antivirus).

---

## 10. Feature Inventory — What TrustLens already has vs. what SecureBrowse adds

**Already present in TrustLens (equal or stronger):**
- Local weighted URL risk scoring (`scanner.js`) — TrustLens' version also checks suspicious
  TLDs and URL shorteners, which SecureBrowse's engine does not.
- Brand-impersonation detection (`analyzer.js`, config-driven, 13+ brands) — comparable to
  SecureBrowse's `checkBrandSpoofing`, but keyword/config based rather than title/H1-only.
- Backend threat-intel enrichment (`trustlens-server/routes`) — TrustLens already integrates
  Google Safe Browsing **and** PhishTank **and** URLhaus **and** SSL/WHOIS lookups; SecureBrowse
  only does Safe Browsing.
- Inline password strength + **HIBP breach check** (`password.js`) — TrustLens' version is
  more advanced: it auto-detects password fields on any page and shows a live tooltip,
  vs. SecureBrowse's manual popup-only checker.
- Page-content analysis: hidden iframes, obfuscated JS, external form actions
  (`content.js`) — TrustLens already covers this; SecureBrowse's content script does not do
  static form/iframe analysis at all.
- Extras TrustLens has that SecureBrowse lacks entirely: **Site DNA fingerprinting**
  (`fingerprint.js`) and **deepfake/AI-image detection** (`deepfake.js`).

**Adopted into TrustLens (now implemented — see `monitors.js` / `background.js` / `manifest.json`):**
1. ✅ **Clipboard API interception** — `monitors.js` patches `readText/read/write/writeText`.
2. ✅ **Live permission-request monitoring** — `getUserMedia`, `geolocation.getCurrentPosition`,
   `permissions.query` are all patched in `monitors.js`.
3. ✅ **Keylogger/honeypot shield on password fields** — `monitors.js`, `focusin`/`focusout`
   handlers with a visible "TRUSTLENS Keylogger Protection Active" indicator.
4. ✅ **Dynamic script-injection MutationObserver** — `monitors.js`, plus an existing-script
   audit on `DOMContentLoaded` (kept alongside TrustLens' own static `content.js` analysis).
5. ✅ **On-page auto-injected warning overlay via closed Shadow DOM** — `monitors.js`
   `injectWarning()`; blocking overlay for score < 40, banner for suspicious, ribbon for
   moderate/no-HTTPS. Driven automatically by `background.js`'s per-navigation score, and
   gated by the new "Real-Time Auto-Protect" / "Page Alert on High Risk" settings.
6. ✅ **`declarativeNetRequest` dynamic tracker-blocking rules** + **HTTP→HTTPS upgrade** —
   `background.js` `installBlockingRules()`, run on install and startup.
7. ✅ **IP/proxy connectivity verification** — `background.js` `checkIpProtection()` +
   `GET_PROXY_STATUS` message, surfaced via the new "IP Protection Check" toggle in Settings.
8. ✅ **System notifications** for high-risk page loads — `background.js` `notifyIfHighRisk()`.
9. ✅ **Standalone JS/client-side redirect detection** — `monitors.js`, `location.href`-diffing
   `MutationObserver` (separate from the existing server-redirect logging).
10. ⏳ **Self-contained demo/test pages** — not yet added (would require standing up a small
    local test-page server or bundling static HTML fixtures analogous to SecureBrowse's
    `/demo/*` routes); left as a follow-up since it needs a hosting decision, not just code.

**Architectural change that made this possible:** TrustLens was previously *pull-based* —
it only analyzed a page when the popup was opened. It's now also *push-based* like
SecureBrowse: `background.js` listens to `chrome.webNavigation.onCommitted`, scores every
page automatically, and pushes the result to `monitors.js` (which runs from `document_start`
on every page) so warnings and badges appear without the user ever opening the popup. The
on-demand deep-scan popup flow (`content.js`, fingerprinting, deepfake detection, HIBP, the
pre-submit form interceptor) is unchanged and still available for a full manual analysis.
