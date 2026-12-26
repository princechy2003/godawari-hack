# Architecture

## 1. Overview

SHIVAX has three parts:

1. **Extension runtime** (Manifest V3): service worker, content scripts and popup.
2. **Shared local engine** (`engine/`): classic scripts that run in the content script,
   the popup, the offline demo and the Node tests. No build step and no runtime dependency.
3. **Optional backend** (`backend/`): Express server for supplemental network checks.

```
                         +-----------------------------------+
  Web page  -----------> |  Content script (isolated world)  |
  (text, forms,          |  engine/*.js + content.js         |
   field metadata)       |  + interceptor.js                 |
                         |  + intervention UI (Shadow DOM)   |
                         +----------------+------------------+
                                          | validated messages (extension id checked)
                                          v
  Toolbar popup  <-----> +-----------------------------------+
  popup.html/js          |  Service worker (background.js)   |
  (same engine)          |  - URL scan on webNavigation      |
                         |  - per-tab state, badge, alert    |
                         |  - allow-listed history (opt-in)  |
                         +----------------+------------------+
                                          | only if "Backend enrichment" is on
                                          v
                         +-----------------------------------+
                         | Optional backend (Express)        |
                         | /health, /api/analyze             |
                         | RDAP, TLS, redirects, Safe Browsing|
                         +-----------------------------------+
```

The extension works with the backend switched off. Missing checks are reported as
`not checked` or `unknown`, never as safe.

## 2. Files and responsibilities

| File | Responsibility |
| --- | --- |
| `manifest.json` | MV3 manifest. Permissions: `storage`, `webNavigation`, `notifications`. Host permissions: `http://*/*`, `https://*/*`. Web-accessible resources: `audio/*.mp3`, `fonts/*.woff2`. |
| `background.js` | Scans URLs on top-frame navigation, merges page summaries, keeps per-tab state, sets the badge, raises notifications, validates messages, stores opt-in history. |
| `content.js` | Automatic page scan after load, page summary to the background, automatic page warning, voice prompts, `ANALYZE_PAGE` responder for the popup, bounded `MutationObserver` for dynamic forms. |
| `interceptor.js` | Before-you-type protection and submit-time review. Event delegation (`focusin`, `submit`). Single-use approvals bound to destination and field set. |
| `api.js` | Optional backend client. Only file that calls `fetch`. Checks `/health` for `{status:"ok", service:"shivax"}`. |
| `popup.html/css/js` | Five-tab popup UI, English/Nepali, replay viewer, history list, settings, voice test. |
| `engine/utils.js` | URL/host helpers, root-domain rule, text normalization, HTML escaping. |
| `engine/config.js` | Risk bands, group caps, weights, intents, limits, demo brands. |
| `engine/scanner.js` | URL analysis and the single `getRiskScore()` function. |
| `engine/analyzer.js` | Lightweight page-structure signals when an explicit page document is analyzed. |
| `engine/intent-rules.js` | Supported intents, sensitive categories, OTP purposes and the OTP matrix, bilingual manipulation rules. |
| `engine/manipulation-detector.js` | Bilingual phrase matching with evidence and combination rules. |
| `engine/authorization-check.js` | Compares intent with the confirmed OTP purpose. Emits headline, explanation, consequence, recommendation and voice text. |
| `engine/destination-visualizer.js` | Sanitizes URLs and renders the destination flow (USER → INFORMATION → SITE → RECIPIENT → CONSEQUENCE). |
| `engine/replay-script.js` | Builds the five Scam Replay stages from the live analysis. |
| `engine/voice.js` | Speech synthesis with voice selection, dedupe, overlap guard, mute, mode and bundled audio fallback. |
| `engine/ai-model.js`, `engine/model/shivax-ai-model.js` | Local feature extraction, linear model, explanation tokens. |
| `engine/context-analyzer.js` | Collects metadata-only page context. |
| `engine/intent-engine.js` | Orchestrates page analysis, manipulation, intent, authorization, destination, AI and score. |
| `engine/intervention-ui.js` | Shadow DOM dialog, page warning (banner/blocking overlay) and replay viewer. Ignores untrusted clicks (`event.isTrusted`). |
| `backend/` | Optional Express server. See [backend/DEPLOY.md](../backend/DEPLOY.md). |

## 3. Analysis pipeline (local, in this order)

`SHIVAXIntentEngine.analyzeContext(context, options)` does the following:

1. **URL analysis** (`scanner.analyzeURL`): protocol, IP host, punycode, subdomain count,
   suspicious TLD, length, encoded characters, shorteners, keywords, `@` symbol.
2. **Page structure analysis** (`analyzer`/`context-analyzer`): forms, iframes, script
   hints, external form actions, brand mismatch (from page text against a fixed brand
   list; demo brands only in the demo), hidden overlays.
3. **Manipulation detection**: nine categories with bilingual patterns. Combination
   bonuses need multiple categories. Each match keeps the evidence text.
4. **Intent inference**: supported intents (receive money, claim cashback, login, make a
   payment, reset password, register device, update KYC, claim prize, request refund).
   Low evidence gives `uncertain` and SHIVAX asks the user instead of guessing.
5. **Authorization check**:
   - No OTP requested: checks whether requested sensitive categories fit the action.
   - OTP requested: if the user has not answered the OTP question, the result stays
     `unclear` and SHIVAX asks the question. If the user answers, the OTP matrix gives
     `ok`, `caution`, `high` or `critical` with an explanation.
   - "Other" and "I am unsure" are handled explicitly. An unknown purpose is never
     assumed to match.
6. **Destination analysis**: takes the declared form action (not observed traffic),
   separates same-site from external, and notes that the recipient is declared.
7. **AI advisory**: model probability, label, top contributing tokens. Capped at 10 points.
8. **Risk score** (`scanner.getRiskScore`): adds indicator points inside group caps,
   attaches explanations, checked items, not-checked items, positive signals and the
   recommended action.

### Score groups and caps

| Group | Cap | Examples |
| --- | --- | --- |
| `threat_intel` | 75 | Backend Safe Browsing, known-malicious list |
| `domain_reputation` | 40 | RDAP age, privacy protection |
| `transport` | 25 | No HTTPS, TLS problems, password on HTTP |
| `url_structure` | 30 | IP host, punycode, suspicious TLD/path, shortener |
| `page_content` | 35 | External form action, hidden iframes, obfuscated script hints |
| `brand` | 25 | Brand name on a different domain |
| `manipulation` | 30 | Bilingual manipulation categories |
| `intent` | 50 | Intent indicators and authorization mismatch |
| `redirects` | 15 | Cross-domain or insecure redirects |
| `ai_advisory` | 10 | Local model advisory |

Bands: 0–29 Low observed risk; 30–59 Caution; 60–79 High risk; 80–100 Critical risk.
The sum is capped at 100. The score is a heuristic indicator, not a probability.

## 4. Frontend workflow (popup)

1. `GET_TAB_INFO` returns the active web tab (toolbar popup), or the most recently used
   web tab when `popup.html` is opened as a normal extension tab.
2. `ANALYZE_PAGE_IN_TAB` asks the content script for a fresh `ANALYZE_PAGE` result.
3. If the backend is enabled, `SHIVAXAPI.analyzeURL` runs and its result is merged before
   scoring. Failures are shown as unavailable.
4. `SHIVAXIntentEngine.analyzeContext` produces the result. The popup renders Overview,
   Full Analysis and Replay from that one object.
5. Optional: `SAVE_HISTORY` stores an allow-listed record when the user opted in.

## 5. Message security

- Every message handler first checks `sender.id === chrome.runtime.id`.
- Privileged message types (`GET_TAB_INFO`, `ANALYZE_PAGE_IN_TAB`, `REQUEST_OPEN_REPLAY`,
  `GET_HISTORY`, `CLEAR_HISTORY`) require an extension page sender. A content script
  sender has `sender.url` on `http(s)`, so it is rejected.
- `PAGE_CONTEXT_SCAN` and `SAVE_HISTORY` require a content script sender with a tab.
- The background sanitizes the page summary with length limits and allow-listed values
  before scoring. Page data is treated as untrusted input.
- The intervention UI ignores synthetic clicks (`event.isTrusted`). Page scripts cannot
  press **Approve**, **Cancel** or **Leave**.
- Content scripts run in the isolated world. The engine is not visible to page scripts.

## 6. Intervention flow

### Before typing (`interceptor.js`)

1. `focusin` on a supported sensitive field calls `describeSensitiveField` (metadata only).
2. SHIVAX recomputes the analysis. `shouldInterveneOnFocus` decides:
   - high or critical risk, or score ≥ 30, or brand mismatch with score ≥ 20;
   - manipulation plus external recipient or score ≥ 15;
   - OTP field plus manipulation, external recipient, brand mismatch or a non-login offer;
   - a serious authorization mismatch.
3. If it intervenes, the field is locked. `beforeinput`, `keydown`, `paste` and `drop`
   are blocked for that field. The dialog explains the risk.
4. **Cancel and go back** clears the field, removes focus and does not type anything.
   **Continue typing** requires the OTP purpose (if asked) and the explicit override
   checkbox when the verdict is not `ok`.

### Submit review

1. `submit` (capture phase) computes destination and field-category fingerprints.
2. An approval token is single-use. If present, it is deleted immediately and accepted
   only when destination key, field-set key and expiry (5 seconds) all match.
3. If review is needed, the submit is cancelled, the dialog opens in `submit` mode, and
   the user must answer the questions and confirm the override.
4. **Cancel submission** closes the dialog and clears any approval. Nothing is submitted.
5. **Approve & submit** re-reads the current destination and field set, stores a token,
   and calls `HTMLFormElement.prototype.requestSubmit` so `submit` runs once through the
   normal path. A second submit needs a fresh approval.
6. A changed destination (action host, path, method, protocol or target) or a changed
   field set forces a fresh review. Native validation failures (`invalid`) delete tokens.

### Unsupported paths

`fetch`/XHR, `sendBeacon`, WebSocket, `form.submit()`, closed shadow-DOM forms and
cross-origin iframes are not intercepted. See [LIMITATIONS.md](LIMITATIONS.md).

## 7. Unicode, fonts and voice

- **Fonts**: Chromium ignores `@font-face` inside shadow roots. The intervention UI
  adds one document-level style rule (`#shivax-font-style`) for the bundled font
  `fonts/NotoSansDevanagari.woff2` (weight range 400–700, SIL OFL). The popup and the
  demo use `@font-face` in their own stylesheets. The font family is first in each font
  stack, so Devanagari glyphs use the bundled font and Latin glyphs use system fonts.
- **Voice**: `SHIVAXVoice.speak` picks a voice for the current language. If no voice is
  available, it plays a bundled English MP3 clip (`voice-mismatch-en.mp3`,
  `voice-warning-en.mp3` or `voice-safe-en.mp3`) and keeps the Nepali text on screen.
  A key and a time window suppress repeats, and a speaking flag prevents overlap.
  There is no speech recognition, so voice cannot authorize an action.

## 8. Backend workflow

`POST /api/analyze` with `{ "url": "..." }`:

1. Validate the URL: `http(s)` only, length limit, no credentials, DNS check and private,
   loopback, link-local, reserved and metadata address rejection (SSRF guard).
2. Return a cached result if present (in-memory TTL cache).
3. Run RDAP, TLS, redirect and Safe Browsing checks in parallel with timeouts.
4. `Promise.allSettled` isolates failures. Each section is `{available:false, reason}`
   on failure; other sections still return.
5. CORS allows extension origins and configured origins. Rate limit: 60 requests per
   minute per IP. JSON body limit: 4 KB. Helmet sets security headers.
