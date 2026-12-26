# Audit of Version Zero and changes made

This document records what was found in SHIVAX Version Zero and what the active build
changed. Nothing was permanently deleted: Version Zero files are kept in `archive/v0/`,
and the original code is on the backup branch `shivax-version-zero-archive`.

## 1. What Version Zero contained

Version Zero was an information-heavy security dashboard with several separate features:
URL and domain checks, SSL/WHOIS/threat-intel backend lookups, warning pages, and extra
modules for deepfake detection, image scanning, password strength checking, Site DNA
fingerprinting, continuous page narration, download protection and monitoring hooks
(`archive/v0/` keeps `deepfake.js`, `fingerprint.js`, `monitors.js`, `page-hooks.js`,
`password.js`, warning pages and the old backend adapters).

## 2. Findings and actions

| Area | Finding | Action in the active build |
| --- | --- | --- |
| Scope | Many unrelated features competed with each other and with the core protection flow | Active features are the Intent Firewall and its supporting layers. Deepfake, image antivirus, password strength, Site DNA, continuous narration, download protection, monitoring hooks and redundant dashboards are archived in `archive/v0/` and not loaded |
| Permissions and privacy | Monitoring hooks (clipboard, camera, microphone, geolocation) and heavy permissions are not needed for intent protection | Active manifest requests only `storage`, `webNavigation`, `notifications` and `http`/`https` hosts. No camera, microphone, clipboard, cookie, history or download access. A static test enforces forbidden-API rules |
| Scoring consistency | Multiple features had separate scoring or warning paths, so the same page could get different verdicts | One scoring function (`engine/scanner.js` → `getRiskScore`) with ten capped groups, four bands and a single explanation object used by popup, warnings, voice and replay |
| HTTPS handling | A secure connection could dominate the verdict | Transport is one capped group. HTTPS alone never produces a trusted result. Tests cover the HTTPS-only case |
| Page analysis | Detectors were split across scanner and analyzer code with overlapping checks (for example repeated link/brand checks) | Page analysis is collected once (`context-analyzer.js`), intent and manipulation rules live in one rules file, and the orchestration is in one module (`intent-engine.js`) |
| Unknown results | Missing backend data was not clearly separated from safe results | Every score lists checked and not-checked areas. Missing backend sections show as unknown or "not checked" |
| Sensitive input handling | OTP and payment protection existed, but without an explicit check of what the user intended | Added user-confirmed OTP purpose with seven options, an explicit OTP matrix, before-you-type lock, submit review, single-use approvals and destination-change review |
| Backend | The old backend mixed several threat-intel providers, served old HTML pages and had no SSRF guard or tests | Rewritten as an optional Express service: RDAP, TLS, redirects, Safe Browsing; SSRF guard, 4 KB limit, rate limit, CORS allow-list, cache and failure isolation. 9 tests |
| Local AI | Model training and data were not reproducible or tested for leakage | New grouped dataset (137 examples), deterministic trainer, hashed model, metrics recomputed by tests. Leakage is prevented by the group-wise split. Advisory capped at 10 points |
| Fonts and Nepali | Nepali text depended on system fonts and could render as boxes | Bundled Noto Sans Devanagari (91 KB, SIL OFL). Shadow-root font bug fixed with `:host` rule and document-level `@font-face`. Browser test checks font status `loaded` |
| Dynamic forms | Forms added after page load could be missed | Bounded `MutationObserver` (60 s, 8 rescans) with delegated focus checks. Tested with an injected form |
| Popup as a tab | Opening `popup.html` as a normal tab showed "No active tab" because extension-tab URLs are hidden without the `tabs` permission | `GET_TAB_INFO` uses the active tab for the toolbar popup and the most recently accessed web tab when the sender is itself a tab |
| UI clarity | Dashboards showed lists of technical checks without a clear next action | Five-tab popup (Overview, Full Analysis, Scam Replay, History, Settings). Overview leads with domain, risk, findings and one recommended action. Warning dialogs lead with the decision |
| Tests | Coverage did not prove real-browser behavior, privacy or cancellation | 49 Node tests plus 20 real Chromium extension tests and an offline demo smoke test, with results and screenshots in `docs/` |
| Documentation | Feature list did not match what was active or proven | New docs: install, architecture, AI, privacy, test results, browser report, limitations, audit, script, Q&A, revenue model, and this audit. Old feature notes moved to `docs/reference/` |

## 3. What was preserved from Version Zero

- Automatic website scanning without opening the popup.
- Risk score and detailed findings, domain information and URL checks.
- HTTPS and transport observations.
- Brand impersonation checks and redirect observations from the optional backend.
- Sensitive form detection, OTP and payment protection.
- Security recommendations.
- Local AI analysis (rebuilt and tested).
- English and Nepali warnings.
- Contextual voice alerts with a bundled fallback.
- Scam Replay history concept (now the opt-in 50-entry History).
- Detailed dashboard information (now the Full Analysis tab).

## 4. Verification of the changes

- `npm test`: 49/49 pass (engine, extension/static, AI, backend).
- Real Chromium 131: 20/20 browser tests pass; offline demo smoke passes.
- ZIP: 35 files, 603.7 KB, verified against `manifest.json` by `scripts/package.sh`.
- Screenshots in `docs/screenshots/` reviewed, including Nepali text in the on-page
  dialog and popup.

Details and measured values are in [TEST_RESULTS.md](TEST_RESULTS.md) and
[BROWSER_TEST_REPORT.md](BROWSER_TEST_REPORT.md).
