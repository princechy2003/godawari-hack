# Real-browser test report

## 1. Environment and command

| Item | Value |
| --- | --- |
| Date of last run | 2026-12-26 15:29 UTC (`tests/browser/results.json`) |
| Browser | Chromium 131.0.0.0 (Playwright bundled build), new headless mode, `--load-extension` |
| Driver | Playwright 1.49.1 |
| Runtime | Node.js v24.22.1 |
| Mode | Extension loaded unpacked from the repository root; backend NOT running; local test server only |
| Result | **20 passed, 0 failed, 20 total** |

How to run (normal machine):

```bash
npm install
npx playwright install --with-deps chromium   # or: npx playwright install chromium + system libs
npm run test:browser
```

Notes about the Linux build VM used for these results:

- The VM had no system libraries or fonts for Chromium. The run used library and font
  directories copied to `/tmp` (`LD_LIBRARY_PATH`, `FONTCONFIG_FILE`). No extension or
  test code depends on this. The test fixtures are plain HTML/CSS and request no web fonts.
- Chromium is launched with `--host-resolver-rules=MAP *.test 127.0.0.1`, so test hostnames
  such as `www.northwind.test` resolve to the local Node test server without changing
  `/etc/hosts` or using HTTPS.
- The tests use the extension's **real** clicks. The intervention UI ignores untrusted
  events, so `el.click()` from page scripts is ignored by design.

Test files: `tests/browser/run.js` (extension), `tests/browser/demo-smoke.js` (demo),
screenshots in `docs/screenshots/`.

## 2. Test fixtures (served by the Node test server)

| Host | Purpose | Expected by the engine |
| --- | --- | --- |
| `www.northwind.test/login` | Calm, normal login page (fictional brand) | Low risk, no interruption |
| `rewards.cashback-offer.test/claim` | Imitates a "claim cashback" offer; asks only for an OTP | Risk 90, Critical; with OTP purpose "Password reset": 100 |
| `offer.cashback-offer.test/verify` | Softer suspicious reward page | Risk 67, High |
| `win.prize-claim.test/claim` | Page injects a sensitive form after load | High, focus lock on injected field |
| `collect.pay-portal.test/pay` | External card/CVV collector for soft page | External destination |
| `steal.pay-portal.test/pay` | Changed external destination for approve tests | Fresh review required |

Scores come from the same engine as the extension. No expected verdict is hardcoded in
the extension or test pages. Assertions compare the rendered UI text with values checked
by the engine unit tests.

## 3. Results

| # | Test | Observed values |
| --- | --- | --- |
| 1 | Extension loads in real Chromium (MV3 service worker, manifest permissions) | Chromium 131.0.0.0; extension id present; version 0.1.0; permissions `notifications`,`storage`,`webNavigation`; 17 content-script files |
| 2 | Normal login is not interrupted: page stays usable, no warning, form submits | Navigated to `/session`; warning not shown; not interrupted |
| 3 | Web page cannot reach extension APIs and content-script globals stay isolated | `engine` undefined in page; no `runtime`, no `storage` |
| 4 | Automatic scan shows a blocking warning on a critical page without opening the popup | Auto warning shown; overlay `critical`; popup not used |
| 5 | Intent Firewall review: OTP purpose question, 7 options, serious mismatch after "Password reset" | Ribbon "Risk 90/100 · Critical risk"; 7 options; no mismatch before choice; mismatch after selection |
| 6 | Scam Replay in the live page: 5 stages (Promise, Request, Destination, Consequence, Recovery) | Stage ids `promise, request, destination, consequence, recovery`; stage 4 title "Stage 4 · The Consequence (Potential Outcome)"; simulation disclaimer present |
| 7 | High-risk page: non-blocking banner, before-you-type lock blocks typing and paste; cancel clears field and focus | Banner `high`; ribbon "Risk 67/100 · High risk"; field value length 0 after blocked typing; focus removed after cancel |
| 8 | Submit review: cancel prevents submit; approval is single-use; changed destination needs fresh review | submits after cancel 0; after first approve 1; after changed destination and approve 2; reused approval refused |
| 9 | History: off by default, opt-in only, allow-listed fields, no typed secrets, cap 50, clear works | Default off; keys `domain,intentId,kind,level,score,timestamp`; sample level `high`, score 67, kind `replay`; capped at 50; sentinel secret not found |
| 10 | Dynamic form: injected form detected by bounded observer and gets focus protection | Observed level `high`; injected form handled |
| 11 | Nepali: on-page warning and OTP dialog render Devanagari; dialog language switch returns to English | Warning Devanagari true; 7 options; bundled font status `loaded`; switch back worked |
| 12 | Popup opened as an extension tab analyzes the most recent web page into Overview | Domain `rewards.cashback-offer.test`; score 90; "Critical risk"; 6 findings; tabs Overview/Analysis/Replay/History/Settings |
| 13 | Popup Full Analysis: URL, backend unknowns, page signals, manipulation, destination flow, score breakdown, AI advisory | 12 sections verified; text length 5362 |
| 14 | Popup Scam Replay tab: 5-step stepper, next, listen (bundled audio), open replay on live page | Stepper 5 steps; audio `/audio/voice-warning-en.mp3`; live replay opened |
| 15 | Popup History tab: opt-in entries listed (max 50), Clear history empties storage | 50 entries listed; 0 after clear |
| 16 | Popup Settings + language toggle: Nepali renders, `html lang` switches, English restores | Heading "सेटिङ"; risk label "अत्यधिक जोखिम"; bundled font loaded; restored to English |
| 17 | Popup voice test: simulated speech failure falls back to bundled MP3 and plays it | Clip `audio/voice-mismatch-en.mp3`; played; WAR status 200; `audio/mpeg` |
| 18 | Popup keyboard navigation, reduced motion, rescan timing and local engine timing | Arrow keys move tabs; transitions 1e-6 s with reduced motion; rescan round trip 35.1 ms; engine 25 runs avg 1.85 ms / median 0.9 ms / p95 5.3 ms; AI avg 0.13 ms |
| 19 | Privacy: popup makes no external network request; clear-all removes SHIVAX data | 0 external popup requests; 21 extension-own requests; storage keys after clear-all: none |
| 20 | Network hygiene: test pages and popup requested only local test hosts and the extension package | 37 observed requests; HTTP hosts only the four test hosts; 31 extension-package requests; 0 external requests; storage contains no URLs |

Notes:

- Test 5 starts at risk 90 (Critical) because the page asks only for an OTP. Selecting
  "Password reset" as the OTP purpose raises the score to 100 and shows "Serious mismatch".
- Test 17 simulates the absence of speech voices (`speechSynthesis` returns no voices) to
  force the documented fallback. Real audio output was not audible in headless mode; the
  test verifies the correct fallback path, the audio element's played state and the
  web-accessible resource status/type.
- Timings are from one headless run on a shared VM. They are not a benchmark.

## 4. Offline demo smoke test

Command: `python3 -m http.server 8099 --bind 127.0.0.1` plus `node tests/browser/demo-smoke.js`
(same Chromium, no extension loaded, no network).

| Scenario | Shown score | Band |
| --- | --- | --- |
| `legit-login` (Northwind Ledger) | 11 | Low observed risk |
| `cashback-otp` (HimalPay Cashback) | 100 | Critical risk |
| `password-reset` | 67 | High risk |
| `external-payment` | 93 | Critical risk |
| `nepali-telecom` | 67 | High risk |

Flagship flow verified in the demo: OTP question text, 7 options, "Serious mismatch"
after "Password reset", all 5 replay stages, recovery text, closing the dialog removes
the host. Page errors: 0. External requests: 0. Result file: `tests/browser/demo-results.json`.

## 5. Visual check of screenshots

These screenshots were opened and reviewed: `docs/screenshots/`

| File | Content |
| --- | --- |
| `00-critical-block.png` | Blocking warning overlay on the critical cashback page |
| `01-review-otp-mismatch.png` | Intent Firewall dialog, "Serious mismatch", risk 100 |
| `02-scam-replay-consequence.png` | Replay stage 4 (Potential Outcome) |
| `02-scam-replay-recovery.png` | Replay stage 5 (Recovery) |
| `02b-live-replay.png` | Replay opened on the live page from the popup |
| `03-before-you-type.png` | Before-you-type lock on the soft page |
| `04-page-dialog-nepali.png` | Nepali Intent Firewall dialog (Devanagari renders with bundled font) |
| `05-popup-overview.png` | Popup Overview |
| `06-popup-full-analysis.png` | Popup Full Analysis |
| `07-popup-history.png` | Popup History |
| `08-popup-nepali-settings.png` | Popup Settings in Nepali |
| `09-popup-nepali-overview.png` | Popup Overview in Nepali |
| `10-demo-flagship-mismatch.png` | Offline demo flagship mismatch |
| `11-demo-flagship-recovery.png` | Offline demo replay recovery stage |

Earlier builds showed missing Devanagari glyphs (boxes) in the on-page dialog. The cause
was that shadow-root CSS cannot style the host element with a class selector, so the font
stack never applied to the dialog. The fix adds a `:host` font rule and keeps a
document-level `@font-face` rule. The current screenshots `01` and `04` show correct
Devanagari, and the font's `document.fonts` status is `loaded`.

## 6. Not tested in a real browser

- Firefox, Edge, Safari, Opera and mobile browsers.
- Real screen readers (NVDA, VoiceOver) and real high-contrast/zoom settings.
- Real microphone or speaker hardware, and installed Nepali TTS voices.
- Submitting to a real external server (the test server is local HTTP).
- Pages that deliver forms through `fetch`/XHR or `form.submit()`.
- A live backend deployment (the backend was tested in Node with local servers and in
  the popup as "not enabled"; the popup backend path was not exercised against a
  deployed server).
