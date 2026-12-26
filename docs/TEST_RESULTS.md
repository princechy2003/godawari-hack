# Automated test results

Last run: 2026-12-26. Machine: Linux x64 build VM, Node.js v24.22.1.
All results below come from real command output. Run the commands again to reproduce them.

## 1. Summary

| Suite | Command | Tests | Passed | Failed |
| --- | --- | --- | --- | --- |
| Engine | `node --test tests/engine.test.js` | 20 | 20 | 0 |
| Extension and static checks | `node --test tests/extension.test.js` | 14 | 14 | 0 |
| Local AI | `node --test tests/ai.test.js` | 6 | 6 | 0 |
| Backend | `node --test tests/backend.test.js` | 9 | 9 | 0 |
| **Node total** | `npm test` | **49** | **49** | **0** |
| Real Chromium extension | `npm run test:browser` | 20 | 20 | 0 |
| Real Chromium offline demo | `node tests/browser/demo-smoke.js` | 1 flow, 5 scenarios | passed | 0 |

Raw outputs: `tests/browser/results.json` and `tests/browser/demo-results.json`.

## 2. Engine tests (20)

| Area | Checks |
| --- | --- |
| Risk score | Score stays within 0–100; band thresholds 29/30, 59/60, 79/80 map to Low observed risk, Caution, High risk, Critical risk; HTTPS alone does not produce a safe verdict for a suspicious page; every score has contributors, checked, not checked and recommended action |
| Score explanation | Indicators have points and reasons; group caps limit correlated indicators; no negative "safety points" |
| URL analysis | Legit HTTPS login scores low; IP host, punycode, suspicious TLD and shortener raise URL indicators |
| Manipulation | English, Nepali and Romanized Nepali phrases are detected with evidence; one isolated keyword is not enough for a high manipulation weight; combination needs different categories |
| Intent inference | Cashback, login, payment, refund and KYC pages map to the right intent; weak pages stay uncertain |
| Authorization | OTP matrix: each supported purpose against cashback/login/payment; mismatch gives critical, cancel recommended; "I am unsure" stays unknown, never "ok"; the OTP question text and the 7 options match the requirement |
| Destination | Same-site vs external recipient; declared action is not shown as verified traffic; third-party payment host is not automatically malicious; URL credentials are stripped |
| Replay | 5 stages in order; consequence stage carries the simulation disclaimer; recovery stage has safe steps |
| Voice | Dedupe key and window; no overlapping speak; fallback clip selected when speech fails; Nepali text kept on screen |
| History | Allow-listed fields only; cap of 50 |

## 3. Extension and static tests (14)

- Manifest is MV3, version 0.1.0, and uses only `storage`, `webNavigation`,
  `notifications` plus `http`/`https` host permissions. Every referenced file exists.
- Web-accessible resources are only `audio/*.mp3` and `fonts/*.woff2`.
- Popup has the five tabs, the OTP question, all 7 OTP options and EN/NE strings.
- Privacy scan of active code: no forbidden APIs (`getUserMedia`, `mediaDevices`,
  `SpeechRecognition`, cookies, web storage, `eval`, `new Function`, `sendBeacon`,
  `WebSocket`, `XMLHttpRequest`, `chrome.history`, `chrome.tabs.executeScript`).
- Content analyzer contains no `.value` read; interceptor only clears values.
- History fields are allow-listed in `background.js`.
- Message handlers validate the sender; extension-only message types reject content
  script senders.
- Interceptor invariants: delegation, single-use token, destination and field binding.
- Popup opened as an extension tab falls back to the last accessed web tab.
- Archived Version Zero files are not referenced by the active manifest or runtime.
- Demo uses the shared engine and fictional brands only.
- Bundled font and OFL license are present; the intervention UI adds the document-level
  `@font-face` style rule.

## 4. AI tests (6)

- Dataset: 137 examples, 95 train / 42 test, 71 groups, origins and languages recorded.
- Group split: no group and no identical text appears in both splits.
- Bundled model hash equals `ml/model-card.json`.
- Held-out metrics recomputed from the bundled model equal `ml/metrics.json`
  (precision 0.7895, recall 0.8333, F1 0.8108, FPR 0.1667, FNR 0.1667, accuracy 0.8333).
- Predictions are deterministic, explainable (real weights) and return a probability in [0, 1].
- Advisory cap: AI adds at most 10 points to the score; no remote inference exists in
  `engine/ai-model.js`.

## 5. Backend tests (9)

- SSRF guard rejects private IPv4, IPv6 loopback, IPv4-mapped IPv6 hex form, link-local
  metadata address, credentials in URL, non-http(s) schemes, `.local`, `localhost`.
- Cache returns a stored result and expires.
- TLS helper parses certificate fields from a fixture.
- RDAP helper extracts registrar, creation date and status from a fixture.
- Redirect analysis with two local servers detects a cross-domain redirect
  (`localhost` → `127.0.0.1`).
- Safe Browsing reports "not configured" when the key is missing.
- Server contract: `/health`, CORS for extension origins, 4 KB body limit (413), unknown
  route (404), rejects invalid JSON.
- Upstream failure: the section reports `available:false` with a reason; other sections
  keep working.

## 6. Real Chromium tests (20) and demo smoke

See [BROWSER_TEST_REPORT.md](BROWSER_TEST_REPORT.md) for the full list, measured values
and test fixtures. Short version:

- Legit login submits without a warning.
- Critical cashback page shows a blocking warning automatically (no popup opened).
- OTP review: 7 options, serious mismatch only after "Password reset" is selected.
- Scam Replay: 5 stages with the "Potential Outcome" disclaimer.
- Before-you-type lock blocks typing and paste on a high-risk page; cancel clears and blurs.
- Cancel prevents submit (0 submits); approval is single-use (1); changed destination
  forces fresh review (2); reused approval is refused.
- History off by default, opt-in, 6 allow-listed fields, no typed sentinel, cap 50, clear works.
- Dynamic injected form gets the focus lock.
- Nepali warning and dialog render Devanagari with 7 options.
- Popup (as a tab) analyzes the critical page: score 90, Critical risk.
- Full Analysis 12 sections, Replay stepper, History list and clear, Settings/NE toggle.
- Voice fallback played `audio/voice-mismatch-en.mp3` after simulated speech failure.
- Keyboard navigation, reduced motion, 0 external requests, storage cleared.
- Demo smoke: 5 scenarios scored 11 / 100 / 67 / 93 / 67 by the shared engine, flagship
  OTP mismatch and replay passed, 0 page errors, 0 external requests.

## 7. Timing (single run, not a benchmark)

From the final browser run (headless Chromium 131, test VM):

| Measurement | Value |
| --- | --- |
| Engine analysis, 25 runs in the popup page | avg 1.85 ms, median 0.9 ms, p95 5.3 ms |
| Local AI prediction, average | 0.13 ms |
| Popup rescan round trip (message + render) | 35.1 ms |

## 8. Not covered by these tests

- Other browsers (Firefox, Safari), other Chromium versions and operating systems.
- Real banks, wallets, telecom operators or live phishing sites.
- Submission paths that do not use the `submit` event (see [LIMITATIONS.md](LIMITATIONS.md)).
- Screen-reader testing. Keyboard focus handling and ARIA attributes were tested in Chromium.
- Independent evaluation of the AI model on external data.
