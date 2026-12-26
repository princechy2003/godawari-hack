# Known limitations

This list is written to be honest with judges, users and reviewers. SHIVAX is a
decision-support tool, not a guarantee of safety.

## 1. Submission mechanisms not intercepted

Submit review hooks the `submit` event of HTML forms in the top document. These paths
are **not** protected before submission:

- `fetch()`, `XMLHttpRequest`, `navigator.sendBeacon()` and WebSocket submission.
- `HTMLFormElement.prototype.submit()` from page code (it does not fire `submit`).
- Forms inside cross-origin iframes, closed shadow roots, or without a `submit` button
  that is triggered by JavaScript events other than `submit`.
- Browser autofill that submits without a `submit` event, password-manager extensions
  and native apps.
- Forms already submitted before the content script loads.
- Multi-step flows where an earlier step already sent data.

Before-you-type protection still covers supported sensitive fields on such pages, unless
the field is in a cross-origin iframe or added after the observer stops.

## 2. Dynamic content limits

- The `MutationObserver` is bounded: it handles additions for up to 60 seconds after the
  page scan and stops after 8 rescans. Fields injected later can be missed.
- Analysis uses a limited text sample (6000 characters, 25 headings, 30 buttons,
  20 forms, 140 evidence items). Text hidden in images, canvas, video or inside
  cross-origin iframes is not analyzed.
- OCR, image analysis and visual deepfake detection are not part of this build.
- Only `focusin` triggers before-you-type review for the first focus on a sensitive field
  after an approval or reset (`reviewedFields`). A field that is focused programmatically
  before the page is ready may not trigger.

## 3. Scoring and detection limits

- The risk score is a **heuristic**, not a calibrated probability. Thresholds
  (0–29 / 30–59 / 60–79 / 80–100) are initial values and need evaluation with real data.
- Detection depends on a fixed rule set and a fixed brand list. New wording, other
  languages (only English, Nepali and Romanized Nepali are supported), transliterated
  variants or brand names missing from the list can be missed.
- Page text is untrusted. Attackers can hide or split wording to reduce detection.
- A page's declared form destination can differ from where JavaScript later sends data.
  SHIVAX shows declared destinations and marks network destinations as not verified locally.
- HTTPS alone never proves legitimacy, and a missing HTTPS signal is regularized with
  other observations. A page with a valid certificate and a phishing message can still
  be caught only through wording and destination signals.
- Third-party payment processors are not assumed malicious. A payment page on a
  different domain can be legitimate.
- Backend checks (RDAP, TLS, redirects, Safe Browsing) are optional. When the backend is
  off or fails, these areas are reported as not checked or unknown, which lowers
  confidence but never shows "safe".

## 4. AI model limits

- 137 examples, 42 held-out. Slices have few examples; Nepali has 3 false positives out of
  11 legitimate examples and Romanized Nepali has only 5 test examples.
- Training accuracy reaches 1.0, which shows memorization, not generalization.
- The model is advisory and capped at 10 points. It can be wrong in both directions.
- Independent evaluation on larger, real, consented data has not been done.

## 5. Voice limits

- Speech quality depends on the operating system and installed voices. Some systems
  have no Nepali voice; the Nepali text is always on screen.
- The bundled fallback clips are English only (`voice-mismatch-en.mp3`,
  `voice-warning-en.mp3`, `voice-safe-en.mp3`). In Nepali fallback mode, the user sees
  Nepali text and hears an English clip.
- Headless test mode has no audio device. Fallback was verified at the path and element
  level, not by listening.
- No speech recognition and no microphone access, so voice cannot authorize an action.

## 6. UI and environment limits

- Tested in Chromium 131 on Linux only. Firefox, Safari, Edge, mobile browsers and other
  Chromium versions were not tested.
- Pages with a strict `font-src` Content-Security-Policy can block the bundled
  Devanagari font; system fonts are used instead, and Braille-like boxes may appear if
  the system has no Devanagari font.
- The intervention UI mounts a shadow host and one style element in the page. A page
  script can detect these elements. It cannot read the shadow content or trigger
  untrusted actions.
- Browser-internal pages (`chrome://`, the Chrome Web Store, other extensions' pages)
  are not scanned.
- When `popup.html` is opened as a normal tab, the extension cannot see its own tab URL
  without the `tabs` permission. It then analyzes the most recently used web tab. The
  toolbar popup always uses the active tab.
- Screen-reader behavior and high-zoom layouts were not tested with assistive technology.

## 7. Backend limits

- The optional backend was verified with Node tests and local servers. It was not
  deployed or load-tested in this project.
- It keeps a 5-minute in-memory cache and no database. It does not collect intents,
  reports or analytics.
- RDAP, TLS handshakes and redirects depend on external networks and time out. DNS
  rebinding after the pre-check is not fully prevented.
- Safe Browsing needs a Google API key set in the server environment.
- The backend operator can see requested URLs in server logs.

## 8. What is deliberately not included

The following Version Zero features are archived in `archive/v0/` and are not active:
deepfake detection, general image antivirus scanning, password strength checking,
Site DNA fingerprinting, continuous narration, download protection, monitoring hooks
(clipboard, camera, microphone, geolocation) and redundant dashboards.
