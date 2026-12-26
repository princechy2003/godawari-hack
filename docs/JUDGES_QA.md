# Technical judges' questions and answers

Answers use only facts from this repository and its test run on 2026-12-26.

### 1. How is this different from a phishing detector or Safe Browsing?

Phishing tools answer "is this site known bad?". SHIVAX answers "does what this page
asks me to authorize match what I meant to do?". A page can be new, use HTTPS and have no
threat-intel record, yet still ask a user who expects cashback to enter a password-reset
code. That intent mismatch is the core signal. Safe Browsing is available only as an
optional backend section.

### 2. What is the innovation?

The user-confirmed intent comparison. SHIVAX infers the page's action locally, asks the
user what their verification code is for when the purpose is unclear, and compares the
two with an explicit OTP purpose matrix. The result drives the warning, the consequence
text, the voice message and the replay. This is not a rebranded URL scanner.

### 3. Why does the OTP question matter?

Because the same six-digit code can authorize a login, a payment or a password reset. No
technical check can tell what the SMS said. SHIVAX never reads SMS and never claims to
know. It asks a fixed question with seven options and keeps unknown answers unknown.

### 4. How is the score calculated? Why 0–100?

The engine adds weighted indicator points in ten capped groups (for example, intent,
manipulation, URL structure, transport, AI advisory). Group caps prevent double counting
of correlated signals. Bands are 0–29 Low observed risk, 30–59 Caution, 60–79 High risk,
80–100 Critical risk. Every score shows contributors, checked items, not-checked items
and a recommended action. It is a heuristic indicator, not a probability.

### 5. Could a site get a high score from one keyword or from HTTPS?

No. HTTPS alone never proves legitimacy. An isolated manipulation keyword is not treated
as proof: combination bonuses need multiple categories. Unit tests cover the HTTPS-only
case and the single-keyword case. A high score usually needs threat, destination, intent
or several independent signals.

### 6. What is your false-positive handling?

Legit login has a dedicated test: no warning, no interruption, the form submits. The
demo's Northwind login scores 11/100. The before-you-type gate requires high or critical
risk, or several combined conditions such as manipulation plus an external recipient.
Third-party payment processors are not assumed malicious. Low-risk sites stay silent by
default.

### 7. What are your measured AI results, and do they generalize?

Held-out test split (42 examples): precision 0.7895, recall 0.8333, F1 0.8108,
false-positive rate 0.1667, false-negative rate 0.1667, accuracy 0.8333. These come from
a small reviewed dataset of 137 examples with a group-wise split and are recomputed from
the bundled model on every test run. They do not prove real-world generalization. Nepali
and curated public-pattern slices are small. That is why the AI is advisory, capped at
10 points, and cannot alone produce a risky verdict.

### 8. Where does training data come from?

The dataset was built for this project from synthetic examples and reviewed public scam
patterns. Origin, language and group labels are stored per example. It contains no
private messages or real personal data. Group-wise splitting prevents the same text or
template from appearing in both training and test sets.

### 9. Can the model run offline in the browser?

Yes. It is a logistic-regression model with 782 token and character-trigram features,
stored as a small JS file. No API keys, no remote inference, no dependencies on paid
services. Tested average inference in the popup: 0.13 ms in one headless run.

### 10. What about privacy? Do you store passwords or OTPs?

No. SHIVAX reads field metadata only, never `.value` inputs. A static test scans the
active code for forbidden APIs. A browser test types a sentinel secret and confirms it
never enters storage. History is off by default, has six allow-listed fields, is capped
at 50 and can be cleared. There is no microphone or speech recognition.

### 11. Why do you need host permissions for all sites?

Automatic scanning must work on any page without opening the popup and without user
action per site. That requires content scripts on `http`/`https`. The extension does not
request `tabs`, `cookies`, `history`, `downloads` or web-request permissions. The cost of
broad host access is documented in PRIVACY.md.

### 12. How do you stop a page from faking an approval?

Three ways. The engine runs in the content script's isolated world, so page scripts
cannot call it. All dialog actions check `event.isTrusted`, so synthetic clicks are
ignored. Approvals are single-use tokens bound to the destination fingerprint, the field
set fingerprint and a 5-second expiry. A changed destination forces a fresh review, and
the browser test verifies that a reused approval is refused.

### 13. What happens if the user clicks Cancel?

Cancel blocks the locked field from receiving typing, clears it and removes focus. At
submit, Cancel prevents the submission: the test shows 0 submissions after cancel.
No data is sent by SHIVAX.

### 14. Which submission paths are not protected?

`fetch`/XHR, `sendBeacon`, WebSocket, `form.submit()`, cross-origin iframes, closed shadow
roots and multi-step flows where an earlier step sent data. The full list is in
LIMITATIONS.md. Submit review is a second layer; before-you-type protection still covers
supported sensitive fields when the form uses those paths.

### 15. Does the extension need Node.js or the backend?

No. It loads unpacked and works offline immediately. The backend is optional and adds
RDAP, TLS, redirect analysis and Safe Browsing. It is off by default; without it those
checks show as unknown. The demo also runs offline with the same engine.

### 16. How does Nepali support work?

Three language inputs are detected: English, Nepali and Romanized Nepali. The popup and
dialogs are bilingual. A bundled Noto Sans Devanagari font (SIL OFL, 91 KB) renders
Devanagari. Voice uses system voices when available and bundled English MP3 clips as a
fallback; Nepali text stays on screen. The browser test checks Devanagari rendering, the
language switch and the fallback playback path.

### 17. How was the extension tested?

49 Node tests (engine 20, extension/static 14, AI 6, backend 9) and 20 real Chromium 131
tests with the extension loaded, plus an offline demo smoke test. Browser tests cover
normal login, automatic blocking warning, OTP mismatch, 5-stage replay, before-you-type
lock, cancel, single-use approval, destination change, dynamic forms, history privacy,
Nepali UI, popup tabs, voice fallback, keyboard navigation, reduced motion, timing,
network hygiene and data clearing. Results and screenshots are in `docs/`.

### 18. What is the biggest weakness?

Coverage of non-standard submission paths and the small AI dataset. A determined page can
avoid a `submit` event, and rules can miss new wording. We state both in LIMITATIONS.md.
The next step is real-world evaluation with consent and a broader intent and brand rule
set.

### 19. Is the backend secure?

It accepts one field (`url`), limits bodies to 4 KB, rate limits to 60 requests per
minute, validates URLs and blocks private, loopback, link-local, reserved and
IPv4-mapped-IPv6 addresses, restricts CORS, and isolates upstream failures. Nine tests
cover this. Residual risks: DNS rebinding after pre-check, operator visibility of
requested URLs, and no independent penetration test yet.

### 20. How would this make money?

The extension stays free. Revenue options are a paid team dashboard and self-hosted
backend for small organizations, an API licence for banks and wallets in Nepal that
want intent-mismatch signals, and a white-label SDK. Details and assumptions are in
REVENUE_MODEL.md. No revenue or customer validation exists yet.

### 21. Why archive Version Zero features such as deepfake detection?

They were outside the single innovation, needed large models or sensitive permissions
(camera, microphone, clipboard) and made the product harder to explain and test. They
are kept in `archive/v0/` with the old backup branch, not deleted. The active build
focuses on the Intent Firewall.

### 22. What happens on a site with no HTTPS?

Missing transport security adds transport indicators and the score explanation says it
was checked. It is combined with other observed signals; SHIVAX does not claim that HTTP
is always malicious. Sensitive fields on HTTP are a stronger indicator.

### 23. How do you know the demo is not hardcoded?

The demo loads the same `engine/` scripts as the extension, builds a context from the
scenario iframe with a simulated location, and calls `SHIVAXIntentEngine.analyzeContext`.
The smoke test shows five different scenarios scoring 11, 100, 67, 93 and 67. The test
fixtures in `tests/browser/run.js` use the same engine without demo brands.

### 24. Can I see the extension work on a real site right now?

Load the ZIP from `download/shivax-intent-firewall-0.1.0.zip` on any `https` page. A
normal site should show a low or caution score with no blocking. A suspicious page can
only be shown safely with the local fixtures and the demo, because real scam sites would
put testers at risk and real brands cannot be copied into a demo.

### 25. What is the roadmap?

1. Add more reviewed bilingual data and evaluate the AI independently.
2. Add coverage for fetch-based form submission with page cooperation or a declarative
   rule layer (with new permission review).
3. Pilot the backend with one wallet or bank and measure false positives with consent.
4. Add accessibility testing with screen readers and more browser engines.
