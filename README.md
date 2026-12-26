# SHIVAX — Intent Firewall

SHIVAX is a privacy-first Manifest V3 browser extension (version 0.1.0).
It helps users see when a website asks them to authorize something different
from what they intended to do.

Example: a page says "Claim your cashback" and asks for the code sent to your phone.
SHIVAX asks, **"What does your verification message say this code is for?"**
If the user says "Password reset", SHIVAX shows a serious intent mismatch, explains
the possible consequence, and recommends cancelling the request.

The extension works immediately after installation. It needs no Node.js, no local
server and no paid API. An optional backend adds RDAP, TLS, redirect and Safe Browsing
observations.

**Download the extension ZIP:** [download/shivax-intent-firewall-0.1.0.zip](download/shivax-intent-firewall-0.1.0.zip)

## What the extension does

- **Intent Firewall**: reads page text, headings, labels, buttons and declared form
  destinations locally. It compares the page's action with the user's answer.
- **Before-you-type protection**: detects sensitive fields (OTP, password, card, CVV,
  wallet PIN, bank, citizenship, passport, personal ID) from metadata only. It stops
  typing when the page is risky and explains why. It never reads input values.
- **Submit review**: a second layer at form submission. Cancel prevents the submission.
  Approvals are single-use and bound to the destination and field set.
- **Manipulation detector**: nine social-engineering categories in English, Nepali and
  Romanized Nepali. It highlights the evidence and does not treat one keyword as proof.
- **Data destination visualizer**: shows the current site, the claimed purpose, the
  requested information categories and the declared form recipient. It separates
  declared destinations from verified network requests.
- **Scam Replay**: five interactive stages: Promise, Request, Destination, Consequence,
  Recovery. Every consequence is labelled as a possible outcome of a simulation.
- **One risk score (0–100)**: Low observed risk (0–29), Caution (30–59), High risk
  (60–79), Critical risk (80–100). Each score explains what contributed, what was
  checked, what was not checked, and the recommended action. HTTPS alone never proves
  that a site is legitimate.
- **Local AI advisory**: a small reproducible logistic-regression model. It is advisory
  only and adds at most 10 points.
- **Voice**: uses browser speech voices when available and bundled offline MP3 clips
  as a fallback. It never opens the microphone and never accepts a voice command as
  approval.
- **Popup UI**: five tabs (Overview, Full Analysis, Scam Replay, History, Settings),
  English and Nepali, keyboard navigation, reduced-motion support and a bundled
  Devanagari font.
- **Offline demo**: five fictional scenarios that use the same engine. No hardcoded
  verdicts, no real brands, no network calls.

## Install

1. Download [download/shivax-intent-firewall-0.1.0.zip](download/shivax-intent-firewall-0.1.0.zip) and extract it.
2. Open `chrome://extensions` in Chrome or another Chromium-based browser.
3. Turn on **Developer mode**.
4. Click **Load unpacked** and select the extracted folder.
5. Open any `http` or `https` website. SHIVAX scans it automatically and shows a badge.

Detailed steps and the optional backend are in [docs/INSTALL.md](docs/INSTALL.md).

## Offline demo

Start a static server from the repository root, then open the demo page:

```bash
python3 -m http.server 8099 --bind 127.0.0.1
# open http://127.0.0.1:8099/demo/index.html
```

Select **HimalPay Cashback — Claim Rs 5,000** (flagship), press **Check this page**,
press **Open Intent Firewall**, select **Password reset**, then press **Scam Replay**.
All brands and pages are fictional. The demo takes about 45–60 seconds.

## Repository layout

| Path | Contents |
| --- | --- |
| `manifest.json`, `background.js`, `content.js`, `interceptor.js`, `api.js` | Extension runtime |
| `popup.html`, `popup.css`, `popup.js` | Popup UI |
| `engine/` | Shared local analysis engine (rules, manipulation, authorization, destination, replay, voice, AI, UI) |
| `engine/model/` | Bundled AI model |
| `ml/` | Dataset builder, trainer, dataset, metrics, model card |
| `backend/` | Optional Node.js backend (RDAP, TLS, redirects, Safe Browsing) |
| `demo/` | Offline demo with five fictional scenarios |
| `tests/` | Node tests and real Chromium tests (`tests/browser/`) |
| `docs/` | Installation, architecture, AI, privacy, test reports, limitations, pitch material |
| `archive/v0/` | Archived Version Zero modules (not loaded) |
| `scripts/package.sh` | Builds and verifies the extension ZIP |
| `download/` | Built extension ZIP |
| `audio/`, `fonts/`, `icons/` | Bundled voice clips, Devanagari font (SIL OFL), icons |

## Commands

```bash
npm install                    # installs Playwright (dev dependency only)
npm test                       # 49 Node tests: engine, extension, AI, backend
npm run test:browser           # 20 real Chromium extension tests (needs Chromium)
npm run train                  # rebuild dataset and train the local AI model
npm run backend                # start the optional backend on port 3000
npm run package                # build and verify download/shivax-intent-firewall-0.1.0.zip
```

The extension itself has no npm dependencies. `npm install` is needed only for tests.

## Documentation

- [Install and use](docs/INSTALL.md)
- [Architecture and workflows](docs/ARCHITECTURE.md)
- [Local AI model](docs/AI_MODEL.md)
- [Privacy and data handling](docs/PRIVACY.md)
- [Automated test results](docs/TEST_RESULTS.md)
- [Real-browser test report](docs/BROWSER_TEST_REPORT.md)
- [Known limitations](docs/LIMITATIONS.md)
- [Audit of Version Zero and changes](docs/AUDIT.md)
- [Three-minute presentation script](docs/PRESENTATION_SCRIPT.md)
- [Judges' questions and answers](docs/JUDGES_QA.md)
- [Revenue model](docs/REVENUE_MODEL.md)
- [SecureBrowse reference notes](docs/reference/SECUREBROWSE_FEATURES.md)

## Important notes

- Risk scores are heuristic indicators, not measured probabilities.
- The AI model is advisory. Its evaluation uses a small reviewed dataset.
- SHIVAX does not guarantee that a website is safe.
- History is off by default. It is limited to 50 entries and can be cleared at any time.
- The bundled font is Noto Sans Devanagari under the SIL Open Font License (see `fonts/OFL.txt`).
