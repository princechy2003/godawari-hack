# Install and use SHIVAX

## 1. Install the extension (no Node.js needed)

You need a Chromium-based browser (Chrome, Edge, Brave or Chromium).

### Option A: from the ZIP (recommended for judges)

1. Download `download/shivax-intent-firewall-0.1.0.zip`.
2. Extract it to a folder, for example `shivax-extension`.
3. Open `chrome://extensions`.
4. Turn on **Developer mode** (top right).
5. Click **Load unpacked**.
6. Select the extracted folder (it contains `manifest.json`).
7. Pin SHIVAX from the extensions menu.

### Option B: from the repository folder

1. Open `chrome://extensions`.
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select the repository root folder.
   The ZIP-only files are the same runtime files the extension loads from the root.

### First run

1. Open any normal `http://` or `https://` page.
2. SHIVAX scans automatically. The toolbar badge shows a symbol for the risk level.
3. Click the SHIVAX icon to open the popup.
4. The popup shows **Overview** with the domain, risk score, key findings, positive
   observations and the recommended action.
5. Use the five tabs: **Overview**, **Analysis**, **Replay**, **History**, **Settings**.

### Test the Intent Firewall quickly

Use the offline demo (section 4) or load `demo/scenarios/cashback-otp.html` through
a local server. On a suspicious page:

1. Click **Review in SHIVAX** (or **Review**) on the page warning.
2. Read the question: **"What does your verification message say this code is for?"**
3. Select **Password reset**.
4. Read the serious mismatch warning and the potential consequence.
5. Press **Scam Replay** to see the five stages.
6. Press **Return to safety** to leave, or **Close** to stay on the page.

SHIVAX never asks you to type an OTP, password or card number into its own dialog.
Never enter real secrets into demo pages.

## 2. What to expect on different pages

| Page risk | What SHIVAX shows automatically |
| --- | --- |
| Low observed risk (0–29) | Badge check mark. No interruption. Normal login stays uninterrupted. |
| Caution (30–59) | Small banner at the top with **Review** and close buttons. |
| High risk (60–79) | Banner with the score and recommended action. Before typing into a sensitive field, the Intent Firewall opens. |
| Critical risk (80–100) | Blocking warning with **Leave this page** and **Review in SHIVAX**. |

Settings are in the **Settings** tab:

- Warning language: English or Nepali.
- Voice: mute, warnings only or every-site summary, short summary on low-risk sites,
  and **Test voice**.
- Protection: automatic site scan, on-page warnings, Intent Firewall, stop before you
  type, review before submit.
- Optional backend enrichment (off by default).
- History opt-in and **Clear all SHIVAX data** (click twice to confirm).

## 3. Optional backend (not needed for the extension)

The backend adds RDAP registration observations, TLS certificate inspection, redirect
analysis and optional Google Safe Browsing. Without it, these checks are shown as
**unknown**.

```bash
cd backend
npm ci
cp .env.example .env      # optional: set SAFE_BROWSING_API_KEY
npm start                 # http://localhost:3000/health
```

Then:

1. Edit `engine/config.js` and set `API_URLS` to your server, for example
   `['https://your-service.onrender.com', 'http://localhost:3000']`.
2. Reload the extension on `chrome://extensions`.
3. Open the popup, go to **Settings**, and turn on **Backend enrichment**.

Deployment details (Render, Docker, VPS) are in [backend/DEPLOY.md](../backend/DEPLOY.md).

## 4. Run the offline demo

The demo is a separate folder. It uses the same engine files as the extension and
only fictional brands.

```bash
# from the repository root
python3 -m http.server 8099 --bind 127.0.0.1
```

Open `http://127.0.0.1:8099/demo/index.html`.

| Scenario | What it shows |
| --- | --- |
| Northwind Ledger login | Low risk, normal login is not interrupted |
| HimalPay Cashback claim | Flagship: OTP purpose differs from the promised cashback |
| Password reset request | Fake password reset pressure |
| External payment destination | Card and CVV fields that post to another domain |
| Nepali telecom KYC | Nepali-language social engineering |

For each scenario: select it, press **Check this page**, then press **Open Intent Firewall**
or **Open Scam Replay**. The demo page clearly says that all brands and data are fictional,
and no form is submitted.

## 5. Rebuild the ZIP

```bash
bash scripts/package.sh
```

The script writes `download/shivax-intent-firewall-0.1.0.zip`, then verifies that every
file referenced by `manifest.json` is present and that no backend, demo, test, docs,
archive or `node_modules` files are included.

## 6. Run the tests

```bash
npm install
npm test                 # 49 Node tests
npx playwright install chromium
npm run test:browser     # 20 real Chromium tests
```

On Linux machines without system libraries, install the Playwright dependencies first:
`npx playwright install-deps chromium` (needs root), or see
[docs/BROWSER_TEST_REPORT.md](BROWSER_TEST_REPORT.md) for the library workaround used
in the build environment.

## 7. Troubleshooting

| Symptom | Check |
| --- | --- |
| Popup says "This page cannot be analyzed." | Browser-internal pages (`chrome://`, the Web Store) are not scanned. Open a normal website. |
| Nepali text shows boxes | The extension bundles Noto Sans Devanagari. On pages with a strict font Content-Security-Policy, the bundled font can be blocked and system fonts are used instead. |
| No voice is heard | Browser speech may have no voice installed. SHIVAX then plays the bundled English clip. Nepali text stays visible on screen. |
| Backend shows "Backend unavailable" | The server is not running or `API_URLS` is wrong. Local checks still work. |
| The popup cannot find the active tab when opened as a tab | Open the popup from the toolbar. When `popup.html` is opened as a normal tab, SHIVAX uses the most recent web page tab. |
