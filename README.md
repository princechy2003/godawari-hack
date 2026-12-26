# TRUSTLENS v3.1 - Browser Security Extension

Real-time, automatic browser security analysis with threat intelligence integration —
now with SecureBrowse-style always-on protection (no need to open the popup).

## Architecture

```
TRUSTLENS Extension (Manifest V3)
    |
    +-- monitors.js (document_start, automatic, every page)
    |     - Auto on-page warning overlay (Shadow DOM: blocking / banner / ribbon)
    |     - Clipboard read/write interception
    |     - Camera / mic / geolocation permission monitoring
    |     - Dynamic <script> injection monitoring + existing-script audit
    |     - Download-link monitoring
    |
    +-- background.js (service worker)
    |     - Automatic per-navigation risk scoring (webNavigation.onCommitted)
    |     - Per-tab badge (scanning / safe / suspicious / high-risk)
    |     - System notifications on high-risk page loads
    |     - Dynamic declarativeNetRequest tracker-blocking + HTTP->HTTPS upgrade
    |
    +-- Local Heuristic Engine (instant, on-demand from the popup)
    |     - URL analysis (HTTPS, IP, Punycode, TLD, shorteners)
    |     - Page analysis (forms, iframes, obfuscated JS, clipboard)
    |     - Brand impersonation detection
    |     - Weighted risk scoring (0-100)
    |
    +-- Backend API (optional enrichment, used both automatically and on-demand)
          - Google Safe Browsing v4
          - PhishTank phishing database
          - URLhaus malware URLs
          - SSL certificate analysis
          - WHOIS domain age lookup
```

## Quick Start

### Extension Only (Local Mode)

1. Open Chrome -> `chrome://extensions/`
2. Enable **Developer mode**
3. Click **Load unpacked**
4. Select the `TRUSTLENS` folder
5. Extension works immediately with local heuristic analysis

### With Backend (Full Mode)

1. Set up the backend server:
```bash
cd trustlens-server
cp .env.example .env
# Edit .env with your API keys (optional - works without them)
npm install
npm start
```

2. Load the extension as above

3. The extension will automatically detect the server at `localhost:3000`

## Backend API Keys (Optional)

| Service | Purpose | Free Tier |
|---------|---------|-----------|
| Google Safe Browsing | Malware/phishing detection | 500 req/sec |
| PhishTank | Community phishing DB | Unlimited |
| URLhaus | Malware URL database | Unlimited |

Without API keys, the extension still provides:
- Full URL analysis
- Page content analysis
- Brand impersonation detection
- Weighted risk scoring

## Features

### Automatic Real-Time Protection (New — runs on every page, no popup needed)
- Automatic risk scoring on every navigation, with a per-tab toolbar badge
- Auto-injected on-page warning: full blocking overlay for high risk, banner for
  suspicious, dismissible ribbon for moderate/no-HTTPS — all in a closed Shadow DOM
  so the page can't hide or restyle it
- System (OS-level) notification when a high-risk site loads
- Reports clipboard, camera, microphone and location calls (a hostile page can bypass this)
- Reports known test scripts (demo list only)
- Download-link monitoring
- Optional tracker blocking and HTTPS upgrade (both off by default)
- Toggle everything off via Settings -> "Real-Time Auto-Protect"

### Local Analysis (Always Available)
- HTTPS verification
- IP address detection
- Punycode/homograph attack detection
- Suspicious TLD detection (.xyz, .top, .tk, etc.)
- URL shortener detection
- Excessive subdomain detection
- Hidden iframe detection
- Obfuscated JavaScript detection
- Clipboard hijacking detection
- External form action detection
- Cryptocurrency miner detection
- Brand impersonation for 13+ brands

### Backend Enrichment (When Server Running)
- Google Safe Browsing threat check
- PhishTank phishing database lookup
- URLhaus malware URL check
- SSL certificate validity/issuer/expiry
- Domain age and registrar info
- Privacy protection detection

### Risk Scoring
- 0-100 weighted scoring model
- 5 risk levels: VERY LOW, LOW, MODERATE, HIGH, CRITICAL
- Transparent penalty breakdown
- Positive signal recognition

### UI Features
- Dark cybersecurity theme
- Real-time analysis in popup
- Full analysis breakdown
- Scan history (local storage)
- Extension badge (green/yellow/red)
- High-risk page warning interstitial
- Settings for backend/alerts toggle

## Files

```
TRUSTLENS/
+-- manifest.json         # Extension config (MV3)
+-- popup.html            # Popup UI
+-- popup.css             # Dark theme styles
+-- popup.js              # Popup logic
+-- background.js         # Service worker (auto-scan, badges, warnings, context menu, DNR rules)
+-- monitors.js           # Automatic real-time protection (document_start) - clipboard/permission/keylogger/script/redirect monitors + on-page warning overlay
+-- content.js            # On-demand deep page analysis (forms, iframes, JS detection)
+-- scanner.js            # URL analysis + weighted scoring
+-- analyzer.js           # Brand impersonation detection
+-- config.js             # Configuration (thresholds, brands, TLDs)
+-- api.js                # Backend API client
+-- utils.js              # Shared utilities
+-- warning.html/js       # High-risk page interstitial
+-- icons/                # Extension icons
+-- demo/                 # Test scenarios (safe, suspicious, phishing)
+-- SECUREBROWSE_FEATURES.md  # SecureBrowse (ShieldBrowse) function/workflow breakdown + feature-adoption roadmap

trustlens-server/
+-- server.js             # Express server
+-- package.json          # Dependencies
+-- .env.example          # API key template
+-- routes/               # Threat intelligence handlers
|   +-- analyze.js        # Main analysis endpoint
|   +-- safebrowsing.js   # Google Safe Browsing
|   +-- phishtank.js      # PhishTank lookup
|   +-- urlhaus.js        # URLhaus check
|   +-- ssl.js            # SSL certificate analysis
|   +-- whois.js          # Domain age lookup
+-- middleware/           # Rate limiting, validation
+-- cache/                # In-memory cache
```

## Configuration

Edit `config.js` to customize:
- Backend API URL
- Scoring weights
- Risk level thresholds
- Suspicious TLDs list
- Known safe domains
- Brand impersonation targets

## Privacy

- Analysis is local by default. Backend enrichment is opt-in and sends full page addresses, including query strings
- Password breach checks send the first 5 characters of a SHA-1 hash to Have I Been Pwned
- No passwords, cookies, or personal data collected
- Scan history stored locally, max 50 entries
- No tracking or analytics

## Chrome Web Store

To publish:
1. Zip the TRUSTLENS folder (excluding trustlens-server/)
2. Go to Chrome Web Store Developer Dashboard
3. Pay $5 one-time fee
4. Upload zip and submit for review

## License

MIT
