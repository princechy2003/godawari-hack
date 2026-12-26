# Deploy TRUSTLENS Backend (Free)

The extension works without the backend (local mode), but deploying the backend enables **real threat detection** (Safe Browsing, VirusTotal, SSL checks, domain age).

## Option 1: Render.com (Recommended - Free)

### One-Click Deploy

1. Push this folder to GitHub
2. Go to [render.com](https://render.com) and sign up (free)
3. Click **New > Web Service**
4. Connect your GitHub repo
5. Settings:
   - **Name:** trustlens-api
   - **Runtime:** Node
   - **Build Command:** `cd trustlens-server && npm install`
   - **Start Command:** `cd trustlens-server && node server.js`
   - **Plan:** Free
6. Add environment variables:
   - `GOOGLE_SAFE_BROWSING_KEY` = your key
   - `VIRUSTOTAL_API_KEY` = your key
7. Click **Create Web Service**

Your server will be at: `https://trustlens-api.onrender.com`

### Update Extension Config

Edit `config.js` and replace the API_URLS:

```javascript
API_URLS: [
  'https://trustlens-api.onrender.com',
  'http://localhost:3000'
],
```

Then reload the extension.

## Option 2: Railway.app (Free $5/month credit)

1. Go to [railway.app](https://railway.app)
2. New Project > Deploy from GitHub
3. Same build/start commands as above
4. Add env vars
5. Deploy

## Option 3: Fly.io (Free tier)

1. Install flyctl: `curl -L https://fly.io/install.sh | sh`
2. `fly launch`
3. `fly deploy`
4. `fly secrets set GOOGLE_SAFE_BROWSING_KEY=your_key`

## Option 4: Run Locally (For Developers)

```bash
cd trustlens-server
cp .env.example .env
# Edit .env with your API keys
npm install
npm start
```

Server runs at: `http://localhost:3000`

## How It Works for Non-Developers

1. **Extension only** (no backend): Works immediately with local heuristic analysis
2. **With backend**: Full threat intelligence (Safe Browsing, VirusTotal, SSL, domain age)
3. **The extension auto-detects** if the server is running and adjusts accordingly

### For End Users

Just load the extension in Chrome. If the backend is deployed, it connects automatically. If not, it works in local mode with strong heuristic analysis.

## API Keys (Free)

| Service | Get Key At | Free Tier |
|---------|-----------|-----------|
| Google Safe Browsing | console.cloud.google.com/apis/credentials | 10,000/day |
| VirusTotal | virustotal.com/gui/my-apikey | 500/day |
| PhishTank | phishtank.org/developer_info.php | Unlimited |
