# Deploy the optional SHIVAX backend

The extension works fully without this server. Deploy it only if you want
RDAP registration observations, TLS certificate inspection, redirect analysis
and (when a key is set) Google Safe Browsing. Without the backend, these checks
are shown as **unknown**.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Returns `{ "status": "ok", "service": "shivax", "version": "0.1.0" }` |
| POST | `/api/analyze` | Body `{ "url": "https://example.com/page" }`. Returns `{ available, rdap, tls, redirects, safeBrowsing, cached }` |

Each upstream check reports its own `available: true|false` and `reason`, so a
failed lookup is shown as unavailable, never as a safe result. The server
accepts public `http(s)` URLs only (private, loopback, link-local and reserved
addresses are rejected), limits request bodies to 4 KB, rate limits `/api/analyze`
to 60 requests per minute per IP, and caches results in memory for 5 minutes.

## Environment variables

Copy `.env.example` to `.env`.

| Variable | Default | Notes |
| --- | --- | --- |
| `PORT` | `3000` | Port the server listens on. |
| `ALLOWED_ORIGINS` | empty | Comma-separated extra browser origins. `chrome-extension://` origins are always allowed. |
| `SAFE_BROWSING_API_KEY` | empty | Optional Google Safe Browsing key. Without it, Safe Browsing is reported as "not configured". |
| `REQUEST_TIMEOUT_MS` | `6000` | Timeout for each upstream lookup. |
| `CACHE_TTL_MS` | `300000` | In-memory cache lifetime. |

## Option 1: Render (free plan)

1. Push this repository to GitHub.
2. In Render, choose **New > Web Service** and select the repository.
3. Use these settings:
   - Root directory: `backend`
   - Build command: `npm ci --omit=dev`
   - Start command: `node server.js`
   - Health check path: `/health`
4. Add `SAFE_BROWSING_API_KEY` only if you have a key.
5. Deploy. The service is reachable at `https://<service-name>.onrender.com`.

`render.yaml` in this folder describes the same service as a blueprint.

## Option 2: Docker

```bash
cd backend
docker build -t shivax-backend .
docker run --rm -p 3000:3000 --env-file .env shivax-backend
curl http://127.0.0.1:3000/health
```

## Option 3: local Node.js

```bash
cd backend
npm ci
cp .env.example .env
npm start
```

## Point the extension at the backend

1. Open `engine/config.js` and set `API_URLS` to your server, for example
   `['https://shivax-backend.onrender.com', 'http://localhost:3000']`.
2. Reload the extension on `chrome://extensions`.
3. Open the SHIVAX popup, go to **Settings**, and turn on **Backend enrichment**.
   It is off by default.

When the backend is enabled, the full page address is sent to this server. The
popup and the badge show "Backend unavailable" with the reason if the server
cannot be reached, and the local checks keep working.
