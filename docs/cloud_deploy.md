# SafeLink AI — 24/7 Cloud Deployment Guide

Use cloud hosting so SafeLink AI (`/`) and the standalone Judge Presentation Website (`/presentation`) stay online **even when your laptop is completely turned off**.

> **Why laptop hosting stops:** `main.py` and `ngrok` use your laptop's CPU and Wi-Fi. When your laptop sleeps, shuts down, or loses power, `ngrok` cannot reach port `8000`.

---

## Option 1: Render (Easiest GitHub + Docker Deploy)

1. Sign in at [render.com](https://render.com) with your GitHub account.
2. Click **New → Blueprint** (or **New → Web Service**).
3. Select repository `Manikantagoud6939/SafeLink-AI` (branch `main`).
4. Render detects `render.yaml` and `Dockerfile` automatically:
   - **Health Check:** `/api/health`
   - **OCR:** Linux `tesseract-ocr` + `pytesseract` are installed automatically inside the container.
5. Set optional secrets under **Environment**:
   - `SAFELINK_ADMIN_TOKEN` — strongly recommended on public deployments to lock `/api/admin/*`.
   - `SAFELINK_API_TOKEN` — optional key if you want to require `X-API-Key` on API calls.
   - `GOOGLE_SAFE_BROWSING_API_KEY` / `VIRUSTOTAL_API_KEY` — optional live URL reputation APIs.
6. **24/7 Uptime Note:** Render's **Free** tier sleeps after ~15 minutes without traffic and wakes on the next visit (~30–60s). Choose **Starter** (paid) if you need zero-sleep 24/7 uptime.
7. Once deployed, your live URLs will be:
   - Dashboard: `https://<your-app>.onrender.com/`
   - Judge Presentation Deck: `https://<your-app>.onrender.com/presentation`
   - Health Check: `https://<your-app>.onrender.com/api/health`

---

## Option 2: Railway / Fly.io

- Connect the same GitHub repository `Manikantagoud6939/SafeLink-AI`.
- Both platforms detect `Dockerfile` automatically and inject the `PORT` environment variable (`config.py` reads `PORT` before `SAFELINK_PORT`).
- Set `SAFELINK_TRUST_PROXY=true` and `SAFELINK_ADMIN_TOKEN=<strong-random-value>`.

---

## Option 3: Microsoft Azure Container Apps / App Service

Ideal for Microsoft hackathon alignment:
1. Build and push the image from `Dockerfile` to Azure Container Registry (ACR).
2. Deploy to **Azure Container Apps** (target port `8000`, ingress enabled externally, min replicas `1` for always-on).
3. Store tokens/keys in **Container App Secrets** and map them to environment variables (`SAFELINK_ADMIN_TOKEN`, `SAFELINK_TRUST_PROXY=true`).
4. Future integrations (Microsoft Graph, Entra ID, Outlook, Defender, Azure AI) remain disabled until official tenant credentials and consent are configured.

---

## Storage & Privacy Reminder

- SafeLink never stores raw emails, SMS texts, or uploaded images in SQLite.
- Ephemeral container filesystems (e.g., Render free tier) reset anonymized SQLite telemetry counts on redeploy/restart. Mount a persistent disk (`SAFELINK_DB_PATH=/data/safelink.db`) if you want telemetry history to persist across restarts.
