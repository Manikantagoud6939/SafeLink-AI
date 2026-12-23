@echo off
title SafeLink AI - Public Cloudflare Tunnel Launcher
cd /d "%~dp0"
set SAFELINK_HOST=0.0.0.0
set SAFELINK_PORT=8000
set SAFELINK_TRUST_PROXY=true

echo [1/2] Starting SafeLink v2.0.0 on port 8000...
powershell -NoProfile -ExecutionPolicy Bypass -Command "if (-not (netstat -ano | Select-String ':8000\s+.*LISTENING')) { Start-Process -FilePath 'py' -ArgumentList '-3.14','main.py' -WorkingDirectory '%~dp0' -WindowStyle Minimized }"
timeout /t 4 /nobreak >nul

echo [2/2] Starting Cloudflare Quick Tunnel (free HTTPS, no account or warning page)...
if exist "C:\Program Files (x86)\cloudflared\cloudflared.exe" (
    "C:\Program Files (x86)\cloudflared\cloudflared.exe" tunnel --url http://127.0.0.1:8000 --protocol http2 --edge-ip-version 4
    goto :end
)

where cloudflared >nul 2>&1
if %errorlevel%==0 (
    cloudflared tunnel --url http://127.0.0.1:8000 --protocol http2 --edge-ip-version 4
    goto :end
)

echo cloudflared was not found. Install it with: winget install --id Cloudflare.cloudflared
:end
pause
