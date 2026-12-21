@echo off
title SafeLink - Public Tunnel Launcher
cd /d "%~dp0"
set SAFELINK_HOST=0.0.0.0
set SAFELINK_PORT=8000
set SAFELINK_TRUST_PROXY=true

echo [1/2] Starting SafeLink v2.0.0 on port 8000...
start "SafeLink Server" cmd /c "cd /d ""%~dp0"" && set SAFELINK_HOST=0.0.0.0 && set SAFELINK_PORT=8000 && set SAFELINK_TRUST_PROXY=true && py -3.14 main.py"
timeout /t 3 /nobreak >nul

echo [2/2] Starting public HTTPS tunnel...
echo If ngrok asks for an authtoken, run: ngrok config add-authtoken YOUR_TOKEN
where ngrok >nul 2>&1
if %errorlevel%==0 (
    ngrok http 8000
    if %errorlevel%==0 goto :end
)

if exist "C:\Program Files (x86)\cloudflared\cloudflared.exe" (
    "C:\Program Files (x86)\cloudflared\cloudflared.exe" tunnel --url http://127.0.0.1:8000 --protocol http2 --edge-ip-version 4
    goto :end
)

echo Please install or authenticate ngrok or cloudflared to open a public URL.
:end
pause
