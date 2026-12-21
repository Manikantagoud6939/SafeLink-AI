@echo off
title SafeLink v2.0.0 Server
cd /d "%~dp0"
set SAFELINK_HOST=0.0.0.0
set SAFELINK_PORT=8000
set SAFELINK_TRUST_PROXY=true
echo Starting SafeLink v2.0.0...
start "" http://127.0.0.1:8000/
py -3.14 main.py
pause
