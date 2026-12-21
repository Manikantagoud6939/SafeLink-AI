@echo off
title SafeLink AI - Auto Runner & Watchdog
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0auto_run_safelink.ps1" -Watch
pause
