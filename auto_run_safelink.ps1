param(
    [switch]$Watch,
    [switch]$NoBrowser,
    [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectDir

$env:SAFELINK_HOST = "0.0.0.0"
$env:SAFELINK_PORT = "8000"
$env:SAFELINK_TRUST_PROXY = "true"

function Test-Port8000 {
    return [bool](netstat -ano | Select-String ":8000\s+.*LISTENING")
}

function Test-LocalHealth {
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 3
        return ($h.status -eq "healthy")
    } catch {
        return $false
    }
}

function Get-NgrokUrl {
    try {
        $t = Invoke-RestMethod -Uri "http://127.0.0.1:4040/api/tunnels" -TimeoutSec 3
        $https = $t.tunnels | Where-Object { $_.proto -eq "https" } | Select-Object -First 1
        if ($https) { return $https.public_url }
        if ($t.tunnels -and $t.tunnels.Count -gt 0) { return $t.tunnels[0].public_url }
    } catch {
        return $null
    }
    return $null
}

function Start-Backend {
    if (Test-Port8000) {
        Write-Host "[OK] SafeLink backend is already listening on port 8000." -ForegroundColor Green
        return $null
    }
    Write-Host "[START] Launching SafeLink FastAPI backend (py -3.14 main.py)..." -ForegroundColor Cyan
    return Start-Process -FilePath "py" -ArgumentList @("-3.14", "main.py") -WorkingDirectory $ProjectDir -WindowStyle Minimized -PassThru
}

function Start-Tunnel {
    $existing = Get-Process -Name "ngrok" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "[OK] ngrok tunnel is already running." -ForegroundColor Green
        return $null
    }
    if (-not (Get-Command "ngrok" -ErrorAction SilentlyContinue)) {
        Write-Host "[WARN] ngrok not found in PATH; running local-only mode." -ForegroundColor Yellow
        return $null
    }
    Write-Host "[START] Launching ngrok HTTPS tunnel on port 8000..." -ForegroundColor Cyan
    return Start-Process -FilePath "ngrok" -ArgumentList @("http", "8000") -WorkingDirectory $ProjectDir -WindowStyle Minimized -PassThru
}

function Wait-UntilHealthy {
    param([int]$TimeoutSeconds = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-LocalHealth) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Show-Urls {
    $publicUrl = Get-NgrokUrl
    Write-Host ""
    Write-Host "=== SafeLink AI Live URLs ===" -ForegroundColor Cyan
    Write-Host "  Dashboard (Local):        http://127.0.0.1:8000/"
    Write-Host "  Presentation (Local):     http://127.0.0.1:8000/presentation"
    if ($publicUrl) {
        Write-Host "  Dashboard (Public HTTPS): $publicUrl/" -ForegroundColor Green
        Write-Host "  Presentation (Public):    $publicUrl/presentation" -ForegroundColor Green
    } else {
        Write-Host "  Public HTTPS:             (ngrok tunnel starting or not configured)" -ForegroundColor Yellow
    }
    Write-Host ""
}

if ($CheckOnly) {
    $ok = Test-LocalHealth
    Write-Host ("LOCAL_HEALTHY=" + $ok)
    Show-Urls
    exit 0
}

$null = Start-Backend
Write-Host "[WAIT] Waiting for SafeLink backend /api/health..." -ForegroundColor Cyan
if (-not (Wait-UntilHealthy -TimeoutSeconds 60)) {
    Write-Host "[ERROR] SafeLink backend did not become healthy within 60s." -ForegroundColor Red
    exit 1
}

$null = Start-Tunnel
Start-Sleep -Seconds 3
Show-Urls

if (-not $NoBrowser) {
    Start-Process "http://127.0.0.1:8000/"
}

if ($Watch) {
    Write-Host "[WATCH] Auto-restart monitor active. Press Ctrl+C to stop watching." -ForegroundColor Cyan
    while ($true) {
        Start-Sleep -Seconds 15
        if (-not (Test-Port8000)) {
            Write-Host "[RESTART] Backend stopped — restarting..." -ForegroundColor Yellow
            $null = Start-Backend
            $null = Wait-UntilHealthy -TimeoutSeconds 60
        }
        if (-not (Get-Process -Name "ngrok" -ErrorAction SilentlyContinue)) {
            if (Get-Command "ngrok" -ErrorAction SilentlyContinue) {
                Write-Host "[RESTART] ngrok stopped — restarting..." -ForegroundColor Yellow
                $null = Start-Tunnel
            }
        }
    }
}
