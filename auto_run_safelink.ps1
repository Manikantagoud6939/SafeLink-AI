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

$TunnelLog = Join-Path $ProjectDir "cloudflared_tunnel.log"

function Get-CloudflaredExe {
    $candidates = @(
        (Get-Command "cloudflared" -ErrorAction SilentlyContinue).Source,
        "C:\Program Files (x86)\cloudflared\cloudflared.exe",
        "C:\Program Files\cloudflared\cloudflared.exe"
    )
    return $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}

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

function Get-CloudflareUrl {
    if (-not (Test-Path $TunnelLog)) { return $null }
    try {
        $content = Get-Content $TunnelLog -Raw -ErrorAction SilentlyContinue
        if ($content -match "https://[a-z0-9-]+\.trycloudflare\.com") {
            return $Matches[0]
        }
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
    $existing = Get-Process -Name "cloudflared" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "[OK] Cloudflare Tunnel is already running." -ForegroundColor Green
        return $null
    }
    $exe = Get-CloudflaredExe
    if (-not $exe) {
        Write-Host "[WARN] cloudflared not found; install via 'winget install --id Cloudflare.cloudflared'." -ForegroundColor Yellow
        return $null
    }
    if (Test-Path $TunnelLog) { Remove-Item $TunnelLog -Force -ErrorAction SilentlyContinue }
    Write-Host "[START] Launching Cloudflare Quick Tunnel (free HTTPS, no warning page)..." -ForegroundColor Cyan
    return Start-Process -FilePath $exe -ArgumentList @("tunnel", "--url", "http://127.0.0.1:8000", "--protocol", "http2", "--edge-ip-version", "4", "--logfile", $TunnelLog) -WorkingDirectory $ProjectDir -WindowStyle Minimized -PassThru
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

function Wait-ForCloudflareUrl {
    param([int]$TimeoutSeconds = 25)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $u = Get-CloudflareUrl
        if ($u) { return $u }
        Start-Sleep -Seconds 1
    }
    return $null
}

function Show-Urls {
    $publicUrl = Get-CloudflareUrl
    Write-Host ""
    Write-Host "=== SafeLink AI Live URLs ===" -ForegroundColor Cyan
    Write-Host "  Dashboard (Local):        http://127.0.0.1:8000/"
    Write-Host "  Presentation (Local):     http://127.0.0.1:8000/presentation"
    if ($publicUrl) {
        Write-Host "  Dashboard (Cloudflare):   $publicUrl/" -ForegroundColor Green
        Write-Host "  Presentation (Cloudflare):$publicUrl/presentation" -ForegroundColor Green
    } else {
        Write-Host "  Cloudflare Public URL:    (starting or not running)" -ForegroundColor Yellow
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
$null = Wait-ForCloudflareUrl -TimeoutSeconds 25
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
        if (-not (Get-Process -Name "cloudflared" -ErrorAction SilentlyContinue)) {
            if (Get-CloudflaredExe) {
                Write-Host "[RESTART] Cloudflare Tunnel stopped — restarting..." -ForegroundColor Yellow
                $null = Start-Tunnel
                $newUrl = Wait-ForCloudflareUrl -TimeoutSeconds 25
                if ($newUrl) { Write-Host "[NEW URL] $newUrl/" -ForegroundColor Green }
            }
        }
    }
}
