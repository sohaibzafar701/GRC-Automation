<#
.SYNOPSIS
    Kill anything on port 8000, activate the project venv, and restart uvicorn.

.DESCRIPTION
    1. Finds and kills any process bound to port 8000 (uvicorn / python / stray).
    2. Activates the project's .venv.
    3. Starts the FastAPI app with uvicorn app.main:app --reload on port 8000.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\restart_server.ps1
#>

$ErrorActionPreference = "Stop"

$Port = 8000

# Project root is the parent of this script's folder.
$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
Set-Location $ProjectRoot

Write-Host "==> Project root: $ProjectRoot" -ForegroundColor Cyan

# --- 1. Kill whatever is listening on the port -----------------------------
Write-Host "==> Freeing port $Port ..." -ForegroundColor Cyan
$pids = @()
try {
    $pids = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop |
        Select-Object -ExpandProperty OwningProcess -Unique
} catch {
    # Get-NetTCPConnection not available or nothing listening; fall back to netstat.
    $pids = netstat -ano -p tcp |
        Select-String ":$Port\s" |
        ForEach-Object { ($_ -split '\s+')[-1] } |
        Where-Object { $_ -match '^\d+$' -and $_ -ne '0' } |
        Select-Object -Unique
}

# Never try to kill the System Idle process.
$pids = $pids | Where-Object { $_ -and $_ -ne 0 -and $_ -ne '0' }

if ($pids) {
    foreach ($processId in $pids) {
        try {
            $proc = Get-Process -Id $processId -ErrorAction Stop
            Write-Host "    Killing PID $processId ($($proc.ProcessName))" -ForegroundColor Yellow
            Stop-Process -Id $processId -Force -ErrorAction Stop
        } catch {
            Write-Host "    Could not kill PID $processId : $($_.Exception.Message)" -ForegroundColor DarkYellow
        }
    }
    Start-Sleep -Seconds 1
} else {
    Write-Host "    Nothing was listening on port $Port." -ForegroundColor DarkGray
}

# --- 2. Activate the virtual environment -----------------------------------
$Activate = Join-Path $ProjectRoot ".venv\Scripts\Activate.ps1"
if (-not (Test-Path $Activate)) {
    throw "Virtual environment not found at $Activate. Create it with: python -m venv .venv"
}
Write-Host "==> Activating venv ..." -ForegroundColor Cyan
& $Activate

# --- 3. Start the server ----------------------------------------------------
$Uvicorn = Join-Path $ProjectRoot ".venv\Scripts\uvicorn.exe"
Write-Host "==> Starting uvicorn on http://127.0.0.1:$Port ..." -ForegroundColor Green
& $Uvicorn "app.main:app" --reload --host 127.0.0.1 --port $Port
