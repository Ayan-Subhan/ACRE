# Build the demo's client and serve everything on http://127.0.0.1:8000
# Run from anywhere:  powershell -ExecutionPolicy Bypass -File acre\web\run.ps1
$ErrorActionPreference = "Stop"
$acre = Split-Path -Parent $PSScriptRoot
$client = Join-Path $PSScriptRoot "client"
Push-Location $client
if (-not (Test-Path "node_modules")) { npm install --no-fund --no-audit }
npm run build
Pop-Location
Push-Location $acre
& "..\.venv\Scripts\python.exe" -m uvicorn web.server.app:app --host 127.0.0.1 --port 8000
Pop-Location
