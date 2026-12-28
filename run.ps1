# Starts the analysis engine and the web app together, and stops both on Ctrl+C.
#   .\run.ps1              -> http://localhost:8080
#   .\run.ps1 -Port 8090   -> use another port when 8080 is taken
# Expects the Phish-Hawk-AI project next to this one (override with -AiDir).
param(
    [int]$Port = 8080,
    [string]$AiDir = (Join-Path $PSScriptRoot "..\Phish-Hawk-AI")
)

function Test-Engine {
    try { return (Invoke-RestMethod "http://127.0.0.1:5000/health" -TimeoutSec 2).status -eq "ok" } catch { return $false }
}

if (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) {
    Write-Host "Port $Port is already in use. Try: .\run.ps1 -Port 8090" -ForegroundColor Yellow
    exit 1
}

$engine = $null
if (Test-Engine) {
    Write-Host "Using the analysis engine that is already running."
} else {
    $python = Join-Path $AiDir ".venv\Scripts\python.exe"
    # The file can exist and still not work, for example after Python itself was removed.
    $works = $false
    if (Test-Path $python) { & $python -c "import fastapi, onnxruntime" 2>$null; $works = $LASTEXITCODE -eq 0 }
    if (-not $works) {
        Write-Host "The engine's Python environment is missing or broken: $AiDir\.venv" -ForegroundColor Yellow
        Write-Host "Set it up with the steps under 'Run it' in Phish-Hawk-AI\README.md."
        exit 1
    }
    Write-Host "Starting the analysis engine..."
    $engine = Start-Process -FilePath $python -ArgumentList "api.py" -WorkingDirectory $AiDir -WindowStyle Hidden -PassThru
    for ($i = 0; $i -lt 60 -and -not (Test-Engine); $i++) {
        if ($engine.HasExited) { Write-Host "The engine stopped while starting. Run 'python api.py' in $AiDir to see why." -ForegroundColor Yellow; exit 1 }
        Start-Sleep -Milliseconds 500
    }
}

try {
    Write-Host "Starting the web app. Open http://localhost:$Port when it says 'Started'. Press Ctrl+C to stop."
    & (Join-Path $PSScriptRoot "mvnw.cmd") spring-boot:run "-Dspring-boot.run.arguments=--server.port=$Port"
}
finally {
    if ($engine) {
        # The venv launcher starts the real Python as a child, so stop the whole tree.
        & taskkill /PID $engine.Id /T /F 2>$null | Out-Null
        Write-Host "Analysis engine stopped."
    }
}
