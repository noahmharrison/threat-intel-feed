# Runs the bot with no console window and restarts it if it stops unexpectedly.
# Started by the autostart entry that install_autostart.ps1 creates.
# Output goes to logs\threatintel.log.

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = Join-Path $root ".venv\Scripts\pythonw.exe"

if (-not (Test-Path $python)) {
    Write-Error "Run setup.bat first: $python not found."
    exit 1
}

while ($true) {
    $process = Start-Process -FilePath $python -ArgumentList "-m", "threatintel", "run" `
        -WorkingDirectory $root -WindowStyle Hidden -PassThru -Wait
    # 0 = stopped on purpose, 2 = configuration problem, 3 = already running
    if ($process.ExitCode -in 0, 2, 3) { break }
    Start-Sleep -Seconds 30
}
