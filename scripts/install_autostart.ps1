# Starts Threat Intel Feed automatically, hidden, every time you sign in to Windows.
#
# Usage (from the project folder, in PowerShell):
#     powershell -ExecutionPolicy Bypass -File scripts\install_autostart.ps1
#
# It first tries a Scheduled Task. If Windows refuses (some PCs require
# administrator rights for that), it falls back to a shortcut in your Startup
# folder, which needs no special rights. Either way, no administrator account
# and no third-party service manager is needed.

$ErrorActionPreference = "Stop"
$taskName = "ThreatIntelFeed"
$root = Split-Path -Parent $PSScriptRoot
$loop = Join-Path $PSScriptRoot "run_loop.ps1"
$arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$loop`""

if (-not (Test-Path (Join-Path $root ".venv\Scripts\pythonw.exe"))) {
    Write-Host "Run setup.bat first." -ForegroundColor Red
    exit 1
}

$installed = $false
try {
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arguments -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings `
        -Description "Threat Intel Feed Discord bot" -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
    $installed = $true
    Write-Host "Scheduled Task '$taskName' created and started." -ForegroundColor Green
}
catch {
    Write-Host "Scheduled Task not created ($($_.Exception.Message)). Using the Startup folder instead."
}

if (-not $installed) {
    $startup = [Environment]::GetFolderPath("Startup")
    $shortcutPath = Join-Path $startup "$taskName.lnk"
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = "powershell.exe"
    $shortcut.Arguments = $arguments
    $shortcut.WorkingDirectory = $root
    $shortcut.WindowStyle = 7
    $shortcut.Description = "Threat Intel Feed Discord bot"
    $shortcut.Save()
    Start-Process -FilePath "powershell.exe" -ArgumentList $arguments -WorkingDirectory $root -WindowStyle Hidden
    Write-Host "Startup shortcut created at $shortcutPath and the bot was started." -ForegroundColor Green
}

Write-Host "The bot now runs in the background. Watch logs\threatintel.log, or use /intel status in Discord."
Write-Host "To stop it:    powershell -ExecutionPolicy Bypass -File scripts\stop.ps1"
Write-Host "To remove it:  powershell -ExecutionPolicy Bypass -File scripts\uninstall_autostart.ps1"
