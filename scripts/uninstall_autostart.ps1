# Removes the autostart entry created by install_autostart.ps1 and stops the bot.
#     powershell -ExecutionPolicy Bypass -File scripts\uninstall_autostart.ps1

$taskName = "ThreatIntelFeed"

& (Join-Path $PSScriptRoot "stop.ps1")

if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Host "Scheduled Task '$taskName' removed."
}

$shortcut = Join-Path ([Environment]::GetFolderPath("Startup")) "$taskName.lnk"
if (Test-Path $shortcut) {
    Remove-Item $shortcut
    Write-Host "Startup shortcut removed."
}
Write-Host "Autostart removed. Your settings, database and logs were left in place."
