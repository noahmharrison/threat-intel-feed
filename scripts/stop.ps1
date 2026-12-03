# Stops a background copy of Threat Intel Feed (the restart loop, then the bot).
#     powershell -ExecutionPolicy Bypass -File scripts\stop.ps1

$root = Split-Path -Parent $PSScriptRoot

function Test-InProject($process) {
    $cmd = [string]$process.CommandLine
    $exe = [string]$process.ExecutablePath
    return $cmd.ToLower().Contains($root.ToLower()) -or $exe.ToLower().StartsWith($root.ToLower())
}

$all = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine }

# The restart loop first, so it cannot bring the bot straight back.
$loops = $all | Where-Object { $_.CommandLine.Contains("run_loop.ps1") -and (Test-InProject $_) }
$bots = $all | Where-Object {
    $_.Name -like "python*" -and $_.CommandLine.Contains("-m threatintel run") -and (Test-InProject $_)
}

$stopped = 0
foreach ($process in @($loops) + @($bots)) {
    if ($null -eq $process) { continue }
    try {
        Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop
        $stopped++
    }
    catch { }
}

if ($stopped) { Write-Host "Stopped $stopped process(es)." -ForegroundColor Green }
else { Write-Host "Threat Intel Feed does not appear to be running in the background." }
