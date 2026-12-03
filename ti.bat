@echo off
rem  Shortcut for the command line tools, no need to activate the environment.
rem  Examples:   ti doctor     ti check-feeds     ti preview     ti test-discord
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo  Run setup.bat first.
    exit /b 1
)
".venv\Scripts\python.exe" -m threatintel %*
