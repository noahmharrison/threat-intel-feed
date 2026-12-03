@echo off
rem ---------------------------------------------------------------------------
rem  Threat Intel Feed - start the bot in this window.
rem  Restarts automatically after a crash or a lost connection.
rem  Press Ctrl+C to stop.
rem ---------------------------------------------------------------------------
setlocal
cd /d "%~dp0"
title Threat Intel Feed

if not exist ".venv\Scripts\python.exe" (
    echo  Run setup.bat first.
    pause
    exit /b 1
)

:loop
".venv\Scripts\python.exe" -m threatintel run
set "CODE=%ERRORLEVEL%"

if "%CODE%"=="0" exit /b 0
if "%CODE%"=="2" (
    echo.
    echo  Configuration problem - see the message above. Fix .env and start again.
    pause
    exit /b 2
)
if "%CODE%"=="3" (
    echo.
    echo  The bot is already running. Use scripts\stop.ps1 to stop the background copy.
    pause
    exit /b 3
)

echo.
echo  The bot stopped unexpectedly (exit code %CODE%). Restarting in 30 seconds.
echo  Press Ctrl+C to cancel.
timeout /t 30 /nobreak >nul
goto loop
