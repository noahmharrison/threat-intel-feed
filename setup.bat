@echo off
rem ---------------------------------------------------------------------------
rem  Threat Intel Feed - one-time setup for Windows.
rem  Creates a private Python environment in .venv and installs dependencies.
rem  Safe to run again at any time (for example after updating the project).
rem ---------------------------------------------------------------------------
setlocal
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
    where python >nul 2>nul && set "PY=python"
)
if not defined PY (
    echo.
    echo  Python was not found.
    echo  Install Python 3.10 or newer from https://www.python.org/downloads/windows/
    echo  and tick "Add python.exe to PATH" in the installer, then run setup.bat again.
    echo.
    pause
    exit /b 1
)

echo Using:
%PY% --version
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 (
    echo.
    echo  Python 3.10 or newer is required. Install a newer Python and run setup.bat again.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment in .venv ...
    %PY% -m venv .venv
    if errorlevel 1 (
        echo  Could not create the virtual environment.
        pause
        exit /b 1
    )
)

echo Installing dependencies ...
".venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo.
    echo  Dependency installation failed. Check your internet connection and try again.
    pause
    exit /b 1
)

if not exist ".env" (
    copy /y ".env.example" ".env" >nul
    echo Created .env from .env.example
)

echo.
echo  Setup complete. Next steps:
echo    1. Open .env in Notepad and fill in DISCORD_TOKEN and the two channel IDs
echo       (README.md, section "Discord setup", shows where to find them).
echo    2. Install Ollama from https://ollama.com/download and run:
echo           ollama pull llama3.2:3b
echo    3. Check everything:      ti doctor
echo    4. See a sample digest:   ti preview
echo    5. Start the bot:         run.bat
echo.
pause
