@echo off
rem Installs what is needed into the .venv folder here, then starts the dashboard. CI uses "prepare", which stops before starting.
setlocal
title C2 Beacon Hunter
cd /d "%~dp0"

set "PY=py"
where py >nul 2>nul || set "PY=python"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>nul || (
  echo Python 3.10 or newer is missing. Get it from https://www.python.org/downloads and start again.
  goto failed
)
if not exist .venv\Scripts\python.exe (
  echo Preparing. This happens once and takes about a minute.
  %PY% -m venv .venv || goto failed
)
fc /b requirements.txt .venv\installed.txt >nul 2>nul || (
  .venv\Scripts\python -m pip install --quiet --disable-pip-version-check -r requirements.txt || goto failed
  copy /y requirements.txt .venv\installed.txt >nul
)
if /i "%~1"=="prepare" exit /b 0

.venv\Scripts\python -m beaconhunter %*
if errorlevel 1 goto failed
exit /b 0

:failed
echo.
echo C2 Beacon Hunter did not start. The reason is shown above.
if /i not "%~1"=="prepare" pause
exit /b 1
