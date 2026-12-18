@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" bootstrap.py setup
) else (
  where py >nul 2>nul
  if errorlevel 1 (
    python bootstrap.py setup
  ) else (
    py -3 bootstrap.py setup
  )
)
if errorlevel 1 (
  echo Setup failed. See the message above and docs\offline_installation.md.
  pause
  exit /b 1
)
echo Setup complete. Open Start.cmd to launch OSINT Assistant.
pause
