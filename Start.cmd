@echo off
setlocal
cd /d "%~dp0"
python bootstrap.py web --open-browser
if errorlevel 1 (
  echo Launch failed. Check the message above and docs\installation.md.
  pause
  exit /b 1
)
