@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run Setup.cmd in this folder first. Python 3.10 or newer is required.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" bootstrap.py web --open-browser
if errorlevel 1 (
  echo Launch failed. Check the message above. Close any previous assistant window before retrying.
  pause
  exit /b 1
)
