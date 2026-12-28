@echo off
setlocal
cd /d "%~dp0.."
echo PacketExplorer v0.13.0 - Chromium test runner
echo Uses bundled synthetic captures only. Python packages and Playwright Chromium
echo may be downloaded. No administrator rights are needed.
if not exist ".chromium-venv\Scripts\python.exe" (
  where py >nul 2>nul
  if not errorlevel 1 (
    py -3 -m venv ".chromium-venv"
  ) else (
    python -m venv ".chromium-venv"
  )
)
if not exist ".chromium-venv\Scripts\python.exe" (
  echo Python 3.10 or later is required. Install Python and retry.
  pause
  exit /b 1
)
".chromium-venv\Scripts\python.exe" -u tools\chromium_test_runner.py --install %*
set "RESULT=%ERRORLEVEL%"
echo.
echo Please send the PacketExplorer-Chromium-Report-*.zip from reports.
pause
exit /b %RESULT%
