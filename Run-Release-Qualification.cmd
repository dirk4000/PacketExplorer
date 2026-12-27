@echo off
setlocal
cd /d "%~dp0"
echo PacketExplorer v0.13.0 - final candidate evidence
echo Requires Python 3.10+ and Node.js 22, 24 or 26, plus installed Wireshark/tshark for reference.
echo Uses only bundled synthetic captures. Reports remain local.
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js not found. Install Node.js 22, 24 or 26 first.
  pause
  exit /b 1
)
if not exist ".chromium-venv\Scripts\python.exe" (
  where py >nul 2>nul
  if not errorlevel 1 (
    py -3 -m venv ".chromium-venv"
  ) else (
    python -m venv ".chromium-venv"
  )
)
if not exist ".chromium-venv\Scripts\python.exe" (
  echo Python 3.10 or later is required.
  pause
  exit /b 1
)
".chromium-venv\Scripts\python.exe" -u tools\release_review.py --collect --install %*
set "RESULT=%ERRORLEVEL%"
echo.
echo Please send PacketExplorer-Release-Review-*.zip from reports.
pause
exit /b %RESULT%
