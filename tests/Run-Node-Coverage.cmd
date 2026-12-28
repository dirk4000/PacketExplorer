@echo off
setlocal
cd /d "%~dp0.."
echo PacketExplorer RC139 - local Node.js coverage
echo Requires Python and Node 22 or 24. Separate from normal uninstrumented tests.
set "OUT=local-coverage-%RANDOM%-%RANDOM%"
where py >nul 2>nul
if errorlevel 1 (python tools\measure_coverage.py --out "%OUT%" %*) else (py -3 tools\measure_coverage.py --out "%OUT%" %*)
set "RESULT=%ERRORLEVEL%"
echo Results: %OUT%
pause
exit /b %RESULT%
