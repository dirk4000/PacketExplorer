@echo off
setlocal
cd /d "%~dp0.."
echo PacketExplorer v0.13.0 - external reference comparison
echo Requires Node.js, Python and an installed Wireshark/tshark. Captures stay local.
set "OUT=reports\reference-results-%RANDOM%-%RANDOM%"
set "ZIP=%OUT%.zip"
where py >nul 2>nul
if errorlevel 1 (python tools\reference_corpus.py --out "%OUT%" --archive "%ZIP%" %*) else (py -3 tools\reference_corpus.py --out "%OUT%" --archive "%ZIP%" %*)
set "RESULT=%ERRORLEVEL%"
echo Results: %OUT%
echo Please send the report ZIP: %ZIP%
pause
exit /b %RESULT%
