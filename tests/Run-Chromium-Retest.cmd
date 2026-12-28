@echo off
call "%~dp0Run-Chromium-Tests.cmd" --test mobile-dialogs --test reassembly-rc113 --timeout 300 %*
exit /b %ERRORLEVEL%
