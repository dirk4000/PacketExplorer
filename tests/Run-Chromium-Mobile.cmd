@echo off
call "%~dp0Run-Chromium-Tests.cmd" --test mobile-dialogs %*
exit /b %ERRORLEVEL%
