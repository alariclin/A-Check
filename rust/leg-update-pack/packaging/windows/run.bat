@echo off
setlocal
chcp 65001 >nul 2>&1
title A-Check
cd /d "%~dp0" || exit /b 1
if not exist "%~dp0acheck.exe" goto :no_binary
"%~dp0acheck.exe" %*
set "EXIT_CODE=%errorlevel%"
if "%~1"=="" pause
exit /b %EXIT_CODE%
:no_binary
echo [错误 / Error] 未找到 acheck.exe，请确认解压完整。/ acheck.exe not found; please re-extract the full archive.
echo.
pause
exit /b 1
