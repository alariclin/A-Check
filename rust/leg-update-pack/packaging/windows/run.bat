@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul 2>&1
title A-Check
cd /d "%~dp0" || exit /b 1
if exist "%~dp0acheck-rs.exe" goto :run_rs
if not exist "%~dp0acheck.exe" goto :no_binary
"%~dp0acheck.exe" %*
goto :done
:run_rs
"%~dp0acheck-rs.exe" %*
goto :done
:done
set "EXIT_CODE=%errorlevel%"
set "ARG1=%~1"
if "!ARG1!"=="" pause
exit /b %EXIT_CODE%
:no_binary
echo [错误 / Error] 未找到 acheck.exe，请确认解压完整。/ acheck.exe not found; please re-extract the full archive.
echo.
pause
exit /b 1
