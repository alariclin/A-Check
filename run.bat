@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul 2>&1
title A-Check
cd /d "%~dp0" || exit /b 1
if exist "%~dp0acheck-rs.exe" goto :run
echo [错误 / Error] 未找到 acheck-rs.exe，请从 Releases 下载 Windows 包。
echo Download: https://github.com/alariclin/A-Check/releases
echo.
pause
exit /b 1
:run
"%~dp0acheck-rs.exe" %*
set "EXIT_CODE=%errorlevel%"
set "ARG1=%~1"
if "!ARG1!"=="" pause
exit /b %EXIT_CODE%
