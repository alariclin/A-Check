@echo off
setlocal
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
rem No arg forwarding: cmd.exe re-parses expanded batch arguments,
rem so a quote in an argument breaks out and runs as a command.
rem For CLI flags run acheck-rs.exe directly.
"%~dp0acheck-rs.exe"
set "EXIT_CODE=%errorlevel%"
pause
exit /b %EXIT_CODE%
