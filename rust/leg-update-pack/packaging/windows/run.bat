@echo off
setlocal
chcp 65001 >nul 2>&1
title A-Check
cd /d "%~dp0" || exit /b 1
if exist "%~dp0acheck-rs.exe" goto :run_rs
if not exist "%~dp0acheck.exe" goto :try_python
"%~dp0acheck.exe" %*
goto :done
:run_rs
"%~dp0acheck-rs.exe" %*
goto :done
:try_python
where python >nul 2>&1 && python "%~dp0acheck.py" %* && goto :done
goto :no_binary
:done
set "EXIT_CODE=%errorlevel%"
if "%~1"=="" pause
exit /b %EXIT_CODE%
:no_binary
echo [错误 / Error] 未找到 acheck.exe，请确认解压完整。/ acheck.exe not found; please re-extract the full archive.
echo.
pause
exit /b 1
