@echo off
setlocal enabledelayedexpansion

:: ShieldStack Guard - Native Messaging Host Launcher
set "SCRIPT_DIR=%~dp0"
set "BACKEND_DIR=%SCRIPT_DIR%..\"

:: Prefer the documented .venv, then legacy venv, then system Python.
set "PYTHON_EXE=%BACKEND_DIR%.venv\Scripts\python.exe"
if not exist "%PYTHON_EXE%" (
    set "PYTHON_EXE=%BACKEND_DIR%venv\Scripts\python.exe"
)
if not exist "%PYTHON_EXE%" (
    set "PYTHON_EXE=python.exe"
)

:: Run host with unbuffered stdio
"%PYTHON_EXE%" -u "%SCRIPT_DIR%shieldstack_host.py" %*
exit /b %ERRORLEVEL%
