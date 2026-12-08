
@echo off
setlocal EnableExtensions
title ShieldStack Guard Launcher

echo.
echo ==========================================
echo       ShieldStack Guard Launcher
echo ==========================================
echo.

REM Detect the folder containing this BAT file
set "PROJECT_DIR=%~dp0"
set "BACKEND_DIR=%PROJECT_DIR%backend"
set "PYTHON_EXE=%BACKEND_DIR%\.venv\Scripts\python.exe"
set "APP_SCRIPT=%BACKEND_DIR%\app.py"
set "REQUIREMENTS=%BACKEND_DIR%\requirements.txt"
set "LOG_FILE=%BACKEND_DIR%\shieldstack_backend.log"
set "SETUP_MARKER=%BACKEND_DIR%\.venv\.shieldstack_setup_complete"
set "HEALTH_URL=http://127.0.0.1:5000/health"

echo [INFO] Project folder:
echo %PROJECT_DIR%
echo.

REM Check required project files
if not exist "%APP_SCRIPT%" (
    echo [ERROR] Backend app.py was not found:
    echo %APP_SCRIPT%
    goto failed
)

if not exist "%REQUIREMENTS%" (
    echo [ERROR] requirements.txt was not found:
    echo %REQUIREMENTS%
    goto failed
)

REM ==========================================
REM FIRST-RUN PYTHON ENVIRONMENT SETUP
REM ==========================================

if exist "%PYTHON_EXE%" goto check_dependencies

echo [INFO] Python virtual environment not found.
echo [INFO] Checking for an installed Python version...
echo.

set "PYTHON_CMD="

REM Prefer Python 3.13, then 3.12
where py >nul 2>&1
if not errorlevel 1 (
    py -3.13 --version >nul 2>&1
    if not errorlevel 1 set "PYTHON_CMD=py -3.13"

    if not defined PYTHON_CMD (
        py -3.12 --version >nul 2>&1
        if not errorlevel 1 set "PYTHON_CMD=py -3.12"
    )

    REM Try the default Python 3 installation if neither was found
    if not defined PYTHON_CMD (
        py -3 --version >nul 2>&1
        if not errorlevel 1 set "PYTHON_CMD=py -3"
    )
)

REM Fallback to the python command
if not defined PYTHON_CMD (
    where python >nul 2>&1
    if not errorlevel 1 (
        python --version >nul 2>&1
        if not errorlevel 1 set "PYTHON_CMD=python"
    )
)

if not defined PYTHON_CMD (
    echo [ERROR] A compatible Python installation was not found.
    echo.
    echo Install Python 3.13 or 3.12, then run this file again.
    echo Make sure the Python launcher or PATH is available.
    goto failed
)

echo [INFO] Python command: %PYTHON_CMD%
echo [INFO] Creating the virtual environment...
echo.

%PYTHON_CMD% -m venv "%BACKEND_DIR%\.venv"

if errorlevel 1 (
    echo [ERROR] Could not create the virtual environment.
    goto failed
)

if not exist "%PYTHON_EXE%" (
    echo [ERROR] Virtual environment creation failed.
    goto failed
)

REM ==========================================
REM INSTALL DEPENDENCIES ON FIRST RUN
REM ==========================================

:check_dependencies

if exist "%SETUP_MARKER%" goto check_backend

echo.
echo [INFO] Installing ShieldStack dependencies.
echo [INFO] This may take several minutes on the first run.
echo.

"%PYTHON_EXE%" -m pip install -r "%REQUIREMENTS%"

if errorlevel 1 (
    echo.
    echo [ERROR] Dependency installation failed.
    echo Check your internet connection and requirements.txt.
    echo You can rerun this BAT file after fixing the problem.
    goto failed
)

REM Mark setup complete only after successful installation
echo ShieldStack dependencies installed successfully.>"%SETUP_MARKER%"

echo.
echo [INFO] Initial setup completed successfully.

REM ==========================================
REM CHECK IF BACKEND IS ALREADY READY
REM ==========================================

:check_backend

echo.
echo [INFO] Checking ShieldStack backend health...

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { $health = Invoke-RestMethod -Uri '%HEALTH_URL%' -TimeoutSec 2; if ($health.project -eq 'ShieldStack Guard' -and $health.ready -eq $true) { exit 0 } } catch {}; exit 1"

if not errorlevel 1 (
    echo.
    echo [READY] ShieldStack backend is already running.
    echo Health URL: %HEALTH_URL%
    echo You can open or reload the browser extension.
    goto success
)

REM ==========================================
REM START BACKEND
REM ==========================================

echo.
echo [INFO] Starting ShieldStack backend...

start "ShieldStack Guard Backend" /min cmd.exe /d /c ""%PYTHON_EXE%" "%APP_SCRIPT%" >> "%LOG_FILE%" 2>&1"

REM ==========================================
REM WAIT FOR BACKEND READINESS
REM ==========================================

echo [INFO] Waiting for the backend to become ready...

for /l %%I in (1,1,30) do (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { $health = Invoke-RestMethod -Uri '%HEALTH_URL%' -TimeoutSec 1; if ($health.project -eq 'ShieldStack Guard' -and $health.ready -eq $true) { exit 0 } } catch {}; exit 1"

    if not errorlevel 1 goto ready

    timeout.exe /t 1 /nobreak >nul
)

echo.
echo [ERROR] ShieldStack did not become ready within 30 attempts.
echo.
echo Check the backend log:
echo %LOG_FILE%
echo.
echo Another application may be using port 5000.
goto failed

:ready

echo.
echo ==========================================
echo       SHIELDSTACK IS READY
echo ==========================================
echo.
echo Health URL: %HEALTH_URL%
echo Log file:   %LOG_FILE%
echo.
echo Open or reload your ShieldStack extension.

goto success

:success
echo.
echo Launcher completed successfully.
exit /b 0

:failed
echo.
echo ShieldStack could not be started.
pause
exit /b 1
