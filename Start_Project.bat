@echo off
setlocal
cd /d "%~dp0"
title Network Packet Monitoring and Analysis System

 echo.
echo ============================================================
echo   Network Packet Monitoring and Analysis System
echo ============================================================
echo.

REM Create the project's private Python environment on first launch.
if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating the Python environment...
    where py >nul 2>&1
    if not errorlevel 1 (
        py -3.12 -m venv .venv
        if errorlevel 1 py -3 -m venv .venv
    ) else (
        python -m venv .venv
    )
    if errorlevel 1 goto :python_error
) else (
    echo [1/3] Existing Python environment found.
)

REM Install dependencies only once. The marker is written after successful install.
if not exist ".venv\dependencies_installed" (
    echo.
    echo [2/3] Installing required Python packages. This needs internet
    echo       access and may take a few minutes on the first run.
    .venv\Scripts\python.exe -m pip install --upgrade pip
    if errorlevel 1 goto :install_error
    .venv\Scripts\python.exe -m pip install -r requirements.txt
    if errorlevel 1 goto :install_error
    echo ready>.venv\dependencies_installed
) else (
    echo [2/3] Project packages are already installed.
)

echo.
echo [3/3] Starting the dashboard in your browser...
echo       Keep this window open while using the application.
echo       Close this window to stop the application.
echo.
.venv\Scripts\python.exe -m streamlit run app.py
if errorlevel 1 goto :launch_error
exit /b 0

:python_error
echo.
echo Python was not found or a virtual environment could not be created.
echo Install Python 3.11 or 3.12 (64-bit), enable Add Python to PATH,
echo then run this file again.
pause
exit /b 1

:install_error
echo.
echo Package installation failed. Check your internet connection,
echo then run Start_Project.bat again. The incomplete setup will be retried.
pause
exit /b 1

:launch_error
echo.
echo The dashboard could not start. Check that Python packages installed
 echo successfully, then see docs\VERIFICATION_STATUS.md for known limitations.
pause
exit /b 1
