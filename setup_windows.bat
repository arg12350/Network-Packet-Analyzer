@echo off
setlocal
cd /d "%~dp0"

echo [1/3] Creating Python virtual environment...
py -3.12 -m venv .venv
if errorlevel 1 (
    echo Python 3.12 was not found. Trying the default Python 3 installation...
    py -3 -m venv .venv
    if errorlevel 1 (
        echo Could not create the environment. Install Python 3.11 or 3.12 and enable the Python Launcher.
        pause
        exit /b 1
    )
)

echo [2/3] Upgrading pip...
.venv\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 goto :failed

echo [3/3] Installing project dependencies...
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto :failed

echo.
echo Setup complete. Double-click run_app.bat to launch the project.
pause
exit /b 0

:failed
echo Dependency installation failed. Check your internet connection and Python installation, then retry setup_windows.bat.
pause
exit /b 1
