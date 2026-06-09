@echo off
REM Volatility3 Interactive Scanner - Windows Batch Wrapper
REM Quick launcher for the interactive Volatility3 scanner

echo ========================================
echo Volatility3 Interactive Scanner
echo ========================================
echo.

REM Check if Python is available
python --version >nul 2>&1
if errorlevel 1 (
    echo Error: Python is not installed or not in PATH
    pause
    exit /b 1
)

REM Get the directory where this batch file is located
set SCRIPT_DIR=%~dp0

REM Run the interactive scanner
python "%SCRIPT_DIR%interactive_scan.py"

pause
