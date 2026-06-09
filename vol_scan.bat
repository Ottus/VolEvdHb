@echo off
REM Volatility3 Scanner - Windows Batch Wrapper
REM Quick launcher for the advanced Volatility3 scanner

echo ========================================
echo Volatility3 Advanced Scanner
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

REM Run the advanced scanner
python "%SCRIPT_DIR%vol_scan_advanced.py" %*

pause
