@echo off
:: ============================================================
::  AegisNIDS  --  Step 2: Start the SOC Dashboard
::  Run this every time you want to start AegisNIDS.
::  The dashboard will open automatically in your browser.
:: ============================================================
title AegisNIDS -- SOC Dashboard
cd /d "%~dp0"

echo.
echo  ==========================================================
echo   AegisNIDS -- Starting SOC Dashboard
echo  ==========================================================
echo.

:: ── Confirm venv exists ──────────────────────────────────────
if not exist venv\Scripts\activate.bat (
    echo  [ERROR] Virtual environment not found.
    echo  Please run  1_INSTALL_FIRST_TIME.bat  first.
    echo.
    pause
    exit /b 1
)

:: ── Activate venv ────────────────────────────────────────────
call venv\Scripts\activate.bat

:: ── Open dashboard in default browser (non-blocking) ────────
echo  Opening dashboard in browser ...
start http://127.0.0.1:8000

:: ── Start Uvicorn server ─────────────────────────────────────
echo.
echo  Starting AegisNIDS backend on http://127.0.0.1:8000
echo  Press Ctrl+C to stop the server.
echo.
python run_server.py
