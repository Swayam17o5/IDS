@echo off
:: ============================================================
::  AegisNIDS  --  Step 3: Run Demo Attacks (Blind Mode)
::  Open this in a SECOND terminal while the server is running.
::  Streams 4 random CICIDS2017 attack flows to the backend.
::  No Nmap, no Administrator privileges, no internet needed.
:: ============================================================
title AegisNIDS -- Demo Attack Replay
cd /d "%~dp0"

echo.
echo  ==========================================================
echo   AegisNIDS -- Demo Attack Replay (Blind Mode)
echo  ==========================================================
echo.
echo  Make sure AegisNIDS is already running in another window
echo  (run 2_START_AEGISNIDS.bat first).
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

:: ── Wait for server to be ready ──────────────────────────────
echo  Waiting 3 seconds for server to be ready ...
timeout /t 3 /nobreak >nul

:: ── Run blind-mode replay ────────────────────────────────────
echo.
echo  Sending 4 random attack flows (label hidden until model answers) ...
echo.
python replay_traffic.py --blind --count 4 --delay 2

echo.
echo  ==========================================================
echo   Replay complete. Check the dashboard for live alerts.
echo  ==========================================================
echo.
pause
