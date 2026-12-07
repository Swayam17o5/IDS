@echo off
:: ============================================================
::  AegisNIDS  --  Step 1: First-Time Installation
::  Run this ONCE on any new Windows machine.
::  Requires Python 3.10+ already installed (python.exe in PATH).
::  No internet connection needed -- all wheels are in wheelhouse\
:: ============================================================
title AegisNIDS -- First-Time Installation
cd /d "%~dp0"

echo.
echo  ==========================================================
echo   AegisNIDS -- First-Time Installation
echo  ==========================================================
echo.

:: ── 1. Confirm Python is available ───────────────────────────
python --version >nul 2>&1
if errorlevel 1 (
    echo  [ERROR] Python not found in PATH.
    echo.
    echo  Please install Python 3.10 or later from https://python.org
    echo  Make sure to check "Add Python to PATH" during installation.
    echo.
    pause
    exit /b 1
)
for /f "tokens=*" %%v in ('python --version 2^>^&1') do echo  Found: %%v

:: ── 2. Create virtual environment ───────────────────────────
echo.
echo  [1/3] Creating virtual environment in venv\ ...
if exist venv\ (
    echo        venv\ already exists -- skipping creation.
) else (
    python -m venv venv
    if errorlevel 1 (
        echo  [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
    echo        Virtual environment created successfully.
)

:: ── 3. Activate venv ─────────────────────────────────────────
echo.
echo  [2/3] Activating virtual environment ...
call venv\Scripts\activate.bat
if errorlevel 1 (
    echo  [ERROR] Could not activate venv\Scripts\activate.bat
    pause
    exit /b 1
)
echo        Activated.

:: ── 4. Install from local wheelhouse (no internet needed) ────
echo.
echo  [3/3] Installing packages from wheelhouse\ (offline) ...
echo        This may take 2-5 minutes -- please wait.
echo.
pip install --no-index --find-links=wheelhouse -r requirements.txt
if errorlevel 1 (
    echo.
    echo  [ERROR] pip install failed.
    echo  Make sure wheelhouse\ contains all required .whl files
    echo  and that requirements.txt is present in this folder.
    echo.
    pause
    exit /b 1
)

echo.
echo  ==========================================================
echo   Installation complete!
echo   Run  2_START_AEGISNIDS.bat  to launch the dashboard.
echo  ==========================================================
echo.
pause
