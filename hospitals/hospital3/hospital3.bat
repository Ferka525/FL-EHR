@echo off
title Hospital Node 3

REM Change to the folder where this BAT file is located
cd /d "%~dp0"

REM Set environment variables
set HOSPITAL_ID=3
set HOSPITAL_PORT=8003

echo ======================================
echo Starting Hospital Node %HOSPITAL_ID%
echo Directory: %cd%
echo Port: %HOSPITAL_PORT%
echo ======================================
echo.

python -m uvicorn hospital_node:app --host 0.0.0.0 --port %HOSPITAL_PORT%

echo.
echo Server stopped.
pause