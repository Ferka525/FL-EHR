@echo off
title Hospital Node 1

REM Change to the folder where this BAT file is located
cd /d "%~dp0"

REM Set environment variables
set HOSPITAL_ID=1
set HOSPITAL_PORT=8001

echo ======================================
echo Starting Hospital Node %HOSPITAL_ID%
echo Port: %HOSPITAL_PORT%
echo ======================================
echo.

python -m uvicorn hospital_node:app --host 0.0.0.0 --port %HOSPITAL_PORT%

echo.
echo Server stopped.
pause