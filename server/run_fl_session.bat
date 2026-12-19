@echo off
REM ============================================================
REM  FL-EHR - Run Distributed FL Session
REM
REM  ONLY double-click this AFTER:
REM    1. start_central_server.bat is running and shows
REM       "Central server ready on port 9000"
REM    2. Every hospital teammate has confirmed their
REM       hospital_node.py is running and reachable
REM ============================================================

cd /d "%~dp0"

start "FL-EHR Distributed Run" cmd /k "python run_distributed.py"

echo.
echo run_distributed.py is starting in a new window.
echo Watch that window for the 10-round results table.
echo.
pause
