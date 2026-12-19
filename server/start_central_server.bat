@echo off
REM ============================================================
REM  FL-EHR - Start Central Server
REM  Double-click this file to start central_server.py
REM  Leave the window that opens running for the entire session.
REM ============================================================

cd /d "%~dp0"

if "%FLEHR_SMTP_PASSWORD%"=="" (
    echo.
    echo  *** WARNING: FLEHR_SMTP_PASSWORD is not set in this window. ***
    echo  Approval/rejection emails will NOT be sent until you set it:
    echo      setx FLEHR_SMTP_PASSWORD "your_16_char_app_password"
    echo  ...then close ALL windows and double-click this launcher again.
    echo  Everything else works normally - keys are still issued and
    echo  visible via the portal's Check Status page.
    echo.
)

start "FL-EHR Central Server" cmd /k "python -m uvicorn central_server:app --host 0.0.0.0 --port 9000"

echo.
echo Central server is starting in a new window.
echo Look for: "Central server ready on port 9000"
echo.
echo Once you see that, and every hospital teammate has confirmed
echo their hospital_node.py is running, double-click run_fl_session.bat
echo to start the 10-round FL session.
echo.
pause
