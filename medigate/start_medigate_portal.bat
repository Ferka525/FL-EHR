@echo off
REM ============================================================
REM  MEDIGATE Third-Party Portal - Quick Local Test
REM  Double-click to open the Signup page directly, for quick
REM  testing on your own machine without building the .exe.
REM
REM  For the version you actually SHARE with other people, build
REM  "MEDIGATE Portal.exe" instead - see BUILD_EXE.md. That's a
REM  single file with no visible folder or filenames.
REM ============================================================

cd /d "%~dp0"
start "" "Third Party Signup.dc.html"
