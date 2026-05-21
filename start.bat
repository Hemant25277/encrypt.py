@echo off
title SecureTransfer Startup
echo ==================================================
echo   Starting Secure File Transfer ...
echo ==================================================

REM Start Flask Server in a new window
start "SecureTransfer Backend" cmd /c "python app.py & pause"

REM Wait a second for Flask to start
timeout /t 2 /nobreak > nul

REM Start Localtunnel in a new window
echo Starting Localtunnel for public web access...
start "SecureTransfer Tunnel" cmd /c "npx localtunnel --port 5001 & pause"

echo.
echo Both the Backend and Localtunnel have been started in separate windows!
echo Check the Localtunnel window to get your public URL (https://xyz.loca.lt).
echo.
pause
