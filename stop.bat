@echo off
echo Stopping Reliability AI Checker...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr ":7000" ^| findstr "LISTENING"') do (
    echo Killing process on port 7000 (PID: %%a)
    taskkill /PID %%a /F >nul 2>&1
)
echo Done.
