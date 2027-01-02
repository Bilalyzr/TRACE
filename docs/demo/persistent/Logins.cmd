@echo off
setlocal
cd /d "%~dp0..\..\.."
title TRACE Hackathon - Logins
".venv\Scripts\python.exe" -B -X utf8 -u scripts\demo_logins.py --hackathon
if errorlevel 1 (
  echo Logins failed. Check Docker Desktop and the messages above.
  pause
  exit /b 1
)
exit /b 0
