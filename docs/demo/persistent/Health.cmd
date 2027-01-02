@echo off
setlocal
cd /d "%~dp0..\..\.."
title TRACE Hackathon - Health
".venv\Scripts\python.exe" -B -X utf8 -u scripts\hackathon.py health
if errorlevel 1 (
  echo Health failed. Check Docker Desktop and the messages above.
  pause
  exit /b 1
)
pause
