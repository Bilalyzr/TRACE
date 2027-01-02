@echo off
setlocal
cd /d "%~dp0..\..\.."
title TRACE Hackathon - Stop
".venv\Scripts\python.exe" -B -X utf8 -u scripts\hackathon.py stop
if errorlevel 1 (
  echo Stop failed. Check Docker Desktop and the messages above.
  pause
  exit /b 1
)
exit /b 0
