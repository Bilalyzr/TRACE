@echo off
setlocal
cd /d "%~dp0..\..\.."
title TRACE Hackathon - Reset
".venv\Scripts\python.exe" -B -X utf8 -u scripts\hackathon.py reset
if errorlevel 1 (
  echo Reset failed. Check Docker Desktop and the messages above.
  pause
  exit /b 1
)
exit /b 0
