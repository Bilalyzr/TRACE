@echo off
setlocal
cd /d "%~dp0..\..\.."
title TRACE Hackathon - Rotate
".venv\Scripts\python.exe" -B -X utf8 -u scripts\hackathon.py rotate
if errorlevel 1 (
  echo Rotate failed. Check Docker Desktop and the messages above.
  pause
  exit /b 1
)
exit /b 0
