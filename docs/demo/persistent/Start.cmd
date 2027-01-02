@echo off
setlocal
cd /d "%~dp0..\..\.."
title TRACE Hackathon - Start
".venv\Scripts\python.exe" -B -X utf8 -u scripts\hackathon.py start
if errorlevel 1 (
  echo Start failed. Check Docker Desktop and the messages above.
  pause
  exit /b 1
)
start "" "http://127.0.0.1:4197/login"
