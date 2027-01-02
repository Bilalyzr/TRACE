@echo off
title TRACE - private demo logins - do not project
"%~dp0..\..\.venv\Scripts\python.exe" -B "%~dp0..\..\scripts\demo_logins.py"
if errorlevel 1 pause
