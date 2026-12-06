@echo off
rem Read-only disk encryption check. Needs administrator.
fltmc >nul 2>&1
if errorlevel 1 (
  echo This check needs administrator rights.
  echo Right-click this file and choose "Run as administrator".
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-disk.ps1"
