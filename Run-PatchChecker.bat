@echo off
rem Starts the December 2026 Patch Status Checker (read-only).
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Dec2026PatchChecker-GUI.ps1"
