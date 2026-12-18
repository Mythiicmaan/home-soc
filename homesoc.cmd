@echo off
rem Run the HomeSOC command line from anywhere: homesoc scan --since 24h
setlocal
set "PYTHONPATH=%~dp0"
"%~dp0.venv\Scripts\python.exe" -m homesoc %*
