@echo off
cd /d "%~dp0"
start "Kamelizer Dashboard" http://127.0.0.1:8765
where py >nul 2>nul
if %errorlevel%==0 (
  py app.py
) else (
  python app.py
)
if errorlevel 1 (
  echo.
  echo Kamelizer could not start. Please install Python 3 and try again.
  pause
)
