@echo off
cd /d "%~dp0"
if not exist ".venv" (
  python -m venv .venv
)
call .venv\Scripts\activate.bat
pip install -q -r requirements.txt
if "%HOST%"=="" set HOST=127.0.0.1
if "%PORT%"=="" set PORT=5000
where waitress-serve >nul 2>nul
if %ERRORLEVEL%==0 (
  echo Starting School Tracker v2 with Waitress at http://%HOST%:%PORT%
  waitress-serve --listen=%HOST%:%PORT% server:app
) else (
  python server.py
)
pause
