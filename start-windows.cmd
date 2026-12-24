@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  echo Python 3.10+ is required. Install Python and run this again.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv || goto :fail
)
".venv\Scripts\python.exe" -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo Installing CybWatch dependencies into its local virtual environment...
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto :fail
)
echo Open http://localhost:8787 after the monitor starts.
".venv\Scripts\python.exe" cybwatch.py %*
exit /b %errorlevel%
:fail
echo Setup failed; see the error above.
pause
exit /b 1
