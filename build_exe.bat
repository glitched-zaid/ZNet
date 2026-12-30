@echo off
title Build NetMerge.exe
cd /d "%~dp0"
echo ============================================
echo   Building NetMerge.exe  (takes 1-3 minutes)
echo ============================================
where python >nul 2>nul
if %errorlevel% neq 0 (
  echo Python 3.9+ is required to BUILD the exe. Install it from https://www.python.org/downloads/
  echo (tick "Add python.exe to PATH"). The finished exe does not need Python.
  pause
  exit /b 1
)
if not exist .buildvenv (
  echo Creating build environment...
  python -m venv .buildvenv || goto :fail
)
call .buildvenv\Scripts\activate.bat || goto :fail
python -m pip install --quiet --disable-pip-version-check --upgrade pip || goto :fail
python -m pip install --quiet --disable-pip-version-check -r requirements-build.txt || goto :fail
python -m PyInstaller --noconfirm --clean netmerge.spec || goto :fail
echo.
echo ============================================
echo   DONE
echo   dist\NetMerge.exe        - the app (tray icon, no console)
echo   dist\NetMerge_Debug.exe  - same app with a console, for troubleshooting
echo ============================================
explorer dist
pause
exit /b 0
:fail
echo.
echo BUILD FAILED - scroll up to see the error.
pause
exit /b 1
