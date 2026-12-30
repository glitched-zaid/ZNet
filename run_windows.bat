@echo off
title NetMerge Desktop
cd /d "%~dp0"
where python >nul 2>nul
if %errorlevel% neq 0 (
  echo Python 3 is required. Install it from https://www.python.org/downloads/
  pause
  exit /b 1
)
python -c "import psutil" >nul 2>nul || (echo Installing psutil for reliable adapter detection... & python -m pip install --quiet --disable-pip-version-check psutil >nul 2>nul)
python app.py
pause
