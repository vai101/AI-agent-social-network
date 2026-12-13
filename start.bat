@echo off
cd /d "%~dp0"
echo Starting Agent Social Network...
echo Keep this window open while using the app.
echo Open http://127.0.0.1:8000 in your browser.
python -u app.py
if errorlevel 1 (
  echo.
  echo The server stopped or could not start. Check the error above.
  pause
)
