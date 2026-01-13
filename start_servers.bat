@echo off
echo ==================================================
echo   LAUNCHING CINEMATIC 3D ENCRYPTION PORTAL
echo ==================================================

cd /d "%~dp0"

echo 1. Starting Backend (Port 8000)...
start "Backend (Keep Open)" cmd /k "call .venv\Scripts\activate && uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload || echo BACKEND CRASHED && pause"

echo 2. Starting Frontend (Port 3000)...
start "Frontend (Keep Open)" cmd /k "cd frontend && npm run dev || echo FRONTEND CRASHED && pause"

echo.
echo ==================================================
echo   SERVERS STARTED!
echo   Open: http://localhost:3000
echo   (Or try: http://127.0.0.1:3000)
echo ==================================================
pause
