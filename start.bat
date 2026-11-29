@echo off
title MemoryGuard Launcher
echo ==========================================================
echo    MEMORYGUARD: DIGITAL FORENSICS & THREAT DETECTION     
echo ==========================================================
echo.
echo [1/2] Starting FastAPI Backend on http://127.0.0.1:8000...
start "MemoryGuard Backend" cmd /k "cd backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"

echo [2/2] Starting React Frontend on http://127.0.0.1:5173...
start "MemoryGuard Frontend" cmd /k "cd frontend && npm run dev -- --host 127.0.0.1 --port 5173"

echo.
echo ==========================================================
echo  MemoryGuard is running!
echo  Web Dashboard : http://127.0.0.1:5173
echo  API Docs      : http://127.0.0.1:8000/docs
echo ==========================================================
pause
