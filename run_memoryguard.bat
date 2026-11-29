@echo off
setlocal
cd /d "%~dp0"
title MemoryGuard Launcher

echo ========================================================
echo        Starting MemoryGuard Forensic Platform...
echo ========================================================
echo.

echo [1/3] Starting Backend API Server (Port 8000)...
start "MemoryGuard Backend" cmd /k "cd /d "%~dp0backend" && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000"

echo [2/3] Starting Frontend Web Server (Port 5173)...
start "MemoryGuard Frontend" cmd /k "cd /d "%~dp0frontend" && node serve.js"

echo [3/3] Waiting for servers to initialize...
ping 127.0.0.1 -n 4 >nul

echo Opening MemoryGuard in browser...
start http://localhost:5173

echo.
echo ========================================================
echo  MemoryGuard is running!
echo  Web App URL:   http://localhost:5173
echo  API Docs URL:  http://localhost:8000/docs
echo ========================================================
