@echo off
rem Builds and starts CPCT on Windows. Docker Desktop must be running.
cd /d "%~dp0"
docker compose up --build --detach --wait --force-recreate
if errorlevel 1 (
    echo CPCT could not start. Check that Docker Desktop is running and that nothing else is using port 8000.
    pause
    exit /b 1
)
start http://127.0.0.1:8000
