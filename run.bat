@echo off
setlocal enabledelayedexpansion
set ROOT_DIR=%~dp0
if "%ROOT_DIR:~-1%"=="\" set ROOT_DIR=%ROOT_DIR:~0,-1%

if "%1"=="--help" (
  echo Usage: run.bat [--docker]
  echo   default  Install backend deps and run FastAPI locally on :8000
  echo   --docker Build and run the complete Docker Compose stack
  exit /b 0
)

if "%1"=="--docker" (
  docker info >nul 2>&1
  if errorlevel 1 (
    echo Docker and a running Docker daemon are required.
    exit /b 1
  )
  if not exist "%ROOT_DIR%\.env.example" (
    echo Missing required configuration template: .env.example
    exit /b 1
  )
  if not exist "%ROOT_DIR%\.env" (
    copy "%ROOT_DIR%\.env.example" "%ROOT_DIR%\.env" >nul
    echo Created .env from .env.example. Set POSTGRES_PASSWORD before retrying.
    exit /b 1
  )
  findstr /r /c:"^POSTGRES_PASSWORD=." "%ROOT_DIR%\.env" >nul
  if errorlevel 1 (
    echo Set a strong POSTGRES_PASSWORD in .env before starting the stack.
    exit /b 1
  )

  for /f "tokens=1,2 delims==" %%A in ('findstr /b "FRONTEND_PORT=" "%ROOT_DIR%\.env"') do set FRONTEND_PORT=%%B
  for /f "tokens=1,2 delims==" %%A in ('findstr /b "BACKEND_PORT=" "%ROOT_DIR%\.env"') do set BACKEND_PORT=%%B
  if not defined FRONTEND_PORT set FRONTEND_PORT=3000
  if not defined BACKEND_PORT set BACKEND_PORT=8000

  docker compose -f "%ROOT_DIR%\docker-compose.yml" up --build -d
  set "state=unknown"
  for %%S in (postgres backend frontend) do (
    set "container_id="
    for /f %%C in ('docker compose -f "%ROOT_DIR%\docker-compose.yml" ps -q %%S') do set "container_id=%%C"
    set "state=unknown"
    for /l %%I in (1,1,40) do (
      if not "!state!"=="healthy" (
        if defined container_id (
          for /f %%H in ('docker inspect -f "{{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}" !container_id!') do set "state=%%H"
        ) else (
          set "state=not-created"
        )
        if not "!state!"=="healthy" timeout /t 2 /nobreak >nul
      )
    )
    if not "!state!"=="healthy" (
      echo Service %%S did not become healthy. Last state: !state!
      exit /b 1
    )
  )

  curl.exe -fsS --max-time 10 "http://127.0.0.1:%FRONTEND_PORT%/" >nul
  if errorlevel 1 exit /b 1
  curl.exe -fsS --max-time 10 "http://127.0.0.1:%BACKEND_PORT%/api/health" >nul
  if errorlevel 1 exit /b 1
  echo Frontend: http://localhost:%FRONTEND_PORT%
  echo Backend:  http://localhost:%BACKEND_PORT%
  exit /b 0
)

python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 (
  echo Python 3.10 or newer is required.
  exit /b 1
)

set "PYTHON=%ROOT_DIR%\.venv\Scripts\python.exe"
if not exist "%PYTHON%" set "PYTHON=python"
cd /d "%ROOT_DIR%\backend"
if errorlevel 1 exit /b %errorlevel%
%PYTHON% -m pip install -r requirements.txt
if errorlevel 1 exit /b %errorlevel%
set PYTHONPATH=.
%PYTHON% -m uvicorn src.api.app:app --host 127.0.0.1 --port 8000 --reload
