# Passive Web Vulnerability Scanner

This project is an early-stage, passive web scanner. Its backend currently implements **16 checks** for security headers, cookie attributes, CORS responses, TLS certificate/protocol basics, selected exposed files, and server/technology banners. Checks use GET requests and report observations with evidence; they do not attempt exploitation, perform blocking, or detect zero-days.

Scanning is intended only for systems you own or are explicitly authorized to test. Target authorization and network safety controls are described in the API and deployment documentation as they are implemented.

## Project Structure

```text
web-vulnrability/
├── backend/
│   ├── src/
│   │   ├── core/
│   │   ├── scanners/
│   │   ├── firewall/
│   │   ├── api/
│   │   ├── reporting/
│   │   ├── database/
│   │   ├── utils/
│   │   └── risk_helpers/
│   ├── tests/
│   ├── requirements.txt
│   ├── Dockerfile
│   └── docker-compose.yml
├── frontend/
│   ├── src/components/
│   ├── package.json
│   ├── tsconfig.json
│   ├── Dockerfile
│   └── mock_dashboard.html
├── kubernetes/
├── docs/
└── docker-compose.yml
```

## Setup

### Linux/macOS

```bash
chmod +x scripts/setup.sh run.sh
./scripts/setup.sh
```

### Windows (PowerShell/CMD)

```bat
python -m pip install -r backend\requirements.txt
cd frontend && npm install && cd ..
```

## Run

### Local backend (recommended)

```bash
./run.sh
```

Windows:

```bat
run.bat
```

### Docker stack (frontend + backend + database)

```bash
./run.sh --docker
```

Services:
- Frontend: `http://localhost:3000`
- Backend: `http://localhost:8000`
- API docs: `http://localhost:8000/docs`

## Key API Endpoints

- `GET /api/v1/health`
- `GET /api/v1/checks/summary`
- `POST /api/v1/scan`
- `POST /api/v1/scan/batch`
- `GET /api/v1/scans`
- `WS /ws/alerts` (monitoring endpoint; event delivery is not yet implemented)

## Testing

```bash
cd backend
PYTHONPATH=. pytest -q
```
