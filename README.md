# Passive Web Vulnerability Scanner

An authorized-use-only passive scanner with **16 implemented checks** for security headers, cookie attributes, CORS, TLS basics, selected exposed files, and server/technology banners. The checks make bounded HTTP `GET` requests and report observations with evidence; they do not exploit vulnerabilities, modify target state, block traffic, or detect zero-days. The remaining legacy scanner modules are not registered and are excluded from the implemented-check count.

## Authorized use only

Scan only systems you own or have explicit permission to assess. Before a scan, prove control of the target with a token served from `/.well-known/scanner-verify.txt` or a matching DNS TXT record. Private, loopback, link-local, reserved, and multicast addresses are rejected by default, DNS is revalidated at connection time, and only same-origin redirects are followed. `ALLOW_UNVERIFIED_LOCAL_TARGETS` is a development-only loopback exception and is off by default.

## Run with Docker Compose

Copy `.env.example` to `.env`, set a strong `POSTGRES_PASSWORD`, and configure at least one API-key hash as described in [Quick Start](QUICK_START.md). Then run:

```bash
docker compose up --build
```

The dashboard is at `http://localhost:3000`; the API is proxied through it. The backend is also published at `http://localhost:8000` by default, and OpenAPI docs are at `/docs`.

## Local development

```bash
./scripts/setup.sh
./run.sh
```

Use Python 3.12 and Node.js compatible with the Vite version in `frontend/package-lock.json`. See [Quick Start](QUICK_START.md) for environment configuration and authentication.

## API and implementation

- API reference, authentication, asynchronous scan flow, and pagination: [API_REFERENCE.md](API_REFERENCE.md)
- Implemented detection coverage and limitations: [VULNERABILITY_DETECTION.md](VULNERABILITY_DETECTION.md)
- Operational help: [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
- Security reporting: [SECURITY.md](SECURITY.md)

The versioned API is under `/api/v1`. Existing `/api/*` aliases are deprecated and add a `Deprecation: true` response header. `GET /api/v1/health` is public; other API routes require an API key. The WebSocket endpoint is `/ws/alerts`.

## Tests and checks

```bash
cd backend
PYTHONPATH=. pytest --cov=src
cd ../frontend
npm ci
npm run lint
npm test
npm run build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for Ruff, mypy, and CI commands.

## License

MIT; see [LICENSE](LICENSE).
