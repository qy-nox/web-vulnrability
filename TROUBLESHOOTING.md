# Troubleshooting

## Dashboard or API is unavailable

Check container health and logs:

```bash
docker compose ps
docker compose logs --tail=100 backend frontend postgres
```

The dashboard defaults to port 3000 and the backend to 8000. Set `FRONTEND_PORT` or `BACKEND_PORT` in `.env` if those ports are occupied, then recreate the stack with `docker compose up -d --build`.

## PostgreSQL does not start

Ensure `.env` exists, includes `POSTGRES_DB`, `POSTGRES_USER`, and a non-empty `POSTGRES_PASSWORD`, and is not committed. Compose waits for Postgres health before starting the API. Inspect `docker compose logs postgres`; changing credentials on an already-initialized database volume does not change the stored database password.

## API returns 401 or 403

Protected API calls need the raw API key in `X-API-Key`. WebSocket connections use a short-lived ticket requested from `POST /api/v1/ws-ticket` with that header; the raw key should not be placed in a URL. Configure the SHA-256 digest-to-role mapping in `API_KEY_HASHES`. Use `admin` or `analyst` to queue scans; `read-only` can only read.

## A target is rejected

The scanner accepts HTTP/HTTPS on configured ports (80/443 by default), rejects non-public IP ranges, and follows only same-origin redirects. The target must serve the supplied token at `/.well-known/scanner-verify.txt` or publish `scanner-verify=<token>` in DNS TXT. `ALLOW_UNVERIFIED_LOCAL_TARGETS` is disabled by default and only permits loopback development targets when enabled.

## A scan stays queued, fails, or does not reach 100%

Check backend logs for the scan ID and inspect `GET /api/v1/scans/{scan_id}`. Scans are bounded by `MAX_SCAN_DURATION_SECONDS`, `MAX_CONCURRENT_SCANS`, response-size and redirect settings. The live WebSocket broadcaster is process-local; use the same backend instance that accepted the connection when running multiple replicas.

## WebSocket disconnects

The frontend requests a ticket from `/api/v1/ws-ticket` before connecting to `ws(s)://<dashboard-host>/ws/alerts`. Tickets are single-use and expire after 30 seconds. The frontend reconnects with backoff. The server sends heartbeats and answers a text `ping` with `pong`; it closes unauthenticated connections with code 4401.

## Local test setup

Run `./scripts/setup.sh`, then `cd backend && PYTHONPATH=. pytest`. The test configuration forces an in-memory SQLite database. Set up frontend dependencies with `cd frontend && npm ci`.
