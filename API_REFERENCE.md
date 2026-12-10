# API Reference

All API routes use `/api/v1`. Except for `GET /api/v1/health`, routes require `X-API-Key`. Configure `API_KEY_HASHES` as a JSON object mapping SHA-256 API-key digests to `admin`, `analyst`, or `read-only`. Raw API keys are never stored. Scanning routes require `admin` or `analyst`; read-only credentials can read data.

Errors use FastAPI's JSON `detail` shape, for example `{"detail":"Invalid or missing API key"}`. Unexpected scan failures are logged server-side and exposed only as a generic failed status.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/health` | Public liveness response |
| GET | `/api/v1/checks/summary` | Implemented and planned check counts |
| POST | `/api/v1/scan` | Queue one scan (202) |
| POST | `/api/v1/scan/batch` | Queue up to configured batch maximum |
| GET | `/api/v1/scans` | Paginated scan list |
| GET | `/api/v1/scans/{scan_id}` | Scan status, progress, and findings |
| GET | `/api/v1/vulnerabilities` | Paginated findings; filter by scan and severity |
| GET | `/api/v1/results` | Paginated result list |
| GET | `/api/v1/report/{scan_id}?format=...` | JSON, CSV, HTML, or PDF report |
| POST | `/api/v1/ws-ticket` | Create a short-lived WebSocket authentication ticket |
| WS | `/ws/alerts?ticket=...` | Authenticated scan progress and finding events |

### Queue and monitor a scan

`POST /api/v1/scan` accepts:

```json
{"url":"https://your-authorized-host.example","verification_token":"your-proof-token"}
```

It responds `202 Accepted`:

```json
{"target":"https://your-authorized-host.example/","scan_id":"<uuid>","status":"queued"}
```

Poll `GET /api/v1/scans/{scan_id}` for `status` (`queued`, `running`, `completed`, or `failed`) and integer `progress` from 0 to 100. Scan requests require target ownership proof; the token must be served from `/.well-known/scanner-verify.txt` or appear in a matching DNS TXT record. The API also enforces request rate, concurrency, per-scan time, response-size, redirect, target-port, and batch-size limits from configuration.

Batch requests accept `{"urls":[...],"verification_token":"..."}`. Every result includes `target` and `status`, plus `scan_id` when queued or a generic `error` when rejected. The scanner follows only same-origin redirects so a verified target cannot redirect the scan to an unverified host.

### Pagination and filters

`/scans`, `/vulnerabilities`, and `/results` accept `limit` (1–100, default 50) and `offset` (default 0). Responses include `items`, `total`, `count`, `limit`, and `offset`. Vulnerabilities also accept `scan_id` and `severity` (`critical`, `high`, `medium`, `low`):

```text
GET /api/v1/vulnerabilities?scan_id=<uuid>&severity=high&limit=25&offset=0
```

An invalid severity returns `400`.

### Reports

Report formats are `json` (default), `csv`, `html`, and `pdf`. A missing scan returns `404`, a report for an unfinished scan returns `409`, and unsupported formats return `415`. CSV cells are escaped and formula-prefixed where needed; HTML autoescapes data; PDF content is escaped before rendering.

### WebSocket events

Request a ticket with `POST /api/v1/ws-ticket` and the `X-API-Key` header, then connect to `/ws/alerts?ticket=<ticket>`. Tickets expire after 30 seconds and are single-use, so raw API keys never appear in WebSocket URLs or access logs. Events include `connected`, `heartbeat`, `scan_status`, `scan_progress`, `scan_completed`, and `finding`. Send text `ping` to receive `{"event":"pong"}`. The endpoint detects client disconnects and unregisters its event queue.

### Deprecated aliases

Existing `/api/*` aliases are retained for compatibility and return `Deprecation: true`. New clients should use `/api/v1/*`. The health alias remains public.
