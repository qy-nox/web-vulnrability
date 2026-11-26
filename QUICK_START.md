# Quick Start

## Docker Compose

1. Copy `.env.example` to `.env`.
2. Set `POSTGRES_PASSWORD` to a strong, unique value.
3. Configure `API_KEY_HASHES` with a SHA-256 digest and role. Generate a digest without storing the raw key in the repository:

   ```bash
   python -c "import hashlib; print(hashlib.sha256(b'REPLACE_WITH_A_LONG_RANDOM_KEY').hexdigest())"
   ```

   Set `API_KEY_HASHES` to JSON keyed by the digest, for example `{"<sha256-hex>":"admin"}`. Use the original random key in the dashboard/API's `X-API-Key` header. Supported roles are `admin`, `analyst`, and `read-only`; only admin and analyst can start scans.

4. Start the stack:

   ```bash
   docker compose up --build
   ```

Open the dashboard at <http://localhost:3000>. The API is available at <http://localhost:8000>, and its interactive docs are at <http://localhost:8000/docs>. PostgreSQL is not published to the host.

To stop the stack, run `docker compose down`. The named database volume is retained.

## Local development

The local backend defaults to in-memory SQLite. Configure API keys in the environment, then:

```bash
./scripts/setup.sh
./run.sh
```

On Windows, install `backend\requirements.txt`, configure the environment variables above, and run `run.bat` to start the local backend. To develop the dashboard separately, run `npm ci` and `npm run dev` in `frontend`.

## Proving target ownership

Before queueing a scan, provide a token that the target serves verbatim at `/.well-known/scanner-verify.txt`, or publish a DNS TXT value `scanner-verify=<token>`. Requests are limited to HTTP/HTTPS and ports 80/443 by default. Local development may enable `ALLOW_UNVERIFIED_LOCAL_TARGETS=true` for loopback only; do not enable it for production.
