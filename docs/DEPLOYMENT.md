# Deployment

## Local run (without Docker)

```bash
./scripts/setup.sh
./run.sh
```

## Docker run

```bash
./run.sh --docker
```

Before starting, copy `.env.example` to `.env` and set a strong `POSTGRES_PASSWORD`. Compose derives `DATABASE_URL` using the required `postgresql+asyncpg://` scheme, runs Alembic migrations during backend startup, and does not publish PostgreSQL's port to the host. Configure at least one API-key SHA-256 hash in `API_KEY_HASHES` before using protected endpoints.

- Frontend URL: `http://localhost:${FRONTEND_PORT}`
- Backend URL: `http://localhost:${BACKEND_PORT}`

## Kubernetes

The Kubernetes manifests expect a managed PostgreSQL database; they do not deploy an in-cluster database. Replace the placeholder `DATABASE_URL` in `kubernetes/secret.yaml`, set API-key hash/role entries, update the Ingress hostname and pinned image tag, then apply with `kubectl apply -k kubernetes/`. The backend runs non-root with a read-only root filesystem, restricted capabilities, resource limits, and HTTP readiness/liveness probes.
