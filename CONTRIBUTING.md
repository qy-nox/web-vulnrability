# Contributing

Contributions should preserve the scanner's passive, authorized-use-only scope and must not add fabricated detections or unsupported product claims. Keep changes focused, add a regression test for behavior changes, and update user documentation when API behavior changes.

## Development setup

Use Python 3.12 and a current Node.js release supported by the frontend lockfile:

```bash
./scripts/setup.sh
cd backend
PYTHONPATH=. pytest --cov=src
PYTHONPATH=. mypy src tests
cd ..
ruff check backend
cd frontend
npm ci
npm run lint
npm test
npm run build
```

Runtime dependencies are in `backend/requirements.txt`; developer tools are in `backend/requirements-dev.txt`. Tests use in-memory SQLite. Do not commit `.env`, API keys, scan tokens, or target evidence.

## Pull requests

Explain the user-visible change, security implications, and test commands/results. Keep commits scoped to one phase or closely related behavior. CI runs linting, type checking, tests, dependency audits, frontend checks, Docker builds, and CodeQL.
