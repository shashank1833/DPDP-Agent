# DPDP Fixer · local build

DPDP Fixer is planned as a human-reviewed tool for locating personal-data handling questions in small-company software. It must never claim legal compliance or certification. The current workspace contains the original local scanner/API pilot plus the first React product slice: a marketing shell and `/styleguide` route. The wider product workflows are not implemented yet.

## Start the local development app

Prerequisites: Python 3.12+, Node.js 24+, and npm.

In PowerShell, from this folder:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8001
```

In a second PowerShell window, build the scanner sandbox image and start the local scan worker:

```powershell
docker build -f Dockerfile.scanner -t dpdp-scanner:latest .
python -m app.worker
```

The worker runs each scan inside a fresh container using `--pull=never`, so build the image locally before starting the worker (or point `DPDP_SCANNER_IMAGE` at a pre-built local tag). If Docker or the image is unavailable, the worker never falls back to host scanning; it keeps the scan queued without consuming scan attempts and backs off up to 5 minutes.

In a third PowerShell window:

```powershell
cd web
npm ci
npm run dev
```

Open `http://127.0.0.1:5173/styleguide`. Vite proxies `/api` to the FastAPI service on port 8001. Port 8000 may already be occupied on this machine.

The authenticated scanner UI is still served by FastAPI on port 8001. `POST /api/scans` validates the ZIP metadata, writes a queued scan and outbox event, and returns HTTP 202. The worker claims events with a token and lease, renews the lease during scanning, and only writes results while it still owns that token. Temporary failures get up to three retries (four total attempts) with backoff; invalid uploads fail immediately. Poll `GET /api/scans/{id}` until `complete` or `failed`. Successful uploads are deleted after the result commit. Dead-event ZIPs are retained for seven days; orphan ZIPs older than one day are removed by the worker cleanup loop. Extracted source lives in a temporary directory and is removed after scanning. The React page is not yet connected to the backend. Use synthetic repositories only.

## Checks

Backend:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Frontend (from `web`):

```powershell
npm test
npm run typecheck
npm run build
npm audit --audit-level=high
```

GitHub Actions runs the same Python and web checks from `.github/workflows/ci.yml`.
Its `mysql-workers` job starts a `mysql:8` service and runs the two-process lease-precision test plus parallel authentication, escalation and quiet-period reset tests.

## Project map

- `ARCHITECTURE.md`: current slice, target architecture and trade-offs.
- `web/src/styleguide/StyleguidePage.tsx`: `/styleguide` component showcase and theme toggle.
- `web/src/styles.css`: design tokens, light/dark themes, responsive controls and typography.
- `web/src/routes/App.tsx`: React Router routes and marketing shell.
- `app/main.py`: current local API, authentication and source scan/review routes.
- `app/worker.py`: local outbox polling worker for queued scans.
- `app/db.py`: local SQLAlchemy models, including scan state and outbox.
- `app/scanner.py`: heuristic scan rules; findings do not include source values.
- `tests/` and `web/src/styleguide/StyleguidePage.test.tsx`: backend and frontend tests.

## Safety boundary

The product is not ready for public hosting or production customer repositories. The local worker polls the database outbox directly; production must relay events to isolated Redis queues and run scans in a no-network container with resource limits. The API pilot still lacks email verification, MFA, roles, tenant organisations, migrations and production operations controls. The React app is not connected to the API. GitHub integration, AI mapping, fix PRs, notice generation, data-request handling and the public website checker are not implemented yet.

### Client IP and reverse proxies

Authentication throttling uses the socket peer address by default. If the API is behind a reverse proxy, set `DPDP_TRUSTED_PROXY_IPS` to the proxy's exact address or CIDR (comma-separated). The API reads `X-Forwarded-For` only when the direct socket peer matches one of those configured networks, and walks a forwarded proxy chain from right to left. Configure the trusted proxy to remove any client-supplied `X-Forwarded-For` header and write the verified client address itself (or append the actual address in a standard proxy chain). Never trust forwarded headers from arbitrary clients or expose the API directly while treating forwarded headers as authoritative. Also start Uvicorn with `--no-proxy-headers` so Uvicorn does not rewrite the peer address before the application's `DPDP_TRUSTED_PROXY_IPS` check; configure only the application's proxy trust rule.
