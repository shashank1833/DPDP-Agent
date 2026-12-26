# DPDP Fixer · local build

DPDP Fixer is a human-reviewed tool for locating personal-data handling questions in small-company software. It must never claim legal compliance or certification. The React app is connected to the FastAPI backend using `HttpOnly` cookie sessions with CSRF protection, and scans run inside isolated Docker containers.

## Start the local development app

Prerequisites: Python 3.12+, Node.js 24+, npm, and Docker.

In PowerShell, from this folder, start the API:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Back up any existing database before migrating (MySQL DDL commits implicitly and
# a failed migration can leave the schema partially applied).
alembic upgrade head
$env:DPDP_COOKIE_SECURE = "false"  # localhost HTTP development only; leave true behind HTTPS
uvicorn app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

The API and worker **do not** run migrations automatically at startup and will refuse to start if the database schema is not at the current Alembic head revision. Always back up the database first, then run `alembic upgrade head` explicitly.

In a second PowerShell window, build the scanner sandbox image and start the scan worker:

```powershell
docker build -f Dockerfile.scanner -t dpdp-scanner:latest .
python -m app.worker
```

The worker runs each scan inside a fresh container using `--pull=never`, so build the image locally before starting the worker (or point `DPDP_SCANNER_IMAGE` at a pre-built local tag). If Docker or the image is unavailable, the worker never falls back to host scanning; it keeps the scan queued without consuming scan attempts and backs off up to 5 minutes.

In a third PowerShell window, start the React frontend:

```powershell
cd web
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` to the FastAPI service on port 8001. Port 8000 may already be occupied on this machine. The old static HTML page served from port 8001 has been removed; port 8001 serves the `/api/*` endpoints only.

Use the React app to register, sign in, upload a `.zip` archive, monitor scan status (including waiting-for-scanner notices and separate skipped-findings notices), review findings with notes, download a JSON report, and confirm-delete scans.

`POST /api/scans` validates the ZIP metadata, writes a queued scan and outbox event, and returns HTTP 202. The worker claims events with a token and lease, renews the lease during scanning, and only writes results while it still owns that token. Real scan failures get up to three retries (four total attempts) with backoff; invalid uploads fail immediately. Successful uploads are deleted after the result commit. Dead-event ZIPs are retained for seven days; orphan ZIPs older than one day are removed by the worker cleanup loop. Use synthetic repositories only.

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

End-to-end (from `web`, after `npx playwright install chromium`):

```powershell
npm run test:e2e
```

GitHub Actions runs the Python, MySQL worker/auth, real-container Docker sandbox, web unit/build, and Playwright E2E checks from `.github/workflows/ci.yml`.

## Project map

- `ARCHITECTURE.md`: current slice, target architecture and trade-offs.
- `web/src/routes/App.tsx`: React Router routes (`/`, `/login`, `/register`, `/scans`, `/scans/:id`, `/styleguide`).
- `web/src/lib/api.ts`: typed API client using `HttpOnly` cookies and `X-CSRF-Token`.
- `web/src/components/ConfirmDeleteDialog.tsx`: accessible native `<dialog>` confirmation modal.
- `web/src/styleguide/StyleguidePage.tsx`: `/styleguide` component showcase and theme toggle.
- `web/src/styles.css`: design tokens, light/dark themes, responsive controls and typography.
- `app/main.py`: FastAPI API, cookie/CSRF auth, and source scan/review routes.
- `app/worker.py`: outbox polling worker for queued scans.
- `app/sandbox.py` and `app/sandbox_runner.py`: isolated Docker scan runner and container entrypoint.
- `Dockerfile.scanner`: minimal non-root scanner container image.
- `app/db.py`: SQLAlchemy models, including sessions, scan state, auth throttles, and outbox.
- `app/scanner.py`: heuristic scan rules; findings do not include source values.
- `tests/` and `web/tests/e2e/`: backend, Docker sandbox, MySQL worker, and Playwright E2E tests.

## Safety boundary

The product is not ready for public hosting or production customer repositories. The API still lacks email verification, MFA, roles, tenant organisations, migrations and production operations controls. The local worker polls the database outbox directly; production should relay events to isolated Redis queues. GitHub integration, AI mapping, fix PRs, notice generation, data-request handling and the public website checker are not implemented yet.

### Environment variables (`.env` is NOT auto-loaded)

Neither the FastAPI API (`app.main`) nor the outbox worker (`app.worker`) loads `.env` automatically (there is no `python-dotenv` dependency). Export variables from `.env` into your shell before starting either process:

PowerShell:

```powershell
Get-Content .env | ForEach-Object {
  if ($_ -match '^\s*([^#][^=]+?)=(.*)$') {
    [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), "Process")
  }
}
uvicorn app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
# In the worker window (after loading .env the same way):
python -m app.worker
```

Alternatively, for the API only, Uvicorn supports `--env-file .env`:

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers --env-file .env
```

Bash/macOS/Linux:

```bash
set -a && source .env && set +a
uvicorn app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
python -m app.worker
```

### GitHub App setup checklist

Configure the GitHub App as read-only before connecting repositories:

- [ ] **Callback URL:** `http://127.0.0.1:5173/github/callback` (must match `GITHUB_OAUTH_REDIRECT_URI`).
- [ ] **Request user authorization (OAuth) during installation:** leave **OFF** (unchecked). Users install the app via the **Install GitHub App** link (`https://github.com/apps/{GITHUB_APP_SLUG}/installations/new`) and then click **Connect GitHub** so the app's single-use OAuth flow lists the installations they administer.
- [ ] **Webhook URL:** `https://<your-public-host>/api/webhooks/github` (or tunnel URL for local testing).
- [ ] **Webhook secret:** generate a strong random value and set `GITHUB_WEBHOOK_SECRET` to match.
- [ ] **Repository permissions:** `Contents: read`, `Metadata: read` (no write permissions).
- [ ] **Organisation permissions:** `Members: read` (required so the API can verify the connecting user is an active GitHub organisation `admin` via `GET /user/memberships/orgs/{org}`; read-only members are refused).
- [ ] **Webhook events:** subscribe to `installation` (`created`, `deleted`, `suspend`, `unsuspend`) and `installation_repositories` (`removed`).
- [ ] **Environment variables:** set `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET`, and `GITHUB_OAUTH_REDIRECT_URI` (see [Environment variables](#environment-variables-env-is-not-auto-loaded) above).

### Client IP and reverse proxies

Authentication throttling uses the socket peer address by default. If the API is behind a reverse proxy, set `DPDP_TRUSTED_PROXY_IPS` to the proxy's exact address or CIDR (comma-separated). The API reads `X-Forwarded-For` only when the direct socket peer matches one of those configured networks, and walks a forwarded proxy chain from right to left. Configure the trusted proxy to remove any client-supplied `X-Forwarded-For` header and write the verified client address itself (or append the actual address in a standard proxy chain). Never trust forwarded headers from arbitrary clients or expose the API directly while treating forwarded headers as authoritative. Also start Uvicorn with `--no-proxy-headers` so Uvicorn does not rewrite the peer address before the application's `DPDP_TRUSTED_PROXY_IPS` check; configure only the application's proxy trust rule.

### Audit log, MySQL triggers, and retention purge

- Migration `0003_audit_log` creates an append-only `audit_log` table with `BEFORE UPDATE` and `BEFORE DELETE` triggers and **no foreign keys** (plain integer `org_id` and `actor_user_id`; SQLite `users` and `organisations` use `AUTOINCREMENT` so IDs are never reused).
- **MySQL migration privilege:** use a separate **migration** database user with the `TRIGGER` privilege on the target database (and `SUPER` or `log_bin_trust_function_creators=1` when binary logging is enabled). The migration checks these privileges and aborts with a clear error **before** altering any table.
- **Least-privilege MySQL app user:** grant the **application** database user only `SELECT, INSERT` on `audit_log` (no `UPDATE`, `DELETE`, or `DROP TRIGGER`), so even a compromised API/worker process cannot alter or purge historical entries.
- **1-year retention purge:** purging entries older than 1 year must be run as a separate privileged maintenance job using a dedicated admin DB user (temporarily drop/re-create the delete trigger, delete rows where `created_at < UTC_TIMESTAMP() - INTERVAL 1 YEAR`, and immediately restore the delete trigger).
