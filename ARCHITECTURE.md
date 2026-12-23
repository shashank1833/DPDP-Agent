# DPDP Fixer architecture

## Current state: build step 2

```text
React 18 + TypeScript + Vite + Tailwind
  ├─ /                 small product shell
  └─ /styleguide       tokens, controls, findings, statuses, theme sample

FastAPI local pilot (API process)
  ├─ account/session routes
  ├─ ZIP intake, scan state and transactional outbox event
  └─ SQLite scan records and human review notes
Separate local worker process
  ├─ polls pending outbox rows
  ├─ extracts ZIP into a temporary directory
  └─ runs heuristic rules and records scan result
```

Vite is configured to proxy `/api` to `http://127.0.0.1:8001`. The React app is not yet wired into the existing API. Scan requests return HTTP 202 with `queued`; run `python -m app.worker` separately and poll `GET /api/scans/{id}`. The local worker atomically claims an event, renews a claim lease while scanning, checks the claim token before state writes, retries temporary errors up to three times (four total attempts), and marks terminal work dead. ZIPs for successful scans are deleted after the result transaction commits; dead ZIPs are retained for seven days and orphan files for one day. The local worker polls the database outbox directly. No real customer data is used in tests. The styleguide contains synthetic example data.

## Design choices in this slice

- **React 18 + TypeScript:** user-requested frontend stack; typed props/routes help catch UI mistakes. React is more setup than the previous single HTML page, but is a better base for the multi-page review workflows in the spec.
- **Vite:** short local feedback loop and a small static production bundle. The React app is kept in `web/` so the existing FastAPI pilot remains runnable while the frontend is replaced incrementally.
- **React Router 7:** only route handling is used here. It is pinned by the lockfile to a patched release; npm audit reported no remaining advisories after updating from an initially affected v6 range.
- **Tailwind 3 plus CSS variables:** utility layout, with semantic design tokens in `styles.css`; light and dark modes can change without duplicating component classes.
- **TanStack Query, react-hook-form, Zod and react-i18next:** installed as the planned data, form/validation and translation foundations. The first slice doesn’t use forms or API queries yet; they are for later app workflows, not dependencies pulled into the current page bundle.
- **Self-hosted fonts:** Inter for interface, Source Serif 4 for display, JetBrains Mono for code, Noto Sans Telugu and Noto Sans Devanagari for language samples. Fonts are bundled locally and not fetched from font CDNs.
- **Vitest + Testing Library + axe-core:** component behavior and semantic checks. jsdom cannot compute browser color contrast, so the test excludes axe’s canvas-based contrast rule and separately computes WCAG AA contrast from the CSS light/dark tokens. A real-browser axe/Playwright pass remains a later hardening task.
- **SQLite and scrypt in the existing pilot:** local-only expedients. The target design uses MySQL and Argon2id; this slice does not silently claim the old API is production-ready.

## User-specified target architecture

Keep one backend codebase with separate API and worker processes. The target flow is:

```text
Browser (React) → TLS reverse proxy → FastAPI API → MySQL
                                         │              ↑
                                         ├→ Redis queue → Worker
                                         │               ├→ scanner sandbox (no network)
                                         │               ├→ LLM gateway (Gemini, budget and kill switch)
                                         │               ├→ GitHub App (draft PR only)
                                         │               └→ public-only site checker (SSRF protected)
                                         └→ Redis rate limits
```

Source code and website text are untrusted data, never agent instructions. The API writes scan/outbox rows in one transaction and returns before work starts. The implemented local worker uses atomic claims, expiring leases and token-guarded writes, with retries and dead state. It remains a development adapter, not the production queue design: add an outbox relay to separate Redis queues (`scan`, `llm`, `pull_request`, `site_check`, `notifications`) and job timeouts. Production scans must run in a short-lived no-network container with resource limits; the current worker does not provide that isolation. Model inputs may include field names and code context, never real personal-data values. Human approval is required before destructive actions or external publication. There is no automatic merge, send, payment, deletion or publish action.

## Planned data and authorization model

Every tenant record will carry `org_id` and be queried through a shared organization-scoped dependency. Planned entities include organisations, users, memberships, refresh-token families, repositories, scans, findings, versioned data-map entries, versioned fix proposals, pull requests, notice drafts, data requests, append-only evidence events, audit log, outbox, webhook delivery records and agent runs. Roles are owner, reviewer, partner and platform admin; partner access requires an explicit revocable grant. Default deny and resource-level checks are required. The local schema currently has users, sessions, scans and an outbox only; the full relationship model and indexes are not yet implemented.

## Planned stateful workflows

- Scan: queued → fetching → scanning → mapping → awaiting_review → complete (or failed/cancelled).
- Fix proposal: drafting → drafted → approved → pr_opened → merged (or rejected/failed). Approval and each transition are logged; merge stays with the customer in GitHub.
- Data request: received → identity_verified → records_found → awaiting_owner → executed → closed (or rejected). The owner approves erasure.
- Notice drafts are always marked for lawyer and native-speaker checks.
- Evidence exports state their scope and limitations, provide PDF/Markdown outputs, and never call themselves a certificate.

## Why not start with a different stack?

React is specified by the user. The project now uses it for the frontend. The previous pilot API remains FastAPI/Python, which matches the user’s target. SQLite is still in the local pilot because MySQL/Redis/worker deployment is part of later product stages; adding those services now would add operational setup without enabling step 1. The deployment target and secret manager remain TBD. No paid services or external customer data are being added.

## Current API pilot

- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `POST /api/scans` (multipart ZIP; returns 202 queued), `GET /api/scans`, `GET /api/scans/{id}`
- `PATCH /api/scans/{id}/findings` (finding ID and review decision in JSON body)
- `DELETE /api/scans/{id}`, `GET /api/health`

The pilot is not multi-tenant and has no email verification, TOTP, refresh-token rotation, password reset, rate limiting, membership roles, MySQL, migrations, Redis queue relay, isolated scanner container, append-only audit log, backups, structured tracing or production secret manager. A separate local worker exists but is not safe for untrusted public workloads. Do not expose it publicly. Later stages must add these controls and security tests before production use.
