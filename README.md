# Sylas Hub

Sylas Hub is a local, single-profile dashboard for tasks, calendar events, connected-app activity, and a small deterministic assistant. The browser app is React and Vite, the existing API is FastAPI, and SQLite provides durable local storage.

The connected-app foundation adds authenticated OAuth connections, encrypted provider credentials, normalized activity, explicit Gmail content permissions, bounded manual synchronization, and a backend-driven Connected Apps panel. Gmail, Google Calendar, and Canvas have the most complete adapters. Slack and OAuth GitHub are deliberately marked beta; see [Provider status and limits](#provider-status-and-limits).

A first launch creates a minimal profile (`Local User` / `My Workspace`) and an otherwise empty workspace. There are no preloaded tasks, events, connections, or activity entries. Empty and failed states remain visible instead of being replaced with generated records. Development mock integrations are available only when explicitly enabled and are visibly labeled.

## What works

- Create, edit, complete, reopen, and delete local tasks.
- Create, edit, and delete local calendar events.
- Edit the local profile, workspace name, and IANA timezone.
- Enroll the workspace's single owner at `/signup` and sign in at `/login` with
  a normalized email and PBKDF2-hashed password.
- Add a legacy public GitHub username and manually import its latest public activity.
- Add a legacy HTTPS iCalendar feed and manually import its events.
- Connect Gmail, Google Calendar, Canvas, Slack, or GitHub through the provider-neutral OAuth API when that provider is configured.
- View connection state, granted scopes, last sync, safe provider errors, normalized activity, and items requiring attention.
- Enqueue a bounded manual sync and poll its persisted status without launching duplicate active jobs.
- Keep Gmail at metadata-only access or explicitly approve one message, a sender, or selected Gmail categories for ephemeral local processing.
- Disconnect and revoke an integration where the provider supports revocation, or permanently delete its local account record.
- Search current tasks, events, and imported activity in the browser.
- Ask the local, deterministic assistant about tasks, schedule, or connection state. It is read-only, cites matching local records, and makes no model or external AI request.

## Architecture

This repository was already a FastAPI application; the connected-app work keeps that architecture rather than introducing Flask or a second server framework.

- `backend/main.py` creates the application, authentication boundary, CORS/host protections, and lifecycle services.
- `backend/account_service.py` validates and authenticates the one persisted workspace owner.
- `backend/auth_pages.py` serves the CSRF- and CSP-protected login and signup forms.
- `backend/integration_api.py` exposes authenticated connected-app routes and safe error responses.
- `backend/integrations/base.py` defines the common provider interface.
- `backend/integrations/registry.py` is the source of truth for provider metadata, scopes, capabilities, and availability shown by the UI.
- `backend/integrations/providers/` contains separate Google, Gmail, Calendar, Canvas, Slack, and GitHub adapters.
- `backend/integrations/service.py`, `storage.py`, and `content.py` coordinate OAuth, persisted sync records, normalized data, retention, and approved-content processing.
- `backend/migrations.py` owns explicit SQLite schema upgrades and downgrades.
- `src/services/integrationsApi.ts` and `src/hooks/useIntegrations.ts` connect the React Connected Apps panel to the normalized API.

All current application sessions map to the existing local profile (`user_id = 1`). Connected-app storage and mutations are nevertheless scoped by `user_id`; this is an isolation foundation, not a multi-user account or identity-management system.

## Requirements and installation

- Python 3.10 or newer
- Node.js `^20.19.0` or `>=22.12.0`, plus npm

Install once from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
npm install
```

## Local start

Start the bundled UI and API with one process:

```bash
.venv/bin/python app.py
```

Open:

- Dashboard: `http://127.0.0.1:8000`
- Interactive API documentation: `http://127.0.0.1:8000/docs`
- Liveness: `http://127.0.0.1:8000/api/health`
- Readiness, including database/schema checks: `http://127.0.0.1:8000/api/ready`

`app.py` builds the frontend when its source or build-time environment changes, then FastAPI serves the production bundle and `/api` from the same origin. With the default development settings and no password hash, the first protected GET establishes an ephemeral development session automatically.

For hot reload, run the API and Vite in separate terminals:

```bash
npm run dev:api
```

```bash
npm run dev
```

The UI is available at `http://127.0.0.1:5173`. Vite proxies `/api`, `/login`, and `/signup` to `http://127.0.0.1:8000`, so `VITE_API_BASE_URL` should normally remain empty.

## Authentication and secret generation

Every `/api/*` route except `/api/health`, `/api/ready`, `/api/auth/login`, and the one-time `/api/auth/signup` endpoint requires a signed Sylas session. Sessions expire after eight hours. All mutating authenticated API requests also require the matching `X-CSRF-Token` header and CSRF cookie. Connect, disconnect, permanent deletion, Gmail privacy changes, and content decisions additionally require a session authenticated within the last 20 minutes. The bundled UI manages these cookies and headers; signing in again establishes a fresh recent-auth window.

Visit `/signup` once to create the workspace owner. Email is normalized and usernames use 5–15 letters, numbers, periods, underscores, or hyphens. A new unconfigured development owner password must contain 12–128 characters with uppercase, lowercase, and a number. Signup is atomic and closes after the first owner is created. This remains a single-owner workspace, not public multi-user registration.

In `development`, omitting `SYLAS_AUTH_PASSWORD_HASH` enables auto-login and open first-owner enrollment only for loopback clients, and only until an owner is enrolled. (`test` mode allows its in-process test client.) The signing key is ephemeral when `SYLAS_SESSION_SECRET` is also omitted, so sessions end when the process restarts. Set both variables during development if you want enrollment to require a preconfigured bootstrap password.

In `production`, startup fails unless both a password hash and a session secret are configured. The password entered during first-owner signup must match `SYLAS_AUTH_PASSWORD_HASH`; this prevents an unauthenticated visitor from claiming a previously protected workspace. Existing bootstrap hashes remain enrollable even if their password predates the newer uppercase/lowercase/number rule. Production cookies are `Secure`, so deploy behind HTTPS and keep the UI and API same-origin where possible.

Generate a session secret:

```bash
.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Generate a PBKDF2 password hash. For owner enrollment, use 12–128 characters with uppercase, lowercase, and a number:

```bash
.venv/bin/python -c 'from backend.integrations.auth import SessionManager; import getpass; print(SessionManager.hash_password(getpass.getpass("Sylas password: ")))'
```

The hash contains `$` characters. If you source `.env` from a shell, place the entire hash in single quotes:

```bash
SYLAS_AUTH_PASSWORD_HASH='pbkdf2_sha256$600000$generated-salt$generated-digest'
```

Generate the independent key used to encrypt OAuth tokens and PKCE verifiers:

```bash
.venv/bin/python -c 'from backend.integrations.encryption import generate_encryption_key; print(generate_encryption_key())'
```

Keep production values in a secret manager. Do not commit `.env`, reuse the session secret as the encryption key, or rotate `APP_ENCRYPTION_KEY` without first providing a credential migration; existing tokens cannot be decrypted under a different key.

## Configuration

[`.env.example`](.env.example) contains safe placeholders for every application-specific setting. FastAPI and `app.py` read the process environment; they do not load `.env` automatically. Vite does load `.env` at build time.

For local use:

```bash
cp .env.example .env
set -a
source .env
set +a
.venv/bin/python app.py
```

Quote secret values that contain shell metacharacters. In particular, always single-quote `SYLAS_AUTH_PASSWORD_HASH` when using the `source .env` workflow.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Bind address used by `app.py`. Keep loopback unless a trusted HTTPS deployment is configured. |
| `PORT` | `8000` | Port used by `app.py`. |
| `SYLAS_ENVIRONMENT` | `development` | `development`, `test`, or `production`; controls auto-login, secure cookies, and the production mock-mode rejection. |
| `SYLAS_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Comma-separated Host names accepted by the DNS-rebinding guard. Values exclude schemes, ports, and paths. `*` disables this protection and is not recommended. |
| `SYLAS_ALLOWED_ORIGINS` | empty | Exact comma-separated CORS origins for a deliberately split UI/API deployment. Listed origins are also the only absolute post-login return targets. Wildcards, credentials, paths, queries, and fragments are rejected. |
| `SYLAS_DB_PATH` | `<repository>/data/sylas-hub.sqlite3` | SQLite file. A relative path resolves from the process working directory. |
| `SYLAS_TIMEZONE` | detected IANA zone, then `TZ`, then `UTC` | Initial profile timezone for a new database. Change an existing profile through the UI or `PATCH /api/profile`. Invalid values stop startup. |
| `TZ` | operating-system value | Standard process timezone fallback used only when `SYLAS_TIMEZONE` is absent. |
| `SYLAS_SESSION_SECRET` | ephemeral outside production | HMAC session-signing secret; production requires at least 32 characters. |
| `SYLAS_AUTH_PASSWORD_HASH` | auto-login outside production | Bootstrap `pbkdf2_sha256` password hash; production requires it and first-owner signup must match it. |
| `APP_ENCRYPTION_KEY` | none | URL-safe base64 encoding of exactly 32 random bytes. Required by every real OAuth integration. |
| `SYLAS_INTEGRATION_MOCK_MODE` | `false` | Enables visibly marked fake OAuth connections and deterministic sample syncs for development/test. Production rejects `true` at startup. |
| `SYLAS_INTEGRATION_HTTP_TIMEOUT_SECONDS` | `15` | Per-request timeout for OAuth and connected-app provider HTTP calls. |
| `GOOGLE_OAUTH_CLIENT_ID` | none | Shared Google OAuth client ID for separate Gmail and Calendar connections. |
| `GOOGLE_OAUTH_CLIENT_SECRET` | none | Shared Google OAuth client secret. |
| `GOOGLE_OAUTH_REDIRECT_URI` | none | Exact HTTPS Google callback; normally `https://hub.example.com/api/integrations/google/callback`. |
| `CANVAS_OAUTH_CLIENT_ID` | none | Canvas developer-key client ID. |
| `CANVAS_OAUTH_CLIENT_SECRET` | none | Canvas developer-key client secret. |
| `CANVAS_OAUTH_REDIRECT_URI` | none | Exact HTTPS callback; normally `https://hub.example.com/api/integrations/canvas/callback`. |
| `CANVAS_ALLOWED_ORIGINS` | none | Exact comma-separated administrator-approved Canvas HTTPS origins, for example `https://school.instructure.com`. A user-entered institution must match this list. |
| `SLACK_CLIENT_ID` | none | Slack app client ID. |
| `SLACK_CLIENT_SECRET` | none | Slack app client secret. |
| `SLACK_REDIRECT_URI` | none | Exact HTTPS callback; normally `https://hub.example.com/api/integrations/slack/callback`. |
| `GITHUB_CLIENT_ID` | none | GitHub OAuth App client ID. |
| `GITHUB_CLIENT_SECRET` | none | GitHub OAuth App client secret. |
| `GITHUB_REDIRECT_URI` | none | Exact HTTPS callback; normally `https://hub.example.com/api/integrations/github/callback`. |
| `SYLAS_HTTP_TIMEOUT_SECONDS` | `10` | Timeout for the legacy public GitHub and iCalendar connectors; accepted range is 1–60 seconds. |
| `SYLAS_MAX_HTTP_BYTES` | `2097152` | Maximum legacy connector response size; accepted range is 1 KiB–10 MiB. |
| `VITE_API_BASE_URL` | empty | Build-time base prepended to browser API requests and used to locate `/login`. Empty means same-origin/Vite proxy. |

An integration with missing or malformed registry-declared provider configuration appears as “not configured” instead of producing a generic server failure. A missing/nonmatching Canvas administrator allowlist is rejected with a safe configuration/approval error when connection is attempted. Provider secrets and the encryption key are never returned by the registry API.

For a split UI/API deployment, add the UI origin to `SYLAS_ALLOWED_ORIGINS`; the login flow will return only to that exact configured origin. Session cookies use `SameSite=Lax`, so the UI and API must still be same-site (for example, HTTPS subdomains of the same registrable domain). Use a same-origin reverse proxy when the two services would otherwise be cross-site.

## OAuth provider setup

Real OAuth redirect URIs must be exact absolute HTTPS URLs. Local `http://127.0.0.1` callbacks are intentionally rejected for real integrations; use a trusted HTTPS development origin or use mock mode. Do not add query strings or fragments to callback values. The provider console value and environment value must match byte-for-byte.

OAuth providers return short-lived `code` and `state` values in the callback query string. The supplied `app.py` and `npm run dev:api` launchers disable Uvicorn access logs. If you run Uvicorn another way or place a reverse proxy/load balancer in front of Sylas, disable request-target logging for the callback routes or redact the entire query string. Do the same for APM and tracing systems; TLS alone does not keep query parameters out of infrastructure logs.

| Integration | Exact callback path | Scopes declared by the registry |
| --- | --- | --- |
| Gmail | `/api/integrations/google/callback` | `openid`, `email`, `https://www.googleapis.com/auth/gmail.readonly` |
| Google Calendar | `/api/integrations/google/callback` | `openid`, `email`, `https://www.googleapis.com/auth/calendar.readonly` |
| Canvas | `/api/integrations/canvas/callback` | `url:GET\|/api/v1/users/self/profile`, `url:GET\|/api/v1/courses`, `url:GET\|/api/v1/courses/:course_id/assignments`, `url:GET\|/api/v1/announcements`, `url:GET\|/api/v1/users/self/upcoming_events` |
| Slack (beta) | `/api/integrations/slack/callback` | `users:read` |
| GitHub (beta) | `/api/integrations/github/callback` | `notifications`, `read:user` |

The common Google callback determines Gmail versus Calendar from the one-use server-side OAuth state; do not register the product-specific dynamic callback for Google.

### Google

1. In one Google Cloud project, configure an OAuth consent screen and a Web application OAuth client.
2. Enable the Gmail API and Google Calendar API for the project.
3. Register exactly `https://<your-host>/api/integrations/google/callback` as an authorized redirect URI.
4. Configure the three `GOOGLE_OAUTH_*` variables and `APP_ENCRYPTION_KEY`.
5. Add the exact scopes above to the consent-screen configuration. Gmail and Calendar remain separate Sylas connection records and separate consent flows even when they use the same Google account/client.

Google may require its own testing-user, verification, or publication steps for restricted/sensitive scopes. Those provider-console approvals are not performed by this repository.

### Canvas

1. Create or obtain an institution-approved Canvas developer key with the exact callback `https://<your-host>/api/integrations/canvas/callback` and the registry scopes above.
2. Configure the `CANVAS_OAUTH_*` variables and `APP_ENCRYPTION_KEY`.
3. Add each permitted institution as an exact origin in `CANVAS_ALLOWED_ORIGINS`, for example `https://school.instructure.com,https://other-school.example.edu`. Do not include paths, credentials, queries, fragments, or HTTP origins.
4. The user enters that same institution origin before authorization. The institution must have approved/enabled the developer key and relevant endpoints.

Canvas origins are checked against the administrator allowlist before the client secret or a token is sent. Requests validate HTTPS and same-origin pagination, reject private/loopback/reserved DNS results, pin provider connections to resolved public addresses, preserve TLS SNI, and reject credential-bearing or cross-origin redirects. Canvas installations vary; an administrator-disabled endpoint is surfaced as a safe integration failure.

### Slack

1. Create a Slack app and add `https://<your-host>/api/integrations/slack/callback` under OAuth & Permissions.
2. Add the registry scopes above and configure `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, and `SLACK_REDIRECT_URI`.
3. Install/authorize the app in the intended workspace.

The current beta adapter uses OAuth only to establish and validate workspace identity. It declares no content-read capability and does not support background/manual sync, ingest messages or channel history, or expose a channel-selection setting. The UI therefore does not offer Sync now for Slack.

### GitHub OAuth

1. Create a GitHub OAuth App and set its callback URL to exactly `https://<your-host>/api/integrations/github/callback`.
2. Configure `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_REDIRECT_URI`, and `APP_ENCRYPTION_KEY`.
3. Authorize only the requested `notifications` and `read:user` scopes.

This beta adapter reads participating, unread notification metadata. It is an OAuth App integration, not a GitHub App installation with selected-repository controls. It does not download source code, repository files, issue bodies, or pull-request bodies.

## Mock mode

To exercise the full connect/callback/sync UI without provider credentials:

```bash
SYLAS_ENVIRONMENT=development
SYLAS_INTEGRATION_MOCK_MODE=true
```

Mock mode generates no fake OAuth tokens and makes no provider request. Mock accounts and activities persist with `is_mock`/mock metadata and the UI shows a development indicator. All session, ownership, CSRF, recent-auth, rate-limit, and state-replay checks still apply. Setting mock mode with `SYLAS_ENVIRONMENT=production` stops application construction; it cannot silently fall back to mock data.

Do not carry a mock database into production as if it contained provider-backed data.

## Provider status and limits

| Provider | Status | Implemented sync | Important limits |
| --- | --- | --- | --- |
| Gmail | Available | Messages from the last 30 days; ID, thread, sender, subject, time, labels, unread/important state; explicit body-review flow | At most 50 message IDs and 5 list pages per sync. Bodies and attachments are not fetched during metadata sync. |
| Google Calendar | Available | Primary-calendar event metadata, all-day/recurring instances, attendance, cancellation, incremental updates | Initial window is one day back through 90 days ahead; at most 500 events and 10 pages. Read-only; no create/update/delete. |
| Canvas | Available | Active courses, upcoming/overdue assignments and submission state, recent announcements, upcoming Canvas events | At most 20 courses, 150 assignments, 50 announcements, 100 upcoming events, and 8 pages per collection. Student-facing reads only. |
| Slack | Beta | OAuth workspace/account identity and connection validation | `users:read` only. No Sync now path and no message, mention, thread, or channel-history ingestion. |
| GitHub OAuth | Beta | Participating unread notification metadata and review-request/mention attention signals | At most 100 notifications over 3 pages. No repository source or full issue/PR content. |

Provider adapters use a shared bounded timeout, safe HTTP error mapping, token refresh where a refresh token is available, normalized upserts, and duplicate prevention. Provider availability, configuration state, scopes, and capabilities come from `GET /api/integrations`; the frontend does not maintain a second provider catalog.

## Gmail privacy model

Gmail defaults to `ask_before_reading`. The available modes are:

- `metadata_only`: store normalized metadata only and do not create body-review requests.
- `ask_before_reading`: create a pending permission for messages whose metadata is both unread and marked important/starred.
- `automatically_read_permitted_categories`: automatically process only explicitly selected narrow Gmail labels; explicit per-sender grants also apply.

Sender/category grants are scoped to a connected Gmail account. `Allow once` authorizes one message, `Always allow sender` records an account-scoped sender grant, and `Do not allow` records denial. Approval is checked against the owning session before Gmail retrieves the message.

When approved, the adapter fetches a bounded full-message response, ignores attachments, extracts only plain text or sanitized text from HTML, and passes it in memory to `ApprovedContentProcessor`. The current `LocalPlaceholderContentProcessor` uses no model and persists only a generic processing result and possible action hint. It does not persist the body or body-derived summary text. No inbox or message content is sent to an AI service.

## Synchronization model

`POST /api/integrations/connections/{id}/sync` writes an `integration_syncs` row, deduplicates an existing queued/running job, and returns `202`. An optional `Idempotency-Key` makes retries resolve to the same persisted job. The UI polls `GET /api/integrations/syncs/{id}`.

The current execution path uses FastAPI `BackgroundTasks` in the same API process. Job records, retry counts, and results are durable, but execution is not a production-grade durable worker: there is no scheduler, separate queue consumer, webhook listener, or automatic periodic sync. A process crash can leave work unfinished. Startup recovers stale running jobs to persisted queue state, and a later manual sync request resumes a queued job; startup does not autonomously drain the queue.

Provider calls retry selected timeout, temporary-provider, and rate-limit errors at most three attempts with bounded backoff. Active sync uniqueness prevents repeated clicks from creating unlimited work. Disconnect cancels queued/running records and workers recheck account state before writing returned provider data. Activity, permission, cache-replacement, and Calendar-cursor writes are also bound to both the running sync ID and the account's exact connection generation, so an old worker cannot repopulate erased data after a disconnect/reconnect cycle.

## Data storage, privacy, and retention

- Access tokens, refresh tokens, and PKCE verifiers are authenticated-encrypted with `APP_ENCRYPTION_KEY` before SQLite storage. OAuth state is stored as a SHA-256 hash, expires after ten minutes, is bound to the user/provider/redirect, and is consumed once.
- OAuth codes, client secrets, authorization headers, full provider responses, and raw error bodies are not part of API response models or persisted safe-error/audit records.
- OAuth callbacks contain a code and state in their query string. Success and all handled or unexpected callback failures immediately redirect to a fixed frontend URL without those values; pending flows are invalidated by disconnect. The bundled launchers disable Uvicorn access logs, but custom ASGI, proxy, APM, and tracing configurations must still redact callback query strings before the application sees them.
- Normalized metadata is stored instead of complete provider payloads. Gmail bodies and attachments, Slack history, Canvas data unrelated to the student, and GitHub source files are not stored.
- Integration reads and writes include the authenticated `user_id`. The current auth product has one local profile and one persisted owner account; it is not a multi-user account system.
- API responses receive `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, frame/content-type protections, and a restrictive browser permissions policy.
- SQLite and its journal/WAL sidecars are restricted to mode `0600` on supported filesystems. Protect the data directory and backups as sensitive application data.
- Security-relevant integration actions are recorded in `integration_audit_events` with bounded safe details, not content or credentials.
- Disconnect atomically clears local credentials, cancels active syncs and pending authorization flows, deletes normalized activity/content permissions, and removes account-scoped Gmail grants or Calendar cursor state before attempting best-effort provider revocation. It retains a disconnected account row, sync history, and its audit history so status remains explainable.
- Gmail and Calendar use one Google OAuth client. Because Google revocation applies to that shared client grant, disconnect defers remote revocation while another active Google connection for the same external identity remains; the final sibling disconnect performs it. Audit records distinguish attempted, confirmed, deferred, and partial revocation outcomes.
- `DELETE /api/integrations/connections/{id}` permanently removes the owned account row and cascades its remaining sync/audit/dependent records. Provider revocation is best-effort; if the provider cannot confirm it, local credentials are still invalidated and the audit outcome records a safe partial result.
- Sylas Hub has no model-training pipeline. Approved Gmail content is handled only by the local placeholder processor in this implementation.

## Database migrations

SQLite schema version 2 adds:

- `connected_accounts`
- `integration_activities`
- `integration_syncs`
- `content_permissions`
- `oauth_states`
- `integration_settings`
- `integration_audit_events`

SQLite schema version 3 adds the singleton `owner_accounts` credential table. Passwords are stored only as salted PBKDF2 hashes.

On startup, a new database is created at v1 and immediately migrated through the same v1 → v2 → v3 path used by an existing database. Migration functions run in explicit transactions and update `PRAGMA user_version` only after the schema change succeeds. A database newer than the supported version stops startup.

`downgrade_v3_to_v2` removes the owner credential table, and `downgrade_v2_to_v1` removes the seven connected-app tables while preserving the legacy v1 profile/tasks/connections/events/activity schema. Stop the application and make a backup first. The current application cannot operate below v3; its next startup will upgrade the database again.

Example downgrade invocation:

```bash
SYLAS_DB_PATH=./data/sylas-hub.sqlite3 .venv/bin/python - <<'PY'
import os
import sqlite3
from backend.migrations import downgrade_v2_to_v1, downgrade_v3_to_v2

connection = sqlite3.connect(os.environ["SYLAS_DB_PATH"])
connection.execute("PRAGMA foreign_keys = ON")
try:
    downgrade_v3_to_v2(connection)
    downgrade_v2_to_v1(connection)
finally:
    connection.close()
PY
```

Starting the application applies the upgrades again. Automated storage tests exercise both migration boundaries and verify that legacy records survive.

## API overview

JSON field names use camel case. Event and due-date inputs must be ISO 8601 timestamps with a timezone offset. The OpenAPI contracts and examples are available at `/docs` while the API is running.

Authentication and registry:

| Method | Route | Behavior |
| --- | --- | --- |
| `GET` | `/api/health` | Public process liveness. |
| `GET` | `/api/ready` | Public SQLite schema/readiness check. |
| `GET/POST` | `/signup` | Render and submit the one-time, form-CSRF-protected owner enrollment page. |
| `GET/POST` | `/login` | Render and submit the owner login page. |
| `POST` | `/api/auth/signup` | Enroll the first owner and establish a session; rate-limited and closed after enrollment. |
| `POST` | `/api/auth/login` | Establish a password-authenticated session; accepts owner email plus password, with password-only compatibility; rate-limited. |
| `GET` | `/api/auth/session` | Validate/bootstrap the current session and return the CSRF token. |
| `POST` | `/api/auth/logout` | Clear session and CSRF cookies. |
| `GET` | `/api/integrations` | Registry-driven availability, safe configuration state, scopes, and capabilities. |
| `GET` | `/api/integrations/connections` | Owned connected accounts and status; never tokens. |

OAuth, sync, and privacy:

| Method | Route | Behavior |
| --- | --- | --- |
| `POST` | `/api/integrations/{integration_id}/connect` | Create state/PKCE and return a provider authorization URL. Canvas accepts `instanceUrl`. |
| `GET` | `/api/integrations/google/callback` | Shared authenticated Google callback for Gmail and Calendar. |
| `GET` | `/api/integrations/{integration_id}/callback` | Authenticated Canvas, Slack, GitHub, or mock callback. |
| `POST` | `/api/integrations/connections/{id}/disconnect` | Best-effort revoke, invalidate credentials, cancel work, and apply disconnect retention. |
| `DELETE` | `/api/integrations/connections/{id}` | Permanently remove the owned local connection and dependent records. |
| `POST` | `/api/integrations/connections/{id}/sync` | Enqueue/deduplicate a manual sync and return `202`. |
| `GET` | `/api/integrations/syncs/{id}` | Poll an owned sync record. |
| `GET` | `/api/integrations/activity?offset=0&limit=50` | Paginated normalized activity. |
| `GET` | `/api/integrations/activity/summary` | Counts for attention and recent activity. |
| `GET` | `/api/integrations/permissions?status=pending&offset=0&limit=50` | Paginated content permissions. |
| `POST` | `/api/integrations/permissions/{id}/allow-once` | Approve one owned Gmail message for ephemeral processing. |
| `POST` | `/api/integrations/permissions/{id}/always-allow` | Approve the item and store an account-scoped sender grant. |
| `POST` | `/api/integrations/permissions/{id}/deny` | Record denial without fetching content. |
| `GET` | `/api/integrations/gmail/settings` | Read Gmail privacy mode and per-account grants. |
| `PATCH` | `/api/integrations/gmail/settings` | Change mode or per-account sender/category grants. |
| `GET` | `/api/integrations/dashboard` | Connected apps, activity, permissions, today/deadline data, sync state, and attention items. |
| `GET` | `/api/dashboard/today` | Connected-app today/deadline subset. |

Legacy workspace routes remain available and authenticated:

| Method | Route | Behavior |
| --- | --- | --- |
| `GET` | `/api/dashboard` | Main profile, briefing, tasks, merged legacy/connected activity, connections, and current/future events. |
| `PATCH` | `/api/profile` | Update name, workspace name, or timezone. |
| `POST`, `PATCH`, `DELETE` | `/api/tasks`, `/api/tasks/{id}` | Create, update, or delete local tasks. |
| `POST` | `/api/events` | Create a local event. |
| `GET` | `/api/events?offset=0&limit=500` | Page through current/future events. |
| `PATCH`, `DELETE` | `/api/events/{id}` | Update/delete local events; imported legacy events are read-only. |
| `POST` | `/api/connections` | Add a legacy public GitHub or iCalendar connection. |
| `POST` | `/api/connections/{id}/sync` | Perform a bounded legacy connector sync. |
| `DELETE` | `/api/connections/{id}` | Delete a legacy connection and imported records. |
| `POST` | `/api/assistant/ask` | Return a read-only answer with local source references. |

Connected-app routes return a consistent `{ "error": { "code": ..., "message": ... } }` shape. Missing records return `404`, state conflicts return `409`, invalid inputs return `422`, missing configuration returns `503`, and rate limits return `429` with `Retry-After`. Legacy routes retain their previous FastAPI error contract.

## Legacy connections

The pre-existing public GitHub and iCalendar connectors remain separate from OAuth connected accounts.

### Public GitHub activity

A legacy GitHub connection stores a username and uses GitHub's unauthenticated public user-events API. Each manual sync requests at most the latest 30 public events and upserts by GitHub event ID. This polling feed may be delayed and is subject to unauthenticated rate limits. It does not access private activity or repository contents and cannot act on the account.

### iCalendar feeds

A legacy iCalendar connection accepts only HTTPS URLs without embedded credentials. Before every request and redirect, the server resolves the host, rejects loopback/local/private/reserved addresses, and connects to validated addresses under a shared deadline while preserving TLS hostname verification. Redirect count, response size, recurrence work/window, and imported occurrence count are bounded.

Sync expands bounded daily, weekly, monthly, and yearly `VEVENT` rules from 30 days before the sync through 365 days after it, with at most 500 occurrences. A successful sync atomically replaces that connection's imported events. Imported events are read-only in Sylas Hub.

A feed URL may contain a secret token in its path or query. The legacy connector stores the full URL in SQLite so it can sync, while API responses redact the path and query. Unlike OAuth credentials, this legacy feed URL is not encrypted at rest; protect the database and backups accordingly.

## Checks and builds

Run the repository's combined check:

```bash
npm test
```

This runs TypeScript checking and the complete backend pytest suite. Individual checks are:

```bash
npm run typecheck
npm run test:backend
npm run build
```

Run migration coverage directly with:

```bash
.venv/bin/python -m pytest backend/tests/test_integration_storage.py::test_v1_upgrade_and_v2_downgrade_are_explicit_and_preserve_v1
```

Tests use temporary SQLite databases and mocked provider HTTP responses; they require no real Google, Canvas, Slack, or GitHub accounts. `npm run build` type-checks the frontend and writes the production bundle to `dist/`.

## Current boundary

Sylas Hub remains a personal, single-profile application. Production mode now has one password-protected session boundary, CSRF/recent-auth checks, and tenant-scoped connected-app storage, but it does not provide user registration, per-person credentials, password reset, roles, or a production identity provider.

Real OAuth behavior depends on provider credentials, consent-screen/app approval, HTTPS deployment, account permissions, and institution/workspace policy. The automated suite validates adapters with mocked HTTP; it does not certify a particular live provider-console configuration. There is no automatic sync scheduler or durable external worker, Gmail body summarization model, Calendar write access, Slack message ingestion, GitHub source ingestion, or Canvas administrator access.
