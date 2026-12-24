# Echo API

Echo is a tenant-based uptime monitor. The Go API and Postgres run in Docker Compose. The Next.js web app runs locally in a separate repository.

## Run locally

From this directory, create the API environment file and start the database and API:

```powershell
Copy-Item .env.example .env
docker compose up --build -d db api
```

The API listens at <http://localhost:3798>. Check it with:

```powershell
Invoke-WebRequest http://localhost:3798/api/health
```

On first startup, `ADMIN_EMAIL` / `ADMIN_PASSWORD` bootstrap the Legacy tenant administrator. `SUPER_ADMIN_EMAIL` / `SUPER_ADMIN_PASSWORD` bootstrap the platform administrator; configure unique values in `.env` before starting the tenant version. The first startup creates users; changing those environment variables later does not change existing passwords. For the web app, follow its README. Its default URL is <http://localhost:2324>.

Useful Compose commands:

```powershell
docker compose logs -f api
docker compose ps
docker compose down
```

`docker compose down` keeps the named Postgres data volume. `docker compose down -v` removes it and deletes the local database contents.

## How monitoring works

1. A super administrator provisions tenant accounts. A tenant administrator signs in with their own email and password and manages that tenant’s monitors.
2. A tenant administrator creates an HTTP or HTTPS monitor with a URL, interval, timeout, expected status code, and public-page setting.
3. The scheduler checks active tenants’ due monitors every two seconds. Up to eight checks run concurrently, and a monitor already being checked is not scheduled again while that check is in flight.
4. Echo sends a GET request. It measures elapsed time and stores the response code, response time, success flag, error text, and timestamp in Postgres.
5. A failed result increments the monitor’s consecutive failure count. The monitor changes from up to down after its third consecutive failure, opening an incident. The first successful response changes it back to up and resolves the open incident.
6. Each tenant connects a dedicated Telegram bot by entering its token. Echo encrypts the token at rest and polls it for commands. Tenant members use `/start` to receive a one-time Echo sign-in link; after signing in, their Telegram session lasts 30 days. `/status` and `/monitors` show read-only tenant monitor state. Outage/recovery alerts go to active linked users. The bot must not have a webhook configured or another `getUpdates` poller running.
7. The retention task removes raw check rows older than `RETENTION_DAYS` (default 30). Incidents are retained until their monitor is deleted.

Each monitor’s success rate is calculated from its stored checks over the last 24 hours and 30 days. If there are no checks in a window, the API reports 100% until results exist.

### Outbound URL protection

Only `http` and `https` URLs are accepted. Echo rejects loopback, private, link-local, unspecified, and multicast IP addresses when a monitor is created or edited. It repeats the address check at connection time and connects directly to the validated IP, which prevents a DNS change between validation and connection from redirecting a check into a private network. Redirects are limited and validated too.

### Shutdown behavior

On SIGINT or SIGTERM, Echo stops accepting HTTP requests, stops scheduling new checks, lets in-flight checks finish, and then closes the database connection. The HTTP server shutdown grace period is 15 seconds; in-flight checks are allowed their configured timeout plus a short completion window.

## Web pages

- `/` — authenticated overview dashboard with fleet-level availability, response trend, health distribution, and recent incidents.
- `/monitors` — authenticated monitor management (create, edit, pause/resume, delete).
- `/incidents` — authenticated incident history across monitors.
- `/status` — public read-only page for monitors marked for publication.
- `/status/{tenant-slug}` — tenant-specific public status page.
- `/admin/tenants` — super-admin tenant provisioning, activation/suspension, and platform-wide read-only monitor view.
- `/settings` — tenant-specific Telegram alert configuration.

## API routes

| Route | Purpose |
| --- | --- |
| `GET /api/health` | Liveness response |
| `POST /api/auth/login` | Start the admin session |
| `GET /api/auth/session` | Check whether the session is valid |
| `POST /api/auth/logout` | Clear the admin session |
| `/api/monitors` | Authenticated monitor listing and creation |
| `/api/monitors/{id}` | Authenticated monitor retrieval, patch, and deletion |
| `GET /api/monitors/{id}/checks` | Recent raw check results |
| `GET /api/monitors/{id}/incidents` | Monitor incident history |
| `GET /api/public/status` | Published monitor status, no admin session required |
| `GET /api/public/status/{slug}` | Published status for one tenant |
| `/api/admin/tenants` | Super-admin tenant listing and provisioning |
| `/api/admin/monitors` | Super-admin read-only platform-wide monitor view |
| `GET /api/tenant/telegram` | Tenant-owned Telegram connection status |
| `POST /api/tenant/telegram/connect` | Validate and save a tenant-owned bot token |
| `/api/tenant/users` | Tenant-admin member listing and account creation |
| `PATCH /api/tenant/users/{id}` | Activate or pause a tenant account |
| `/api/profile` | Read or update the signed-in tenant user's Telegram alert ID |
| `POST /api/telegram/authorize` | Link a signed-in tenant account to its Telegram chat for 30 days |

Tenant alert transitions are sent to every active tenant user with a Telegram ID configured. Tenant admins can set their own ID in **My profile**; they can enter teammate IDs in **Team access**. `/start` replies with the sender's Telegram ID for setup.

## Configuration

Compose reads `.env` in this directory. Copy `.env.example` and change credentials before using Echo outside local development. Compose builds the API’s database URL with the internal Postgres service name; `DATABASE_URL` in the example is for running the Go binary directly on the host.

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3798` | Go HTTP listener port |
| `ADMIN_EMAIL` | `admin@legacy.local` | Legacy tenant administrator email |
| `ADMIN_PASSWORD` | `echo-dev` in Compose | Legacy tenant administrator password, seeded once |
| `SUPER_ADMIN_EMAIL` | unset | Platform administrator email (set with password) |
| `SUPER_ADMIN_PASSWORD` | unset | Platform administrator password, seeded once |
| `WEB_ORIGIN` | `http://localhost:2324` | Allowed browser origin for credentialed CORS |
| `PUBLIC_WEB_URL` | `http://localhost:2324` | Browser URL included in Telegram sign-in links; must be reachable by users |
| `COOKIE_SECURE` | `false` | Set `true` when serving over HTTPS |
| `RETENTION_DAYS` | `30` | Raw check-result retention period |
| `TELEGRAM_ENCRYPTION_KEY` | empty | Stable secret used to encrypt tenant Telegram tokens at rest |
| `POSTGRES_PASSWORD` | `echo-dev` | Compose Postgres password |
| `DATABASE_URL` | Host example uses `localhost` | Postgres connection string for running the Go binary directly; Compose sets its own internal URL |

Sessions are stored in Postgres as hashes of random tokens and use an HttpOnly, SameSite=Lax cookie. Tenant monitor queries are scoped using the authenticated user’s tenant ID. The super administrator can view the platform monitor list but has no monitor mutation route. Existing monitor data is assigned to the `legacy` tenant by migration.

## Architecture

```mermaid
flowchart LR
  Super[Super-admin browser :2324] -->|Tenant provisioning + read-only fleet view| API[Go API :3798]
  Tenant[Tenant-admin browser :2324] -->|Tenant-scoped API + HttpOnly cookie| API
  Visitor[Public status visitor] -->|Published status only| API
  API --> DB[(Postgres)]
  API -->|Concurrent scheduled GET checks| Sites[Public HTTP / HTTPS sites]
  API -->|Tenant-owned encrypted bot credentials| Telegram
```

## Tests

From this directory:

```powershell
go test ./...
```

The tests exercise the three-failure / first-success state machine with a fake HTTP server, request timeouts, IP range restrictions, and the health route.
