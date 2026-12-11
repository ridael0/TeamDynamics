# Deployment runbook — three-tier lab

This directory contains the deployment assets for the application stack. The
AWS infrastructure (Terraform, pfSense VM, application VM, database VM) is a
separate, later phase; nothing here creates billable resources.

## Layout

```
deploy/
├── certs/
│   └── generate-certs.sh     Private CA + Nginx/PostgreSQL certificates
├── nginx/
│   └── conf.d/
│       └── teamdynamics.conf TLS termination, security headers, rate limits
└── postgres/
    ├── Dockerfile            PostgreSQL 16 with TLS material baked in
    ├── pg_hba.conf           TLS-only host authentication
    └── init/
        └── 01-app-role.sh    Least-privilege application role
```

## Topology

```
                 ┌────────────────────── docker compose ──────────────────────┐
 browser ──443──►│ proxy (nginx)                                               │
                 │   ├── /api, /ws, /healthz ──► api  (FastAPI, 1 gunicorn)   │
                 │   └── /                   ──► web  (Next.js standalone)    │
                 │                                     │                      │
                 │                        internal network (no egress)       │
                 │                                     ▼                      │
                 │                              db (PostgreSQL 16, TLS only)  │
                 └────────────────────────────────────────────────────────────┘
```

* Only `proxy` publishes ports.
* `db` is attached to an `internal: true` network, so it has no internet route
  and is unreachable from any container outside the stack.
* `api` and `web` run `read_only` with `no-new-privileges`.
* Health endpoints: `/healthz` (API, minimal), `/health` (API, detail only in
  non-production).

## First run

```bash
cp .env.example .env
# edit .env: POSTGRES_PASSWORD, TD_DB_PASSWORD, JWT_SECRET_KEY, provider key

# 1. Certificates (delegates to a container when OpenSSL is absent)
sh deploy/certs/generate-certs.sh        # or: docker compose --profile tools run --rm certs

# 2. Build
docker compose build

# 3. Start
docker compose up -d

# 4. Verify
curl -k https://localhost/healthz
docker compose ps
```

Add the hostname used by the certificate to your hosts file:

```
# Windows: C:\Windows\System32\drivers\etc\hosts
127.0.0.1  teamdynamics.local
```

Import `deploy/certs/ca.crt` into the OS/browser trust store to remove the
self-signed warning. This is a private CA for the lab; it is not a substitute
for a public CA in a real deployment.

## What the database enforces

* `pg_hba.conf` refuses every non-TLS connection (`hostnossl ... reject`).
* The server certificate is signed by the project CA, and the API verifies it
  with `DB_SSL_CA` + `sslmode=verify-full`. A wrong or missing certificate
  aborts the connection instead of silently downgrading.
* The application connects as `td_app`, which is not a superuser and cannot
  create databases or roles.

Verify the TLS path from the API container:

```bash
docker compose exec api python - <<'PY'
import asyncio, asyncpg, os, ssl
async def main():
    ctx = ssl.create_default_context(cafile=os.environ["DB_SSL_CA"])
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    conn = await asyncpg.connect(os.environ["DATABASE_URL"].split("?")[0], ssl=ctx)
    print("ssl_version:", await conn.fetchval("SHOW ssl"))
    print("server_addr:", await conn.fetchval("inet_server_addr()"))
    await conn.close()
asyncio.run(main())
PY
```

## Operations

```bash
docker compose logs -f api        # application logs
docker compose ps                 # health status
docker compose down               # stop, keep data
docker compose down -v            # stop and delete the database volume
```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `certificates ... server.crt: no such file` during build | Certificates not generated | Run the certs step first |
| API exits with `invalid sslmode` | `DATABASE_URL` overridden in `.env` | `docker-compose.yml` sets it explicitly; remove the override |
| `502` from the proxy | A backend container is unhealthy | `docker compose ps`, then read the logs |
| Browser blocks the cookie | `COOKIE_SECURE=true` but the page is HTTP | Serve HTTPS through the proxy, or set `COOKIE_SECURE=false` for a local HTTP run |

## Scope and honesty statement

Everything in this directory is configuration that has been written for the
lab. Whether it has been executed is recorded in
`docs/audit/test-evidence.md`. Do not treat an unexecuted step as verified.
