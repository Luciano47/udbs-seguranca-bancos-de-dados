# Universal Database Security (UDBS) — v1.0

UDBS is a self-hosted database security control plane. It provides a web dashboard, encrypted connection profiles, safe connectivity checks, security inventory, policy evaluation, audit events, and optional alerting.

## Security scope and honest limitations

- UDBS is **not** a universal inline database firewall and cannot transparently protect arbitrary applications merely by being installed.
- It does not exploit targets, alter schemas, or automatically kill sessions / disable accounts. Automated destructive response is intentionally excluded from v1.
- Its first release uses least-privilege connectors and read-only checks where practical. Continuous query auditing requires database-native audit logs or application-side instrumentation; enable those using the vendor's supported mechanisms.
- SQLite is a file, not a network server. Redis and MongoDB use dedicated drivers. SQL databases use SQLAlchemy dialects.
- A green connectivity check does not prove a database is secure.

## Supported adapters

MySQL, MariaDB, PostgreSQL, Microsoft SQL Server, Oracle, SQLite, Firebird, IBM Db2 (SQLAlchemy dialects); MongoDB (PyMongo); Redis (redis-py).

Some drivers require native client libraries or vendor-specific installation. See `docs/CONNECTORS.md`.

## Quick start (Docker)

1. Copy `.env.example` to `.env`.
2. Replace every secret, especially `UDBS_SECRET_KEY` and `UDBS_ADMIN_PASSWORD`.
3. Run:
   ```bash
   docker compose up --build -d
   ```
4. Open `http://YOUR_SERVER:8080`.
5. Sign in using `UDBS_ADMIN_USER` and `UDBS_ADMIN_PASSWORD`.
6. Add a database connection under **Connections**. Prefer a dedicated read-only monitoring account.

Do not expose port 8080 directly to the public Internet. Put it behind HTTPS (Caddy/Nginx), restrict access by VPN/IP allowlist, and enable backups for the UDBS metadata volume.

## Local development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

SQLite is used for UDBS metadata by default in local development. Production should use PostgreSQL via `UDBS_META_DATABASE_URL`.

## What v1 does

- Authenticated web dashboard with session cookies and CSRF protection.
- Database connection profiles; secrets are encrypted at rest using Fernet.
- Driver-aware connection tests and basic read-only security checks.
- Findings with severity, evidence, remediation, and timestamps.
- Append-only audit event table for UDBS administrative actions.
- Configurable security policies and dashboard summary.
- Connector abstraction for ten database families.

## Production checklist

- Use HTTPS, VPN or private network, strong unique admin password, and a randomly generated Fernet key.
- Use a separate read-only account per database. Do not store application-owner or DBA credentials.
- Restrict network egress from UDBS to known database hosts.
- Restrict filesystem access and protect `.env` / secrets.
- Back up metadata and encryption key separately; without the key, saved credentials cannot be decrypted.
- Configure database-native auditing and ship logs to a separate SIEM/log server.
- Test recovery and incident procedures.
- Review `docs/SECURITY_MODEL.md` before deployment.

## Project layout

- `app/` — FastAPI app, auth, models, connectors, scanning and templates.
- `docs/` — installation, connector and security documentation.
- `docker-compose.yml`, `Dockerfile` — deployment.
