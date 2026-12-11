# Security model

## Trust boundaries

UDBS stores connection URIs encrypted with Fernet. The encryption key is supplied outside the database through `UDBS_SECRET_KEY`. The metadata database stores profiles, findings, and administrative events. Database credentials are decrypted only in process memory when a connector is invoked.

## Controls in v1

- Admin login from environment-configured credentials.
- Signed, HTTP-only, SameSite=Strict session cookie.
- Optional Secure cookie (enable behind HTTPS).
- Trusted host allowlist.
- Fernet encryption for stored connection strings.
- No plaintext credentials in application audit events.
- Read-only baseline queries only.
- SQLAlchemy engines are disposed after checks.
- No automatic remediation or destructive response.

## Important gaps / production hardening

- v1 is a single-admin starter and does not implement MFA, RBAC, per-user accounts, API tokens, rate limiting, CSRF tokens on every form, or password reset.
- Use an authentic reverse proxy with HTTPS, IP allowlisting/VPN and rate limiting. Do not publish the app directly to the Internet.
- Session cookie signing secret must be random and stable. Rotate only with a planned session invalidation.
- Add database-native auditing (for example pgAudit, SQL Server Audit, Oracle Unified Auditing, MySQL Enterprise Audit / server logs, MongoDB auditing where licensed/configured, Redis command logging through approved infrastructure).
- Send audit records to append-only remote storage / SIEM. The local audit table is not tamper-proof against a host administrator.
- Use an external secrets manager for larger deployments.
- Add alert delivery, retention, backup encryption, restore testing, and monitoring of the UDBS host.
- Review every connector query against the exact database version and grants before enabling in production.

## Response model

Findings are informational and require human review. Do not automatically block users, terminate sessions, rotate credentials, or change database configuration based on a heuristic. Use vendor-native controls and a tested incident-response runbook for containment.
