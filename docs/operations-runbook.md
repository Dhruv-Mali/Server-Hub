# ServerHub Operations Runbook

This runbook documents production deployment architecture, TLS/PKI operations, security controls, PostgreSQL backup & recovery procedures, CI/CD checks, and incident response playbooks for **ServerHub**.

---

## 1. Architecture & Split Service Roles

In Kubernetes/Helm (`deploy/helm/serverhub`), the control plane runs as horizontally decoupled workloads selected via `SERVERHUB_SERVICE_ROLE`:

| Workload      | `SERVERHUB_SERVICE_ROLE`        | HTTP Port         | Responsibilities & Ingress Path                                                                                                      |
| ------------- | ------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `api`         | `api`                           | `3001`            | Control-plane REST API, RBAC, tenants, OpenAPI, reports, agent PKI enrollment (`/api/*`, `/auth/*`, `/openapi.json`, `/docs`)        |
| `realtime`    | `realtime`                      | `3001`            | Authenticated WebSocket streams (`/ws/*`) for live server metrics, alerts, and notifications backed by Redis pub/sub                 |
| `ssh-gateway` | `ssh-gateway`                   | `3001`            | Interactive browser SSH terminal gateway (`/ws/terminal/*`) isolated from REST API workers                                           |
| `ingest`      | `ingest`                        | `3443`            | Dedicated mTLS agent ingest listener (`/agent/ingest`, `/agent/renew`, `/agent/health`) with HPA autoscaling                         |
| `workers`     | `workers` (worker + web deploy) | internal / `3000` | BullMQ background job processor (`apps/worker`) + scheduled metric retention, alerts evaluation, cron, Ansible, and Next.js frontend |

For single-container local/development mode, keep `SERVERHUB_SERVICE_ROLE=all`.

---

## 2. Production HTTP Hardening Controls

Configured in `apps/api/src/security/http-hardening.ts` and `apps/web/next.config.mjs`:

1. **Strict Security Headers & CSP**:
   - API sends `Content-Security-Policy` (`default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Strict-Transport-Security` when `NODE_ENV=production`.
   - Next.js Web (`apps/web/next.config.mjs`) sends a strict CSP (`frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`) and HSTS in production.
2. **CSRF Protection (`CSRF_ENABLED=true`)**:
   - Browser clients fetch `GET /auth/csrf`, receiving the `serverhub_csrf` cookie + token.
   - All cookie-authenticated `POST`, `PUT`, `PATCH`, and `DELETE` requests must supply matching `X-CSRF-Token` and an allowed `Origin`/`Referer` matching `CORS_ORIGINS`.
   - Stateless `X-API-Key` / `Authorization: Bearer` CLI clients (without `serverhub_access` cookie), `/auth/login`, `/auth/2fa/verify`, `/auth/refresh`, `/agent/enroll`, and `/agent/ingest` are exempt.
3. **IP Allowlisting & Proxy Trust**:
   - `TRUST_PROXY=true` must only be enabled when deployed behind a trusted reverse proxy / Ingress controller (`deploy/helm/serverhub` enables this behind NGINX Ingress); allowlist and rate-limiter checks rely strictly on `request.ip` so spoofed `X-Forwarded-For` headers are ignored when direct peer traffic is untrusted.
   - `GLOBAL_IP_ALLOWLIST`: optional comma-separated IPv4/IPv6 CIDR list restricting access to control-plane routes (`/health` and `/ready` remain reachable for probes).
   - `ADMIN_IP_ALLOWLIST`: stricter CIDR allowlist enforced on `/platform`, `/api-keys`, `/users`, `/roles`, `/tenant/settings`, `/security`, `/audit-logs`, `/bulk`, and `/ansible`.
4. **Rate Limiting**:
   - Redis-backed sliding/fixed window rate limiter (with automatic in-memory fallback if Redis is unavailable):
     - General endpoints: `RATE_LIMIT_MAX_REQUESTS` (default `300`) per `RATE_LIMIT_WINDOW_MS` (default `60000` ms).
     - Authentication endpoints (`/auth/login`, `/auth/refresh`, `/auth/2fa/verify`, `/auth/csrf`): `AUTH_RATE_LIMIT_MAX` (default `20`) per window.
   - Exceeded callers receive HTTP `429` with `Retry-After` and `X-RateLimit-*` headers.

---

## 3. TLS & Agent mTLS Operations

### Ingress & Service TLS

- Helm renders a `cert-manager.io/v1` `Certificate` (`tls.certManager.issuerName`) and HTTPS `Ingress` with `nginx.ingress.kubernetes.io/ssl-redirect: "true"` and `proxy-read-timeout: "3600"` for WebSocket sessions.
- End-to-end pod TLS can additionally be enabled by setting `TLS_CERT_PATH` and `TLS_KEY_PATH` on Fastify deployments.

### Agent mTLS PKI Rotation

1. The internal CA certificate and server keypair live encrypted in PostgreSQL table `agent_ca`.
2. Agents enroll once via `/agent/enroll` using a single-use token and receive an mTLS leaf certificate bound to `(tenant_id, server_id)`.
3. Agents renew proactively via `POST /agent/renew` over mTLS; previous certificates enter a 5-minute grace period before `revoked_at` takes effect.
4. To force immediate revocation of a compromised node certificate, revoke it from the UI/API (`DELETE /agent/certificates/:id`) or run:
   ```sql
   UPDATE agent_certificates SET revoked_at = now() WHERE server_id = '<uuid>' AND revoked_at IS NULL;
   ```

---

## 4. PostgreSQL Backup & Restore Procedures

Automated backups run via the Helm `CronJob` (`backup.enabled: true`, default `0 2 * * *` UTC) or manually via `scripts/backup-postgres.sh`.

### Manual Verified Backup

```bash
export DATABASE_URL="postgres://serverhub:***@postgres:5432/serverhub"
export BACKUP_DIR="/var/backups/serverhub"
export VERIFY_TEMP_DB="true"
./scripts/backup-postgres.sh
```

This creates a compressed `.dump` file and `.dump.sha256` digest, validates the TOC (`pg_restore --list`), and tests full restoration into an ephemeral verification database.

### Disaster Recovery Restore

```bash
export DATABASE_URL="postgres://serverhub:***@postgres:5432/serverhub"
./scripts/restore-postgres.sh --file /var/backups/serverhub/serverhub-20261203T020000Z.dump --yes
```

Post-restore checks:

1. Verify row counts printed by `restore-postgres.sh` (`tenants`, `users`, `servers`, `rls_policies`).
2. Run the Row Level Security isolation suite:
   ```bash
   pnpm db:test-rls
   ```
3. Verify `/health` and `/ready` return `200 OK` across `api`, `realtime`, `ssh-gateway`, and `ingest`.

---

## 5. CI/CD Pipeline & Security Scanning

`.github/workflows/ci.yml` executes on every push and pull request to `main`:

1. **Format, Lint, Build, Test**: Prettier check (`pnpm check-format`), Next.js ESLint, workspace TypeScript builds, and Vitest integration/unit tests.
2. **Dependency Security Scan**: `pnpm audit --audit-level=high` + Trivy filesystem/secret scan.
3. **Helm & Container Scan**: `helm lint`, `helm template`, Trivy IaC config scan on `deploy/helm/serverhub`, and Docker image builds scanned with Trivy (`CRITICAL,HIGH`).

---

## 6. Incident Response Playbooks

### High Ingest Latency / Queue Backlog

- Inspect `ingest` pod CPU/memory:
  ```bash
  kubectl -n serverhub top pods -l app.kubernetes.io/component=ingest
  ```
- Confirm HPA status (`kubectl -n serverhub get hpa`) and increase `ingest.hpa.maxReplicas` or `PG_POOL_MAX` if PostgreSQL connection pooling is saturated.

### PostgreSQL Connection Exhaustion

- Check active connections by role/application:
  ```sql
  SELECT application_name, state, COUNT(*) FROM pg_stat_activity GROUP BY 1, 2 ORDER BY 3 DESC;
  ```
- Reduce per-pod `PG_POOL_MAX` or route workloads through PgBouncer in transaction-pooling mode.

### Redis Unavailability

- Alerts/metrics real-time pub/sub (`realtime`) and BullMQ jobs (`workers`) require Redis; HTTP rate limiting automatically falls back to per-pod in-memory counters during Redis outages so login and API traffic remain protected.
- Check Redis readiness and AOF persistence, then recycle `workers` and `realtime` pods if BullMQ connections need fresh sockets.

### Lockout by IP Allowlist or CSRF

- Verify client source IP headers (`X-Forwarded-For` vs pod `trustProxy`) and add emergency break-glass CIDR in Helm values `config.globalIpAllowlist` / `config.adminIpAllowlist`, then run `helm upgrade serverhub deploy/helm/serverhub`.
- Confirm `CORS_ORIGINS` matches the exact browser scheme and host when `CSRF_ENABLED=true`.
