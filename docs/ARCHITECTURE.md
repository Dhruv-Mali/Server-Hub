# ServerHub Architecture

ServerHub is a pnpm/Turborepo monorepo implementing a multi-tenant Linux server management platform across `apps/api`, `apps/worker`, `apps/web`, `agent`, and `packages/shared`.

## Workspaces

- **`packages/shared` (`@serverhub/shared`)**: Shared RBAC permissions matrix (`PERMISSIONS`, `DEFAULT_ROLE_MATRIX`) and shared contracts.
- **`apps/api` (`@serverhub/api`)**: Fastify control-plane API, WebSocket gateways, SSH/SFTP/PTY proxy, agent mTLS ingest server, BullMQ enqueueing, and scheduled evaluators.
- **`apps/worker` (`@serverhub/worker`)**: Background BullMQ and SSH polling workers (`apps/worker/src/poll`).
- **`apps/web` (`@serverhub/web`)**: Next.js 15 App Router dashboard (`/servers`, `/terminal`, `/alerts`, `/security`, `/scripts`, `/bulk`, `/ansible`, `/reports`, `/api-keys`, `/platform/tenants`, `/users`, `/roles`, `/audit-logs`, `/settings`).
- **`agent` (`@serverhub/agent` + Go agent cmd/internal/packaging)**: Endpoint telemetry collector pushing batches over mutual TLS (`POST /agent/ingest`).

## Split Service Roles (`SERVERHUB_SERVICE_ROLE`)

[index.ts](file:///c:/Users/47059/ServerHub/apps/api/src/index.ts) partitions runtime responsibilities for horizontal scaling (configured in `deploy/helm/serverhub`):

| Role          | Mounted Surfaces                                                                                                                                                                                                                                                     | Ingress Route / Port    |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `api`         | Control-plane REST routes (`/auth/*`, `/servers/*`, `/users`, `/roles`, `/credentials`, `/packages`, `/network`, `/security`, `/alerts`, `/scripts`, `/bulk`, `/ansible`, `/reports`, `/api-keys`, `/tenants`, `/platform/*`, `/openapi.json`, `/docs`), SFTP routes | `/api` (`3001`)         |
| `realtime`    | WebSocket gateways (`/ws/metrics`, `/ws/transfers`, `/ws/jobs`, `/ws/alerts`, `/ws/bulk`, `/ws/ansible`) backed by Redis pub/sub                                                                                                                                     | `/ws/` (`3001`)         |
| `ssh-gateway` | Interactive PTY SSH WebSocket gateway (`/ws/terminal`) and file transfer routes                                                                                                                                                                                      | `/ws/terminal` (`3001`) |
| `ingest`      | Dedicated HTTPS mTLS listener (`agentApp`) serving `/agent/ingest`, `/agent/renew`, `/agent/enroll`, `/agent/ca.crt`, `/agent/health`                                                                                                                                | LoadBalancer (`3443`)   |
| `workers`     | Background schedulers (credential rotation, agent offline monitor, security scan scheduler, alert scheduler, script scheduler, report scheduler, Bulk/BullMQ) paired with `metrics-worker`                                                                           | Internal                |
| `all`         | All of the above enabled together for single-instance local development                                                                                                                                                                                              | `3001` & `3443`         |

## Data, Multi-Tenancy & Security Controls

- **PostgreSQL & Migrations**: 21 ordered SQL migrations in `prisma/migrations` (`202612010001_initial` through `202612010021_multitenancy`) applied via `prisma/scripts/migrate.mjs`.
- **Row Level Security (`apps/api/src/tenancy/rls.ts`)**: `createTenantScopedPool` and `registerTenantContextHook` bind `AsyncLocalStorage` tenant context and execute queries within transaction-local `set_config('app.tenant_id', ..., true)`. Platform admins explicitly opt into `runWithPlatformContext` strictly on `/platform/*` management queries.
- **Credentials & Secrets**: Server SSH secrets use HashiCorp Vault Transit envelope encryption (`apps/api/src/credentials/kms.ts`); notification channel secrets are encrypted via `ChannelEncryptionService`; scoped API keys (`apps/api/src/api-keys`) store SHA-256 hashes only.
- **HTTP Hardening (`apps/api/src/security/http-hardening.ts` & `apps/web/next.config.mjs`)**: Security headers/CSP/HSTS, `GET /auth/csrf` signed double-submit cookie + Origin/Referer validation, `TRUST_PROXY`-aware global and admin IP allowlists, Redis-backed rate limiting, and hash-chained `audit_logs` (`apps/api/src/audit/interceptor.ts`).
- **Backups & Ops**: Verified PostgreSQL backup/restore scripts (`scripts/backup-postgres.sh`, `scripts/restore-postgres.sh`), Helm `CronJob` + `NetworkPolicy`, CI security scanning (`.github/workflows/ci.yml`), runbook (`docs/operations-runbook.md`), and benchmark (`docs/load-test-report.md`).
