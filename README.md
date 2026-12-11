# ServerHub

ServerHub is a pnpm/Turborepo TypeScript monorepo containing the API, worker, web application, agent package, shared package, and local infrastructure.

## Prerequisites

- Node.js 22+
- pnpm 9+
- Docker with Compose v2

## Start the stack (One Command)

Make sure **Docker Desktop** is running, then run this single command inside the `ServerHub` folder:

```powershell
pnpm start
```

This automatically starts `postgres`, `redis`, `prometheus`, and `vault`, builds `@serverhub/shared`, runs pending database migrations, and launches **Web** (`http://localhost:3000`), **API** (`http://localhost:3001`), and **Worker** together in one window.

_(First-time setup only: run `corepack enable`, `pnpm install`, `Copy-Item .env.example .env`, and `pnpm db:seed` once before `pnpm start`.)_

Services:

- Web: http://localhost:3000
- API: http://localhost:3001
- Prometheus: http://localhost:9090
- Vault: http://localhost:8200
- PostgreSQL: `localhost:5432` (or `${POSTGRES_PORT}` from `.env`, e.g. `55432`)
- Redis: localhost:6379
- Ubuntu target: localhost:2222
- Rocky Linux target: localhost:2223

## Documentation

| Guide                                              | Purpose                                                           |
| -------------------------------------------------- | ----------------------------------------------------------------- |
| [Services Guide](./docs/SERVICES_GUIDE.md)         | Step-by-step handbook for every ServerHub & Linux server service  |
| [User Guide](./docs/USER_GUIDE.md)                 | Local setup, first login, 2FA, and dashboard walkthrough          |
| [Production Deploy](./docs/PRODUCTION_DEPLOY.md)   | Production Docker Compose + GitHub Actions CI/CD deployment       |
| [Architecture](./docs/ARCHITECTURE.md)             | System design, security model, and multi-tenant isolation         |
| [Operations Runbook](./docs/operations-runbook.md) | Backup/restore, incident response, and Kubernetes Helm operations |
| [Load Test Report](./docs/load-test-report.md)     | Multi-agent telemetry & API benchmark results                     |

## Documentation

| Guide                                              | Purpose                                                           |
| -------------------------------------------------- | ----------------------------------------------------------------- |
| [Services Guide](./docs/SERVICES_GUIDE.md)         | Step-by-step handbook for every ServerHub & Linux server service  |
| [User Guide](./docs/USER_GUIDE.md)                 | Local setup, first login, 2FA, and dashboard walkthrough          |
| [Production Deploy](./docs/PRODUCTION_DEPLOY.md)   | Production Docker Compose + GitHub Actions CI/CD deployment       |
| [Architecture](./docs/ARCHITECTURE.md)             | System design, security model, and multi-tenant isolation         |
| [Operations Runbook](./docs/operations-runbook.md) | Backup/restore, incident response, and Kubernetes Helm operations |
| [Load Test Report](./docs/load-test-report.md)     | Multi-agent telemetry & API benchmark results                     |

## Health checks

```powershell
curl http://localhost:3001/health
curl http://localhost:3001/ready
```

`/health` always reports API liveness. `/ready` returns 503 until PostgreSQL and Redis are reachable.

## SSH test targets

From the API container:

```powershell
docker compose exec api sh
ssh -i /run/serverhub/ssh/id_ed25519 -o StrictHostKeyChecking=no testuser@ubuntu-target
# exit
ssh -i /run/serverhub/ssh/id_ed25519 -o StrictHostKeyChecking=no testuser@rocky-target
```

Both containers accept the shared generated key and expose host-name SSH on the Compose network. Password `testpassword` is also available for interactive testing.

## Development

```powershell
pnpm dev
pnpm build
pnpm lint
pnpm test
pnpm format
```

Git commits run Prettier through Husky's `pre-commit` hook.

## Database

Set `DATABASE_URL` to a PostgreSQL connection (or use the Compose API URL), then:

```powershell
pnpm db:migrate
pnpm db:seed
pnpm db:test-rls
pnpm db:migrate:down
```

The initial migration creates tenant-scoped tables, indexes, foreign keys, RLS policies, a partitioned `audit_logs` table, and the `serverhub_audit_writer` database role. The audit writer may read and insert audit rows but has no update or delete privileges.

For monthly partition maintenance, call `SELECT create_audit_log_month_partition(DATE '<YYYY-MM-DD>');`.

## Authentication

Login, 2FA, password changes, refresh rotation, and session management use HttpOnly cookies; tokens are never stored in `localStorage`.

- Browser login: http://localhost:3000/login
- 2FA verification: http://localhost:3000/2fa
- Security settings: http://localhost:3000/security
- Change password: http://localhost:3000/change-password

The API exposes `/auth/login`, `/auth/2fa/verify`, `/auth/refresh`, `/auth/logout`, `/auth/password/change`, `/auth/2fa/setup`, `/auth/2fa/enable`, `/auth/2fa/disable`, `/auth/sessions`, and session revoke via `DELETE /auth/sessions/:id`.

Run authentication tests with `pnpm --filter @serverhub/api test`.

## Project Structure

```text
ServerHub/
├── .github/workflows/       # CI checks (ci.yml) & production CD rollout (deploy.yml)
├── agent/                   # Go endpoint telemetry agent + systemd/package builders
├── apps/
│   ├── api/                 # Fastify REST API, WebSockets, SSH/SFTP gateway & mTLS ingest
│   ├── web/                 # Next.js 15 App Router dashboard & reusable UI components
│   └── worker/              # Background SSH/metrics polling & BullMQ worker processes
├── deploy/helm/serverhub/   # Kubernetes Helm chart, HPA, NetworkPolicy & backup CronJob
├── docs/                    # Architecture, User Guide, Production Deploy & Ops Runbook
├── infra/                   # Dockerfiles & configs for Ansible, Prometheus, Vault & test hosts
├── packages/shared/         # Shared RBAC permissions matrix & Zod schemas
├── prisma/                  # SQL schema, ordered migrations (0001..0021) & seed/RLS scripts
├── scripts/                 # Postgres backup/restore, agent install & load-test scripts
├── docker-compose.yml       # Local development stack
└── docker-compose.prod.yml  # Production deployment stack
```
