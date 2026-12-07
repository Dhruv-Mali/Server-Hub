# CLAUDE.md

Project guide and quick reference for ServerHub (`c:\Users\47059\ServerHub`).

## Commands

- Install dependencies: `pnpm install`
- Format / check formatting: `pnpm format` / `pnpm check-format`
- Lint web app: `pnpm --filter @serverhub/web lint`
- Build all workspaces: `pnpm build`
- Run test suites: `pnpm test`
  - API suite only: `pnpm --filter @serverhub/api test`
  - Worker suite only: `pnpm --filter @serverhub/worker test`
- Dependency security audit (high/critical): `pnpm audit --audit-level=high`
- Database tasks (requires PostgreSQL `DATABASE_URL`):
  - `pnpm db:migrate`
  - `pnpm db:seed`
  - `pnpm db:test-rls`
  - `pnpm db:migrate:down`

## Repository Conventions

- **Package Manager / Monorepo**: `pnpm@9.15.4` + Turborepo (`packages/shared`, `apps/api`, `apps/worker`, `apps/web`, `agent`). Always build `@serverhub/shared` before relying on updated shared exports in downstream packages (`turbo build` handles this automatically).
- **Formatting**: Root Prettier runs across `**/*.{ts,tsx,js,json,yml,yaml,md,css,mjs}`. Helm templates with Go syntax live in `deploy/helm/**/templates/*.yaml` and are excluded in `.prettierignore`.
- **Database Queries & Multi-Tenancy**: Never bypass `createTenantScopedPool` for tenant data. Control-plane queries inherit request-scoped `AsyncLocalStorage` `app.tenant_id` for PostgreSQL Row Level Security; platform-wide operations must go through `runWithPlatformContext` with explicit `is_platform_admin` checks.
- **Validation**: Request and environment schemas use Zod (`apps/api/src/env.ts` enforces non-placeholder secrets when `NODE_ENV=production`).
- **Verification**: Always run `pnpm check-format && pnpm --filter @serverhub/web lint && pnpm build && pnpm test` after changes. See `docs/ARCHITECTURE.md` and `docs/operations-runbook.md` for deployment details.
