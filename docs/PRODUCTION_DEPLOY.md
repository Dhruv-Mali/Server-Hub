# Production Server & CI/CD Deployment Guide

This guide walks through deploying **ServerHub** to a production Linux server (Ubuntu/Debian/Rocky) using Docker Compose (`docker-compose.prod.yml`) and automating every release with GitHub Actions (`.github/workflows/ci.yml` → `.github/workflows/deploy.yml`).

_(If you are deploying to Kubernetes instead of a single Linux server, see the Helm chart in [`deploy/helm/serverhub`](../deploy/helm/serverhub) and [`docs/operations-runbook.md`](./operations-runbook.md).)_

---

## Architecture on the Production Server

```text
Internet (HTTPS 443)
  └── Nginx / Caddy Reverse Proxy
        ├── https://app.yourdomain.com  ──▶ web  (127.0.0.1:3000)
        └── https://api.yourdomain.com  ──▶ api  (127.0.0.1:3001, HTTP + WebSocket /ws/*)

Enrolled Linux Agents ──(mTLS :3443)──────▶ api  (0.0.0.0:3443)
Internal Services: postgres, redis, vault, prometheus, worker
```

---

## Step 1 — Prepare Your Production Linux Server

SSH into your production server and run:

```bash
# 1. Install Docker Engine + Compose plugin (if not installed)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"

# 2. Create deployment directory
sudo mkdir -p /opt/serverhub/infra /tmp/serverhub-work
sudo chown -R "$USER":"$USER" /opt/serverhub /tmp/serverhub-work
```

Open firewall ports:

- **`22/tcp`** (SSH, restricted to your IP / GitHub runner if desired)
- **`80/tcp` & `443/tcp`** (HTTPS web + API via Nginx/Caddy)
- **`3443/tcp`** (only if enrolling ServerHub mTLS agents on remote servers)

---

## Step 2 — Create `/opt/serverhub/.env.production`

Generate strong random secrets on your server:

```bash
for name in POSTGRES_PASSWORD INTERNAL_POLL_TOKEN JWT_ACCESS_SECRET JWT_REFRESH_SECRET CSRF_SECRET AGENT_CA_SEALING_SECRET; do
  echo "$name=$(openssl rand -base64 36 | tr '+/' '-_' | tr -d '=')"
done
```

Copy [`.env.production.example`](../.env.production.example) to `/opt/serverhub/.env.production` and fill in:

- `GHCR_OWNER`: your GitHub username or organization in **lowercase**
- `CORS_ORIGINS`: exact HTTPS browser origin (e.g., `https://app.yourdomain.com`, no trailing slash)
- `AGENT_PUBLIC_HOST`: e.g., `api.yourdomain.com:3443`
- `POSTGRES_PASSWORD`, `SUPER_ADMIN_EMAIL`, `SUPER_ADMIN_PASSWORD`, and all 5 generated secrets (`INTERNAL_POLL_TOKEN`, `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `CSRF_SECRET`, `AGENT_CA_SEALING_SECRET`).

Restrict file permissions:

```bash
chmod 600 /opt/serverhub/.env.production
```

---

## Step 3 — First-Time Vault Initialization & Database Seed

Copy `docker-compose.prod.yml` and `infra/` to `/opt/serverhub` (or let the first CI/CD run copy them, then initialize Vault):

```bash
cd /opt/serverhub

# Start postgres + vault first
docker compose --env-file .env.production -f docker-compose.prod.yml up -d postgres redis vault prometheus

# Initialize Vault (SAVE the unseal keys and Root Token in a password manager!)
docker compose --env-file .env.production -f docker-compose.prod.yml exec vault \
  vault operator init -key-shares=1 -key-threshold=1

# Unseal Vault using the Unseal Key printed above
docker compose --env-file .env.production -f docker-compose.prod.yml exec vault \
  vault operator unseal <YOUR_UNSEAL_KEY>
```

Put the Root Token (or a Vault app token with `transit` permissions) into `/opt/serverhub/.env.production` as `VAULT_TOKEN=...`.

> **Important:** Because production Vault uses persistent file storage (`vault.hcl`), you must run `vault operator unseal` once after any server reboot or Vault container restart.

Next, run migrations and seed your initial Super Administrator account **once**:

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml run --rm --no-deps api \
  sh -c 'cd /app && node prisma/scripts/migrate.mjs up && node prisma/scripts/seed.mjs'
```

---

## Step 4 — Configure Reverse Proxy with Automatic HTTPS (Caddy Example)

Install Caddy on the host (or Nginx with Certbot) so both WebSocket connections (`/ws/*`) and HTTPS cookies work securely:

```caddyfile
app.yourdomain.com {
    reverse_proxy 127.0.0.1:3000
}

api.yourdomain.com {
    reverse_proxy 127.0.0.1:3001
}
```

Then reload Caddy (`sudo systemctl reload caddy`).

---

## Step 5 — Set GitHub Actions Secrets & Deploy

In your GitHub repository, go to **Settings → Secrets and variables → Actions** and add:

### Repository Variables (or Secrets)

- `NEXT_PUBLIC_API_URL` = `https://api.yourdomain.com` _(baked into the Web image at build time)_

### Repository / `production` Environment Secrets

- `PROD_HOST` = your server IP or hostname (e.g., `203.0.113.10`)
- `PROD_USER` = SSH username on that server (e.g., `ubuntu`)
- `PROD_PORT` = SSH port (optional, defaults to `22`)
- `PROD_SSH_KEY` = private Ed25519 SSH key matching `~/.ssh/authorized_keys` on the production server

### How the Pipeline Runs

1. Push to `main` → [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs formatting, lint, TypeScript build, unit tests, dependency audit, Helm lint, and Trivy container scans.
2. When CI succeeds → [`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml) automatically builds and pushes `serverhub-api`, `serverhub-worker`, `serverhub-web`, and `serverhub-ansible-runner` to `ghcr.io`, SSHs to your server, runs `migrate.mjs up`, updates containers, and verifies `/ready` + `/`.
3. You can also trigger a deployment anytime from **GitHub Actions → CD Deploy to Production Server → Run workflow**.

---

## Step 6 — Backups & Rollback

- **Database backup**: Run [`scripts/backup-postgres.sh`](../scripts/backup-postgres.sh) on a cron schedule and store `.dump` + `.sha256` files off-host.
- **Rollback to a previous commit**: Re-run the `deploy.yml` workflow from that commit or set `IMAGE_TAG=<previous-12-char-sha>` and run `docker compose --env-file .env.production -f docker-compose.prod.yml up -d`.
