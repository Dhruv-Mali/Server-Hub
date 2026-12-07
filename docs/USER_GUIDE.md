# ServerHub Step-by-Step User Guide

ServerHub is a multi-tenant Linux server control plane. From one web dashboard you can onboard Linux hosts, monitor live CPU/RAM/disk/network metrics, open browser SSH terminals, manage files, services, packages, firewall rules, security scans, alerts, Ansible playbooks, scheduled scripts, and PDF/CSV reports.

---

## Table of Contents

1. [Before You Start (Prerequisites & Ports)](#1-before-you-start-prerequisites--ports)
2. [First-Time Setup & Starting the App](#2-first-time-setup--starting-the-app)
3. [Signing In & Securing Your Account (Password & 2FA)](#3-signing-in--securing-your-account-password--2fa)
4. [Adding & Organizing Servers](#4-adding--organizing-servers)
5. [Managing an Individual Server](#5-managing-an-individual-server)
6. [Fleet Automation (Bulk Ops, Ansible, Scripts & Cron)](#6-fleet-automation-bulk-ops-ansible-scripts--cron)
7. [Monitoring, Alerts & Security Compliance](#7-monitoring-alerts--security-compliance)
8. [Reports (PDF & CSV)](#8-reports-pdf--csv)
9. [Users, Roles (RBAC) & Audit Logs](#9-users-roles-rbac--audit-logs)
10. [API Keys, Tenant Settings & Multi-Tenancy](#10-api-keys-tenant-settings--multi-tenancy)
11. [Troubleshooting Common Issues](#11-troubleshooting-common-issues)

---

## 1. Before You Start (Prerequisites & Ports)

Make sure these tools are installed on your machine:

- **Node.js 22+** and **pnpm 9+** (`corepack enable`)
- **Docker Desktop** (with Docker Compose v2 running)

### Default Local Service URLs & Ports

| Service                               | Address                         | Notes                                                                                              |
| ------------------------------------- | ------------------------------- | -------------------------------------------------------------------------------------------------- |
| **Web UI**                            | `http://localhost:3000`         | Always open `localhost:3000` (not `127.0.0.1`) so session cookies work cleanly                     |
| **API Server**                        | `http://localhost:3001`         | Health: `/health`, Readiness: `/ready`, Docs: `/docs`                                              |
| **Agent mTLS Ingest**                 | `https://localhost:3443`        | Used by enrolled Linux agents                                                                      |
| **PostgreSQL**                        | `localhost:55432` _(or `5432`)_ | Controlled by `POSTGRES_PORT` in `.env` (use `55432` if local Windows Postgres uses `5432`/`5433`) |
| **Redis**                             | `localhost:6379`                | Rate limits, job queues, real-time pub/sub                                                         |
| **HashiCorp Vault**                   | `http://localhost:8200`         | Encrypts SSH credentials & notification channel secrets                                            |
| **Prometheus**                        | `http://localhost:9090`         | Time-series metrics storage                                                                        |
| **Ubuntu SSH Test Host** _(optional)_ | `127.0.0.1:2222`                | Started via `docker compose up -d ubuntu-target`                                                   |
| **Rocky SSH Test Host** _(optional)_  | `127.0.0.1:2223`                | Started via `docker compose up -d rocky-target`                                                    |

---

## 2. First-Time Setup & Starting the App

### Step 1 — Install dependencies & configure `.env`

In PowerShell inside the `ServerHub` folder:

```powershell
corepack enable
pnpm install
```

Check your `.env` file at the project root (copy from `.env.example` if missing) and ensure at minimum:

- `POSTGRES_PASSWORD` matches the password inside `DATABASE_URL`
- `POSTGRES_PORT` and the port in `DATABASE_URL` match (e.g. `POSTGRES_PORT=55432` and `DATABASE_URL=postgres://serverhub:<URL-encoded-password>@localhost:55432/serverhub`)
- `REDIS_HOST=localhost` and `REDIS_PORT=6379`
- `VAULT_ADDR=http://localhost:8200`, `VAULT_TOKEN=serverhub-dev-root`, `VAULT_DEV_ROOT_TOKEN_ID=serverhub-dev-root`
- `PROMETHEUS_URL=http://localhost:9090`
- `SUPER_ADMIN_EMAIL` (e.g. `admin@server.com`) and `SUPER_ADMIN_PASSWORD` (at least 8 characters; **never** paste SQL or non-`KEY=VALUE` lines into `.env`)

### Step 2 — Start backing Docker containers

Make sure **Docker Desktop** is open and running, then run:

```powershell
docker compose up -d --wait postgres redis prometheus vault
```

_(Optional)_ If you want two local Linux containers to practice SSH management immediately:

```powershell
docker compose up -d ubuntu-target rocky-target
```

### Step 3 — Run database migrations & seed the admin user

```powershell
pnpm db:migrate
pnpm db:seed
pnpm db:test-rls
```

- `pnpm db:migrate` creates all tables, partitions, and Row-Level Security (RLS) policies.
- `pnpm db:seed` creates the **Default Tenant**, built-in roles (`Super Administrator`, `Administrator`, `Server Administrator`, `Operator`, `Read-only User`), default tags, and your initial admin account using `SUPER_ADMIN_EMAIL` and `SUPER_ADMIN_PASSWORD` from `.env`.
- `pnpm db:test-rls` verifies cross-tenant isolation passes.

> **Important:** If you ever change `SUPER_ADMIN_EMAIL` or `SUPER_ADMIN_PASSWORD` in `.env`, re-run `pnpm db:seed` so the database hash updates to match `.env`.

### Step 4 — Start ServerHub in development mode

```powershell
pnpm dev
```

Wait until you see:

- `@serverhub/web:dev: ✓ Ready` (`http://localhost:3000`)
- `@serverhub/api:dev: Server listening at http://127.0.0.1:3001`
- `@serverhub/worker:dev: [worker] metrics polling started`

Verify the API and database are ready:

- Open `http://localhost:3001/ready` — it should return `{"status":"ok","checks":{"postgres":"ok","redis":"ok"}}`.

---

## 3. Signing In & Securing Your Account (Password & 2FA)

1. Open **`http://localhost:3000/login`**.
2. Enter:
   - **Tenant Slug (optional)**: Leave blank (or enter `default` for the seeded tenant).
   - **Email**: Value of `SUPER_ADMIN_EMAIL` in `.env` (for example, `admin@server.com`).
   - **Password**: Value of `SUPER_ADMIN_PASSWORD` in `.env`.
3. Click **Sign in**. You will be redirected to **Servers** (`/servers`).
   - Your browser uses secure `HttpOnly` cookies (`serverhub_access` + `serverhub_refresh`). Access tokens refresh automatically every 15 minutes for up to 30 days.

### Change Your Password

1. Click **Password** in the top-right bar (`/change-password`).
2. Enter **Current password** and **New password** (minimum 12 characters).
3. Submitting revokes active sessions and redirects you to sign in with the new password.

### Enable Two-Factor Authentication (Google Authenticator / 2FA) & Manage Active Sessions

Every user can enable Google Authenticator independently for their own account:

1. Click **2FA** in the top-right header bar (or go to **Security** → **Account 2FA & Sessions** at `/security?tab=account`).
2. Click **Set up Google Authenticator**.
3. Open **Google Authenticator** on your phone, tap **+** → **Scan a QR code** (or choose **Enter a setup key** and copy the manual key shown).
4. Type the 6-digit code shown in Google Authenticator and click **Verify and enable**.
5. Save your single-use **Recovery codes** shown once—if you lose your phone, any recovery code works at `/2fa`.
6. On your next login, enter your email + password, then enter the 6-digit Google Authenticator code on `/2fa`.
7. Under **Active Auth Sessions**, review logged-in devices/IPs and revoke any unwanted session.

---

## 4. Adding & Organizing Servers

Open **Servers** (`/servers`) from the left sidebar.

### Method 1 — Add a Single Server (3-Step Wizard)

1. Click **Add server**.
2. **Step 1 of 3 (Server details)**:
   - **Name**: Friendly display name (e.g., `Prod Web 01`). Must be unique in your tenant.
   - **Hostname**: Real IP address or DNS hostname reachable from the machine running ServerHub API (e.g., `192.168.1.50` or `127.0.0.1`). **Do not** include `http://`, `ssh://`, or `:port` here.
   - **Port**: SSH port (default `22`, or `2222` / `2223` for Docker test hosts).
   - **Environment / Project / Category** _(optional)_: Categorize your host (e.g. `Production`, `Development`, `Testing`, `Backup`).
   - Click **Next**.
3. **Step 2 of 3 (SSH credentials)**:
   - **SSH username**: Linux SSH user (e.g., `ubuntu`, `root`, or `testuser`).
   - **Authentication**: Choose **Password** (enter password) or **Private key** (paste PEM/OpenSSH private key + optional passphrase).
   - Click **Next**.
4. **Step 3 of 3 (Verify & Save)**:
   - Click **Test SSH connection**.
   - On first connection, a **Confirm fingerprint** box displays the server's `SHA256:...` SSH host key—click **Confirm and test** to pin it and detect the OS.
   - Once **Connected** appears, click **Save server**.
   - _(Tip: If the host is temporarily offline or unreachable, you can still click **Save server** to register it now and test/enroll later.)_

#### Quick Practice Using the Built-In Docker Linux Servers

After running `docker compose up -d ubuntu-target rocky-target`:

- **Ubuntu Host**: Name `Ubuntu Test`, Hostname `127.0.0.1`, Port `2222`, Username `testuser`, Password `testpassword`
- **Rocky Host**: Name `Rocky Test`, Hostname `127.0.0.1`, Port `2223`, Username `testuser`, Password `testpassword`

### Method 2 — Bulk Import via CSV or JSON

1. On **Servers** (`/servers`), click **Import CSV / JSON**.
2. Download the template if needed, upload/paste your server list, preview validation, and import.

### Organizing With Groups, Tags & Filters

- **Groups / Projects / Categories**: Create hierarchical groups in the left organization sidebar on `/servers` and drag-and-drop servers into groups, or assign via bulk selection checkboxes.
- **Tags**: Filter servers by tags (`Production`, `Development`, `Testing`, `Backup`, or custom tags) and apply bulk tag/environment updates using the row checkboxes.

---

## 5. Managing an Individual Server

Click any server name on `/servers` to open its **Overview** page (`/servers/<id>/overview`), which provides action links across all host modules:

### 5.1 Live Overview & Agent Enrollment (`/servers/<id>/overview`)

- Displays live status (`online` / `offline` / `unknown`), OS/kernel/architecture, uptime, load average, CPU/memory/swap/disk charts, disk I/O, network RX/TX rates, listening ports, and active SSH sessions.
- **Live 5s Agent (Optional vs SSH Polling)**:
  - By default, `@serverhub/worker` polls servers over SSH every few seconds.
  - For high-frequency 5-second mTLS telemetry, click **Enroll agent** on the server's Overview page to generate a one-time enrollment token and run command for your Linux host.

### 5.2 Browser SSH Terminal (`/terminal` or `/servers/<id>/terminal`)

- Click **Open Terminal** from a server page (or **Terminal** in the left sidebar).
- Select one or more servers to open interactive multi-tab PTY SSH sessions directly in the browser.
- Every terminal session is recorded in audit/SSH session logs and enforces configurable idle/max timeouts.

### 5.3 File Manager / SFTP (`/servers/<id>/files`)

- Browse remote Linux directories, view/edit config files in the browser (with conflict detection if modified externally), upload multi-file batches with progress bars, download files, create directories, rename items, or delete files (confirmation-token guarded).

### 5.4 Services & Live Processes (`/servers/<id>/services`)

- View `systemd` units, check status, read `journalctl` logs, and `start` / `stop` / `restart` / `reload` services (critical services like `sshd` require extra confirmation).
- Inspect running processes sorted by CPU/memory, search by command/PID, and send signals (`SIGTERM`/`SIGKILL`) when authorized.

### 5.5 Packages & Power (`/servers/<id>/packages`)

- Automatically supports both **APT** (Ubuntu/Debian) and **DNF/YUM** (Rocky/AlmaLinux/CentOS/RHEL).
- **Safe workflow**: Click **Check updates** → review dry-run list → generate approval token → **Install / Upgrade** with live streamed job logs. Also provides **Reboot** / **Shutdown** controls (`servers.power` permission).

### 5.6 Network & Firewall (`/servers/<id>/network`)

- Inspect network interfaces, routes, and listening sockets.
- Manage firewall rules uniformly across **UFW**, **firewalld**, and **iptables**.
- **SSH Lockout Protection**: ServerHub refuses rules that would block your detected SSH port/admin IP and uses a **Confirm-or-Auto-Revert** timer—if you do not confirm the change within the timeout window, the previous firewall state is automatically restored.

### 5.7 Security & Cron on a Server (`/servers/<id>/security`, `/servers/<id>/cron`)

- Run per-host CIS/hardening & CVE scans, view remediation guidance, and manage that host's user crontabs.

---

## 6. Fleet Automation (Bulk Ops, Ansible, Scripts & Cron)

### Bulk Fleet Operations (`/bulk`)

1. Open **Bulk Operations** in the sidebar.
2. **Step 1**: Choose an operation (command, script template, package update, or service action) and select target servers.
3. **Step 2**: Review **Preview Impact** (production servers are highlighted prominently) and obtain the approval token, then execute with concurrency and stop-on-failure controls while watching live WebSocket progress.

### Ansible Playbooks (`/ansible`)

1. Open **Ansible** in the sidebar.
2. Create or edit a playbook YAML (with default extra vars and tags), or select an existing playbook.
3. Select target hosts/groups to generate dynamic inventory.
4. **Check → Apply safety gate**: Run in **Check mode** (`--check`) first, review dry-run output, then approve and run **Apply mode** inside an isolated runner container (ephemeral SSH credentials are wiped immediately after completion).

### Scripts, Templates & Scheduled Commands (`/scripts`)

1. Open **Scripts & Cron** in the sidebar.
2. Create parameterized script templates (with typed variables and timeouts) or manage scheduled cron jobs across selected servers.
3. Run templates immediately or inspect execution history per server target. _(Free-form ad-hoc scripts require the separate `scripts.execute_freeform` permission.)_

---

## 7. Monitoring, Alerts & Security Compliance

### Alerts & Notification Channels (`/alerts`)

1. Open **Alerts** in the sidebar.
2. **Notification Channels**: Add Webhook, Slack, or Email channels (secrets/signing keys are encrypted with Vault KMS).
3. **Alert Rules**: Create threshold rules (e.g., CPU > 90%, Memory > 85%, Disk > 90%, Host Offline), pick severity (`warning` / `critical`), attach channels, and optionally set escalation policies.
4. **Live Triage**: Watch firing alerts appear in real time (and via toast notifications), click **Acknowledge** with a note, inspect timeline history, or **Resolve**.

### Security & Compliance Center (`/security`)

1. Open **Security** in the sidebar.
2. Trigger fleet-wide or per-server security scans (checks SSH hardening like `PermitRootLogin`, open risky ports, outdated packages/CVEs, weak permissions).
3. Filter findings by status/severity/category, export reports (**CSV**, **Markdown**, **JSON**), or configure **Scheduled Security Scans** on an interval.

---

## 8. Reports (PDF & CSV)

1. Open **Reports** (`/reports`) in the sidebar.
2. **Generate On-Demand Report**: Choose report type (**Fleet Health**, **Security Posture**, **Patch Status**, or **Audit Activity**) and format (**PDF** or **CSV**), then download or export directly.
3. **Scheduled Reports**: Create recurring cron-based report schedules (e.g., `0 7 * * 1` every Monday at 07:00), toggle schedules on/off, or click **Run due schedules**.

---

## 9. Users, Roles (RBAC) & Audit Logs

### Users (`/users`)

1. Open **Users** in the sidebar.
2. Click **+ Create user**, enter **Email**, **Display Name**, **Initial Password** (min 12 chars), and **check at least one role** (for example `Operator` or `Read-only User` — a user with zero roles can sign in but will see `"You lack permission"` on every page).
3. Edit existing users to toggle active status or change assigned roles.

### Roles & Permissions (`/roles`)

1. Open **Roles** in the sidebar to inspect the built-in system roles (`Super Administrator`, `Administrator`, `Server Administrator`, `Operator`, `Read-only User`) and their exact permission matrix.
2. Click **Create Custom Role** to build least-privilege roles from the 29 available permissions (e.g., `servers.read`, `servers.write`, `servers.execute`, `server:terminal`, `files.write`, `packages.manage`, `firewall.manage`, `security.scan`, `alerts.manage`, `scripts.manage`, `audit.read`, `users.read`, `users.write`).

### Immutable Audit Logs (`/audit-logs`)

- Open **Audit Logs** to search all recorded actions by action/resource/date range and export as CSV.
- Audit log entries are hash-chained (`previous_hash`, `entry_hash`, `sequence_no`) in PostgreSQL, and the `serverhub_audit_writer` DB role cannot `UPDATE` or `DELETE` rows.

---

## 10. API Keys, Tenant Settings & Multi-Tenancy

### Scoped API Keys & OpenAPI Docs (`/api-keys`)

- Open **API Keys** (`/api-keys`) to issue automation keys (`shk_...`) scoped to specific permissions, optional server lists, IP allowlists, and expiration dates (requires `servers.admin`).
- View interactive API documentation at `http://localhost:3001/docs` and the OpenAPI spec at `http://localhost:3001/openapi.json`.

### Tenant Settings & Quotas (`/settings`)

- Update your tenant's **Display Name**, **Timezone**, **Enforce 2FA**, **Audit Log Retention Days**, **Max Servers**, and **Allowed SSH Auth Modes**.

### Platform Administration — Tenants (`/platform/tenants`)

- Visible in the sidebar only to **Platform Administrators** (`is_platform_admin = true`, including the seeded `Super Administrator`).
- Create new isolated tenants, adjust tenant server/retention quotas, or suspend/reactivate tenants. PostgreSQL Row-Level Security (`app.tenant_id`) guarantees strict tenant isolation across all data and WebSockets.

---

## 11. Troubleshooting Common Issues

| Symptom                                                          | Cause                                                                                                  | Fix                                                                                                                                                                             |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`error: password authentication failed for user "serverhub"`** | Local Windows PostgreSQL is occupying port `5432`, or `.env` password does not match the DB volume.    | Set `POSTGRES_PORT=55432` and `@localhost:55432` in `.env`, then run `docker compose up -d --wait postgres` (see `.env` & `docker-compose.yml`).                                |
| **`Cannot reach ServerHub API at http://localhost:3001`**        | `@serverhub/api` is not running or crashed on startup.                                                 | Confirm Docker services are healthy (`docker compose ps`) and restart `pnpm dev`. Check `http://localhost:3001/ready`.                                                          |
| **Login fails (`401`) right after editing `.env`**               | `SUPER_ADMIN_PASSWORD` was changed in `.env` without re-seeding the database.                          | Run `pnpm db:seed` so the DB password hash matches `.env`.                                                                                                                      |
| **`You lack permission (...)` after logging in**                 | The logged-in user has no role with that permission assigned.                                          | Sign in as an admin, open **Users** (`/users`), click **Edit** on that user, and assign a role (e.g. `Administrator` or `Operator`).                                            |
| **`Hostname could not be resolved` when adding a server**        | Hostname has `http://`, spaces, an unresolvable DNS name, or uses `ubuntu-target` from outside Docker. | Use a reachable IP/DNS name without scheme/port. For Docker test hosts, run `docker compose up -d ubuntu-target rocky-target` and enter `127.0.0.1` with port `2222` or `2223`. |
| **SSH test fails with `SSH connection refused`**                 | `sshd` is not running on the target host/port, or firewall blocks port `22`.                           | Verify SSH is listening on the target (`sshd` active) and port matches, or click **Save server** to register the host and test/enroll later.                                    |
| **Login or buttons appear frozen on first load**                 | Opened `http://127.0.0.1:3000` instead of `http://localhost:3000`, or stale browser cache.             | Open `http://localhost:3000/login` and do a hard refresh (`Ctrl+Shift+R`).                                                                                                      |
