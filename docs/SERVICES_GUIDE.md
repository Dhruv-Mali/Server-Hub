# ServerHub — Complete Guide to All Services

This handbook explains **every service and module inside ServerHub** in plain English, along with exact steps on how to prepare your Linux servers and use each feature from start to finish.

---

## Quick Map of ServerHub

ServerHub has **four layers** of services:

1. **Before You Start (Target Linux Host Prep)** — Making sure SSH & passwordless `sudo` work so automation succeeds.
2. **Fleet & Access** — [Overview (`/`)](#21-fleet-overview-), [Servers (`/servers`)](#22-servers--groups-), [Terminal (`/terminal`)](#23-browser-ssh-terminal-terminal), plus **Quick Jump (`Ctrl+K`)**.
3. **Per-Server Modules (`/servers/<id>/...`)** — Live Overview, Agents, Files, Services & Processes, System Logs, Packages & Power, Network & Firewall, Per-Server Security, and Per-Server Cron.
4. **Automation & Monitoring** — [Bulk Operations (`/bulk`)](#41-bulk-operations-bulk), [Ansible (`/ansible`)](#42-ansible-ansible), [Scripts & Cron (`/scripts`)](#43-scripts--cron-scripts), [Alerts (`/alerts`)](#44-alerts-alerts), [Security (`/security`)](#45-fleet-security-security), and [Reports (`/reports`)](#46-reports-reports).
5. **Administration & Backend Services** — [Users (`/users`)](#51-users-users), [Roles (`/roles`)](#52-roles--permissions-roles), [Audit Logs (`/audit-logs`)](#53-audit-logs-audit-logs), [API Keys (`/api-keys`)](#54-api-keys-api-keys), [Tenant Settings (`/settings`)](#55-tenant-settings-settings), [Platform Tenants (`/platform/tenants`)](#56-platform-tenants-platformtenants), and [Docker Infrastructure Services](#6-backend--docker-infrastructure-services).

> **Need local installation / `.env` / first login steps?** See [USER_GUIDE.md](./USER_GUIDE.md).
> **Ready to deploy to production?** See [PRODUCTION_DEPLOY.md](./PRODUCTION_DEPLOY.md).

---

## 1. Preparing Any Linux Server for ServerHub

Before managing a Linux server (`dspace001`, Ubuntu, Debian, Rocky, etc.), complete these two checks once on that target machine:

### 1.1 Ensure SSH Access Works

From the PC/server running ServerHub API, port `22` (or your custom SSH port) must be reachable and `sshd` must be running on the target host.

### 1.2 Enable Passwordless `sudo` for Non-Root SSH Users (Important!)

If you connect as `ubuntu`, `dspace`, `admin`, or any user **other than `root`**, ServerHub runs admin actions (restarting services, installing packages, changing firewall rules, reading `/var/log/syslog` or `sshd -T`) using **`sudo -n`** (non-interactive sudo).
If passwordless `sudo` is not configured, you will see:

```text
sudo: a password is required
```

**How to fix once on the Linux server:**

1. SSH into the target server:
   ```bash
   ssh <your-ssh-user>@<server-ip>
   ```
2. Open a dedicated sudoers rule file:
   ```bash
   sudo visudo -f /etc/sudoers.d/serverhub
   ```
3. Add **one** of these lines (replace `dspace` with your SSH username):
   - **Full automation access (easiest for all ServerHub modules):**
     ```text
     dspace ALL=(ALL) NOPASSWD: ALL
     ```
   - **Least-privilege access (services, packages, firewall, and logs only):**
     ```text
     dspace ALL=(ALL) NOPASSWD: /usr/bin/systemctl, /bin/systemctl, /usr/bin/apt-get, /usr/bin/dnf, /usr/bin/yum, /usr/sbin/ufw, /usr/bin/firewall-cmd, /usr/sbin/iptables, /usr/sbin/sshd, /usr/bin/journalctl
     ```
4. Save, tighten permissions, and verify:
   ```bash
   sudo chmod 0440 /etc/sudoers.d/serverhub
   sudo -n systemctl status ssh
   ```
   If `sudo -n` runs without asking for a password, every ServerHub module will work smoothly.

---

## 2. Fleet & Access

> **Tip:** Press **`Ctrl+K`** (or click **Quick Jump** in the top bar) from anywhere to jump straight to any server, page, terminal, or log view.

### 2.1 Fleet Overview (`/`)

**What it does:** Your command center showing total servers, online/offline counts, active alert badges, CPU/RAM averages across the fleet, and quick shortcuts.

**How to use it:**

- Click **Servers**, **Alerts**, **Security**, or any highlighted host card to jump directly into troubleshooting.

### 2.2 Servers & Groups (`/servers`)

**What it does:** Add, organize, group, tag, test, import, and search all managed Linux servers. Switch between **Grid** cards and **List** rows anytime.

**How to add a server:**

1. Click **`+ Add server`**.
2. **Step 1 — Server details:** Enter a unique **Name** (e.g. `Prod Web 01`), **Hostname / IP** (plain IP/DNS only — no `http://` or `:22`), **Port** (`22`), and optional **Group** / **Environment**.
3. **Step 2 — SSH credentials:** Enter SSH username and pick **Password** or **Private key**. Credentials are encrypted via HashiCorp Vault KMS (`VAULT_TRANSIT_KEY`).
4. **Step 3 — Verify & Save:** Click **Test SSH connection**, accept the `SHA256:...` host fingerprint once, then click **Save server**.

**How to organize & clean up:**

- **Create Group / Tag:** Use the organization panel to create hierarchical groups (`Production / Web`) or tags (`Backup`, `Development`).
- **Delete a Group or Tag:** Hover/click the delete (`×` / trash) button next to a group or tag you created (servers inside it are safely detached, not deleted).
- **Bulk Import:** Click **Import CSV / JSON** to onboard dozens of hosts at once.
- **Quick Card Buttons:** Each server card gives one-click buttons for **Open** (Overview), **Terminal**, **Logs**, **Test** (live SSH check), **Edit**, and **Delete (`×`)**.

### 2.3 Browser SSH Terminal (`/terminal`)

**What it does:** Full interactive SSH shell directly inside your browser—no PuTTY or local terminal needed.

**How to use it:**

1. Open **Terminal** in the left sidebar (or click **Terminal** on a server card).
2. Select one or more servers to open multi-tab terminal sessions side-by-side.
3. Sessions enforce idle/max timeouts and record activity for audit compliance.

---

## 3. Individual Server Services (`/servers/<id>/...`)

Click **Open** (or a server's name) on `/servers` to enter that host's workspace.

### 3.1 Server Overview (`/servers/<id>/overview`)

- **What it shows:** Online/offline status, OS & kernel version, uptime, CPU %, RAM & Swap usage, Disk usage, Disk I/O, Network RX/TX throughput, listening ports, and active SSH users.
- **Live 5-Second Agent (Optional):** SSH polling runs automatically every ~30 seconds. Click **Enroll agent** on the Overview page to copy a one-time install command for high-speed 5-second **mTLS telemetry** over port `3443`.

### 3.2 Services & Processes (`/servers/<id>/services`)

**What it does:** Manage `systemd` background services (`nginx`, `docker`, `postgresql`, `ssh`, etc.) and inspect live CPU/RAM-heavy processes.

**How to use the Services tab:**

1. Search or filter units (`active`, `failed`, `inactive`).
2. Click any service to **Start**, **Stop**, **Restart**, **Reload**, or read its `journalctl` output.
3. Critical services (like `sshd`) have a safety confirmation prompt so you don't accidentally lock yourself out.

**How to use the Processes tab:**

1. Switch to **Processes** (`/servers/<id>/services?tab=processes`).
2. Sort by CPU or Memory, search by PID or command, and send **`SIGTERM`** (graceful stop) or **`SIGKILL`** (force kill) when needed.

### 3.3 System & Service Logs (`/servers/<id>/logs`)

**What it does:** Real-time browser log viewer without opening SSH manually.

**How to use it:**

1. Open **Logs** from a server card or `/servers/<id>/logs`.
2. Pick a log source (`journalctl`, kernel `dmesg`, `auth.log`, `syslog`, or package manager logs), filter by keyword or priority, and refresh or inspect recent errors.

### 3.4 File Manager / SFTP (`/servers/<id>/files`)

**What it does:** Browse folders, edit config files, upload/download batches, rename, create directories, and delete files over SFTP.

**How to use it:**

1. Navigate directories in the file tree.
2. Click any text/config file (e.g., `/etc/nginx/nginx.conf`) to view and edit in the browser—ServerHub checks if the file changed on disk while you were editing to prevent accidental overwrites.
3. Drag/upload files with live progress tracking, or delete files using the confirmation guard.

### 3.5 Packages & Power (`/servers/<id>/packages`)

**What it does:** Safely update software (`APT` on Ubuntu/Debian, `DNF`/`YUM` on Rocky/RHEL/AlmaLinux) and reboot/shut down the server.

**How to use it:**

1. Click **Check updates** to see available upgrades (dry-run list).
2. Select packages or upgrade all, confirm the approval prompt, and watch live installation logs.
3. Use **Reboot** / **Shutdown** buttons (requires `servers.power` permission) with confirmation.

### 3.6 Network & Firewall (`/servers/<id>/network`)

**What it does:** View IP interfaces, routing tables, open ports, and manage firewall rules cleanly across **UFW**, **firewalld**, and **iptables**.

**How to use it safely:**

1. Add or toggle allow/deny port rules (e.g., allow `443/tcp`).
2. **Built-in Anti-Lockout Guard:** ServerHub refuses rules that block your active SSH port and starts a **Confirm-or-Auto-Revert countdown**—if you don't confirm within the timer, the firewall automatically reverts to its previous rules so you can never strand yourself outside SSH.

### 3.7 Per-Server Security (`/servers/<id>/security`) & Cron (`/servers/<id>/cron`)

- **Security:** Run a hardening + CVE scan focused on that single machine and review exact fix steps.
- **Cron:** Inspect, add, edit, or remove scheduled Linux `crontab` jobs on that single host.

---

## 4. Automation & Monitoring

All 6 modules below include a **3-step guide banner** at the top of the screen so you always know what comes next.

### 4.1 Bulk Operations (`/bulk`)

**When to use:** You want to run the **same action on multiple servers at once**.

**Steps:**

1. **Pick Action Card:** Choose one of:
   - **Run Script / Command** — execute a Bash command or inline script across hosts.
   - **Install Packages** — install one or more packages (`nginx`, `curl`, `htop`, etc.).
   - **System Updates** — update packages across selected servers.
   - **Restart Service** — restart a `systemd` unit (e.g., `nginx.service`).
2. **Choose Options & Targets:** Set concurrency / stop-on-failure, then select servers by group, environment, tag, or checkboxes.
3. **Preview & Run:** Click **Preview Targets & Impact** (highlights any Production hosts), then execute and watch live per-server progress and exit codes.

### 4.2 Ansible (`/ansible`)

**When to use:** Multi-step server provisioning or configuration stored as reusable YAML playbooks.

**Steps:**

1. **Pick Playbook & Hosts:** Create/select a YAML playbook and pick target servers/groups. ServerHub builds **Dynamic Inventory** automatically (`env_*`, `os_*`, `group_*`, `tag_*`).
2. **Run Dry Check (`--check`):** Mandatory dry-run simulates changes first without modifying servers.
3. **Approve & Apply:** Review dry-run results, then apply inside an isolated container that wipes ephemeral SSH keys immediately afterward.

### 4.3 Scripts & Cron (`/scripts`)

**When to use:** Repeatable scripts with form inputs, quick ad-hoc runs, or fleet-wide cron schedules.

**4 Tabs:**

- **Saved Scripts & Templates:** Write Bash/`sh`/Python scripts with `{{variable}}` placeholders—ServerHub generates clean input fields when you run them.
- **Free-form Execution:** Run a quick one-off command across selected servers (requires `scripts.execute_freeform`).
- **Scheduled Commands:** Schedule any saved script on a cron expression (e.g. `0 2 * * *` every night at 2:00 AM).
- **Run History:** View exit codes, timestamps, and stdout/stderr logs for every target.

### 4.4 Alerts (`/alerts`)

**When to use:** Get notified on Slack, Email, Telegram, WhatsApp, or Webhook when a server goes down or CPU/RAM/disk spikes.

**How to set up (3 steps):**

1. **Channels Tab:** Click **`+ Add Notification Channel`** (Slack, Email, Telegram, WhatsApp, or Webhook) and click **Send Test** to verify messages arrive.
2. **Rules Tab:** Enable built-in rules or click **`+ New Rule`** to set thresholds (CPU %, Memory %, Disk %, Host Offline, Security Finding) and attach your channels.
3. **Alerts Tab:** Click the **Firing Now**, **Acknowledged**, or **Resolved** summary cards to filter active issues, claim them with **Acknowledge**, view timeline history, or **Resolve** them.

- _(Optional)_ Use **Escalations** for retry/delay policies and **Delivery Log** to audit every sent notification.

### 4.5 Fleet Security (`/security`)

**When to use:** Audit SSH hardening, open ports, weak file permissions, and outdated/vulnerable packages across all servers, plus protect your login with 2FA.

**2 Tabs:**

- **Fleet Findings & Scans:**
  - Click **Scan All Servers** (or set an automated **Scheduled Scan**).
  - Click the **Critical**, **High**, **Medium**, **Low**, or **Informational** summary cards to filter issues.
  - Expand any finding for step-by-step remediation instructions, mark status (`open` / `acknowledged` / `resolved`), or export **CSV**, **Markdown**, or **JSON**.
- **Account 2FA & Sessions:**
  - Set up **Google Authenticator** (QR code + single-use recovery codes) and review or revoke active browser login sessions.

### 4.6 Reports (`/reports`)

**When to use:** Download executive/compliance summaries for audits or management.

**Steps:**

1. Pick **Report Type**: **Fleet Health**, **Security**, **Patch Status**, or **Audit Activity**.
2. Pick **Format**: **PDF** (formatted report) or **CSV** (spreadsheet).
3. Click **Direct Download** for an instant file, **Generate & Save Artifact** to archive a copy inside ServerHub, or add a **Scheduled Report** (cron-driven auto-generation).

---

## 5. Administration & Governance

### 5.1 Users (`/users`)

- Create user accounts (`+ Create user`), toggle active/disabled state, and assign roles.
- **Important:** Always assign **at least one role** when creating a user—a user with zero roles can sign in, but every module will show a permission error.

### 5.2 Roles & Permissions (`/roles`)

- Inspect the 5 built-in roles (**Super Administrator**, **Administrator**, **Server Administrator**, **Operator**, **Read-only User**) and their exact permission matrix.
- Create custom least-privilege roles (for example, an operator who can view servers and restart services, without firewall or user-management permissions).

### 5.3 Audit Logs (`/audit-logs`)

- Tamper-evident, hash-chained history of logins, server edits, terminal launches, package installs, script runs, firewall edits, and user/role changes.
- Search by action, resource, or date range and export CSV.

### 5.4 API Keys (`/api-keys`)

- Generate scoped automation tokens (`shk_...`) restricted by permissions, server IDs, IP allowlists, and expiry date.
- Interactive OpenAPI documentation is available at `http://localhost:3001/docs` (spec at `/openapi.json`).

### 5.5 Tenant Settings (`/settings`)

- Configure workspace **Display Name**, **Timezone**, **Enforce 2FA**, **Audit Log Retention Days**, **Max Servers**, and **Allowed SSH Auth Modes**.

### 5.6 Platform Tenants (`/platform/tenants`)

- Available to **Platform Administrators** only: create isolated organizations/tenants, adjust per-tenant quotas, or suspend/reactivate workspaces. PostgreSQL Row-Level Security isolates all data and WebSockets per tenant.

---

## 6. Backend & Docker Infrastructure Services

Behind the web interface, ServerHub runs these core services (defined in [docker-compose.yml](../docker-compose.yml) and [docker-compose.prod.yml](../docker-compose.prod.yml)):

| Service               | Local Dev Port    | Role                                                                                |
| --------------------- | ----------------- | ----------------------------------------------------------------------------------- |
| **Web (`web`)**       | `3000`            | Next.js dashboard UI (`http://localhost:3000`)                                      |
| **API (`api`)**       | `3001` / `3443`   | Fastify REST API, WebSockets (`/ws/*`), SSH gateway, and mTLS agent ingest (`3443`) |
| **Worker (`worker`)** | —                 | Background SSH polling, alert evaluation, cron triggers, and scheduled scans        |
| **PostgreSQL**        | `55432` or `5432` | Multi-tenant database with Row-Level Security (RLS) and hash-chained audit logs     |
| **Redis**             | `6379`            | BullMQ job queues (bulk ops, packages, schedules), rate limiting, live pub/sub      |
| **Vault**             | `8200`            | Transit KMS encryption for SSH passwords/keys & notification channel secrets        |
| **Prometheus**        | `9090`            | Time-series CPU/RAM/disk/network metrics storage & query engine                     |

### Helpful Health Endpoints

- `GET http://localhost:3001/health` — API process health check
- `GET http://localhost:3001/ready` — verifies **PostgreSQL** and **Redis** connectivity
- `GET http://localhost:3001/docs` — interactive Swagger / OpenAPI explorer

---

## Quick Troubleshooting Cheat Sheet

| Problem                                               | Fix                                                                                                                                                      |
| ----------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo: a password is required`                        | Configure `NOPASSWD` sudo for your SSH user on the target Linux host (see [Section 1.2](#12-enable-passwordless-sudo-for-non-root-ssh-users-important)). |
| `Cannot reach ServerHub API at localhost:3001`        | Start `@serverhub/api` (`pnpm --filter @serverhub/api dev` or `pnpm dev`) and check `http://localhost:3001/ready`.                                       |
| `password authentication failed for user "serverhub"` | Match `POSTGRES_PORT` and `DATABASE_URL` in `.env` (e.g. port `55432` when local Postgres uses `5432`, URL-encoding `@` as `%40`).                       |
| `Failed to read host logs: KMS operation failed`      | Confirm Docker `vault` is running (`http://localhost:8200`) and edit/re-save the server credential if Vault was reset.                                   |
| `Unable to forward localhost:3000` in IDE             | Ignore or disable **Auto Forward Ports**—open `http://localhost:3000` directly in your browser.                                                          |
