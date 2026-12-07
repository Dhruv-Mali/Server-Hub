import type { ResolvedBulkTarget } from '../bulk/service.js';
import { CommandValidationError } from '../system/templates.js';
import type { PlayRecapHostStats, PlayRecapStats } from './ws.js';

export interface HostEphemeralCredConfig {
  keyFileInContainer?: string;
  password?: string;
}

export interface AnsibleInventoryDocument {
  all: {
    hosts: Record<string, Record<string, unknown>>;
    children: Record<string, { hosts: Record<string, Record<string, unknown>> }>;
  };
}

export function validatePlaybookYaml(rawYaml: unknown): string {
  if (typeof rawYaml !== 'string') {
    throw new CommandValidationError('playbookYaml must be a YAML string');
  }
  if (rawYaml.includes('\x00')) {
    throw new CommandValidationError('playbookYaml contains forbidden null bytes');
  }
  const trimmed = rawYaml.trim();
  if (!trimmed || trimmed.length > 262_144) {
    throw new CommandValidationError('Playbook YAML must be between 1 and 262144 bytes');
  }
  if (!/(?:^|\n)\s*-?\s*hosts\s*:/m.test(trimmed)) {
    throw new CommandValidationError('Ansible playbook YAML must define a "hosts:" play selector');
  }
  if (!/(?:^|\n)\s*(?:tasks|roles|pre_tasks|post_tasks|import_playbook)\s*:/m.test(trimmed)) {
    throw new CommandValidationError(
      'Ansible playbook YAML must define tasks, roles, pre_tasks, post_tasks, or import_playbook',
    );
  }
  return rawYaml.replace(/\r\n/g, '\n');
}

export function validateAnsibleTagList(raw: unknown): string[] {
  if (!raw) return [];
  if (!Array.isArray(raw)) throw new CommandValidationError('tags must be an array');
  const out: string[] = [];
  for (const item of raw) {
    const s = String(item).trim();
    if (!s) continue;
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(s)) {
      throw new CommandValidationError(`Invalid Ansible tag "${s}"`);
    }
    out.push(s);
  }
  return out;
}

function slugGroup(prefix: string, raw: string): string {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return clean ? `${prefix}_${clean}` : `${prefix}_default`;
}

function addHostToGroup(
  children: Record<string, { hosts: Record<string, Record<string, unknown>> }>,
  groupName: string,
  hostKey: string,
) {
  if (!children[groupName]) {
    children[groupName] = { hosts: {} };
  }
  children[groupName]!.hosts[hostKey] = {};
}

export function buildDynamicInventory(
  targets: ResolvedBulkTarget[],
  ephemeralCreds?: Map<string, HostEphemeralCredConfig>,
): {
  runtimeInventory: AnsibleInventoryDocument;
  sanitizedSummary: {
    hostCount: number;
    groups: Record<string, string[]>;
    hosts: Array<{
      inventoryName: string;
      serverId: string;
      hostname: string;
      port: number;
      user: string;
      environment: string | null;
      isProduction: boolean;
      os: string | null;
      authMode: 'ephemeral_ssh_key' | 'ephemeral_password' | 'unconfigured';
    }>;
  };
} {
  const allHosts: Record<string, Record<string, unknown>> = {};
  const children: Record<string, { hosts: Record<string, Record<string, unknown>> }> = {};
  const summaryHosts: Array<{
    inventoryName: string;
    serverId: string;
    hostname: string;
    port: number;
    user: string;
    environment: string | null;
    isProduction: boolean;
    os: string | null;
    authMode: 'ephemeral_ssh_key' | 'ephemeral_password' | 'unconfigured';
  }> = [];

  for (const srv of targets) {
    const inventoryName = srv.name.replace(/[^a-zA-Z0-9._-]/g, '_') || srv.id;
    const cred = ephemeralCreds?.get(srv.id);

    const hostVars: Record<string, unknown> = {
      ansible_host: srv.hostname,
      ansible_port: srv.port,
      ansible_user: srv.username,
      ansible_ssh_common_args: '-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null',
      serverhub_server_id: srv.id,
      serverhub_environment: srv.environment ?? 'unknown',
      serverhub_is_production: srv.isProduction,
    };

    let authMode: 'ephemeral_ssh_key' | 'ephemeral_password' | 'unconfigured' = 'unconfigured';
    if (cred?.keyFileInContainer) {
      hostVars.ansible_ssh_private_key_file = cred.keyFileInContainer;
      authMode = 'ephemeral_ssh_key';
    } else if (cred?.password !== undefined) {
      hostVars.ansible_password = cred.password;
      hostVars.ansible_become_password = cred.password;
      authMode = 'ephemeral_password';
    }

    allHosts[inventoryName] = hostVars;

    if (srv.environment) {
      addHostToGroup(children, slugGroup('env', srv.environment), inventoryName);
    }
    const osText = (srv.detected_os ?? srv.os ?? '').toLowerCase();
    if (osText.includes('ubuntu')) addHostToGroup(children, 'os_ubuntu', inventoryName);
    else if (osText.includes('debian')) addHostToGroup(children, 'os_debian', inventoryName);
    else if (osText.includes('rocky')) addHostToGroup(children, 'os_rocky', inventoryName);
    else if (osText.includes('alma')) addHostToGroup(children, 'os_almalinux', inventoryName);
    else if (osText.includes('centos')) addHostToGroup(children, 'os_centos', inventoryName);

    for (const grp of srv.groups ?? []) {
      addHostToGroup(children, slugGroup('group', grp), inventoryName);
    }
    for (const tag of srv.tags ?? []) {
      addHostToGroup(children, slugGroup('tag', tag), inventoryName);
    }

    summaryHosts.push({
      inventoryName,
      serverId: srv.id,
      hostname: srv.hostname,
      port: srv.port,
      user: srv.username,
      environment: srv.environment,
      isProduction: srv.isProduction,
      os: srv.detected_os ?? srv.os,
      authMode,
    });
  }

  const groupsSummary: Record<string, string[]> = {};
  for (const [groupName, val] of Object.entries(children)) {
    groupsSummary[groupName] = Object.keys(val.hosts);
  }

  return {
    runtimeInventory: {
      all: {
        hosts: allHosts,
        children,
      },
    },
    sanitizedSummary: {
      hostCount: summaryHosts.length,
      groups: groupsSummary,
      hosts: summaryHosts,
    },
  };
}

export function parsePlayRecap(stdout: string): PlayRecapStats {
  const hosts: Record<string, PlayRecapHostStats> = {};
  const totals = { ok: 0, changed: 0, unreachable: 0, failed: 0, skipped: 0 };

  let inRecap = false;
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('PLAY RECAP')) {
      inRecap = true;
      continue;
    }
    if (!inRecap || !line) continue;

    // Example: ubuntu-target : ok=2 changed=1 unreachable=0 failed=0 skipped=0 rescued=0 ignored=0
    const m = /^(\S+)\s*:\s*(.+)$/.exec(line);
    if (!m?.[1] || !m[2]) continue;

    const statObj: PlayRecapHostStats = {
      ok: Number(/\bok=(\d+)/.exec(m[2])?.[1] ?? 0),
      changed: Number(/\bchanged=(\d+)/.exec(m[2])?.[1] ?? 0),
      unreachable: Number(/\bunreachable=(\d+)/.exec(m[2])?.[1] ?? 0),
      failed: Number(/\bfailed=(\d+)/.exec(m[2])?.[1] ?? 0),
      skipped: Number(/\bskipped=(\d+)/.exec(m[2])?.[1] ?? 0),
      rescued: Number(/\brescued=(\d+)/.exec(m[2])?.[1] ?? 0),
      ignored: Number(/\bignored=(\d+)/.exec(m[2])?.[1] ?? 0),
    };
    hosts[m[1]] = statObj;
    totals.ok += statObj.ok;
    totals.changed += statObj.changed;
    totals.unreachable += statObj.unreachable;
    totals.failed += statObj.failed;
    totals.skipped += statObj.skipped;
  }

  return { hosts, totals };
}
