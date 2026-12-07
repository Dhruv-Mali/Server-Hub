import { CommandValidationError } from '../system/templates.js';

export type PackageManagerKind = 'apt' | 'dnf' | 'yum';
export type PackageAction = 'install' | 'upgrade' | 'upgrade_all' | 'remove';
export type PowerAction = 'reboot' | 'shutdown';
export type ApprovedOperationAction = PackageAction | PowerAction;

export interface InstalledPackage {
  name: string;
  version: string;
  arch: string;
  summary: string;
}

export interface OutdatedPackage {
  name: string;
  currentVersion: string | null;
  newVersion: string;
  arch: string;
  repository: string;
  security: boolean;
}

export interface PackagePreviewPlan {
  manager: PackageManagerKind | 'system';
  action: ApprovedOperationAction;
  targetPackages: string[];
  toInstall: Array<{ name: string; version?: string }>;
  toUpgrade: Array<{ name: string; currentVersion?: string; newVersion?: string }>;
  toRemove: Array<{ name: string; version?: string }>;
  summary: {
    installCount: number;
    upgradeCount: number;
    removeCount: number;
    summaryText: string;
    rebootRecommended: boolean;
  };
  rawPreview: string;
}

export interface NativePackageHistoryEntry {
  timestamp: string;
  command: string;
  changes: string;
}

const PACKAGE_NAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$/;

export function validatePackageName(rawName: unknown): string {
  if (typeof rawName !== 'string') {
    throw new CommandValidationError('Package name must be a string');
  }
  const trimmed = rawName.trim();
  if (!trimmed || trimmed.length > 128) {
    throw new CommandValidationError('Package name must be between 1 and 128 characters');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f\s]/.test(trimmed) || trimmed.includes('..') || trimmed.startsWith('-')) {
    throw new CommandValidationError('Package name contains invalid characters or flag prefix');
  }
  if (!PACKAGE_NAME_PATTERN.test(trimmed)) {
    throw new CommandValidationError(`Invalid package name: ${trimmed}`);
  }
  return trimmed;
}

export function validatePackageList(rawPackages: unknown, required: boolean): string[] {
  if (rawPackages === undefined || rawPackages === null) {
    if (required) {
      throw new CommandValidationError('At least one package name is required');
    }
    return [];
  }
  if (!Array.isArray(rawPackages)) {
    throw new CommandValidationError('packages must be an array of package names');
  }
  const unique = new Set<string>();
  for (const item of rawPackages) {
    unique.add(validatePackageName(item));
  }
  const list = [...unique];
  if (required && list.length === 0) {
    throw new CommandValidationError('At least one package name is required');
  }
  if (list.length > 100) {
    throw new CommandValidationError('Cannot specify more than 100 packages at once');
  }
  return list;
}

export function inferPackageManagerFromOs(osName?: string | null): PackageManagerKind | null {
  const normalized = (osName ?? '').trim().toLowerCase();
  if (!normalized) return null;
  if (normalized.includes('ubuntu') || normalized.includes('debian')) return 'apt';
  if (
    normalized.includes('rocky') ||
    normalized.includes('alma') ||
    normalized.includes('rhel') ||
    normalized.includes('red hat') ||
    normalized.includes('fedora')
  ) {
    return 'dnf';
  }
  if (normalized.includes('centos')) return 'yum';
  return null;
}

export const DETECT_PACKAGE_MANAGER_COMMAND =
  'if command -v apt-get >/dev/null 2>&1; then echo apt; elif command -v dnf >/dev/null 2>&1; then echo dnf; elif command -v yum >/dev/null 2>&1; then echo yum; else echo unknown; fi';

export function parseDetectedPackageManager(stdout: string): PackageManagerKind {
  const line = stdout.trim().toLowerCase();
  if (line === 'apt' || line === 'dnf' || line === 'yum') return line;
  throw Object.assign(new Error('No supported package manager (apt, dnf, yum) found on target'), {
    statusCode: 400,
  });
}

function asPrivileged(cmd: string): string {
  return `if [ "$(id -u)" -eq 0 ]; then ${cmd}; else sudo -n ${cmd}; fi`;
}

function quotePkgArgs(packages: string[]): string {
  return packages.map((pkg) => `'${pkg}'`).join(' ');
}

export function buildListInstalledCommand(manager: PackageManagerKind): string {
  if (manager === 'apt') {
    return "LANG=C dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\t${db:Status-Abbrev}\\t${binary:Summary}\\n' 2>/dev/null || true";
  }
  return "LANG=C rpm -qa --qf '%{NAME}\\t%{EVR}\\t%{ARCH}\\t%{SUMMARY}\\n' 2>/dev/null || true";
}

export function parseInstalledPackages(
  manager: PackageManagerKind,
  stdout: string,
): InstalledPackage[] {
  const out: InstalledPackage[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    if (!rawLine.trim()) continue;
    const cols = rawLine.split('\t');
    if (manager === 'apt') {
      const name = (cols[0] ?? '').trim();
      const version = (cols[1] ?? '').trim();
      const arch = (cols[2] ?? '').trim();
      const statusAbbrev = (cols[3] ?? 'ii').trim();
      const summary = (cols[4] ?? '').trim();
      if (!name || (!statusAbbrev.startsWith('ii') && !statusAbbrev.startsWith('hi'))) continue;
      out.push({ name, version, arch, summary });
    } else {
      const name = (cols[0] ?? '').trim();
      const version = (cols[1] ?? '').trim();
      const arch = (cols[2] ?? '').trim();
      const summary = (cols[3] ?? '').trim();
      if (!name) continue;
      out.push({ name, version, arch, summary });
    }
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

export function buildCheckUpdatesCommand(manager: PackageManagerKind): string {
  if (manager === 'apt') {
    return asPrivileged('env DEBIAN_FRONTEND=noninteractive apt-get update');
  }
  return asPrivileged(`env LANG=C ${manager} makecache --refresh`);
}

export function buildListOutdatedCommand(manager: PackageManagerKind): string {
  if (manager === 'apt') {
    return 'LANG=C apt list --upgradable 2>/dev/null || true';
  }
  return [
    `LANG=C ${manager} check-update -q 2>/dev/null || true`,
    "printf '\\n---RPM_INSTALLED---\\n'",
    "LANG=C rpm -qa --qf '%{NAME}.%{ARCH}\\t%{EVR}\\n' 2>/dev/null || true",
  ].join('; ');
}

export function parseOutdatedPackages(
  manager: PackageManagerKind,
  stdout: string,
): OutdatedPackage[] {
  const out: OutdatedPackage[] = [];

  if (manager === 'apt') {
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('Listing')) continue;
      // e.g. curl/noble-updates,noble-security 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]
      const match = /^([^\s/]+)\/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from:\s+([^\]]+)\]/i.exec(
        line,
      );
      if (!match) continue;
      const repo = match[2] ?? '';
      out.push({
        name: match[1] ?? '',
        repository: repo,
        newVersion: match[3] ?? '',
        arch: match[4] ?? '',
        currentVersion: match[5]?.trim() ?? null,
        security: repo.toLowerCase().includes('security'),
      });
    }
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }

  const [updatesPart = '', rpmPart = ''] = stdout.split('---RPM_INSTALLED---');
  const installedVersions = new Map<string, string>();
  for (const rawLine of rpmPart.split(/\r?\n/)) {
    const [key, ver] = rawLine.trim().split('\t');
    if (key && ver) installedVersions.set(key, ver);
  }

  for (const rawLine of updatesPart.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('Last metadata') || line.startsWith('Obsoleting Packages')) {
      if (line.startsWith('Obsoleting Packages')) break;
      continue;
    }
    // e.g. curl.x86_64   7.76.1-29.el9_4.1   baseos
    const match = /^([a-zA-Z0-9.+_-]+)\.([a-zA-Z0-9_]+)\s+(\S+)\s+(\S+)$/.exec(line);
    if (!match) continue;
    const name = match[1] ?? '';
    const arch = match[2] ?? '';
    const newVersion = match[3] ?? '';
    const repository = match[4] ?? '';
    const currentVersion = installedVersions.get(`${name}.${arch}`) ?? null;
    out.push({
      name,
      currentVersion,
      newVersion,
      arch,
      repository,
      security: repository.toLowerCase().includes('security'),
    });
  }

  return out.sort((a, b) => a.name.localeCompare(b.name));
}

export function buildPackagePreviewCommand(
  manager: PackageManagerKind,
  action: PackageAction,
  rawPackages: string[],
): string {
  const packages = validatePackageList(rawPackages, action !== 'upgrade_all');
  const quoted = quotePkgArgs(packages);

  if (manager === 'apt') {
    if (action === 'install') {
      return `LANG=C DEBIAN_FRONTEND=noninteractive apt-get -s -y install -- ${quoted}`;
    }
    if (action === 'upgrade') {
      return `LANG=C DEBIAN_FRONTEND=noninteractive apt-get -s -y install --only-upgrade -- ${quoted}`;
    }
    if (action === 'upgrade_all') {
      return 'LANG=C DEBIAN_FRONTEND=noninteractive apt-get -s -y upgrade';
    }
    return `LANG=C DEBIAN_FRONTEND=noninteractive apt-get -s -y remove -- ${quoted}`;
  }

  if (action === 'install') {
    return `LANG=C ${manager} --assumeno install -- ${quoted}`;
  }
  if (action === 'upgrade') {
    return `LANG=C ${manager} --assumeno upgrade -- ${quoted}`;
  }
  if (action === 'upgrade_all') {
    return `LANG=C ${manager} --assumeno upgrade`;
  }
  return `LANG=C ${manager} --assumeno remove -- ${quoted}`;
}

export function parsePackagePreviewOutput(
  manager: PackageManagerKind,
  action: PackageAction,
  packages: string[],
  stdout: string,
  stderr: string,
): PackagePreviewPlan {
  const rawPreview = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n');
  const toInstall: PackagePreviewPlan['toInstall'] = [];
  const toUpgrade: PackagePreviewPlan['toUpgrade'] = [];
  const toRemove: PackagePreviewPlan['toRemove'] = [];

  if (manager === 'apt') {
    let summaryLine = '';
    for (const line of rawPreview.split(/\r?\n/)) {
      const trimmed = line.trim();
      const instUpgrade = /^Inst\s+(\S+)\s+\[([^\]]+)\]\s+\((\S+)/.exec(trimmed);
      if (instUpgrade) {
        toUpgrade.push({
          name: instUpgrade[1]!,
          currentVersion: instUpgrade[2],
          newVersion: instUpgrade[3],
        });
        continue;
      }
      const instNew = /^Inst\s+(\S+)\s+\((\S+)/.exec(trimmed);
      if (instNew) {
        toInstall.push({ name: instNew[1]!, version: instNew[2] });
        continue;
      }
      const remv = /^Remv\s+(\S+)\s+\[([^\]]+)\]/.exec(trimmed);
      if (remv) {
        toRemove.push({ name: remv[1]!, version: remv[2] });
        continue;
      }
      if (/^\d+\s+upgraded,\s+\d+\s+newly installed/.test(trimmed)) {
        summaryLine = trimmed;
      }
    }

    const rebootRecommended =
      toUpgrade.some((p) => p.name.startsWith('linux-image') || p.name === 'systemd') ||
      toInstall.some((p) => p.name.startsWith('linux-image'));

    return {
      manager,
      action,
      targetPackages: packages,
      toInstall,
      toUpgrade,
      toRemove,
      summary: {
        installCount: toInstall.length,
        upgradeCount: toUpgrade.length,
        removeCount: toRemove.length,
        summaryText:
          summaryLine ||
          `${toInstall.length} install, ${toUpgrade.length} upgrade, ${toRemove.length} remove`,
        rebootRecommended,
      },
      rawPreview,
    };
  }

  let section: 'install' | 'upgrade' | 'remove' | null = null;
  let summaryLine = '';
  for (const rawLine of rawPreview.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (/^Installing(?:\s+dependencies|\s+weak dependencies)?:/i.test(trimmed)) {
      section = 'install';
      continue;
    }
    if (/^Upgrading:/i.test(trimmed)) {
      section = 'upgrade';
      continue;
    }
    if (/^Removing(?:\s+dependent packages|\s+unused dependencies)?:/i.test(trimmed)) {
      section = 'remove';
      continue;
    }
    if (/^Transaction Summary/i.test(trimmed)) {
      section = null;
      continue;
    }
    if (/^(?:Install|Upgrade|Remove)\s+\d+\s+Package/i.test(trimmed)) {
      summaryLine = summaryLine ? `${summaryLine}; ${trimmed}` : trimmed;
      continue;
    }
    if (!trimmed || !section) continue;
    const pkgMatch = /^([a-zA-Z0-9.+_-]+)\s+([a-zA-Z0-9_]+)\s+(\S+)\s+(\S+)/.exec(trimmed);
    if (pkgMatch) {
      const name = pkgMatch[1]!;
      const version = pkgMatch[3]!;
      if (section === 'install') toInstall.push({ name, version });
      else if (section === 'upgrade') toUpgrade.push({ name, newVersion: version });
      else toRemove.push({ name, version });
    }
  }

  const rebootRecommended =
    toUpgrade.some((p) => p.name.startsWith('kernel') || p.name === 'systemd') ||
    toInstall.some((p) => p.name.startsWith('kernel'));

  return {
    manager,
    action,
    targetPackages: packages,
    toInstall,
    toUpgrade,
    toRemove,
    summary: {
      installCount: toInstall.length,
      upgradeCount: toUpgrade.length,
      removeCount: toRemove.length,
      summaryText:
        summaryLine ||
        `${toInstall.length} install, ${toUpgrade.length} upgrade, ${toRemove.length} remove`,
      rebootRecommended,
    },
    rawPreview,
  };
}

export function buildPackageExecuteCommand(
  manager: PackageManagerKind,
  action: PackageAction,
  rawPackages: string[],
): string {
  const packages = validatePackageList(rawPackages, action !== 'upgrade_all');
  const quoted = quotePkgArgs(packages);

  if (manager === 'apt') {
    if (action === 'install') {
      return asPrivileged(`env DEBIAN_FRONTEND=noninteractive apt-get -y install -- ${quoted}`);
    }
    if (action === 'upgrade') {
      return asPrivileged(
        `env DEBIAN_FRONTEND=noninteractive apt-get -y install --only-upgrade -- ${quoted}`,
      );
    }
    if (action === 'upgrade_all') {
      return asPrivileged('env DEBIAN_FRONTEND=noninteractive apt-get -y upgrade');
    }
    return asPrivileged(`env DEBIAN_FRONTEND=noninteractive apt-get -y remove -- ${quoted}`);
  }

  if (action === 'install') {
    return asPrivileged(`env LANG=C ${manager} -y install -- ${quoted}`);
  }
  if (action === 'upgrade') {
    return asPrivileged(`env LANG=C ${manager} -y upgrade -- ${quoted}`);
  }
  if (action === 'upgrade_all') {
    return asPrivileged(`env LANG=C ${manager} -y upgrade`);
  }
  return asPrivileged(`env LANG=C ${manager} -y remove -- ${quoted}`);
}

export function buildNativeHistoryCommand(manager: PackageManagerKind): string {
  if (manager === 'apt') {
    return 'tail -n 120 /var/log/apt/history.log 2>/dev/null || true';
  }
  return asPrivileged(`env LANG=C ${manager} history list 2>/dev/null | head -n 40 || true`);
}

export function parseNativeHistory(
  manager: PackageManagerKind,
  stdout: string,
): NativePackageHistoryEntry[] {
  const items: NativePackageHistoryEntry[] = [];
  if (manager === 'apt') {
    let current: Partial<NativePackageHistoryEntry> = {};
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) {
        if (current.timestamp && (current.command || current.changes)) {
          items.push({
            timestamp: current.timestamp,
            command: current.command ?? 'apt',
            changes: current.changes ?? '',
          });
        }
        current = {};
        continue;
      }
      if (line.startsWith('Start-Date:')) {
        current.timestamp = line.slice('Start-Date:'.length).trim();
      } else if (line.startsWith('Commandline:')) {
        current.command = line.slice('Commandline:'.length).trim();
      } else if (
        line.startsWith('Install:') ||
        line.startsWith('Upgrade:') ||
        line.startsWith('Remove:') ||
        line.startsWith('Purge:')
      ) {
        current.changes = current.changes ? `${current.changes}; ${line}` : line;
      }
    }
    if (current.timestamp && (current.command || current.changes)) {
      items.push({
        timestamp: current.timestamp,
        command: current.command ?? 'apt',
        changes: current.changes ?? '',
      });
    }
    return items.reverse().slice(0, 30);
  }

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('ID ') || line.startsWith('---')) continue;
    const parts = line.split('|').map((p) => p.trim());
    if (parts.length >= 4 && /^\d+$/.test(parts[0] ?? '')) {
      items.push({
        timestamp: parts[2] ?? '',
        command: parts[1] ?? '',
        changes: `${parts[3] ?? ''} (${parts[4] ?? ''})`.trim(),
      });
    }
  }
  return items.slice(0, 30);
}

export const POWER_STATUS_COMMAND =
  'printf \'UPTIME=%s\\nUSERS=%s\\n\' "$(uptime -p 2>/dev/null || uptime)" "$(who 2>/dev/null | wc -l)"';

export function buildPowerExecuteCommand(action: PowerAction): string {
  const inner =
    action === 'reboot'
      ? "nohup sh -c 'sleep 1 && (systemctl reboot || shutdown -r now || reboot)' >/dev/null 2>&1 &"
      : "nohup sh -c 'sleep 1 && (systemctl poweroff || shutdown -h now || poweroff)' >/dev/null 2>&1 &";
  return asPrivileged(inner);
}
