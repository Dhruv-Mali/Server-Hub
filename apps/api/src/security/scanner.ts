import { parseFirewallInspection, type FirewallState } from '../network/firewall.js';
import {
  parseInstalledPackages,
  parseOutdatedPackages,
  type InstalledPackage,
  type OutdatedPackage,
  type PackageManagerKind,
} from '../packages/managers.js';

export type FindingSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type FindingCategory =
  | 'ssh_config'
  | 'file_permissions'
  | 'kernel_config'
  | 'firewall'
  | 'updates'
  | 'vulnerability'
  | 'network'
  | 'process'
  | 'auth';

export interface FailedSshLoginEntry {
  timestamp: string;
  user: string;
  sourceIp: string;
  raw: string;
}

export interface LoginHistoryEntry {
  user: string;
  tty: string;
  sourceHost: string;
  sessionInfo: string;
}

export interface ActiveUserSession {
  user: string;
  tty: string;
  loginAt: string;
  idle: string;
  from: string;
}

export interface SuspiciousProcessEntry {
  pid: number;
  user: string;
  cpuPercent: number;
  command: string;
  args: string;
  reason: string;
}

export interface ExposedPortEntry {
  protocol: string;
  localAddress: string;
  localPort: number;
  process: string | null;
  pid: number | null;
  sensitiveService: string | null;
}

export interface SecurityConfigSnapshot {
  permitRootLogin: string | null;
  passwordAuthentication: string | null;
  permitEmptyPasswords: string | null;
  x11Forwarding: string | null;
  maxAuthTries: number | null;
  aslr: number | null;
  ipForward: number | null;
  checkedFiles: Array<{ path: string; mode: string; owner: string; group: string }>;
}

export interface SecurityTelemetry {
  failedLogins: FailedSshLoginEntry[];
  loginHistory: LoginHistoryEntry[];
  activeSessions: ActiveUserSession[];
  suspiciousProcesses: SuspiciousProcessEntry[];
  exposedPorts: ExposedPortEntry[];
  pendingSecurityUpdates: OutdatedPackage[];
  pendingTotalUpdates: number;
  firewallStatus: {
    backend: FirewallState['backend'];
    enabled: boolean;
    defaultIncoming: string;
    defaultOutgoing: string;
  };
  configSnapshot: SecurityConfigSnapshot;
}

export interface SecurityFindingInput {
  ruleId: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  description: string;
  remediation: string;
  evidence: Record<string, unknown>;
}

export interface SecurityScanSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  totalFindings: number;
  failedLoginsCount: number;
  exposedPortsCount: number;
  suspiciousProcessesCount: number;
  pendingSecurityUpdatesCount: number;
  firewallEnabled: boolean;
}

export interface AnalyzedSecurityScan {
  summary: SecurityScanSummary;
  telemetry: SecurityTelemetry;
  findings: SecurityFindingInput[];
}

export const SECURITY_SCAN_COMMAND = [
  "printf -- '---FAILED_SSH---\\n'",
  "(grep -Ei 'Failed password|Invalid user|authentication failure|Connection closed by authenticating user' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 100) || (LANG=C journalctl -u ssh -u sshd -n 100 --no-pager 2>/dev/null | grep -Ei 'Failed|Invalid user|authentication failure') || true",
  "printf -- '---LOGIN_HISTORY---\\n'",
  'LANG=C last -n 40 -w 2>/dev/null || LANG=C last -n 40 2>/dev/null || true',
  "printf -- '---ACTIVE_SESSIONS---\\n'",
  'LANG=C who -u 2>/dev/null || true',
  "printf -- '---PROCESSES---\\n'",
  'LANG=C ps -eo pid=,user:32=,%cpu=,%mem=,stat=,comm=,args= --sort=-%cpu 2>/dev/null || LANG=C ps -eo pid=,user=,%cpu=,%mem=,stat=,comm=,args=',
  "printf -- '---PORTS---\\n'",
  'LANG=C ss -tulnp 2>/dev/null || LANG=C ss -tuln 2>/dev/null || true',
  "printf -- '---SSHD_CONFIG---\\n'",
  '(if [ "$(id -u)" -eq 0 ]; then sshd -T 2>/dev/null; else sudo -n sshd -T 2>/dev/null; fi) || true',
  "printf -- '---SSHD_FILES---\\n'",
  "grep -ihEv '^\\s*(#|$)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true",
  "printf -- '---FILE_PERMS---\\n'",
  "stat -c '%n|%a|%U|%G' /etc/shadow /etc/gshadow /etc/passwd /etc/ssh/sshd_config /etc/sudoers /home/*/.ssh /home/*/.ssh/authorized_keys /root/.ssh /root/.ssh/authorized_keys 2>/dev/null || true",
  "printf -- '---SYSCTL---\\n'",
  'sysctl net.ipv4.ip_forward kernel.randomize_va_space 2>/dev/null || true',
  "printf -- '---SSH_CTX---\\n'",
  'printf "SSH_CONN=%s\\n" "${SSH_CONNECTION:-}"',
  'LANG=C ss -tuln 2>/dev/null || true',
  "printf -- '---SSHD_PORTS---\\n'",
  "grep -iE '^\\s*Port\\s+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true",
  "printf -- '---FW_PROBE---\\n'",
  '(if [ "$(id -u)" -eq 0 ]; then PREFIX=""; else PREFIX="sudo -n"; fi; if command -v ufw >/dev/null 2>&1; then echo "BACKEND=ufw"; LANG=C $PREFIX ufw status numbered 2>/dev/null || true; printf -- "---UFW_VERBOSE---\\n"; LANG=C $PREFIX ufw status verbose 2>/dev/null || true; elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then echo "BACKEND=firewalld"; LANG=C $PREFIX firewall-cmd --list-all 2>/dev/null || true; elif command -v iptables >/dev/null 2>&1; then echo "BACKEND=iptables"; LANG=C $PREFIX iptables -L INPUT -n --line-numbers 2>/dev/null || true; else echo "BACKEND=none"; fi) || true',
  "printf -- '---PKG_MGR---\\n'",
  'if command -v apt-get >/dev/null 2>&1; then echo apt; elif command -v dnf >/dev/null 2>&1; then echo dnf; elif command -v yum >/dev/null 2>&1; then echo yum; else echo unknown; fi',
  "printf -- '---PKG_UPDATES---\\n'",
  'if command -v apt-get >/dev/null 2>&1; then LANG=C apt list --upgradable 2>/dev/null || true; elif command -v dnf >/dev/null 2>&1; then LANG=C dnf check-update -q 2>/dev/null || true; printf -- "---RPM_INSTALLED---\\n"; LANG=C rpm -qa --qf "%{NAME}.%{ARCH}\\t%{EVR}\\n" 2>/dev/null || true; elif command -v yum >/dev/null 2>&1; then LANG=C yum check-update -q 2>/dev/null || true; printf -- "---RPM_INSTALLED---\\n"; LANG=C rpm -qa --qf "%{NAME}.%{ARCH}\\t%{EVR}\\n" 2>/dev/null || true; fi',
  "printf -- '---PKG_INSTALLED---\\n'",
  'if command -v dpkg-query >/dev/null 2>&1; then LANG=C dpkg-query -W -f="${Package}\\t${Version}\\t${Architecture}\\t${db:Status-Abbrev}\\t${binary:Summary}\\n" 2>/dev/null || true; elif command -v rpm >/dev/null 2>&1; then LANG=C rpm -qa --qf "%{NAME}\\t%{EVR}\\t%{ARCH}\\t%{SUMMARY}\\n" 2>/dev/null || true; fi',
].join('; ');

function splitSection(stdout: string, header: string): string {
  const marker = `---${header}---`;
  const idx = stdout.indexOf(marker);
  if (idx < 0) return '';
  const after = stdout.slice(idx + marker.length);
  const next = after.search(/\n---[A-Z0-9_]+---/);
  return (next >= 0 ? after.slice(0, next) : after).trim();
}

function parseFailedLogins(section: string): FailedSshLoginEntry[] {
  const out: FailedSshLoginEntry[] = [];
  for (const rawLine of section.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tsMatch = /^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)/.exec(line);
    const userMatch =
      /Failed password for (?:invalid user\s+)?(\S+)|Invalid user (\S+)|user=(\S+)/i.exec(line);
    const ipMatch = /from\s+([0-9a-fA-F:.]+)|rhost=([0-9a-fA-F:.]+)/i.exec(line);
    out.push({
      timestamp: tsMatch?.[1] ?? '',
      user: userMatch?.[1] ?? userMatch?.[2] ?? userMatch?.[3] ?? 'unknown',
      sourceIp: ipMatch?.[1] ?? ipMatch?.[2] ?? 'unknown',
      raw: line,
    });
  }
  return out.reverse();
}

function parseLoginHistory(section: string): LoginHistoryEntry[] {
  const out: LoginHistoryEntry[] = [];
  for (const rawLine of section.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (
      !line ||
      line.startsWith('wtmp begins') ||
      line.startsWith('btmp begins') ||
      line.startsWith('reboot')
    ) {
      continue;
    }
    const cols = line.split(/\s+/);
    if (cols.length < 4) continue;
    out.push({
      user: cols[0] ?? '',
      tty: cols[1] ?? '',
      sourceHost: cols[2] ?? 'local',
      sessionInfo: cols.slice(3).join(' '),
    });
  }
  return out;
}

function parseActiveSessions(section: string): ActiveUserSession[] {
  const out: ActiveUserSession[] = [];
  for (const rawLine of section.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 4) continue;
    const fromMatch = /\(([^)]+)\)/.exec(line);
    out.push({
      user: cols[0] ?? '',
      tty: cols[1] ?? '',
      loginAt: `${cols[2] ?? ''} ${cols[3] ?? ''}`.trim(),
      idle: cols[4] ?? '',
      from: fromMatch?.[1] ?? 'local',
    });
  }
  return out;
}

const SUSPICIOUS_ARGS_REGEX =
  /(?:^|\s)(?:\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)|\b(?:xmrig|minerd|kinsing|kdevtmpfsi|masscan|hydra)\b|bash\s+-i|nc\s+-e|\(deleted\)|python[23]?\s+-c\s+.*pty\.spawn/i;

function detectSuspiciousProcesses(section: string): SuspiciousProcessEntry[] {
  const out: SuspiciousProcessEntry[] = [];
  for (const rawLine of section.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = /^(\d+)\s+(\S+)\s+([0-9.]+)\s+[0-9.]+\s+\S+\s+(\S+)\s*(.*)$/.exec(line);
    if (!m) continue;
    const pid = Number(m[1]);
    const user = m[2] ?? '';
    const cpuPercent = Number(m[3] ?? 0);
    const command = m[4] ?? '';
    const args = (m[5] ?? command).trim();
    const reasons: string[] = [];

    if (/\/tmp\/|\/dev\/shm\/|\/var\/tmp\//.test(args)) {
      reasons.push('Executing from world-writable temporary directory');
    }
    if (args.includes('(deleted)')) {
      reasons.push('Binary unlinked from disk while running');
    }
    if (SUSPICIOUS_ARGS_REGEX.test(args) && reasons.length === 0) {
      reasons.push('Matches known offensive/miner or interactive reverse-shell pattern');
    }

    if (reasons.length > 0) {
      out.push({ pid, user, cpuPercent, command, args, reason: reasons.join('; ') });
    }
  }
  return out;
}

const SENSITIVE_PORT_LABELS: Record<number, string> = {
  21: 'FTP (cleartext)',
  23: 'Telnet (cleartext)',
  445: 'SMB/CIFS',
  2375: 'Docker daemon (unencrypted)',
  3306: 'MySQL',
  5432: 'PostgreSQL',
  6379: 'Redis',
  9200: 'Elasticsearch',
  27017: 'MongoDB',
};

function parseExposedPorts(section: string): ExposedPortEntry[] {
  const out: ExposedPortEntry[] = [];
  for (const rawLine of section.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('Netid')) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    const protocol = (cols[0] ?? 'tcp').toLowerCase();
    const endpoint = cols[4] ?? '';
    const colon = endpoint.lastIndexOf(':');
    if (colon < 0) continue;
    const localAddress = endpoint.slice(0, colon).replace(/^\[|\]$/g, '');
    const localPort = Number(endpoint.slice(colon + 1));
    if (!localPort) continue;

    // Only flag wildcard / externally reachable addresses, skip loopback
    if (localAddress === '127.0.0.1' || localAddress === '::1' || localAddress.startsWith('127.')) {
      continue;
    }

    const procCol = cols.slice(6).join(' ');
    const procName = /"([^"]+)"/.exec(procCol)?.[1] ?? null;
    const pidRaw = /pid=(\d+)/.exec(procCol)?.[1];
    out.push({
      protocol,
      localAddress,
      localPort,
      process: procName,
      pid: pidRaw ? Number(pidRaw) : null,
      sensitiveService: SENSITIVE_PORT_LABELS[localPort] ?? null,
    });
  }
  return out;
}

function parseSshdAndConfig(
  sshdT: string,
  sshdFiles: string,
  filePerms: string,
  sysctl: string,
): SecurityConfigSnapshot {
  const merged = new Map<string, string>();
  const ingest = (text: string) => {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const m = /^([a-zA-Z0-9_-]+)\s+(.+)$/.exec(line);
      if (m?.[1] && m[2]) {
        merged.set(m[1].toLowerCase(), m[2].trim());
      }
    }
  };
  ingest(sshdT);
  // Explicit directives in sshd_config / .d/*.conf take precedence if sshd -T wasn't available or overridden in test
  ingest(sshdFiles);

  const checkedFiles: SecurityConfigSnapshot['checkedFiles'] = [];
  for (const rawLine of filePerms.split(/\r?\n/)) {
    const [filePath, mode, owner, group] = rawLine.trim().split('|');
    if (filePath && mode && owner && group) {
      checkedFiles.push({ path: filePath, mode, owner, group });
    }
  }

  const maxAuthRaw = merged.get('maxauthtries');
  const aslrRaw = /kernel\.randomize_va_space\s*=\s*(\d+)/.exec(sysctl)?.[1];
  const ipFwdRaw = /net\.ipv4\.ip_forward\s*=\s*(\d+)/.exec(sysctl)?.[1];

  return {
    permitRootLogin: merged.get('permitrootlogin') ?? null,
    passwordAuthentication: merged.get('passwordauthentication') ?? null,
    permitEmptyPasswords: merged.get('permitemptypasswords') ?? null,
    x11Forwarding: merged.get('x11forwarding') ?? null,
    maxAuthTries: maxAuthRaw && /^\d+$/.test(maxAuthRaw) ? Number(maxAuthRaw) : null,
    aslr: aslrRaw !== undefined ? Number(aslrRaw) : null,
    ipForward: ipFwdRaw !== undefined ? Number(ipFwdRaw) : null,
    checkedFiles,
  };
}

function extractNumericTuple(ver: string): number[] {
  const withoutEpoch = ver.includes(':') ? (ver.split(':')[1] ?? ver) : ver;
  const upstream = withoutEpoch.split(/[-+~]/)[0] ?? withoutEpoch;
  return (upstream.match(/\d+/g) ?? []).map(Number);
}

export function compareVersions(a: string, b: string): number {
  const pa = extractNumericTuple(a);
  const pb = extractNumericTuple(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va > vb) return 1;
    if (va < vb) return -1;
  }
  return 0;
}

interface CveRule {
  ruleId: string;
  pkgNames: string[];
  severity: FindingSeverity;
  cve: string;
  title: string;
  affected: (pkg: InstalledPackage) => boolean;
  remediation: string;
}

const KNOWN_PACKAGE_CVES: CveRule[] = [
  {
    ruleId: 'cve.xz_utils_backdoor',
    pkgNames: ['xz-utils', 'xz-libs', 'xz'],
    cve: 'CVE-2024-3094',
    severity: 'Critical',
    title: 'XZ Utils supply-chain backdoor version installed (CVE-2024-3094)',
    affected: (pkg) => {
      const v = pkg.version;
      return v.startsWith('5.6.0') || v.startsWith('5.6.1');
    },
    remediation:
      'Immediately downgrade or upgrade xz-utils/xz-libs to a clean non-5.6.0/5.6.1 build.',
  },
  {
    ruleId: 'cve.openssh_regresshion',
    pkgNames: ['openssh-server'],
    cve: 'CVE-2024-6387',
    severity: 'High',
    title: 'OpenSSH server version may be affected by regreSSHion (CVE-2024-6387)',
    affected: (pkg) =>
      compareVersions(pkg.version, '8.5') >= 0 &&
      compareVersions(pkg.version, '9.8') < 0 &&
      !pkg.version.includes('ubuntu13.3') &&
      !pkg.version.includes('ubuntu13.4') &&
      !pkg.version.includes('deb12u4'),
    remediation:
      'Upgrade openssh-server to the latest vendor security release or 9.8p1+ via APT/DNF.',
  },
  {
    ruleId: 'cve.sudo_baron_samedit',
    pkgNames: ['sudo'],
    cve: 'CVE-2021-3156',
    severity: 'Critical',
    title: 'Outdated sudo vulnerable to heap-based privilege escalation (CVE-2021-3156)',
    affected: (pkg) => compareVersions(pkg.version, '1.9.5') < 0,
    remediation:
      'Upgrade sudo to 1.9.5p2 or newer immediately (`apt-get upgrade sudo` / `dnf upgrade sudo`).',
  },
  {
    ruleId: 'cve.curl_socks5',
    pkgNames: ['curl', 'libcurl4'],
    cve: 'CVE-2023-38545',
    severity: 'High',
    title: 'Outdated curl vulnerable to SOCKS5 heap buffer overflow (CVE-2023-38545)',
    affected: (pkg) =>
      compareVersions(pkg.version, '7.69.0') >= 0 && compareVersions(pkg.version, '8.4.0') < 0,
    remediation: 'Upgrade curl to version 8.4.0 or a vendor-patched release.',
  },
];

export function analyzeSecurityProbe(
  stdout: string,
  configuredSshPort: number,
): AnalyzedSecurityScan {
  const failedSsh = parseFailedLogins(splitSection(stdout, 'FAILED_SSH'));
  const loginHistory = parseLoginHistory(splitSection(stdout, 'LOGIN_HISTORY'));
  const activeSessions = parseActiveSessions(splitSection(stdout, 'ACTIVE_SESSIONS'));
  const suspiciousProcesses = detectSuspiciousProcesses(splitSection(stdout, 'PROCESSES'));
  const exposedPorts = parseExposedPorts(splitSection(stdout, 'PORTS'));
  const configSnapshot = parseSshdAndConfig(
    splitSection(stdout, 'SSHD_CONFIG'),
    splitSection(stdout, 'SSHD_FILES'),
    splitSection(stdout, 'FILE_PERMS'),
    splitSection(stdout, 'SYSCTL'),
  );

  // parseFirewallInspection reads ---SSH_CTX--- / ---SSHD_PORTS--- / ---FW_PROBE--- from full stdout
  const fwState = parseFirewallInspection(stdout, configuredSshPort);

  const mgrRaw = splitSection(stdout, 'PKG_MGR').toLowerCase();
  const manager: PackageManagerKind | null =
    mgrRaw === 'apt' || mgrRaw === 'dnf' || mgrRaw === 'yum' ? mgrRaw : null;
  const outdated = manager
    ? parseOutdatedPackages(manager, splitSection(stdout, 'PKG_UPDATES'))
    : [];
  const installed = manager
    ? parseInstalledPackages(manager, splitSection(stdout, 'PKG_INSTALLED'))
    : [];
  const pendingSecurityUpdates = outdated.filter((p) => p.security);

  const findings: SecurityFindingInput[] = [];

  // 1. SSH configuration findings
  const rootLogin = configSnapshot.permitRootLogin?.toLowerCase();
  if (rootLogin === 'yes') {
    findings.push({
      ruleId: 'ssh.permit_root_login',
      category: 'ssh_config',
      severity: 'Critical',
      title: 'SSH root login with password enabled (PermitRootLogin yes)',
      description:
        'OpenSSH is configured with "PermitRootLogin yes", allowing direct remote root login attempts.',
      remediation:
        'Set "PermitRootLogin no" (or "prohibit-password" if key-only root automation is required) in /etc/ssh/sshd_config and reload sshd.',
      evidence: { directive: 'PermitRootLogin', value: configSnapshot.permitRootLogin },
    });
  } else if (rootLogin === 'prohibit-password' || rootLogin === 'without-password') {
    findings.push({
      ruleId: 'ssh.permit_root_login_key',
      category: 'ssh_config',
      severity: 'Informational',
      title: `SSH root login allowed via keys (${configSnapshot.permitRootLogin})`,
      description: 'Direct root SSH access via keys is permitted.',
      remediation:
        'For stricter least-privilege auditing, set "PermitRootLogin no" and authenticate as a non-root sudo user.',
      evidence: { directive: 'PermitRootLogin', value: configSnapshot.permitRootLogin },
    });
  }

  if (configSnapshot.permitEmptyPasswords?.toLowerCase() === 'yes') {
    findings.push({
      ruleId: 'ssh.permit_empty_passwords',
      category: 'ssh_config',
      severity: 'Critical',
      title: 'SSH permits empty passwords (PermitEmptyPasswords yes)',
      description: 'Accounts without passwords can log in over SSH.',
      remediation: 'Set "PermitEmptyPasswords no" in /etc/ssh/sshd_config and reload sshd.',
      evidence: { directive: 'PermitEmptyPasswords', value: configSnapshot.permitEmptyPasswords },
    });
  }

  if (configSnapshot.passwordAuthentication?.toLowerCase() === 'yes') {
    findings.push({
      ruleId: 'ssh.password_authentication',
      category: 'ssh_config',
      severity: 'Medium',
      title: 'SSH password authentication is enabled',
      description:
        'OpenSSH accepts password logins ("PasswordAuthentication yes"), increasing brute-force risk.',
      remediation:
        'Deploy Ed25519 SSH keys to authorized users, then set "PasswordAuthentication no" in /etc/ssh/sshd_config and reload sshd.',
      evidence: {
        directive: 'PasswordAuthentication',
        value: configSnapshot.passwordAuthentication,
      },
    });
  }

  if (configSnapshot.x11Forwarding?.toLowerCase() === 'yes') {
    findings.push({
      ruleId: 'ssh.x11_forwarding',
      category: 'ssh_config',
      severity: 'Low',
      title: 'SSH X11Forwarding is enabled',
      description: 'Unnecessary X11 forwarding expands the SSH server attack surface.',
      remediation: 'Set "X11Forwarding no" in /etc/ssh/sshd_config and reload sshd.',
      evidence: { directive: 'X11Forwarding', value: configSnapshot.x11Forwarding },
    });
  }

  if (configSnapshot.maxAuthTries !== null && configSnapshot.maxAuthTries > 6) {
    findings.push({
      ruleId: 'ssh.max_auth_tries',
      category: 'ssh_config',
      severity: 'Low',
      title: `High SSH MaxAuthTries (${configSnapshot.maxAuthTries})`,
      description:
        'Allowing more than 6 authentication tries per TCP connection aids password guessing.',
      remediation: 'Set "MaxAuthTries 4" in /etc/ssh/sshd_config and reload sshd.',
      evidence: { maxAuthTries: configSnapshot.maxAuthTries },
    });
  }

  // 2. File permissions & sysctl findings
  for (const file of configSnapshot.checkedFiles) {
    const modeNum = parseInt(file.mode, 8);
    if (Number.isNaN(modeNum)) continue;
    if (file.path === '/etc/shadow' || file.path === '/etc/gshadow') {
      if ((modeNum & 0o007) !== 0 || (modeNum & 0o027) !== 0) {
        findings.push({
          ruleId: `file.perms.${file.path}`,
          category: 'file_permissions',
          severity: 'Critical',
          title: `Insecure permissions on ${file.path} (${file.mode})`,
          description: `${file.path} has overly permissive mode ${file.mode} (owner ${file.owner}:${file.group}), risking password hash exposure.`,
          remediation: `Run "chmod 640 ${file.path} && chown root:shadow ${file.path}" (or 000 on RHEL/Rocky).`,
          evidence: file,
        });
      }
    } else if (file.path === '/etc/ssh/sshd_config' && (modeNum & 0o022) !== 0) {
      findings.push({
        ruleId: 'file.perms.sshd_config',
        category: 'file_permissions',
        severity: 'High',
        title: `Writable permissions on /etc/ssh/sshd_config (${file.mode})`,
        description: '/etc/ssh/sshd_config is group- or world-writable.',
        remediation:
          'Run "chmod 600 /etc/ssh/sshd_config && chown root:root /etc/ssh/sshd_config".',
        evidence: file,
      });
    } else if (file.path.endsWith('/authorized_keys') && (modeNum & 0o022) !== 0) {
      findings.push({
        ruleId: `file.perms.${file.path}`,
        category: 'file_permissions',
        severity: 'High',
        title: `Group/world-writable SSH authorized_keys (${file.path})`,
        description: `${file.path} has mode ${file.mode}, allowing unauthorized SSH key tampering.`,
        remediation: `Run "chmod 600 ${file.path}".`,
        evidence: file,
      });
    }
  }

  if (configSnapshot.aslr === 0) {
    findings.push({
      ruleId: 'kernel.aslr_disabled',
      category: 'kernel_config',
      severity: 'High',
      title: 'Kernel ASLR is disabled (kernel.randomize_va_space = 0)',
      description:
        'Address space layout randomization is disabled, easing memory-corruption exploits.',
      remediation:
        'Set "kernel.randomize_va_space = 2" in /etc/sysctl.d/99-hardening.conf and apply with sysctl --system.',
      evidence: { aslr: configSnapshot.aslr },
    });
  }

  // 3. Firewall findings
  if (fwState.backend === 'none' || !fwState.enabled) {
    findings.push({
      ruleId: 'firewall.inactive',
      category: 'firewall',
      severity: 'High',
      title: 'Host firewall is disabled or missing',
      description: `Firewall backend (${fwState.backend}) is not active, leaving listening services unfiltered.`,
      remediation:
        'Enable UFW, firewalld, or iptables with default-deny incoming policy while keeping the SSH port explicitly allowed.',
      evidence: { backend: fwState.backend, enabled: fwState.enabled },
    });
  } else if (fwState.defaultIncoming === 'allow') {
    findings.push({
      ruleId: 'firewall.default_allow_incoming',
      category: 'firewall',
      severity: 'Medium',
      title: 'Firewall default incoming policy is ALLOW',
      description: 'Unmatched inbound traffic is permitted by default.',
      remediation:
        'Change default incoming firewall policy to deny/drop after verifying explicit allow rules.',
      evidence: { backend: fwState.backend, defaultIncoming: fwState.defaultIncoming },
    });
  }

  // 4. Failed SSH logins
  if (failedSsh.length >= 20) {
    findings.push({
      ruleId: 'auth.failed_ssh_burst',
      category: 'auth',
      severity: 'High',
      title: `High volume of failed SSH logins (${failedSsh.length} recent events)`,
      description:
        'Frequent failed SSH authentication attempts suggest active credential brute-forcing.',
      remediation:
        'Disable PasswordAuthentication, restrict SSH ingress IPs via firewall rules, and deploy fail2ban/sshguard.',
      evidence: {
        count: failedSsh.length,
        sampleIps: [...new Set(failedSsh.map((f) => f.sourceIp))].slice(0, 5),
      },
    });
  } else if (failedSsh.length >= 5) {
    findings.push({
      ruleId: 'auth.failed_ssh',
      category: 'auth',
      severity: 'Medium',
      title: `${failedSsh.length} failed SSH login attempts detected`,
      description: 'Multiple failed SSH authentication events appeared in host auth logs.',
      remediation:
        'Verify source IPs and enforce key-based authentication with firewall source restrictions.',
      evidence: { count: failedSsh.length },
    });
  }

  // 5. Suspicious processes
  for (const proc of suspiciousProcesses) {
    findings.push({
      ruleId: `process.suspicious.${proc.pid}`,
      category: 'process',
      severity: proc.args.includes('(deleted)') ? 'High' : 'Critical',
      title: `Suspicious running process: ${proc.command} (PID ${proc.pid})`,
      description: `${proc.reason}. Command line: ${proc.args}`,
      remediation: `Inspect binary/parent PID and terminate via Process Management (kill -s SIGTERM ${proc.pid} / SIGKILL) if unauthorized.`,
      evidence: proc as unknown as Record<string, unknown>,
    });
  }

  // 6. Exposed listening ports
  for (const port of exposedPorts) {
    if (port.sensitiveService) {
      findings.push({
        ruleId: `network.exposed_port.${port.protocol}.${port.localPort}`,
        category: 'network',
        severity: port.localPort === 2375 || port.localPort === 23 ? 'Critical' : 'High',
        title: `Sensitive service exposed on wildcard address (${port.sensitiveService}, port ${port.localPort})`,
        description: `${port.process ?? 'Service'} is listening on ${port.localAddress}:${port.localPort}/${port.protocol}.`,
        remediation: `Reconfigure ${port.process ?? 'the service'} to bind to 127.0.0.1 or block external access to port ${port.localPort} in the firewall.`,
        evidence: port as unknown as Record<string, unknown>,
      });
    }
  }

  // 7. Pending security updates & package CVE matching
  for (const upd of pendingSecurityUpdates) {
    findings.push({
      ruleId: `updates.security.${upd.name}`,
      category: 'updates',
      severity: 'High',
      title: `Pending security update: ${upd.name} (${upd.currentVersion ?? '?'} → ${upd.newVersion})`,
      description: `Security update available in ${upd.repository}.`,
      remediation:
        manager === 'apt'
          ? `Review and upgrade via Packages: apt-get install --only-upgrade ${upd.name}`
          : `Review and upgrade via Packages: ${manager ?? 'dnf'} upgrade ${upd.name}`,
      evidence: upd as unknown as Record<string, unknown>,
    });
  }

  if (outdated.length > pendingSecurityUpdates.length) {
    const nonSecCount = outdated.length - pendingSecurityUpdates.length;
    findings.push({
      ruleId: 'updates.pending_general',
      category: 'updates',
      severity: 'Informational',
      title: `${nonSecCount} non-security package update(s) available`,
      description: 'Standard bugfix/feature updates are pending review.',
      remediation: 'Review and schedule updates in the server Packages tab.',
      evidence: { nonSecurityUpdates: nonSecCount },
    });
  }

  for (const pkg of installed) {
    for (const cveRule of KNOWN_PACKAGE_CVES) {
      if (cveRule.pkgNames.includes(pkg.name) && cveRule.affected(pkg)) {
        findings.push({
          ruleId: `${cveRule.ruleId}.${pkg.name}`,
          category: 'vulnerability',
          severity: cveRule.severity,
          title: cveRule.title,
          description: `Installed ${pkg.name} ${pkg.version} matches ${cveRule.cve}.`,
          remediation: cveRule.remediation,
          evidence: { cve: cveRule.cve, package: pkg.name, installedVersion: pkg.version },
        });
      }
    }
  }

  const counts = {
    critical: findings.filter((f) => f.severity === 'Critical').length,
    high: findings.filter((f) => f.severity === 'High').length,
    medium: findings.filter((f) => f.severity === 'Medium').length,
    low: findings.filter((f) => f.severity === 'Low').length,
    informational: findings.filter((f) => f.severity === 'Informational').length,
  };

  return {
    summary: {
      ...counts,
      totalFindings: findings.length,
      failedLoginsCount: failedSsh.length,
      exposedPortsCount: exposedPorts.length,
      suspiciousProcessesCount: suspiciousProcesses.length,
      pendingSecurityUpdatesCount: pendingSecurityUpdates.length,
      firewallEnabled: fwState.enabled,
    },
    telemetry: {
      failedLogins: failedSsh,
      loginHistory,
      activeSessions,
      suspiciousProcesses,
      exposedPorts,
      pendingSecurityUpdates,
      pendingTotalUpdates: outdated.length,
      firewallStatus: {
        backend: fwState.backend,
        enabled: fwState.enabled,
        defaultIncoming: fwState.defaultIncoming,
        defaultOutgoing: fwState.defaultOutgoing,
      },
      configSnapshot,
    },
    findings,
  };
}
