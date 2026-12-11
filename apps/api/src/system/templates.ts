export class CommandValidationError extends Error {
  readonly statusCode = 400;
  readonly code = 'invalid_input';

  constructor(message: string) {
    super(message);
    this.name = 'CommandValidationError';
  }
}

export type ServiceAction = 'start' | 'stop' | 'restart' | 'enable' | 'disable';
export type CustomServiceAction = 'start' | 'stop' | 'restart';
export type CustomServiceType = 'tomcat' | 'solr' | 'script' | 'initd' | 'custom';
export type ProcessSignal = 'SIGTERM' | 'SIGKILL' | 'SIGINT' | 'SIGHUP';
export type JournalPriority =
  'emerg' | 'alert' | 'crit' | 'err' | 'warning' | 'notice' | 'info' | 'debug';
export type SystemLogSource = 'journal' | 'dmesg' | 'auth' | 'syslog' | 'dpkg';

export const ALLOWED_LOG_SOURCES: readonly SystemLogSource[] = [
  'journal',
  'dmesg',
  'auth',
  'syslog',
  'dpkg',
];

export const ALLOWED_SERVICE_ACTIONS: readonly ServiceAction[] = [
  'start',
  'stop',
  'restart',
  'enable',
  'disable',
];

export const DESTRUCTIVE_SERVICE_ACTIONS: readonly ServiceAction[] = ['stop', 'restart', 'disable'];

export const ALLOWED_PROCESS_SIGNALS: readonly ProcessSignal[] = [
  'SIGTERM',
  'SIGKILL',
  'SIGINT',
  'SIGHUP',
];

export const CRITICAL_SERVICES = new Set<string>([
  'ssh',
  'sshd',
  'openssh-server',
  'systemd-journald',
  'systemd-logind',
  'systemd-networkd',
  'systemd-resolved',
  'systemd-udevd',
  'dbus',
  'network',
  'networkmanager',
  'networking',
  'docker',
  'containerd',
  'postgresql',
  'postgres',
  'mysql',
  'mariadb',
  'redis',
  'redis-server',
  'firewalld',
  'ufw',
  'iptables',
  'nftables',
  'cron',
  'crond',
  'init',
]);

const DISALLOWED_UNIT_SUFFIXES = new Set([
  'socket',
  'target',
  'mount',
  'automount',
  'swap',
  'path',
  'slice',
  'scope',
  'device',
]);

const SERVICE_NAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$/;
const SINCE_RELATIVE_PATTERN =
  /^(?:-\s*)?([0-9]{1,5})\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hour|hours|d|day|days)(?:\s+ago)?$/i;
const SINCE_ABSOLUTE_PATTERN =
  /^(?:today|yesterday|[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2})?)?)$/;

const SINCE_UNIT_SINGULAR: Record<string, string> = {
  s: 'second',
  sec: 'second',
  secs: 'second',
  second: 'second',
  seconds: 'second',
  m: 'minute',
  min: 'minute',
  mins: 'minute',
  minute: 'minute',
  minutes: 'minute',
  h: 'hour',
  hour: 'hour',
  hours: 'hour',
  d: 'day',
  day: 'day',
  days: 'day',
};

/**
 * Normalizes UI/API shorthand durations (e.g. `1h`, `15m`, `-6h`) into
 * `systemd.time(7)` natural-language relative expressions (`1 hour ago`),
 * which are accepted across all systemd `journalctl` versions.
 */
function normalizeJournalSince(raw: string): string {
  const trimmed = raw.trim();
  const relMatch = SINCE_RELATIVE_PATTERN.exec(trimmed);
  if (relMatch) {
    const amount = Number(relMatch[1]);
    const unitKey = (relMatch[2] ?? '').toLowerCase();
    const singularUnit = SINCE_UNIT_SINGULAR[unitKey];
    if (!Number.isInteger(amount) || amount < 1 || !singularUnit) {
      throw new CommandValidationError('Invalid journalctl since filter format');
    }
    const unitLabel = amount === 1 ? singularUnit : `${singularUnit}s`;
    return `${amount} ${unitLabel} ago`;
  }
  if (SINCE_ABSOLUTE_PATTERN.test(trimmed)) {
    return trimmed;
  }
  throw new CommandValidationError('Invalid journalctl since filter format');
}

export interface ValidatedServiceName {
  unitName: string;
  baseName: string;
  isCritical: boolean;
}

export function isCriticalServiceBase(baseName: string): boolean {
  const normalized = baseName.toLowerCase();
  if (CRITICAL_SERVICES.has(normalized)) return true;
  const templateBase = normalized.split('@')[0] ?? normalized;
  return CRITICAL_SERVICES.has(templateBase);
}

export function validateServiceName(rawName: unknown): ValidatedServiceName {
  if (typeof rawName !== 'string') {
    throw new CommandValidationError('Service name must be a string');
  }
  const trimmed = rawName.trim();
  if (!trimmed || trimmed.length > 128) {
    throw new CommandValidationError('Service name must be between 1 and 128 characters');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new CommandValidationError('Service name contains whitespace or control characters');
  }
  if (trimmed.includes('..') || trimmed.startsWith('-') || trimmed.startsWith('.')) {
    throw new CommandValidationError('Service name contains forbidden path or flag prefixes');
  }
  if (!SERVICE_NAME_PATTERN.test(trimmed)) {
    throw new CommandValidationError('Service name contains invalid or unsafe characters');
  }

  const lower = trimmed.toLowerCase();
  const lastDot = lower.lastIndexOf('.');
  if (lastDot > 0) {
    const suffix = lower.slice(lastDot + 1);
    if (DISALLOWED_UNIT_SUFFIXES.has(suffix)) {
      throw new CommandValidationError(
        `Unsupported systemd unit type .${suffix}; expected service`,
      );
    }
  }

  const unitName = lower.endsWith('.service')
    ? `${trimmed.slice(0, -8)}.service`
    : `${trimmed}.service`;
  const baseName = unitName.slice(0, -8).toLowerCase();

  return {
    unitName,
    baseName,
    isCritical: isCriticalServiceBase(baseName),
  };
}

export function validateServiceAction(rawAction: unknown): ServiceAction {
  if (
    typeof rawAction !== 'string' ||
    !ALLOWED_SERVICE_ACTIONS.includes(rawAction as ServiceAction)
  ) {
    throw new CommandValidationError(
      `Unsupported service action; expected one of: ${ALLOWED_SERVICE_ACTIONS.join(', ')}`,
    );
  }
  return rawAction as ServiceAction;
}

export function validatePid(rawPid: unknown): number {
  let parsed: number;
  if (typeof rawPid === 'number') {
    parsed = rawPid;
  } else if (typeof rawPid === 'string') {
    const trimmed = rawPid.trim();
    if (!/^[1-9][0-9]{0,6}$/.test(trimmed)) {
      throw new CommandValidationError('PID must be a positive integer');
    }
    parsed = Number(trimmed);
  } else {
    throw new CommandValidationError('PID must be a positive integer');
  }

  if (!Number.isSafeInteger(parsed) || parsed < 2 || parsed > 4_194_304) {
    throw new CommandValidationError(
      'PID must be an integer between 2 and 4194304 (PID 1 is protected)',
    );
  }
  return parsed;
}

export function validateSignal(rawSignal: unknown): ProcessSignal {
  if (rawSignal === undefined || rawSignal === null || rawSignal === '') {
    return 'SIGTERM';
  }
  if (
    typeof rawSignal !== 'string' ||
    !ALLOWED_PROCESS_SIGNALS.includes(rawSignal as ProcessSignal)
  ) {
    throw new CommandValidationError(
      `Unsupported signal; expected one of: ${ALLOWED_PROCESS_SIGNALS.join(', ')}`,
    );
  }
  return rawSignal as ProcessSignal;
}

export interface ValidatedJournalOptions {
  lines: number;
  since?: string;
  priority?: JournalPriority;
}

const JOURNAL_PRIORITIES = new Set<JournalPriority>([
  'emerg',
  'alert',
  'crit',
  'err',
  'warning',
  'notice',
  'info',
  'debug',
]);

export function validateJournalOptions(input: {
  lines?: unknown;
  since?: unknown;
  priority?: unknown;
}): ValidatedJournalOptions {
  let lines = 100;
  if (input.lines !== undefined && input.lines !== '') {
    const n = typeof input.lines === 'number' ? input.lines : Number(String(input.lines).trim());
    if (!Number.isInteger(n) || n < 1 || n > 1000) {
      throw new CommandValidationError('Log line count must be an integer between 1 and 1000');
    }
    lines = n;
  }

  let since: string | undefined;
  if (typeof input.since === 'string' && input.since.trim() !== '') {
    since = normalizeJournalSince(input.since);
  }

  let priority: JournalPriority | undefined;
  if (typeof input.priority === 'string' && input.priority.trim() !== '') {
    const p = input.priority.trim().toLowerCase() as JournalPriority;
    if (!JOURNAL_PRIORITIES.has(p)) {
      throw new CommandValidationError('Invalid journalctl priority level');
    }
    priority = p;
  }

  return { lines, since, priority };
}

export function buildServiceListCommand(): string {
  return [
    'LANG=C systemctl list-units --type=service --all --no-pager --no-legend --plain',
    "printf '\\n---UNIT_FILES---\\n'",
    'LANG=C systemctl list-unit-files --type=service --no-pager --no-legend --plain 2>/dev/null || true',
  ].join('; ');
}

export function wrapWithOptionalSudo(
  rawCommand: string,
  useSudo: boolean,
  useStdinSudo = false,
): string {
  if (!useSudo) return rawCommand;
  const sudoFlags = useStdinSudo ? "-S -p ''" : '-n';
  return `if [ "$(id -u)" -eq 0 ]; then ${rawCommand}; else sudo ${sudoFlags} ${rawCommand}; fi`;
}

export function buildServiceActionCommand(
  rawAction: ServiceAction,
  rawServiceName: string,
  useStdinSudo = false,
): { command: string; service: ValidatedServiceName; action: ServiceAction } {
  const action = validateServiceAction(rawAction);
  const service = validateServiceName(rawServiceName);
  const raw = `LANG=C systemctl ${action} '${service.unitName}'`;
  return {
    action,
    service,
    command: wrapWithOptionalSudo(raw, true, useStdinSudo),
  };
}

export function buildServiceStatusCommand(rawServiceName: string): {
  command: string;
  service: ValidatedServiceName;
} {
  const service = validateServiceName(rawServiceName);
  return {
    service,
    command: `LANG=C systemctl status '${service.unitName}' --no-pager -n 25; printf '\\n---IS_ENABLED---\\n'; LANG=C systemctl is-enabled '${service.unitName}' 2>&1 || true`,
  };
}

export function buildServiceLogsCommand(
  rawServiceName: string,
  options: { lines?: unknown; since?: unknown; priority?: unknown } = {},
): { command: string; service: ValidatedServiceName; options: ValidatedJournalOptions } {
  const service = validateServiceName(rawServiceName);
  const validated = validateJournalOptions(options);
  const parts = [
    `LANG=C journalctl -u '${service.unitName}' --no-pager -n ${validated.lines} --output=short-iso`,
  ];
  if (validated.since) {
    parts.push(`--since '${validated.since}'`);
  }
  if (validated.priority) {
    parts.push(`-p ${validated.priority}`);
  }
  return {
    service,
    options: validated,
    command: parts.join(' '),
  };
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function validateSystemLogSource(rawSource: unknown): SystemLogSource {
  if (rawSource === undefined || rawSource === null || rawSource === '') {
    return 'journal';
  }
  if (
    typeof rawSource !== 'string' ||
    !ALLOWED_LOG_SOURCES.includes(rawSource as SystemLogSource)
  ) {
    throw new CommandValidationError(
      `Unsupported log source; expected one of: ${ALLOWED_LOG_SOURCES.join(', ')}`,
    );
  }
  return rawSource as SystemLogSource;
}

export function validateLogSearch(rawSearch: unknown): string | undefined {
  if (rawSearch === undefined || rawSearch === null) return undefined;
  if (typeof rawSearch !== 'string') {
    throw new CommandValidationError('Log search filter must be a string');
  }
  const trimmed = rawSearch.trim();
  if (!trimmed) return undefined;
  if (trimmed.length > 120) {
    throw new CommandValidationError('Log search filter must be at most 120 characters');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new CommandValidationError('Log search filter contains invalid control characters');
  }
  return trimmed;
}

const LOG_SOURCE_LABELS: Record<SystemLogSource, string> = {
  journal: 'System Journal (journalctl)',
  dmesg: 'Kernel Ring Buffer (dmesg)',
  auth: 'Authentication & SSH Log',
  syslog: 'System Messages (syslog)',
  dpkg: 'Package Manager Log',
};

export function buildSystemLogsCommand(
  options: {
    source?: unknown;
    unit?: unknown;
    lines?: unknown;
    since?: unknown;
    priority?: unknown;
    search?: unknown;
  } = {},
): {
  source: SystemLogSource;
  label: string;
  unit?: ValidatedServiceName;
  options: ValidatedJournalOptions;
  search?: string;
  command: string;
} {
  const source = validateSystemLogSource(options.source);
  const validated = validateJournalOptions({
    lines: options.lines,
    since: options.since,
    priority: options.priority,
  });
  const search = validateLogSearch(options.search);
  const unit =
    typeof options.unit === 'string' && options.unit.trim() !== ''
      ? validateServiceName(options.unit)
      : undefined;

  let baseCommand: string;
  if (source === 'journal') {
    const parts = ['LANG=C journalctl --no-pager --output=short-iso'];
    if (unit) parts.push(`-u '${unit.unitName}'`);
    if (validated.since) parts.push(`--since '${validated.since}'`);
    if (validated.priority) parts.push(`-p ${validated.priority}`);
    if (!search) {
      parts.push(`-n ${validated.lines}`);
    } else {
      parts.push(`-n ${Math.min(Math.max(validated.lines * 5, 500), 2000)}`);
    }
    baseCommand = parts.join(' ');
  } else if (source === 'dmesg') {
    const rawCmd =
      '(LANG=C dmesg -T 2>/dev/null || sudo -n LANG=C dmesg -T 2>/dev/null || LANG=C dmesg)';
    baseCommand = search ? rawCmd : `${rawCmd} | tail -n ${validated.lines}`;
  } else {
    const candidateFiles: Record<'auth' | 'syslog' | 'dpkg', readonly [string, string]> = {
      auth: ['/var/log/auth.log', '/var/log/secure'],
      syslog: ['/var/log/syslog', '/var/log/messages'],
      dpkg: ['/var/log/dpkg.log', '/var/log/dnf.log'],
    };
    const [primary, fallback] = candidateFiles[source];
    const readCount = search ? Math.min(Math.max(validated.lines * 5, 500), 3000) : validated.lines;
    baseCommand = [
      `if [ -r '${primary}' ]; then tail -n ${readCount} '${primary}';`,
      `elif [ -r '${fallback}' ]; then tail -n ${readCount} '${fallback}';`,
      `elif [ -f '${primary}' ] && sudo -n true 2>/dev/null; then sudo -n tail -n ${readCount} '${primary}';`,
      `elif [ -f '${fallback}' ] && sudo -n true 2>/dev/null; then sudo -n tail -n ${readCount} '${fallback}';`,
      `else echo "Log file not found or unreadable (${primary} / ${fallback})" >&2; exit 2; fi`,
    ].join(' ');
  }

  const command = search
    ? `(${baseCommand}) | grep -i -F -- ${shellSingleQuote(search)} | tail -n ${validated.lines} || true`
    : baseCommand;

  return {
    source,
    label: LOG_SOURCE_LABELS[source],
    unit,
    options: validated,
    search,
    command,
  };
}

export function buildProcessListCommand(): string {
  return 'LANG=C ps -eo pid=,user:32=,%cpu=,%mem=,rss=,stat=,comm=,args= --sort=-%cpu 2>/dev/null || LANG=C ps -eo pid=,user=,%cpu=,%mem=,rss=,stat=,comm=,args=';
}

export function buildProcessKillCommand(
  rawPid: unknown,
  rawSignal?: unknown,
): { command: string; pid: number; signal: ProcessSignal } {
  const pid = validatePid(rawPid);
  const signal = validateSignal(rawSignal);
  return {
    pid,
    signal,
    command: `kill -s ${signal} ${pid}`,
  };
}

export interface SystemdServiceItem {
  unit: string;
  name: string;
  loadState: string;
  activeState: string;
  subState: string;
  enabledState: string;
  description: string;
  isCritical: boolean;
}

export function parseServiceListOutput(
  stdout: string,
  stderr: string,
  exitCode: number,
): { systemdAvailable: boolean; message?: string; services: SystemdServiceItem[] } {
  const combinedErr = `${stderr}\n${stdout}`.toLowerCase();
  if (
    exitCode !== 0 &&
    (combinedErr.includes('not been booted with systemd') ||
      combinedErr.includes('systemctl: command not found') ||
      combinedErr.includes('systemctl: not found'))
  ) {
    return {
      systemdAvailable: false,
      message: stderr.trim() || 'systemd is not running on this target host',
      services: [],
    };
  }

  const [unitsSection = '', unitFilesSection = ''] = stdout.split('---UNIT_FILES---');
  const enabledMap = new Map<string, string>();
  for (const rawLine of unitFilesSection.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const cols = line.split(/\s+/);
    const unit = cols[0];
    const state = cols[1];
    if (unit && unit.endsWith('.service') && state) {
      enabledMap.set(unit, state);
    }
  }

  const servicesMap = new Map<string, SystemdServiceItem>();
  for (const rawLine of unitsSection.split(/\r?\n/)) {
    const line = rawLine.replace(/^[●*\s]+/, '').trim();
    if (!line) continue;
    const match = /^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/.exec(line);
    if (!match) continue;
    const unit = match[1] ?? '';
    if (!unit.endsWith('.service')) continue;
    const baseName = unit.slice(0, -8);
    servicesMap.set(unit, {
      unit,
      name: baseName,
      loadState: match[2] ?? 'unknown',
      activeState: match[3] ?? 'unknown',
      subState: match[4] ?? 'unknown',
      enabledState: enabledMap.get(unit) ?? 'unknown',
      description: (match[5] ?? '').trim(),
      isCritical: isCriticalServiceBase(baseName),
    });
  }

  for (const [unit, enabledState] of enabledMap.entries()) {
    if (servicesMap.has(unit)) continue;
    const baseName = unit.slice(0, -8);
    servicesMap.set(unit, {
      unit,
      name: baseName,
      loadState: 'loaded',
      activeState: 'inactive',
      subState: 'dead',
      enabledState,
      description: '',
      isCritical: isCriticalServiceBase(baseName),
    });
  }

  const services = [...servicesMap.values()].sort((a, b) => a.name.localeCompare(b.name));
  return {
    systemdAvailable: true,
    services,
  };
}

export interface ParsedServiceStatus {
  unit: string;
  name: string;
  isCritical: boolean;
  loadedState: string;
  activeState: string;
  subState: string;
  enabledState: string;
  mainPid: number | null;
  memory: string | null;
  rawStatus: string;
}

export function parseServiceStatusOutput(
  service: ValidatedServiceName,
  stdout: string,
  stderr: string,
): ParsedServiceStatus {
  const [statusPart = '', enabledPart = ''] = stdout.split('---IS_ENABLED---');
  const rawStatus = (statusPart.trim() || stderr.trim()).trim();

  const loadedMatch = /^\s*Loaded:\s*([^\s(]+)/m.exec(rawStatus);
  const activeMatch = /^\s*Active:\s*([^\s]+)\s*(?:\(([^)]+)\))?/m.exec(rawStatus);
  const pidMatch = /^\s*Main PID:\s*(\d+)/m.exec(rawStatus);
  const memoryMatch = /^\s*Memory:\s*(.+)$/m.exec(rawStatus);

  const enabledLine = enabledPart
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean);

  return {
    unit: service.unitName,
    name: service.baseName,
    isCritical: service.isCritical,
    loadedState: loadedMatch?.[1] ?? 'unknown',
    activeState: activeMatch?.[1] ?? 'unknown',
    subState: activeMatch?.[2] ?? 'unknown',
    enabledState: enabledLine ?? 'unknown',
    mainPid: pidMatch?.[1] ? Number(pidMatch[1]) : null,
    memory: memoryMatch?.[1]?.trim() ?? null,
    rawStatus,
  };
}

export interface RemoteProcessItem {
  pid: number;
  user: string;
  cpuPercent: number;
  memPercent: number;
  rssBytes: number;
  stat: string;
  command: string;
  args: string;
}

export function parseProcessListOutput(stdout: string): RemoteProcessItem[] {
  const items: RemoteProcessItem[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match =
      /^(\d+)\s+(\S+)\s+([0-9]+(?:\.[0-9]+)?)\s+([0-9]+(?:\.[0-9]+)?)\s+(\d+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/.exec(
        line,
      );
    if (!match) continue;
    const pid = Number(match[1]);
    if (!Number.isSafeInteger(pid) || pid <= 0) continue;
    items.push({
      pid,
      user: match[2] ?? '',
      cpuPercent: Number(match[3] ?? 0),
      memPercent: Number(match[4] ?? 0),
      rssBytes: Number(match[5] ?? 0) * 1024,
      stat: match[6] ?? '',
      command: match[7] ?? '',
      args: (match[8] ?? match[7] ?? '').trim(),
    });
  }
  return items;
}

const ALLOWED_CUSTOM_SERVICE_TYPES = new Set<CustomServiceType>([
  'tomcat',
  'solr',
  'script',
  'initd',
  'custom',
]);
const ALLOWED_CUSTOM_SERVICE_ACTIONS = new Set<CustomServiceAction>(['start', 'stop', 'restart']);
const IGNORED_INITD_SCRIPTS = new Set([
  'README',
  'functions',
  'halt',
  'killall',
  'rc',
  'rc.local',
  'rcS',
  'reboot',
  'sendsigs',
  'single',
  'skeleton',
  'umountfs',
  'umountnfs.sh',
  'umountroot',
  'urandom',
]);

export function validateCustomInstallPath(rawPath: unknown): string {
  if (typeof rawPath !== 'string') {
    throw new CommandValidationError('Install path must be a string');
  }
  const trimmed = rawPath.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || trimmed.length > 512 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new CommandValidationError('Install path contains invalid characters or length');
  }
  if (!trimmed.startsWith('/')) {
    throw new CommandValidationError('Install path must be an absolute Linux path starting with /');
  }
  if (trimmed.split('/').some((seg) => seg === '..')) {
    throw new CommandValidationError('Install path cannot contain .. traversal segments');
  }
  const normalized = trimmed.replace(/\/+$/, '');
  return normalized || '/';
}

export function validateCustomCommandText(rawValue: unknown, fieldLabel: string): string {
  if (typeof rawValue !== 'string') {
    throw new CommandValidationError(`${fieldLabel} must be a string`);
  }
  const trimmed = rawValue.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || trimmed.length > 512 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new CommandValidationError(
      `${fieldLabel} must be a single line between 1 and 512 characters`,
    );
  }
  return trimmed;
}

export function validateCustomServiceAction(rawAction: unknown): CustomServiceAction {
  if (
    typeof rawAction !== 'string' ||
    !ALLOWED_CUSTOM_SERVICE_ACTIONS.has(rawAction as CustomServiceAction)
  ) {
    throw new CommandValidationError(
      'Unsupported custom service action; expected start, stop, or restart',
    );
  }
  return rawAction as CustomServiceAction;
}

export interface ValidatedCustomServiceDefinition {
  name: string;
  serviceType: CustomServiceType;
  installPath: string;
  startCommand: string;
  stopCommand: string;
  statusPattern: string;
  useSudo: boolean;
}

export function buildCustomServiceDefinition(input: {
  name: unknown;
  serviceType?: unknown;
  installPath?: unknown;
  startCommand?: unknown;
  stopCommand?: unknown;
  statusPattern?: unknown;
  useSudo?: unknown;
}): ValidatedCustomServiceDefinition {
  const name = validateCustomCommandText(input.name, 'Service name').slice(0, 100);
  const rawType = typeof input.serviceType === 'string' ? input.serviceType.trim() : 'custom';
  if (!ALLOWED_CUSTOM_SERVICE_TYPES.has(rawType as CustomServiceType)) {
    throw new CommandValidationError(
      `Unsupported custom service type; expected one of: ${[...ALLOWED_CUSTOM_SERVICE_TYPES].join(', ')}`,
    );
  }
  const serviceType = rawType as CustomServiceType;
  const useSudo = Boolean(input.useSudo);

  let installPath = '';
  let startCommand = '';
  let stopCommand = '';
  let defaultPattern = name;

  if (serviceType === 'tomcat') {
    installPath = validateCustomInstallPath(input.installPath);
    startCommand = shellSingleQuote(`${installPath}/bin/startup.sh`);
    stopCommand = shellSingleQuote(`${installPath}/bin/shutdown.sh`);
    defaultPattern = installPath;
  } else if (serviceType === 'solr') {
    installPath = validateCustomInstallPath(input.installPath);
    startCommand = `${shellSingleQuote(`${installPath}/bin/solr`)} start`;
    stopCommand = `${shellSingleQuote(`${installPath}/bin/solr`)} stop`;
    defaultPattern = installPath;
  } else if (serviceType === 'initd') {
    installPath = validateCustomInstallPath(input.installPath);
    startCommand = `${shellSingleQuote(installPath)} start`;
    stopCommand = `${shellSingleQuote(installPath)} stop`;
    defaultPattern = installPath.split('/').filter(Boolean).pop() ?? installPath;
  } else {
    if (typeof input.installPath === 'string' && input.installPath.trim() !== '') {
      installPath = validateCustomInstallPath(input.installPath);
    }
    startCommand = validateCustomCommandText(input.startCommand, 'Start command');
    stopCommand = validateCustomCommandText(input.stopCommand, 'Stop command');
    defaultPattern = installPath || name;
  }

  if (typeof input.startCommand === 'string' && input.startCommand.trim() !== '') {
    startCommand = validateCustomCommandText(input.startCommand, 'Start command');
  }
  if (typeof input.stopCommand === 'string' && input.stopCommand.trim() !== '') {
    stopCommand = validateCustomCommandText(input.stopCommand, 'Stop command');
  }

  const statusPattern =
    typeof input.statusPattern === 'string' && input.statusPattern.trim() !== ''
      ? validateCustomCommandText(input.statusPattern, 'Process match pattern').slice(0, 200)
      : defaultPattern.slice(0, 200);

  return {
    name,
    serviceType,
    installPath,
    startCommand,
    stopCommand,
    statusPattern,
    useSudo,
  };
}

export function buildCustomServiceActionCommand(
  def: { startCommand: string; stopCommand: string; useSudo: boolean },
  rawAction: unknown,
  useStdinSudo = false,
): { action: CustomServiceAction; command: string } {
  const action = validateCustomServiceAction(rawAction);
  if (action === 'start') {
    return { action, command: wrapWithOptionalSudo(def.startCommand, def.useSudo, useStdinSudo) };
  }
  if (action === 'stop') {
    return { action, command: wrapWithOptionalSudo(def.stopCommand, def.useSudo, useStdinSudo) };
  }
  const stopCmd = wrapWithOptionalSudo(def.stopCommand, def.useSudo, useStdinSudo);
  const startCmd = wrapWithOptionalSudo(def.startCommand, def.useSudo, useStdinSudo);
  return {
    action,
    command: `(${stopCmd}) || true; sleep 2; ${startCmd}`,
  };
}

export function buildCustomServiceProbeCommand(): string {
  return 'LANG=C ps -eo pid=,args= 2>/dev/null || true';
}

export function parseCustomServiceProbeOutput(
  stdout: string,
  services: ReadonlyArray<{ id: string; statusPattern: string }>,
): Map<string, { running: boolean; pids: number[] }> {
  const procRows: Array<{ pid: number; args: string }> = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const match = /^\s*(\d+)\s+(.+)$/.exec(rawLine);
    if (!match) continue;
    const pid = Number(match[1]);
    if (!Number.isSafeInteger(pid) || pid <= 0) continue;
    procRows.push({ pid, args: (match[2] ?? '').toLowerCase() });
  }

  const result = new Map<string, { running: boolean; pids: number[] }>();
  for (const svc of services) {
    const needle = svc.statusPattern.trim().toLowerCase();
    if (!needle) {
      result.set(svc.id, { running: false, pids: [] });
      continue;
    }
    const pids = procRows.filter((p) => p.args.includes(needle)).map((p) => p.pid);
    result.set(svc.id, { running: pids.length > 0, pids });
  }
  return result;
}

export function buildCustomServiceDiscoveryCommand(): string {
  return [
    "printf -- '---TOMCAT---\\n'",
    'find /opt /usr/local /srv /var "$HOME" -maxdepth 4 -path "*/bin/catalina.sh" 2>/dev/null || true',
    "printf -- '---SOLR---\\n'",
    'find /opt /usr/local /srv /var "$HOME" -maxdepth 4 -path "*/bin/solr" 2>/dev/null || true',
    "printf -- '---INITD---\\n'",
    'ls -1 /etc/init.d 2>/dev/null || true',
    "printf -- '---PROCS---\\n'",
    'LANG=C ps -eo pid=,args= 2>/dev/null || true',
  ].join('; ');
}

export interface DiscoveredCustomService {
  name: string;
  serviceType: CustomServiceType;
  installPath: string;
  startCommand: string;
  stopCommand: string;
  statusPattern: string;
  useSudo: boolean;
  running: boolean;
}

export function parseCustomServiceDiscoveryOutput(stdout: string): DiscoveredCustomService[] {
  const getSection = (marker: string, nextMarker?: string) => {
    const start = stdout.indexOf(marker);
    if (start === -1) return '';
    const after = stdout.slice(start + marker.length);
    if (!nextMarker) return after;
    const end = after.indexOf(nextMarker);
    return end === -1 ? after : after.slice(0, end);
  };

  const tomcatLines = getSection('---TOMCAT---', '---SOLR---');
  const solrLines = getSection('---SOLR---', '---INITD---');
  const initdLines = getSection('---INITD---', '---PROCS---');
  const procsText = getSection('---PROCS---');
  const procsLower = procsText.toLowerCase();

  const suggestions = new Map<string, DiscoveredCustomService>();
  const addSuggestion = (item: DiscoveredCustomService) => {
    const key = `${item.serviceType}:${item.installPath || item.startCommand}`;
    if (!suggestions.has(key)) {
      suggestions.set(key, item);
    }
  };

  for (const rawLine of tomcatLines.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed.endsWith('/bin/catalina.sh')) continue;
    const baseDir = trimmed.slice(0, -'/bin/catalina.sh'.length);
    if (!baseDir.startsWith('/')) continue;
    const folderName = baseDir.split('/').filter(Boolean).pop() ?? 'tomcat';
    const def = buildCustomServiceDefinition({
      name: folderName,
      serviceType: 'tomcat',
      installPath: baseDir,
      useSudo: !baseDir.startsWith('/home/'),
    });
    addSuggestion({ ...def, running: procsLower.includes(baseDir.toLowerCase()) });
  }

  for (const procLine of procsText.split(/\r?\n/)) {
    const catMatch = /-Dcatalina\.(?:base|home)=(\S+)/.exec(procLine);
    if (catMatch?.[1]?.startsWith('/')) {
      const baseDir = catMatch[1].replace(/\/+$/, '');
      const folderName = baseDir.split('/').filter(Boolean).pop() ?? 'tomcat';
      const def = buildCustomServiceDefinition({
        name: folderName,
        serviceType: 'tomcat',
        installPath: baseDir,
        useSudo: !baseDir.startsWith('/home/'),
      });
      addSuggestion({ ...def, running: true });
    }
  }

  for (const rawLine of solrLines.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed.endsWith('/bin/solr')) continue;
    const baseDir = trimmed.slice(0, -'/bin/solr'.length);
    if (!baseDir.startsWith('/')) continue;
    const folderName = baseDir.split('/').filter(Boolean).pop() ?? 'solr';
    const def = buildCustomServiceDefinition({
      name: folderName,
      serviceType: 'solr',
      installPath: baseDir,
      useSudo: !baseDir.startsWith('/home/'),
    });
    addSuggestion({ ...def, running: procsLower.includes(baseDir.toLowerCase()) });
  }

  for (const rawLine of initdLines.split(/\r?\n/)) {
    const scriptName = rawLine.trim();
    if (
      !scriptName ||
      IGNORED_INITD_SCRIPTS.has(scriptName) ||
      scriptName.includes('/') ||
      scriptName.startsWith('.')
    ) {
      continue;
    }
    if (!/(tomcat|apache|httpd|nginx|solr|dspace|redis|mysql|mariadb|postgres)/i.test(scriptName)) {
      continue;
    }
    const path = `/etc/init.d/${scriptName}`;
    const def = buildCustomServiceDefinition({
      name: `${scriptName} (init.d)`,
      serviceType: 'initd',
      installPath: path,
      useSudo: true,
    });
    addSuggestion({ ...def, running: procsLower.includes(scriptName.toLowerCase()) });
  }

  return [...suggestions.values()];
}
