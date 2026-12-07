import { CommandValidationError } from '../system/templates.js';

export type FirewallBackend = 'ufw' | 'firewalld' | 'iptables' | 'none';
export type FirewallAction = 'allow' | 'deny' | 'reject' | 'drop';
export type FirewallDirection = 'in' | 'out';
export type FirewallProtocol = 'tcp' | 'udp' | 'any' | 'icmp';

export interface FirewallRuleInput {
  action: FirewallAction;
  direction: FirewallDirection;
  protocol: FirewallProtocol;
  port?: string | number | null;
  source?: string | null;
  destination?: string | null;
  zone?: string | null;
  comment?: string | null;
}

export interface NormalizedFirewallRule {
  id: string;
  backend: Exclude<FirewallBackend, 'none'>;
  direction: FirewallDirection;
  action: FirewallAction;
  protocol: FirewallProtocol;
  port: string | null;
  source: string;
  destination: string | null;
  zone: string;
  comment: string | null;
  raw: string;
  protectsSsh: boolean;
}

export interface AccessContext {
  configuredSshPort: number;
  detectedSshPorts: number[];
  platformClientIp: string | null;
}

export interface FirewallState {
  backend: FirewallBackend;
  enabled: boolean;
  defaultIncoming: string;
  defaultOutgoing: string;
  activeZone: string;
  accessContext: AccessContext;
  rules: NormalizedFirewallRule[];
  fetchedAt: string;
}

export class LockoutProtectionError extends Error {
  readonly statusCode = 409;
  readonly code = 'ssh_lockout_blocked';

  constructor(
    message: string,
    public readonly details: {
      protectedPorts: number[];
      platformClientIp: string | null;
    },
  ) {
    super(message);
    this.name = 'LockoutProtectionError';
  }
}

const ZONE_PATTERN = /^[a-zA-Z0-9_-]{1,32}$/;
const COMMENT_PATTERN = /^[a-zA-Z0-9 ._:()/@-]{0,64}$/;
const IPV4_CIDR_PATTERN =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:3[0-2]|[12]?\d))?$/;
const IPV6_CIDR_PATTERN = /^[0-9a-fA-F:]+(?:\/(?:12[0-8]|1[01]\d|[1-9]?\d))?$/;

export function validatePortSpec(rawPort: unknown): string | null {
  if (rawPort === undefined || rawPort === null) return null;
  const trimmed = String(rawPort).trim().toLowerCase();
  if (!trimmed || trimmed === '*' || trimmed === 'any') return null;

  const rangeMatch = /^(\d{1,5})[:-](\d{1,5})$/.exec(trimmed);
  if (rangeMatch) {
    const start = Number(rangeMatch[1]);
    const end = Number(rangeMatch[2]);
    if (start < 1 || end > 65535 || start >= end) {
      throw new CommandValidationError('Port range must be valid (1 <= start < end <= 65535)');
    }
    return `${start}:${end}`;
  }

  if (!/^\d{1,5}$/.test(trimmed)) {
    throw new CommandValidationError('Port must be a number (1-65535) or range (start:end)');
  }
  const port = Number(trimmed);
  if (port < 1 || port > 65535) {
    throw new CommandValidationError('Port number must be between 1 and 65535');
  }
  return String(port);
}

export function validateCidrOrIp(rawSource: unknown): string {
  if (rawSource === undefined || rawSource === null) return 'any';
  const trimmed = String(rawSource).trim();
  if (!trimmed || trimmed.toLowerCase() === 'any' || trimmed === '*') return 'any';
  if (trimmed === '0.0.0.0/0' || trimmed === '::/0') return trimmed;
  if (IPV4_CIDR_PATTERN.test(trimmed) || IPV6_CIDR_PATTERN.test(trimmed)) {
    return trimmed;
  }
  throw new CommandValidationError(`Invalid IP or CIDR address: ${trimmed}`);
}

export function validateZoneName(rawZone: unknown, fallback = 'public'): string {
  if (rawZone === undefined || rawZone === null || String(rawZone).trim() === '') {
    return fallback;
  }
  const trimmed = String(rawZone).trim();
  if (!ZONE_PATTERN.test(trimmed)) {
    throw new CommandValidationError('Zone or chain name contains invalid characters');
  }
  return trimmed;
}

export function validateRuleComment(rawComment: unknown): string | null {
  if (rawComment === undefined || rawComment === null) return null;
  const trimmed = String(rawComment).trim();
  if (!trimmed) return null;
  if (!COMMENT_PATTERN.test(trimmed)) {
    throw new CommandValidationError('Rule comment contains forbidden characters');
  }
  return trimmed;
}

export function validateFirewallRuleInput(raw: FirewallRuleInput): FirewallRuleInput & {
  port: string | null;
  source: string;
  destination: string | null;
  zone: string;
  comment: string | null;
} {
  const port = validatePortSpec(raw.port);
  const source = validateCidrOrIp(raw.source);
  const destination = raw.destination ? validateCidrOrIp(raw.destination) : null;
  const zone = validateZoneName(raw.zone);
  const comment = validateRuleComment(raw.comment);
  if (raw.protocol === 'icmp' && port !== null) {
    throw new CommandValidationError('ICMP rules cannot specify TCP/UDP ports');
  }
  return {
    action: raw.action,
    direction: raw.direction,
    protocol: raw.protocol,
    port,
    source,
    destination: destination === 'any' ? null : destination,
    zone,
    comment,
  };
}

function asPrivileged(cmd: string): string {
  return `if [ "$(id -u)" -eq 0 ]; then ${cmd}; else sudo -n ${cmd}; fi`;
}

export const INSPECT_FIREWALL_COMMAND = [
  "printf -- '---SSH_CTX---\\n'",
  'printf "SSH_CONN=%s\\n" "${SSH_CONNECTION:-}"',
  'LANG=C ss -tuln 2>/dev/null || true',
  "printf -- '\\n---SSHD_PORTS---\\n'",
  "grep -iE '^\\s*Port\\s+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true",
  "printf -- '\\n---FW_PROBE---\\n'",
  asPrivileged(
    [
      'if command -v ufw >/dev/null 2>&1; then',
      '  echo "BACKEND=ufw";',
      '  LANG=C ufw status numbered 2>/dev/null || true;',
      '  printf -- "---UFW_VERBOSE---\\n";',
      '  LANG=C ufw status verbose 2>/dev/null || true;',
      'elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then',
      '  echo "BACKEND=firewalld";',
      '  LANG=C firewall-cmd --list-all 2>/dev/null || true;',
      'elif command -v iptables >/dev/null 2>&1; then',
      '  echo "BACKEND=iptables";',
      '  LANG=C iptables -L INPUT -n --line-numbers 2>/dev/null || true;',
      '  printf -- "---IPTABLES_OUT---\\n";',
      '  LANG=C iptables -L OUTPUT -n --line-numbers 2>/dev/null || true;',
      'else',
      '  echo "BACKEND=none";',
      'fi',
    ].join(' '),
  ),
].join('; ');

function splitSection(stdout: string, header: string): string {
  const marker = `---${header}---`;
  const idx = stdout.indexOf(marker);
  if (idx < 0) return '';
  const after = stdout.slice(idx + marker.length);
  const next = after.search(/\n---[A-Z0-9_]+---/);
  return (next >= 0 ? after.slice(0, next) : after).trim();
}

function portSpecMatchesPort(
  portSpec: string | null,
  protocol: FirewallProtocol,
  targetPort: number,
): boolean {
  if (protocol === 'icmp') return false;
  if (portSpec === null) return protocol === 'tcp' || protocol === 'any';
  const normalized = portSpec.replace('-', ':');
  if (normalized.includes(':')) {
    const [a, b] = normalized.split(':').map(Number);
    return Number.isFinite(a) && Number.isFinite(b) && targetPort >= a! && targetPort <= b!;
  }
  return Number(normalized) === targetPort;
}

function parseIpv4Int(ip: string): number | null {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255))
    return null;
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

export function sourceCoversIp(sourceCidr: string, targetIp: string | null): boolean {
  const s = sourceCidr.trim().toLowerCase();
  if (!s || s === 'any' || s === 'anywhere' || s === '0.0.0.0/0' || s === '::/0') return true;
  if (!targetIp) return false;
  if (s === targetIp.toLowerCase()) return true;

  if (s.includes('.') && targetIp.includes('.')) {
    const [netStr, prefixStr] = s.split('/');
    const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
    const netInt = parseIpv4Int(netStr ?? '');
    const ipInt = parseIpv4Int(targetIp);
    if (
      netInt === null ||
      ipInt === null ||
      !Number.isInteger(prefix) ||
      prefix < 0 ||
      prefix > 32
    ) {
      return false;
    }
    if (prefix === 0) return true;
    const mask = ~((1 << (32 - prefix)) - 1) >>> 0;
    return (netInt & mask) === (ipInt & mask);
  }

  return false;
}

function ruleMatchesAnySshPort(
  rule: Pick<NormalizedFirewallRule, 'port' | 'protocol'>,
  sshPorts: number[],
): boolean {
  return sshPorts.some((p) => portSpecMatchesPort(rule.port, rule.protocol, p));
}

export function parseFirewallInspection(stdout: string, configuredSshPort: number): FirewallState {
  const sshCtx = splitSection(stdout, 'SSH_CTX');
  const sshdPortsSec = splitSection(stdout, 'SSHD_PORTS');
  const fwProbe = splitSection(stdout, 'FW_PROBE');

  let platformClientIp: string | null = null;
  const detectedPorts = new Set<number>([configuredSshPort]);

  const sshConnMatch = /^SSH_CONN=(\S+)\s+\S+\s+\S+\s+(\d+)/m.exec(sshCtx);
  if (sshConnMatch) {
    platformClientIp = sshConnMatch[1] ?? null;
    const serverPort = Number(sshConnMatch[2]);
    if (serverPort > 0 && serverPort <= 65535) detectedPorts.add(serverPort);
  }
  for (const m of sshdPortsSec.matchAll(/\bPort\s+(\d+)/gi)) {
    const p = Number(m[1]);
    if (p > 0 && p <= 65535) detectedPorts.add(p);
  }
  const detectedSshPorts = [...detectedPorts].sort((a, b) => a - b);

  const backendMatch = /^BACKEND=(ufw|firewalld|iptables|none)/m.exec(fwProbe);
  const backend = (backendMatch?.[1] as FirewallBackend | undefined) ?? 'none';

  const rules: NormalizedFirewallRule[] = [];
  let enabled = false;
  let defaultIncoming = 'allow';
  let defaultOutgoing = 'allow';
  let activeZone =
    backend === 'firewalld' ? 'public' : backend === 'iptables' ? 'INPUT' : 'default';

  if (backend === 'ufw') {
    const [numberedPart = '', verbosePart = ''] = fwProbe.split('---UFW_VERBOSE---');
    enabled = /Status:\s*active/i.test(numberedPart) || /Status:\s*active/i.test(verbosePart);
    const defaultMatch = /Default:\s*([a-z]+)\s*\(incoming\),\s*([a-z]+)\s*\(outgoing\)/i.exec(
      verbosePart,
    );
    if (defaultMatch) {
      defaultIncoming = defaultMatch[1]!.toLowerCase();
      defaultOutgoing = defaultMatch[2]!.toLowerCase();
    }
    for (const rawLine of numberedPart.split(/\r?\n/)) {
      const m = /^\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT)\s+(.+)$/i.exec(
        rawLine.trim(),
      );
      if (!m) continue;
      const num = m[1]!;
      const targetSpec = m[2]!.trim();
      const rawAction = m[3]!.toUpperCase();
      const action: FirewallAction =
        rawAction === 'ALLOW' || rawAction === 'LIMIT'
          ? 'allow'
          : rawAction === 'REJECT'
            ? 'reject'
            : 'deny';
      const direction: FirewallDirection = m[4]!.toUpperCase() === 'OUT' ? 'out' : 'in';
      const sourceRaw = m[5]!.replace(/#.*$/, '').trim().split(/\s+/)[0] ?? 'Anywhere';
      const source = /^anywhere/i.test(sourceRaw) ? 'any' : sourceRaw;
      const commentMatch = /#\s*(.+)$/.exec(rawLine);

      let port: string | null = null;
      let protocol: FirewallProtocol = 'any';
      const portProtoMatch = /^(\d+(?::\d+)?)(?:\/(tcp|udp))?$/i.exec(targetSpec);
      if (portProtoMatch) {
        port = portProtoMatch[1]!;
        protocol = (portProtoMatch[2] ?? 'any').toLowerCase() as FirewallProtocol;
      } else if (targetSpec.toLowerCase() === 'ssh' || targetSpec.toLowerCase() === 'openssh') {
        port = '22';
        protocol = 'tcp';
      }

      const ruleObj: NormalizedFirewallRule = {
        id: num,
        backend: 'ufw',
        direction,
        action,
        protocol,
        port,
        source,
        destination: null,
        zone: 'default',
        comment: commentMatch?.[1]?.trim() ?? null,
        raw: rawLine.trim(),
        protectsSsh: false,
      };
      ruleObj.protectsSsh =
        ruleObj.direction === 'in' &&
        ruleObj.action === 'allow' &&
        ruleMatchesAnySshPort(ruleObj, detectedSshPorts);
      rules.push(ruleObj);
    }
  } else if (backend === 'firewalld') {
    enabled =
      fwProbe.includes('active') || fwProbe.includes('ports:') || fwProbe.includes('services:');
    const zoneMatch = /^([a-zA-Z0-9_-]+)\s*(?:\(active\))?/m.exec(
      fwProbe.replace(/^BACKEND=firewalld\s*\n?/, ''),
    );
    if (zoneMatch?.[1]) activeZone = zoneMatch[1];
    defaultIncoming = /target:\s*ACCEPT/i.test(fwProbe) ? 'allow' : 'deny';

    const servicesLine = /^\s*services:\s*(.*)$/m.exec(fwProbe)?.[1]?.trim() ?? '';
    for (const svc of servicesLine.split(/\s+/).filter(Boolean)) {
      const ruleObj: NormalizedFirewallRule = {
        id: `service:${svc}`,
        backend: 'firewalld',
        direction: 'in',
        action: 'allow',
        protocol: 'tcp',
        port: svc === 'ssh' ? '22' : null,
        source: 'any',
        destination: null,
        zone: activeZone,
        comment: `service:${svc}`,
        raw: `service=${svc}`,
        protectsSsh: svc === 'ssh' && detectedSshPorts.includes(22),
      };
      rules.push(ruleObj);
    }

    const portsLine = /^\s*ports:\s*(.*)$/m.exec(fwProbe)?.[1]?.trim() ?? '';
    for (const pSpec of portsLine.split(/\s+/).filter(Boolean)) {
      const pm = /^(\d+(?:-\d+)?)\/(tcp|udp)$/i.exec(pSpec);
      if (!pm) continue;
      const port = pm[1]!.replace('-', ':');
      const protocol = pm[2]!.toLowerCase() as FirewallProtocol;
      const ruleObj: NormalizedFirewallRule = {
        id: `port:${pSpec}`,
        backend: 'firewalld',
        direction: 'in',
        action: 'allow',
        protocol,
        port,
        source: 'any',
        destination: null,
        zone: activeZone,
        comment: null,
        raw: pSpec,
        protectsSsh: false,
      };
      ruleObj.protectsSsh = ruleMatchesAnySshPort(ruleObj, detectedSshPorts);
      rules.push(ruleObj);
    }

    const richBlock = fwProbe.split(/rich rules:/i)[1] ?? '';
    for (const rawLine of richBlock.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line.startsWith('rule ')) continue;
      const src = /source address="([^"]+)"/.exec(line)?.[1] ?? 'any';
      const portMatch = /port port="([^"]+)" protocol="([^"]+)"/.exec(line);
      const act: FirewallAction = line.includes(' drop')
        ? 'drop'
        : line.includes(' reject')
          ? 'reject'
          : 'allow';
      const port = portMatch?.[1]?.replace('-', ':') ?? null;
      const protocol = (portMatch?.[2] as FirewallProtocol | undefined) ?? 'any';
      const ruleObj: NormalizedFirewallRule = {
        id: `rich:${line}`,
        backend: 'firewalld',
        direction: 'in',
        action: act,
        protocol,
        port,
        source: src,
        destination: null,
        zone: activeZone,
        comment: null,
        raw: line,
        protectsSsh: false,
      };
      ruleObj.protectsSsh = act === 'allow' && ruleMatchesAnySshPort(ruleObj, detectedSshPorts);
      rules.push(ruleObj);
    }
  } else if (backend === 'iptables') {
    const [inPart = '', outPart = ''] = fwProbe.split('---IPTABLES_OUT---');
    const inPolicyMatch = /^Chain INPUT \(policy (\w+)\)/m.exec(inPart);
    const outPolicyMatch = /^Chain OUTPUT \(policy (\w+)\)/m.exec(outPart);
    defaultIncoming =
      (inPolicyMatch?.[1] ?? 'ACCEPT').toLowerCase() === 'accept' ? 'allow' : 'drop';
    defaultOutgoing =
      (outPolicyMatch?.[1] ?? 'ACCEPT').toLowerCase() === 'accept' ? 'allow' : 'drop';
    enabled = defaultIncoming !== 'allow' || /\n\d+\s+/.test(inPart);

    const parseChain = (block: string, chain: 'INPUT' | 'OUTPUT', direction: FirewallDirection) => {
      for (const rawLine of block.split(/\r?\n/)) {
        const m = /^(\d+)\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)\s*(.*)$/.exec(rawLine.trim());
        if (!m) continue;
        const num = m[1]!;
        const target = m[2]!.toUpperCase();
        const protoRaw = m[3]!.toLowerCase();
        const source = m[4] === '0.0.0.0/0' || m[4] === '::/0' ? 'any' : m[4]!;
        const destination = m[5] === '0.0.0.0/0' || m[5] === '::/0' ? null : m[5]!;
        const extra = m[6] ?? '';
        const action: FirewallAction =
          target === 'ACCEPT' ? 'allow' : target === 'REJECT' ? 'reject' : 'drop';
        const dptMatch = /(?:dpt:|dports\s+)(\d+(?::\d+)?)/.exec(extra);
        const port = dptMatch?.[1] ?? null;
        const protocol: FirewallProtocol =
          protoRaw === 'tcp' || protoRaw === 'udp' || protoRaw === 'icmp' ? protoRaw : 'any';
        const comment = /\/\*\s*([^*]+)\s*\*\//.exec(extra)?.[1]?.trim() ?? null;
        const ruleObj: NormalizedFirewallRule = {
          id: `${chain}:${num}`,
          backend: 'iptables',
          direction,
          action,
          protocol,
          port,
          source,
          destination,
          zone: chain,
          comment,
          raw: rawLine.trim(),
          protectsSsh: false,
        };
        ruleObj.protectsSsh =
          direction === 'in' &&
          action === 'allow' &&
          ruleMatchesAnySshPort(ruleObj, detectedSshPorts);
        rules.push(ruleObj);
      }
    };
    parseChain(inPart, 'INPUT', 'in');
    parseChain(outPart, 'OUTPUT', 'out');
  }

  return {
    backend,
    enabled,
    defaultIncoming,
    defaultOutgoing,
    activeZone,
    accessContext: {
      configuredSshPort,
      detectedSshPorts,
      platformClientIp,
    },
    rules,
    fetchedAt: new Date().toISOString(),
  };
}

export function evaluateLockoutRisk(
  operation: 'add' | 'modify' | 'remove',
  state: FirewallState,
  candidateRule?: {
    action: FirewallAction;
    direction: FirewallDirection;
    protocol: FirewallProtocol;
    port?: string | number | null;
    source?: string | null;
  },
  targetRuleId?: string,
): { warnings: string[] } {
  const { detectedSshPorts, platformClientIp } = state.accessContext;
  const warnings: string[] = [];
  const candidatePort =
    candidateRule?.port === undefined || candidateRule?.port === null
      ? null
      : String(candidateRule.port);

  if ((operation === 'remove' || operation === 'modify') && targetRuleId) {
    const existing = state.rules.find((r) => r.id === targetRuleId);
    if (existing?.protectsSsh) {
      const otherSshAllows = state.rules.filter(
        (r) =>
          r.id !== targetRuleId &&
          r.direction === 'in' &&
          r.action === 'allow' &&
          ruleMatchesAnySshPort(r, detectedSshPorts),
      );

      if (operation === 'remove') {
        const denyByDefault = state.defaultIncoming === 'deny' || state.defaultIncoming === 'drop';
        if (otherSshAllows.length === 0 || denyByDefault) {
          throw new LockoutProtectionError(
            `Refused: removing rule "${existing.raw}" would revoke SSH access on protected port(s) ${detectedSshPorts.join(', ')}`,
            { protectedPorts: detectedSshPorts, platformClientIp },
          );
        }
      } else if (
        candidateRule &&
        (candidateRule.action !== 'allow' ||
          candidateRule.direction !== 'in' ||
          !ruleMatchesAnySshPort(
            { port: candidatePort, protocol: candidateRule.protocol },
            detectedSshPorts,
          ))
      ) {
        throw new LockoutProtectionError(
          `Refused: modifying SSH allow rule "${existing.raw}" would break access to SSH port(s) ${detectedSshPorts.join(', ')}`,
          { protectedPorts: detectedSshPorts, platformClientIp },
        );
      }
    }
  }

  if ((operation === 'add' || operation === 'modify') && candidateRule) {
    const isBlockingAction =
      candidateRule.action === 'deny' ||
      candidateRule.action === 'drop' ||
      candidateRule.action === 'reject';

    if (candidateRule.direction === 'in' && isBlockingAction) {
      const source = candidateRule.source ?? 'any';
      const affectsPlatformOrGlobal =
        source === 'any' ||
        source === '0.0.0.0/0' ||
        source === '::/0' ||
        sourceCoversIp(source, platformClientIp);

      const hitsSshPort = detectedSshPorts.some((p) =>
        portSpecMatchesPort(candidatePort, candidateRule.protocol, p),
      );

      if (hitsSshPort && affectsPlatformOrGlobal) {
        const portLabel = candidatePort ?? 'ALL PORTS';
        throw new LockoutProtectionError(
          `Refused: "${candidateRule.action}" rule on ${candidateRule.protocol}/${portLabel} from "${source}" would block SSH/platform access on port(s) ${detectedSshPorts.join(', ')}`,
          { protectedPorts: detectedSshPorts, platformClientIp },
        );
      }

      if (candidatePort === null && candidateRule.protocol === 'any') {
        warnings.push(
          `Broad ${candidateRule.action} rule applies to all protocols/ports from ${source}; auto-revert confirmation timer is active.`,
        );
      }
    }

    if (candidatePort?.includes(':')) {
      const [a, b] = candidatePort.split(':').map(Number);
      if (Number.isFinite(a) && Number.isFinite(b) && b! - a! >= 1000) {
        warnings.push(`Wide port range (${candidatePort}) affects more than 1,000 ports.`);
      }
    }
  }

  return { warnings };
}

export function buildFirewallMutationCommands(params: {
  backend: Exclude<FirewallBackend, 'none'>;
  operation: 'add' | 'modify' | 'remove';
  changeId: string;
  ttlSeconds: number;
  zone: string;
  rule?: ReturnType<typeof validateFirewallRuleInput>;
  existingRule?: NormalizedFirewallRule;
}): {
  applyCommand: string;
  confirmCommand: string;
  revertCommand: string;
} {
  const safeChangeId = params.changeId.replace(/[^a-zA-Z0-9_-]/g, '');
  const sentinel = `/tmp/sh-fw-pending-${safeChangeId}`;
  const backupFile = `/tmp/sh-fw-backup-${safeChangeId}.rules`;
  const ttl = Math.max(1, Math.min(300, Math.round(params.ttlSeconds)));

  const buildUfwSpec = (r: ReturnType<typeof validateFirewallRuleInput>) => {
    const verb = r.action === 'drop' ? 'deny' : r.action;
    const dir = r.direction === 'out' ? 'out' : 'in';
    const protoArg = r.protocol !== 'any' ? `proto ${r.protocol}` : '';
    const srcArg = r.source !== 'any' ? `from ${r.source}` : 'from any';
    const portArg = r.port ? `to any port ${r.port}` : 'to any';
    const cmtArg = r.comment ? `comment '${r.comment}'` : '';
    return ['ufw', verb, dir, protoArg, srcArg, portArg, cmtArg].filter(Boolean).join(' ');
  };

  const buildFirewalldRichRule = (r: ReturnType<typeof validateFirewallRuleInput>) => {
    const family = r.source.includes(':') ? 'ipv6' : 'ipv4';
    const srcPart = r.source !== 'any' ? `source address="${r.source}"` : '';
    const portPart =
      r.port && (r.protocol === 'tcp' || r.protocol === 'udp')
        ? `port port="${r.port.replace(':', '-')}" protocol="${r.protocol}"`
        : r.protocol !== 'any'
          ? `protocol value="${r.protocol}"`
          : '';
    const act = r.action === 'allow' ? 'accept' : r.action;
    return `rule family="${family}" ${srcPart} ${portPart} ${act}`.replace(/\s+/g, ' ').trim();
  };

  const buildIptablesSpecArgs = (r: ReturnType<typeof validateFirewallRuleInput>) => {
    const target = r.action === 'allow' ? 'ACCEPT' : r.action === 'reject' ? 'REJECT' : 'DROP';
    const proto = r.protocol !== 'any' ? `-p ${r.protocol}` : '';
    const src = r.source !== 'any' ? `-s ${r.source}` : '';
    const dpt =
      r.port && (r.protocol === 'tcp' || r.protocol === 'udp')
        ? r.port.includes(':')
          ? `-m multiport --dports ${r.port}`
          : `--dport ${r.port}`
        : '';
    const cmt = r.comment ? `-m comment --comment '${r.comment}'` : '';
    return [proto, src, dpt, cmt, `-j ${target}`].filter(Boolean).join(' ');
  };

  if (params.backend === 'firewalld') {
    const zone = validateZoneName(params.existingRule?.zone ?? params.rule?.zone, 'public');
    let opCmd = '';
    if (params.operation === 'add' && params.rule) {
      opCmd = `firewall-cmd --zone='${zone}' --add-rich-rule='${buildFirewalldRichRule(params.rule)}'`;
    } else if (params.operation === 'remove' && params.existingRule) {
      if (params.existingRule.id.startsWith('port:')) {
        opCmd = `firewall-cmd --zone='${zone}' --remove-port='${params.existingRule.id.slice(5)}'`;
      } else if (params.existingRule.id.startsWith('service:')) {
        opCmd = `firewall-cmd --zone='${zone}' --remove-service='${params.existingRule.id.slice(8)}'`;
      } else {
        opCmd = `firewall-cmd --zone='${zone}' --remove-rich-rule='${params.existingRule.raw}'`;
      }
    } else if (params.operation === 'modify' && params.existingRule && params.rule) {
      const remCmd = params.existingRule.id.startsWith('port:')
        ? `firewall-cmd --zone='${zone}' --remove-port='${params.existingRule.id.slice(5)}'`
        : `firewall-cmd --zone='${zone}' --remove-rich-rule='${params.existingRule.raw}'`;
      opCmd = `${remCmd} && firewall-cmd --zone='${zone}' --add-rich-rule='${buildFirewalldRichRule(params.rule)}'`;
    }

    const failsafe = `nohup sh -c 'sleep ${ttl} && [ -f ${sentinel} ] && firewall-cmd --reload >/dev/null 2>&1; rm -f ${sentinel}' >/dev/null 2>&1 &`;
    return {
      applyCommand: asPrivileged(`touch ${sentinel} && (${opCmd}) && ${failsafe}`),
      confirmCommand: asPrivileged(`rm -f ${sentinel} && firewall-cmd --runtime-to-permanent`),
      revertCommand: asPrivileged(`rm -f ${sentinel} && firewall-cmd --reload`),
    };
  }

  if (params.backend === 'ufw') {
    let opCmd = '';
    if (params.operation === 'add' && params.rule) {
      opCmd = buildUfwSpec(params.rule);
    } else if (params.operation === 'remove' && params.existingRule) {
      if (!/^\d+$/.test(params.existingRule.id)) {
        throw new CommandValidationError('Invalid UFW rule number');
      }
      opCmd = `ufw --force delete ${params.existingRule.id}`;
    } else if (params.operation === 'modify' && params.existingRule && params.rule) {
      if (!/^\d+$/.test(params.existingRule.id)) {
        throw new CommandValidationError('Invalid UFW rule number');
      }
      opCmd = `ufw --force delete ${params.existingRule.id} && ${buildUfwSpec(params.rule)}`;
    }

    const failsafe = `nohup sh -c 'sleep ${ttl} && if [ -f ${sentinel} ]; then cp ${backupFile}.4 /etc/ufw/user.rules 2>/dev/null || true; cp ${backupFile}.6 /etc/ufw/user6.rules 2>/dev/null || true; ufw reload >/dev/null 2>&1 || true; rm -f ${sentinel} ${backupFile}.4 ${backupFile}.6; fi' >/dev/null 2>&1 &`;
    return {
      applyCommand: asPrivileged(
        `cp /etc/ufw/user.rules ${backupFile}.4 2>/dev/null || true; cp /etc/ufw/user6.rules ${backupFile}.6 2>/dev/null || true; touch ${sentinel} && (${opCmd}) && ${failsafe}`,
      ),
      confirmCommand: asPrivileged(`rm -f ${sentinel} ${backupFile}.4 ${backupFile}.6`),
      revertCommand: asPrivileged(
        `rm -f ${sentinel} && cp ${backupFile}.4 /etc/ufw/user.rules 2>/dev/null || true; cp ${backupFile}.6 /etc/ufw/user6.rules 2>/dev/null || true; ufw reload; rm -f ${backupFile}.4 ${backupFile}.6`,
      ),
    };
  }

  // iptables backend
  const chain =
    params.existingRule?.zone === 'OUTPUT' || params.rule?.direction === 'out' ? 'OUTPUT' : 'INPUT';
  let opCmd = '';
  if (params.operation === 'add' && params.rule) {
    const flag = params.rule.action === 'allow' ? '-I' : '-A';
    const pos = params.rule.action === 'allow' ? '1 ' : '';
    opCmd = `iptables ${flag} ${chain} ${pos}${buildIptablesSpecArgs(params.rule)}`;
  } else if (params.operation === 'remove' && params.existingRule) {
    const [, num] = params.existingRule.id.split(':');
    if (!num || !/^\d+$/.test(num)) {
      throw new CommandValidationError('Invalid iptables rule line identifier');
    }
    opCmd = `iptables -D ${chain} ${num}`;
  } else if (params.operation === 'modify' && params.existingRule && params.rule) {
    const [, num] = params.existingRule.id.split(':');
    if (!num || !/^\d+$/.test(num)) {
      throw new CommandValidationError('Invalid iptables rule line identifier');
    }
    opCmd = `iptables -R ${chain} ${num} ${buildIptablesSpecArgs(params.rule)}`;
  }

  const failsafe = `nohup sh -c 'sleep ${ttl} && if [ -f ${sentinel} ]; then iptables-restore < ${backupFile} >/dev/null 2>&1 || true; rm -f ${sentinel} ${backupFile}; fi' >/dev/null 2>&1 &`;
  return {
    applyCommand: asPrivileged(
      `iptables-save > ${backupFile} && touch ${sentinel} && (${opCmd}) && ${failsafe}`,
    ),
    confirmCommand: asPrivileged(`rm -f ${sentinel} ${backupFile}`),
    revertCommand: asPrivileged(
      `rm -f ${sentinel} && iptables-restore < ${backupFile} && rm -f ${backupFile}`,
    ),
  };
}
