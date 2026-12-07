export interface NetworkAddress {
  family: 'ipv4' | 'ipv6';
  cidr: string;
  scope: string;
}

export interface NetworkInterfaceInfo {
  name: string;
  state: string;
  mtu: number;
  mac: string;
  addresses: NetworkAddress[];
  rxBytes: number;
  rxPackets: number;
  rxErrors: number;
  rxDrops: number;
  txBytes: number;
  txPackets: number;
  txErrors: number;
  txDrops: number;
}

export interface NetworkRouteInfo {
  family: 'ipv4' | 'ipv6';
  destination: string;
  via: string | null;
  dev: string | null;
  proto: string | null;
  metric: number | null;
  raw: string;
}

export interface DnsConfigInfo {
  nameservers: string[];
  searchDomains: string[];
  options: string[];
}

export interface ListeningPortInfo {
  protocol: string;
  localAddress: string;
  localPort: number;
  process: string | null;
  pid: number | null;
}

export interface ActiveConnectionInfo {
  protocol: string;
  state: string;
  localAddress: string;
  localPort: number;
  peerAddress: string;
  peerPort: number;
  process: string | null;
  pid: number | null;
}

export interface NetworkSnapshot {
  interfaces: NetworkInterfaceInfo[];
  routes: NetworkRouteInfo[];
  dns: DnsConfigInfo;
  listeningPorts: ListeningPortInfo[];
  activeConnections: ActiveConnectionInfo[];
  fetchedAt: string;
}

export const NETWORK_SNAPSHOT_COMMAND = [
  "printf -- '---IP_LINK---\\n'",
  'LANG=C ip -o link show 2>/dev/null || true',
  "printf -- '---IP_ADDR---\\n'",
  'LANG=C ip -o addr show 2>/dev/null || true',
  "printf -- '---ROUTES---\\n'",
  'LANG=C ip route show 2>/dev/null || true',
  "printf -- '---ROUTES6---\\n'",
  'LANG=C ip -6 route show 2>/dev/null || true',
  "printf -- '---DNS---\\n'",
  'cat /etc/resolv.conf 2>/dev/null || true',
  "printf -- '---PORTS---\\n'",
  'LANG=C ss -tulnp 2>/dev/null || LANG=C ss -tuln 2>/dev/null || true',
  "printf -- '---CONNS---\\n'",
  'LANG=C ss -tunp state established 2>/dev/null | head -n 250 || LANG=C ss -tun 2>/dev/null | head -n 250 || true',
  "printf -- '---NET_DEV---\\n'",
  'cat /proc/net/dev 2>/dev/null || true',
].join('; ');

function splitSection(stdout: string, header: string): string {
  const marker = `---${header}---`;
  const idx = stdout.indexOf(marker);
  if (idx < 0) return '';
  const after = stdout.slice(idx + marker.length);
  const next = after.search(/\n---[A-Z0-9_]+---/);
  return (next >= 0 ? after.slice(0, next) : after).trim();
}

function splitHostPort(endpoint: string): { addr: string; port: number } {
  const cleaned = endpoint.trim();
  const lastColon = cleaned.lastIndexOf(':');
  if (lastColon < 0) return { addr: cleaned, port: 0 };
  const addr = cleaned.slice(0, lastColon).replace(/^\[|\]$/g, '');
  const portStr = cleaned.slice(lastColon + 1);
  const port = portStr === '*' ? 0 : Number(portStr) || 0;
  return { addr, port };
}

function parseSsProcess(usersCol: string | undefined): {
  process: string | null;
  pid: number | null;
} {
  if (!usersCol) return { process: null, pid: null };
  const nameMatch = /"([^"]+)"/.exec(usersCol);
  const pidMatch = /pid=(\d+)/.exec(usersCol);
  return {
    process: nameMatch?.[1] ?? null,
    pid: pidMatch?.[1] ? Number(pidMatch[1]) : null,
  };
}

function parseRoutes(section: string, family: 'ipv4' | 'ipv6'): NetworkRouteInfo[] {
  const out: NetworkRouteInfo[] = [];
  for (const rawLine of section.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(/\s+/);
    const destination = tokens[0] ?? '';
    const idxOf = (key: string) => {
      const i = tokens.indexOf(key);
      return i >= 0 ? (tokens[i + 1] ?? null) : null;
    };
    const metricRaw = idxOf('metric');
    out.push({
      family,
      destination,
      via: idxOf('via'),
      dev: idxOf('dev'),
      proto: idxOf('proto'),
      metric: metricRaw && /^\d+$/.test(metricRaw) ? Number(metricRaw) : null,
      raw: line,
    });
  }
  return out;
}

export function parseNetworkSnapshot(stdout: string): NetworkSnapshot {
  const linkSection = splitSection(stdout, 'IP_LINK');
  const addrSection = splitSection(stdout, 'IP_ADDR');
  const routes4Section = splitSection(stdout, 'ROUTES');
  const routes6Section = splitSection(stdout, 'ROUTES6');
  const dnsSection = splitSection(stdout, 'DNS');
  const portsSection = splitSection(stdout, 'PORTS');
  const connsSection = splitSection(stdout, 'CONNS');
  const netDevSection = splitSection(stdout, 'NET_DEV');

  const ifaceMap = new Map<string, NetworkInterfaceInfo>();
  const ensureIface = (name: string): NetworkInterfaceInfo => {
    let existing = ifaceMap.get(name);
    if (!existing) {
      existing = {
        name,
        state: 'UNKNOWN',
        mtu: 0,
        mac: '',
        addresses: [],
        rxBytes: 0,
        rxPackets: 0,
        rxErrors: 0,
        rxDrops: 0,
        txBytes: 0,
        txPackets: 0,
        txErrors: 0,
        txDrops: 0,
      };
      ifaceMap.set(name, existing);
    }
    return existing;
  };

  for (const rawLine of linkSection.split(/\r?\n/)) {
    const match =
      /^\d+:\s+([^:@]+)(?:@[^:]+)?:\s+<[^>]*>\s+mtu\s+(\d+).*?\bstate\s+(\S+)(?:.*?link\/\S+\s+([0-9a-fA-F:]+))?/.exec(
        rawLine.trim(),
      );
    if (!match) continue;
    const iface = ensureIface(match[1]!);
    iface.mtu = Number(match[2] ?? 0);
    iface.state = match[3] ?? 'UNKNOWN';
    iface.mac = match[4] ?? '';
  }

  for (const rawLine of addrSection.split(/\r?\n/)) {
    const match = /^\d+:\s+([^\s:@]+)(?:@\S+)?\s+(inet6?)\s+(\S+).*?\bscope\s+(\S+)/.exec(
      rawLine.trim(),
    );
    if (!match) continue;
    const iface = ensureIface(match[1]!);
    iface.addresses.push({
      family: match[2] === 'inet6' ? 'ipv6' : 'ipv4',
      cidr: match[3]!,
      scope: match[4]!,
    });
  }

  for (const rawLine of netDevSection.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.includes(':')) continue;
    const colonIdx = line.indexOf(':');
    const name = line.slice(0, colonIdx).trim();
    const nums = line
      .slice(colonIdx + 1)
      .trim()
      .split(/\s+/)
      .map(Number);
    if (nums.length >= 12) {
      const iface = ensureIface(name);
      iface.rxBytes = nums[0] ?? 0;
      iface.rxPackets = nums[1] ?? 0;
      iface.rxErrors = nums[2] ?? 0;
      iface.rxDrops = nums[3] ?? 0;
      iface.txBytes = nums[8] ?? 0;
      iface.txPackets = nums[9] ?? 0;
      iface.txErrors = nums[10] ?? 0;
      iface.txDrops = nums[11] ?? 0;
    }
  }

  const nameservers: string[] = [];
  const searchDomains: string[] = [];
  const options: string[] = [];
  for (const rawLine of dnsSection.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts[0] === 'nameserver' && parts[1]) nameservers.push(parts[1]);
    else if ((parts[0] === 'search' || parts[0] === 'domain') && parts.length > 1) {
      searchDomains.push(...parts.slice(1));
    } else if (parts[0] === 'options' && parts.length > 1) {
      options.push(...parts.slice(1));
    }
  }

  const listeningPorts: ListeningPortInfo[] = [];
  for (const rawLine of portsSection.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('Netid')) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    const protocol = (cols[0] ?? '').toLowerCase();
    const local = splitHostPort(cols[4] ?? '');
    const proc = parseSsProcess(cols.slice(6).join(' '));
    listeningPorts.push({
      protocol,
      localAddress: local.addr,
      localPort: local.port,
      process: proc.process,
      pid: proc.pid,
    });
  }

  const activeConnections: ActiveConnectionInfo[] = [];
  for (const rawLine of connsSection.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('Netid') || line.startsWith('State')) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    const localIdx = cols.findIndex((col, idx) => idx >= 2 && /:\d+$/.test(col));
    if (localIdx < 0 || !cols[localIdx + 1]) continue;
    const hasNetid = /^(tcp|udp|raw|sctp)/i.test(cols[0] ?? '');
    const protocol = hasNetid ? (cols[0] ?? 'tcp').toLowerCase() : 'tcp';
    const state =
      hasNetid && localIdx >= 4
        ? (cols[1] ?? 'ESTAB')
        : !hasNetid && localIdx >= 3
          ? (cols[0] ?? 'ESTAB')
          : 'ESTAB';
    const local = splitHostPort(cols[localIdx]!);
    const peer = splitHostPort(cols[localIdx + 1]!);
    const proc = parseSsProcess(cols.slice(localIdx + 2).join(' '));
    activeConnections.push({
      protocol,
      state,
      localAddress: local.addr,
      localPort: local.port,
      peerAddress: peer.addr,
      peerPort: peer.port,
      process: proc.process,
      pid: proc.pid,
    });
  }

  return {
    interfaces: [...ifaceMap.values()].sort((a, b) => a.name.localeCompare(b.name)),
    routes: [...parseRoutes(routes4Section, 'ipv4'), ...parseRoutes(routes6Section, 'ipv6')],
    dns: { nameservers, searchDomains, options },
    listeningPorts,
    activeConnections,
    fetchedAt: new Date().toISOString(),
  };
}
