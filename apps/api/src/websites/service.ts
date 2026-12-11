import { CommandValidationError } from '../system/templates.js';

export type WebServerKind = 'nginx' | 'apache' | 'tomcat' | 'app-port';

export interface HostedWebsiteItem {
  id: string;
  domain: string;
  aliases: string[];
  protocol: 'http' | 'https';
  port: number;
  url: string;
  webServer: WebServerKind;
  rootOrTarget: string;
  configFile: string | null;
  sslEnabled: boolean;
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function buildHostedWebsitesScanCommand(): string {
  return [
    'LC_ALL=C; export LC_ALL',
    "printf -- '---NGINX---\\n'",
    'for f in /etc/nginx/nginx.conf /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do [ -f "$f" ] && [ -r "$f" ] && { printf -- "===FILE:%s===\\n" "$f"; cat "$f" 2>/dev/null; }; done',
    "printf -- '---APACHE_VHOSTS---\\n'",
    '(apache2ctl -S 2>/dev/null || httpd -S 2>/dev/null || true)',
    "printf -- '---APACHE_FILES---\\n'",
    'for f in /etc/apache2/sites-enabled/*.conf /etc/httpd/conf.d/*.conf; do [ -f "$f" ] && [ -r "$f" ] && { printf -- "===FILE:%s===\\n" "$f"; cat "$f" 2>/dev/null; }; done',
    "printf -- '---TOMCAT---\\n'",
    "ps -eo args= 2>/dev/null | grep -E 'catalina\\.(base|home)=' || true",
    "printf -- '---TOMCAT_APPS---\\n'",
    'for d in /var/lib/tomcat*/webapps /opt/*tomcat*/webapps /usr/local/*tomcat*/webapps /srv/*tomcat*/webapps "$HOME"/*tomcat*/webapps; do [ -d "$d" ] && { printf -- "===TOMCAT_DIR:%s===\\n" "$d"; ls -1 "$d" 2>/dev/null || true; cfg="$(dirname "$d")/conf/server.xml"; [ -r "$cfg" ] && grep -i "Connector " "$cfg" 2>/dev/null | head -n 5 || true; }; done',
    "printf -- '---PORTS---\\n'",
    '(ss -lntp 2>/dev/null || netstat -lntp 2>/dev/null || ss -lnt 2>/dev/null || true)',
  ].join('; ');
}

function extractSection(stdout: string, marker: string, nextMarker?: string): string {
  const start = stdout.indexOf(marker);
  if (start === -1) return '';
  const after = stdout.slice(start + marker.length);
  if (!nextMarker) return after;
  const end = after.indexOf(nextMarker);
  return end === -1 ? after : after.slice(0, end);
}

function splitFileBlocks(section: string): Array<{ file: string; content: string }> {
  const blocks: Array<{ file: string; content: string }> = [];
  const regex = /===FILE:([^\r\n=]+)===/g;
  let match: RegExpExecArray | null;
  const markers: Array<{ file: string; start: number; bodyStart: number }> = [];
  while ((match = regex.exec(section)) !== null) {
    markers.push({
      file: (match[1] ?? '').trim(),
      start: match.index,
      bodyStart: match.index + match[0].length,
    });
  }
  for (let i = 0; i < markers.length; i += 1) {
    const cur = markers[i]!;
    const end = i + 1 < markers.length ? markers[i + 1]!.start : section.length;
    blocks.push({ file: cur.file, content: section.slice(cur.bodyStart, end) });
  }
  return blocks;
}

function formatSiteUrl(domain: string, port: number, ssl: boolean, fallbackHost: string): string {
  const protocol = ssl ? 'https' : 'http';
  const cleanDomain =
    !domain || domain === '_' || domain === '*' || domain === 'localhost' ? fallbackHost : domain;
  const defaultPort = ssl ? 443 : 80;
  const hostPart =
    cleanDomain.includes(':') && !cleanDomain.startsWith('[') ? `[${cleanDomain}]` : cleanDomain;
  return port === defaultPort ? `${protocol}://${hostPart}` : `${protocol}://${hostPart}:${port}`;
}

function parseNginxBlocks(section: string, fallbackHost: string): HostedWebsiteItem[] {
  const items: HostedWebsiteItem[] = [];
  const fileBlocks = splitFileBlocks(section);
  for (const { file, content } of fileBlocks) {
    const cleaned = content
      .split(/\r?\n/)
      .map((l) => l.replace(/#.*$/, ''))
      .join('\n');

    const serverRegex = /\bserver\s*\{/g;
    let srvMatch: RegExpExecArray | null;
    while ((srvMatch = serverRegex.exec(cleaned)) !== null) {
      let depth = 1;
      let idx = srvMatch.index + srvMatch[0].length;
      while (idx < cleaned.length && depth > 0) {
        if (cleaned[idx] === '{') depth += 1;
        else if (cleaned[idx] === '}') depth -= 1;
        idx += 1;
      }
      const block = cleaned.slice(srvMatch.index + srvMatch[0].length, Math.max(0, idx - 1));
      const listenMatches = [...block.matchAll(/\blisten\s+([^;]+);/g)];
      let port = 80;
      let sslEnabled = false;
      for (const lm of listenMatches) {
        const line = (lm[1] ?? '').trim();
        if (/\bssl\b/i.test(line)) sslEnabled = true;
        const portMatch = /(?:^|\s|:)(\d{1,5})(?:\s|$)/.exec(line);
        if (portMatch?.[1]) {
          const parsedPort = Number(portMatch[1]);
          if (parsedPort === 443) sslEnabled = true;
          if (!sslEnabled || parsedPort === 443) port = parsedPort;
        }
      }

      const namesMatch = /\bserver_name\s+([^;]+);/.exec(block);
      const rawNames = (namesMatch?.[1] ?? '')
        .trim()
        .split(/\s+/)
        .map((n) => n.trim())
        .filter((n) => n && n !== 'default_server');
      const primaryName = rawNames[0] ?? fallbackHost;
      const aliases = rawNames.slice(1);

      const proxyMatch = /\bproxy_pass\s+([^;]+);/.exec(block);
      const rootMatch = /\broot\s+([^;]+);/.exec(block);
      const rootOrTarget = proxyMatch?.[1]
        ? `Proxy → ${proxyMatch[1].trim()}`
        : rootMatch?.[1]
          ? rootMatch[1].trim()
          : 'Nginx server block';

      const domain = primaryName === '_' ? fallbackHost : primaryName;
      items.push({
        id: `nginx:${domain}:${port}:${file}`,
        domain,
        aliases,
        protocol: sslEnabled ? 'https' : 'http',
        port,
        url: formatSiteUrl(domain, port, sslEnabled, fallbackHost),
        webServer: 'nginx',
        rootOrTarget,
        configFile: file,
        sslEnabled,
      });
    }
  }
  return items;
}

function parseApacheSections(
  vhostsOut: string,
  filesOut: string,
  fallbackHost: string,
): HostedWebsiteItem[] {
  const items: HostedWebsiteItem[] = [];
  const seenKey = new Set<string>();

  for (const { file, content } of splitFileBlocks(filesOut)) {
    const cleaned = content
      .split(/\r?\n/)
      .map((l) => l.replace(/^\s*#.*$/, ''))
      .join('\n');
    const vhostRegex = /<VirtualHost\s+([^>]+)>([\s\S]*?)<\/VirtualHost>/gi;
    let m: RegExpExecArray | null;
    while ((m = vhostRegex.exec(cleaned)) !== null) {
      const addrPart = (m[1] ?? '').trim();
      const body = m[2] ?? '';
      const portMatch = /:(\d{1,5})\b/.exec(addrPart);
      const port = portMatch?.[1] ? Number(portMatch[1]) : 80;
      const sslEnabled = port === 443 || /\bSSLEngine\s+on\b/i.test(body);
      const srvNameMatch = /^\s*ServerName\s+(\S+)/im.exec(body);
      const aliasMatches = [...body.matchAll(/^\s*ServerAlias\s+(.+)$/gim)].flatMap((a) =>
        (a[1] ?? '').trim().split(/\s+/).filter(Boolean),
      );
      const proxyMatch = /^\s*ProxyPass\s+\S+\s+(\S+)/im.exec(body);
      const docRootMatch = /^\s*DocumentRoot\s+["']?([^"'\r\n]+)["']?/im.exec(body);
      const domain = (srvNameMatch?.[1] ?? fallbackHost).replace(/^https?:\/\//i, '');
      const rootOrTarget = proxyMatch?.[1]
        ? `Proxy → ${proxyMatch[1].trim()}`
        : docRootMatch?.[1]
          ? docRootMatch[1].trim()
          : 'Apache VirtualHost';

      const key = `${domain}:${port}`;
      seenKey.add(key);
      items.push({
        id: `apache:${domain}:${port}:${file}`,
        domain,
        aliases: aliasMatches,
        protocol: sslEnabled ? 'https' : 'http',
        port,
        url: formatSiteUrl(domain, port, sslEnabled, fallbackHost),
        webServer: 'apache',
        rootOrTarget,
        configFile: file,
        sslEnabled,
      });
    }
  }

  for (const rawLine of vhostsOut.split(/\r?\n/)) {
    const lineMatch = /^\s*(?:port\s+(\d+)\s+)?namevhost\s+(\S+)\s+\(([^)]+)\)/i.exec(rawLine);
    if (!lineMatch) continue;
    const port = lineMatch[1] ? Number(lineMatch[1]) : 80;
    const domain = lineMatch[2] ?? fallbackHost;
    const configFile = lineMatch[3]?.replace(/:\d+$/, '').trim() ?? null;
    const key = `${domain}:${port}`;
    if (seenKey.has(key)) continue;
    seenKey.add(key);
    const sslEnabled = port === 443;
    items.push({
      id: `apache:${domain}:${port}:ctl`,
      domain,
      aliases: [],
      protocol: sslEnabled ? 'https' : 'http',
      port,
      url: formatSiteUrl(domain, port, sslEnabled, fallbackHost),
      webServer: 'apache',
      rootOrTarget: 'Apache VirtualHost',
      configFile,
      sslEnabled,
    });
  }

  return items;
}

function parseTomcatSection(
  tomcatPs: string,
  tomcatAppsOut: string,
  fallbackHost: string,
): HostedWebsiteItem[] {
  const items: HostedWebsiteItem[] = [];
  const seen = new Set<string>();
  const dirRegex = /===TOMCAT_DIR:([^\r\n=]+)===/g;
  const markers: Array<{ dir: string; start: number; bodyStart: number }> = [];
  let match: RegExpExecArray | null;
  while ((match = dirRegex.exec(tomcatAppsOut)) !== null) {
    markers.push({
      dir: (match[1] ?? '').trim(),
      start: match.index,
      bodyStart: match.index + match[0].length,
    });
  }

  for (let i = 0; i < markers.length; i += 1) {
    const cur = markers[i]!;
    const end = i + 1 < markers.length ? markers[i + 1]!.start : tomcatAppsOut.length;
    const body = tomcatAppsOut.slice(cur.bodyStart, end);
    const portMatch = /Connector[^>]*port=["'](\d{2,5})["'][^>]*protocol=["'][^"']*HTTP/i.exec(
      body,
    );
    const fallbackPortMatch = /Connector[^>]*port=["'](\d{2,5})["']/i.exec(body);
    const port = Number(portMatch?.[1] ?? fallbackPortMatch?.[1] ?? 8080);
    const sslEnabled = port === 8443 || port === 443;
    const entries = body
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(
        (l) => l && !l.startsWith('<') && !l.endsWith('.war') && l !== 'docs' && l !== 'examples',
      );
    const apps = entries.length > 0 ? entries : ['ROOT'];
    const label = apps
      .filter((a) => !a.includes('Connector'))
      .map((a) => (a === 'ROOT' ? '/' : `/${a}`))
      .slice(0, 6);
    const key = `tomcat:${cur.dir}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const firstAppPath = label.find((a) => a !== '/') ?? '';
    items.push({
      id: key,
      domain: `${fallbackHost}:${port}`,
      aliases: label,
      protocol: sslEnabled ? 'https' : 'http',
      port,
      url: `${formatSiteUrl(fallbackHost, port, sslEnabled, fallbackHost)}${firstAppPath}`,
      webServer: 'tomcat',
      rootOrTarget: `${cur.dir} (${label.join(', ') || '/'})`,
      configFile: `${cur.dir.replace(/\/webapps$/, '')}/conf/server.xml`,
      sslEnabled,
    });
  }

  if (items.length === 0) {
    const procMatch = /-Dcatalina\.(?:base|home)=(\S+)/.exec(tomcatPs);
    if (procMatch?.[1]) {
      items.push({
        id: `tomcat:${procMatch[1]}:8080`,
        domain: `${fallbackHost}:8080`,
        aliases: [],
        protocol: 'http',
        port: 8080,
        url: formatSiteUrl(fallbackHost, 8080, false, fallbackHost),
        webServer: 'tomcat',
        rootOrTarget: procMatch[1],
        configFile: null,
        sslEnabled: false,
      });
    }
  }

  return items;
}

const COMMON_WEB_PORTS = new Set([
  80, 443, 3000, 3001, 4000, 4173, 4200, 5000, 5173, 8000, 8008, 8080, 8081, 8082, 8180, 8443, 8888,
  8983, 9000, 9090,
]);

function parseListeningWebPorts(
  portsOut: string,
  existingPorts: Set<number>,
  fallbackHost: string,
): HostedWebsiteItem[] {
  const items: HostedWebsiteItem[] = [];
  const seenPorts = new Set<number>();
  for (const rawLine of portsOut.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const isListenLine = /^LISTEN\b/i.test(trimmed) || /\bLISTEN\b/i.test(trimmed);
    if (!isListenLine) continue;

    const ssMatch = /^LISTEN\s+\d+\s+\d+\s+\S+:(\d{1,5})\s/i.exec(trimmed);
    const netstatMatch =
      ssMatch ?? /^\S+\s+\d+\s+\d+\s+\S+:(\d{1,5})\s+.*\bLISTEN\b/i.exec(trimmed);
    const portMatch =
      netstatMatch ?? /(?:\*|0\.0\.0\.0|\[::\]|127\.0\.0\.1|::1):(\d{1,5})\s/.exec(trimmed);
    if (!portMatch?.[1]) continue;
    const port = Number(portMatch[1]);
    if (!COMMON_WEB_PORTS.has(port) || existingPorts.has(port) || seenPorts.has(port)) continue;
    seenPorts.add(port);
    const procMatch = /users:\(\("([^"]+)"/.exec(trimmed) ?? /\s\d+\/(\S+)\s*$/.exec(trimmed);
    const procName = procMatch?.[1] ?? 'web service';
    const sslEnabled = port === 443 || port === 8443;
    items.push({
      id: `port:${port}`,
      domain: `${fallbackHost}:${port}`,
      aliases: [],
      protocol: sslEnabled ? 'https' : 'http',
      port,
      url: formatSiteUrl(fallbackHost, port, sslEnabled, fallbackHost),
      webServer: 'app-port',
      rootOrTarget: `Listening process: ${procName}`,
      configFile: null,
      sslEnabled,
    });
  }
  return items;
}

export function parseHostedWebsitesOutput(
  stdout: string,
  serverHostname: string,
): HostedWebsiteItem[] {
  const nginxSec = extractSection(stdout, '---NGINX---', '---APACHE_VHOSTS---');
  const apacheVhosts = extractSection(stdout, '---APACHE_VHOSTS---', '---APACHE_FILES---');
  const apacheFiles = extractSection(stdout, '---APACHE_FILES---', '---TOMCAT---');
  const tomcatPs = extractSection(stdout, '---TOMCAT---', '---TOMCAT_APPS---');
  const tomcatApps = extractSection(stdout, '---TOMCAT_APPS---', '---PORTS---');
  const portsOut = extractSection(stdout, '---PORTS---');

  const results = [
    ...parseNginxBlocks(nginxSec, serverHostname),
    ...parseApacheSections(apacheVhosts, apacheFiles, serverHostname),
    ...parseTomcatSection(tomcatPs, tomcatApps, serverHostname),
  ];

  const coveredPorts = new Set(results.map((r) => r.port));
  results.push(...parseListeningWebPorts(portsOut, coveredPorts, serverHostname));

  const deduped = new Map<string, HostedWebsiteItem>();
  for (const item of results) {
    const key = `${item.webServer}:${item.domain}:${item.port}`;
    if (!deduped.has(key)) deduped.set(key, item);
  }
  return [...deduped.values()];
}

export function validateWebsiteProbeUrl(rawUrl: unknown): string {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new CommandValidationError('Website URL is required');
  }
  const trimmed = rawUrl.trim();
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new CommandValidationError(
      'Website URL contains invalid whitespace or control characters',
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new CommandValidationError('Website URL must be a valid http:// or https:// URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new CommandValidationError('Website URL must use http:// or https://');
  }
  return parsed.toString();
}

export function buildWebsiteProbeCommand(rawUrl: unknown): { url: string; command: string } {
  const url = validateWebsiteProbeUrl(rawUrl);
  const quoted = shellSingleQuote(url);
  return {
    url,
    command: `if command -v curl >/dev/null 2>&1; then LANG=C curl -k -sS -L -m 5 -o /dev/null -w 'HTTP|%{http_code}|%{time_total}\\n' ${quoted} 2>&1 || true; else echo 'CURL_MISSING'; fi`,
  };
}

export function parseWebsiteProbeOutput(
  stdout: string,
  stderr: string,
): {
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number | null;
  error: string | null;
} {
  const line = stdout.split(/\r?\n/).find((l) => l.startsWith('HTTP|'));
  if (line) {
    const [, codeStr = '0', secStr = '0'] = line.split('|');
    const code = Number(codeStr);
    const sec = Number(secStr);
    const latencyMs = Number.isFinite(sec) ? Math.max(1, Math.round(sec * 1000)) : null;
    if (code >= 100 && code <= 599) {
      return { reachable: code < 500, statusCode: code, latencyMs, error: null };
    }
  }
  if (stdout.includes('CURL_MISSING')) {
    return { reachable: false, statusCode: null, latencyMs: null, error: 'curl not installed' };
  }
  return {
    reachable: false,
    statusCode: null,
    latencyMs: null,
    error: stderr.trim() || stdout.trim() || 'Connection failed',
  };
}
