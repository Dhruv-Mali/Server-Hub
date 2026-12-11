import { CommandValidationError } from '../system/templates.js';

export type EndpointCheckType = 'http' | 'tcp';

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export interface ValidatedEndpointInput {
  name: string;
  checkType: EndpointCheckType;
  target: string;
  expectedStatus: number;
}

export function validateEndpointInput(raw: {
  name?: unknown;
  checkType?: unknown;
  target?: unknown;
  expectedStatus?: unknown;
}): ValidatedEndpointInput {
  if (typeof raw.name !== 'string' || !raw.name.trim() || raw.name.trim().length > 100) {
    throw new CommandValidationError('Endpoint name must be 1 to 100 characters');
  }
  const name = raw.name.trim();

  if (raw.checkType !== 'http' && raw.checkType !== 'tcp') {
    throw new CommandValidationError('Endpoint checkType must be http or tcp');
  }
  const checkType: EndpointCheckType = raw.checkType;

  if (typeof raw.target !== 'string' || !raw.target.trim() || raw.target.trim().length > 512) {
    throw new CommandValidationError('Endpoint target must be 1 to 512 characters');
  }
  const rawTarget = raw.target.trim();
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f\s]/.test(rawTarget)) {
    throw new CommandValidationError('Endpoint target cannot contain whitespace or control chars');
  }

  let normalizedTarget = rawTarget;
  if (checkType === 'http') {
    let parsed: URL;
    try {
      parsed = new URL(rawTarget);
    } catch {
      throw new CommandValidationError('HTTP target must be a valid http:// or https:// URL');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new CommandValidationError('HTTP target URL must use http:// or https://');
    }
    normalizedTarget = parsed.toString();
  } else {
    const portOnly = /^([1-9][0-9]{0,4})$/.exec(rawTarget);
    const hostPort = /^([a-zA-Z0-9.-]+):([1-9][0-9]{0,4})$/.exec(rawTarget);
    if (portOnly) {
      const port = Number(portOnly[1]);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new CommandValidationError('TCP port must be between 1 and 65535');
      }
      normalizedTarget = `127.0.0.1:${port}`;
    } else if (hostPort) {
      const port = Number(hostPort[2]);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new CommandValidationError('TCP port must be between 1 and 65535');
      }
      normalizedTarget = `${hostPort[1]}:${port}`;
    } else {
      throw new CommandValidationError('TCP target must be a port (e.g. 8080) or host:port');
    }
  }

  let expectedStatus = 200;
  if (
    raw.expectedStatus !== undefined &&
    raw.expectedStatus !== null &&
    raw.expectedStatus !== ''
  ) {
    const code = Number(raw.expectedStatus);
    if (!Number.isInteger(code) || code < 100 || code > 599) {
      throw new CommandValidationError('Expected HTTP status must be between 100 and 599');
    }
    expectedStatus = code;
  }

  return { name, checkType, target: normalizedTarget, expectedStatus };
}

export function buildEndpointProbeCommand(checkType: EndpointCheckType, target: string): string {
  if (checkType === 'http') {
    const quotedUrl = shellSingleQuote(target);
    return [
      'if command -v curl >/dev/null 2>&1; then',
      `out=$(LANG=C curl -k -sS -m 5 -o /dev/null -w '%{http_code}|%{time_total}' ${quotedUrl} 2>&1); rc=$?;`,
      'printf "CURL|%s|%s\\n" "$rc" "$out";',
      'else echo "CURL_MISSING"; exit 2; fi',
    ].join(' ');
  }

  const [host = '127.0.0.1', portStr = '80'] = target.split(':');
  const quotedHost = shellSingleQuote(host);
  const port = Number(portStr);
  return [
    'START_MS=$(date +%s%3N 2>/dev/null || echo 0);',
    `if timeout 3 bash -c "exec 3<>/dev/tcp/${host}/${port}" 2>/dev/null; then`,
    'END_MS=$(date +%s%3N 2>/dev/null || echo 0);',
    'ELAPSED=$((END_MS > START_MS ? END_MS - START_MS : 1));',
    'printf "TCP|UP|%s\\n" "$ELAPSED";',
    `elif command -v nc >/dev/null 2>&1 && nc -z -w 3 ${quotedHost} ${port} 2>/dev/null; then`,
    'printf "TCP|UP|1\\n";',
    'else printf "TCP|DOWN|0\\n"; fi',
  ].join(' ');
}

export interface ParsedEndpointProbe {
  status: 'up' | 'down';
  statusCode: number | null;
  latencyMs: number | null;
  error: string | null;
}

export function parseEndpointProbeOutput(
  checkType: EndpointCheckType,
  expectedStatus: number,
  stdout: string,
  stderr: string,
): ParsedEndpointProbe {
  const text = stdout.trim() || stderr.trim();
  if (checkType === 'http') {
    if (text.includes('CURL_MISSING')) {
      return {
        status: 'down',
        statusCode: null,
        latencyMs: null,
        error: 'curl is not installed on target host',
      };
    }
    const line = stdout.split(/\r?\n/).find((l) => l.startsWith('CURL|')) ?? '';
    const [, rcStr = '1', rest = ''] = line.split('|');
    const rc = Number(rcStr);
    if (rc === 0) {
      const [codeStr, secStr] = line.split('|').slice(2);
      const code = Number(codeStr);
      const sec = Number(secStr);
      const latencyMs = Number.isFinite(sec) ? Math.max(1, Math.round(sec * 1000)) : null;
      const isUp = Number.isInteger(code) && code === expectedStatus;
      return {
        status: isUp ? 'up' : 'down',
        statusCode: Number.isInteger(code) ? code : null,
        latencyMs,
        error: isUp ? null : `Expected HTTP ${expectedStatus}, got ${codeStr || 'unknown'}`,
      };
    }
    return {
      status: 'down',
      statusCode: null,
      latencyMs: null,
      error: rest.trim() || stderr.trim() || 'HTTP request failed',
    };
  }

  const tcpLine = stdout.split(/\r?\n/).find((l) => l.startsWith('TCP|')) ?? '';
  const [, state = 'DOWN', msStr = '0'] = tcpLine.split('|');
  const latency = Number(msStr);
  if (state === 'UP') {
    return {
      status: 'up',
      statusCode: null,
      latencyMs: Number.isFinite(latency) && latency > 0 ? Math.round(latency) : 1,
      error: null,
    };
  }
  return {
    status: 'down',
    statusCode: null,
    latencyMs: null,
    error: stderr.trim() || 'TCP connection refused or timed out',
  };
}
