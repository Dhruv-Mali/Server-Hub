import crypto from 'node:crypto';
import { Client, type ConnectConfig } from 'ssh2';
import type { CredentialPlaintext } from '../credentials/credentials.js';

export type SshTypedErrorCode = 'unreachable' | 'auth_failed' | 'host_key_mismatch' | 'timeout';

export class SshTypedError extends Error {
  constructor(
    public readonly code: SshTypedErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'SshTypedError';
  }
}

export interface SshConnectionOptions {
  hostname: string;
  port: number;
  username: string;
  auth: CredentialPlaintext;
  pinnedFingerprint?: string | null;
  confirmedFingerprint?: string | null;
  timeoutMs?: number;
}

export interface OsInfo {
  os: 'Ubuntu' | 'Debian' | 'Rocky Linux' | 'AlmaLinux' | 'CentOS' | 'RHEL' | 'Unknown';
  version: string | null;
  kernel: string;
  architecture: string;
  hostname: string;
}

export interface SshTestResult {
  status: 'connected' | 'fingerprint_confirmation_required';
  fingerprint: string;
  hostKeyAlgorithm: string;
  os?: OsInfo;
  pinned: boolean;
}

interface PooledClient {
  client: Client;
  lastUsed: number;
}

export class PooledSshGateway {
  private readonly pool = new Map<string, PooledClient>();

  constructor(private readonly defaultTimeoutMs = 10_000) {}

  private fingerprint(key: Buffer) {
    const digest = crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
    const firstLength = key.readUInt32BE(0);
    const algorithm = key.subarray(4, 4 + firstLength).toString('ascii');
    return { fingerprint: `SHA256:${digest}`, algorithm };
  }

  private mapError(error: unknown): SshTypedError {
    const err = error as NodeJS.ErrnoException & { level?: string; message?: string };
    const message = err.message ?? 'SSH connection failed';
    if (
      message.toLowerCase().includes('host key mismatch') ||
      message.toLowerCase().includes('host verification') ||
      message.toLowerCase().includes('host key')
    ) {
      return new SshTypedError('host_key_mismatch', 'Host key mismatch');
    }
    if (message.toLowerCase().includes('timeout') || err.code === 'ETIMEDOUT') {
      return new SshTypedError('timeout', 'SSH connection timed out');
    }
    if (
      message.toLowerCase().includes('authentication') ||
      message.toLowerCase().includes('all configured authentication') ||
      err.level === 'client-authentication'
    ) {
      return new SshTypedError('auth_failed', 'SSH authentication failed');
    }
    if (err.code === 'ECONNREFUSED' || message.includes('ECONNREFUSED')) {
      return new SshTypedError(
        'unreachable',
        'SSH connection refused (verify sshd is running and the port is open)',
      );
    }
    if (
      err.code === 'ENOTFOUND' ||
      err.code === 'EAI_AGAIN' ||
      message.includes('ENOTFOUND') ||
      message.includes('getaddrinfo')
    ) {
      return new SshTypedError(
        'unreachable',
        'Hostname could not be resolved (check the hostname or DNS)',
      );
    }
    if (err.code === 'EHOSTUNREACH' || err.code === 'ENETUNREACH') {
      return new SshTypedError('unreachable', 'SSH host is unreachable on the network');
    }
    return new SshTypedError('unreachable', 'SSH host is unreachable');
  }

  private parseOsRelease(text: string): { os: OsInfo['os']; version: string | null } {
    const values = new Map<string, string>();
    for (const line of text.split('\n')) {
      const match = /^([^=]+)=(.*)$/.exec(line.trim());
      if (match?.[1] && match[2] !== undefined) {
        values.set(match[1], match[2].replace(/^['"]|['"]$/g, ''));
      }
    }
    const id = (values.get('ID') ?? '').toLowerCase();
    const idLike = (values.get('ID_LIKE') ?? '').toLowerCase();
    const name = values.get('NAME') ?? values.get('PRETTY_NAME') ?? '';
    let os: OsInfo['os'] = 'Unknown';
    if (id === 'ubuntu' || name.toLowerCase().includes('ubuntu')) os = 'Ubuntu';
    else if (id === 'debian' || name.toLowerCase().includes('debian')) os = 'Debian';
    else if (id === 'rocky' || name.toLowerCase().includes('rocky')) os = 'Rocky Linux';
    else if (id === 'almalinux' || name.toLowerCase().includes('alma')) os = 'AlmaLinux';
    else if (id === 'centos' || name.toLowerCase().includes('centos')) os = 'CentOS';
    else if (id === 'rhel' || name.toLowerCase().includes('red hat') || idLike.includes('rhel'))
      os = 'RHEL';
    return { os, version: values.get('VERSION_ID') ?? null };
  }

  private exec(client: Client, command: string, timeoutMs: number) {
    return new Promise<string>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          reject(new SshTypedError('timeout', 'SSH command timed out'));
        }
      }, timeoutMs);
      client.exec(command, (error, stream) => {
        if (error) {
          clearTimeout(timer);
          settled = true;
          reject(error);
          return;
        }
        let stdout = '';
        let stderr = '';
        stream.on('data', (chunk: Buffer) => {
          stdout += chunk.toString();
        });
        stream.stderr.on('data', (chunk: Buffer) => {
          stderr += chunk.toString();
        });
        stream.on('close', (code: number | null) => {
          clearTimeout(timer);
          if (settled) return;
          settled = true;
          if (code && code !== 0) reject(new Error('Remote command failed'));
          else resolve(stdout || stderr);
        });
      });
    });
  }

  async testConnection(options: SshConnectionOptions): Promise<SshTestResult> {
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    return new Promise<SshTestResult>((resolve, reject) => {
      const client = new Client();
      let settled = false;
      let fingerprint = '';
      let algorithm = '';

      const timeout = setTimeout(() => {
        if (settled) return;
        settled = true;
        client.end();
        reject(new SshTypedError('timeout', 'SSH connection timed out'));
      }, timeoutMs);

      client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) => {
        if (options.auth.type === 'password') finish([options.auth.password]);
        else finish([]);
      });

      client.on('ready', async () => {
        clearTimeout(timeout);
        try {
          if (options.pinnedFingerprint && options.pinnedFingerprint !== fingerprint) {
            throw new SshTypedError('host_key_mismatch', 'Host key mismatch');
          }
          if (!options.pinnedFingerprint && options.confirmedFingerprint !== fingerprint) {
            resolve({
              status: 'fingerprint_confirmation_required',
              fingerprint,
              hostKeyAlgorithm: algorithm,
              pinned: false,
            });
            client.end();
            return;
          }

          const osRelease = await this.exec(client, 'cat /etc/os-release', timeoutMs);
          const kernel = (await this.exec(client, 'uname -r', timeoutMs)).trim();
          const architecture = (await this.exec(client, 'uname -m', timeoutMs)).trim();
          const hostname = (await this.exec(client, 'uname -n', timeoutMs)).trim();
          const parsed = this.parseOsRelease(osRelease);
          const result: SshTestResult = {
            status: 'connected',
            fingerprint,
            hostKeyAlgorithm: algorithm,
            pinned: true,
            os: { ...parsed, kernel, architecture, hostname },
          };
          settled = true;
          resolve(result);
          client.end();
        } catch (error) {
          settled = true;
          client.end();
          reject(error instanceof SshTypedError ? error : this.mapError(error));
        }
      });

      client.on('error', (error) => {
        clearTimeout(timeout);
        if (settled) return;
        settled = true;
        reject(this.mapError(error));
      });

      const authConfig: ConnectConfig = {
        host: options.hostname,
        port: options.port,
        username: options.username,
        readyTimeout: timeoutMs,
        hostVerifier: (key: Buffer) => {
          const found = this.fingerprint(key);
          fingerprint = found.fingerprint;
          algorithm = found.algorithm;
          if (options.pinnedFingerprint && options.pinnedFingerprint !== fingerprint) return false;
          return true;
        },
      };

      if (options.auth.type === 'password') authConfig.password = options.auth.password;
      else {
        authConfig.privateKey = Buffer.from(options.auth.privateKey, 'utf8');
        if (options.auth.passphrase) authConfig.passphrase = options.auth.passphrase;
      }

      try {
        client.connect(authConfig);
      } catch (error) {
        reject(this.mapError(error));
      }
    });
  }

  async close() {
    for (const pooled of this.pool.values()) pooled.client.end();
    this.pool.clear();
  }
}
