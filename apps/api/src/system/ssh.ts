import crypto from 'node:crypto';
import { Client, type ConnectConfig } from 'ssh2';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import type { ServerConnectionInfo } from '../files/sftp.js';

export interface SshExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export type SshStreamChunkCallback = (stream: 'stdout' | 'stderr', chunk: string) => void;

export type SshCommandRunner = (
  server: ServerConnectionInfo,
  auth: CredentialPlaintext,
  command: string,
  timeoutMs?: number,
  onChunk?: SshStreamChunkCallback,
  stdinText?: string,
) => Promise<SshExecResult>;

export const defaultSshCommandRunner: SshCommandRunner = async (
  server,
  auth,
  command,
  timeoutMs = 15_000,
  onChunk,
  stdinText,
) => {
  return new Promise<SshExecResult>((resolve, reject) => {
    const client = new Client();
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        client.end();
        reject(Object.assign(new Error('SSH command timed out'), { statusCode: 504 }));
      }
    }, timeoutMs);

    client.on('keyboard-interactive', (_name, _instructions, _lang, _prompts, finish) => {
      if (auth.type === 'password') finish([auth.password]);
      else finish([]);
    });

    client.on('ready', () => {
      client.exec(command, (execErr, stream) => {
        if (execErr) {
          clearTimeout(timer);
          if (!settled) {
            settled = true;
            client.end();
            reject(execErr);
          }
          return;
        }

        let stdout = '';
        let stderr = '';
        if (stdinText !== undefined) {
          stream.write(stdinText);
          stream.end();
        }
        stream.on('data', (chunk: Buffer | string) => {
          const text = chunk.toString();
          stdout += text;
          onChunk?.('stdout', text);
        });
        stream.stderr.on('data', (chunk: Buffer | string) => {
          const text = chunk.toString();
          stderr += text;
          onChunk?.('stderr', text);
        });
        stream.on('close', (code: number | null) => {
          clearTimeout(timer);
          if (!settled) {
            settled = true;
            client.end();
            resolve({ stdout, stderr, exitCode: typeof code === 'number' ? code : 0 });
          }
        });
      });
    });

    client.on('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    const connectConfig: ConnectConfig = {
      host: server.hostname,
      port: server.port,
      username: server.username,
      readyTimeout: timeoutMs,
      hostVerifier: (key: Buffer) => {
        if (!server.host_key_fingerprint) return true;
        return checkHostFingerprint(key, server.host_key_fingerprint);
      },
    };

    if (auth.type === 'password') {
      connectConfig.password = auth.password;
    } else {
      connectConfig.privateKey = Buffer.from(auth.privateKey, 'utf8');
      if (auth.passphrase) connectConfig.passphrase = auth.passphrase;
    }

    try {
      client.connect(connectConfig);
    } catch (err) {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    }
  });
};

function checkHostFingerprint(key: Buffer, expected: string): boolean {
  const digest = crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
  return `SHA256:${digest}` === expected;
}

export function createSshCommandRunner(
  credentials: CredentialsService,
  runner: SshCommandRunner = defaultSshCommandRunner,
) {
  return async (
    server: ServerConnectionInfo,
    command: string,
    timeoutMs?: number,
    onChunk?: SshStreamChunkCallback,
    stdinInput?: string | ((auth: CredentialPlaintext) => string | undefined),
  ): Promise<SshExecResult> => {
    return credentials.useCredential(server.id, (auth) => {
      const resolvedStdin = typeof stdinInput === 'function' ? stdinInput(auth) : stdinInput;
      return runner(server, auth, command, timeoutMs, onChunk, resolvedStdin);
    });
  };
}
