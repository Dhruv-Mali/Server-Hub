import crypto from 'node:crypto';
import { Client, type ConnectConfig } from 'ssh2';

export type WorkerCredential =
  | { type: 'password'; password: string }
  | { type: 'private_key'; privateKey: string; passphrase?: string };

export async function pollSsh(
  hostname: string,
  port: number,
  username: string,
  credential: WorkerCredential,
  pinnedFingerprint: string | null,
  timeoutMs: number,
  command: string,
) {
  return new Promise<string>((resolve, reject) => {
    const client = new Client();
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      client.end();
      reject(new Error('SSH poll timed out'));
    }, timeoutMs);

    client.on('keyboard-interactive', (_name, _instructions, _lang, _prompts, finish) => {
      if (credential.type === 'password') finish([credential.password]);
      else finish([]);
    });

    client.on('ready', () => {
      client.exec(command, (error, stream) => {
        if (error) {
          clearTimeout(timer);
          settled = true;
          client.end();
          reject(new Error('SSH poll could not execute'));
          return;
        }
        let stdout = '';
        stream.on('data', (chunk: Buffer) => {
          stdout += chunk.toString();
        });
        stream.on('close', (code: number | null) => {
          clearTimeout(timer);
          if (settled) return;
          settled = true;
          client.end();
          if (code && code !== 0) reject(new Error('SSH poll command failed'));
          else resolve(stdout);
        });
      });
    });

    client.on('error', () => {
      clearTimeout(timer);
      if (settled) return;
      settled = true;
      reject(new Error('SSH poll failed'));
    });

    const config: ConnectConfig = {
      host: hostname,
      port,
      username,
      readyTimeout: timeoutMs,
      hostVerifier: (key: Buffer) => {
        if (!pinnedFingerprint) return true;
        const digest = crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
        return pinnedFingerprint === `SHA256:${digest}`;
      },
    };

    if (credential.type === 'password') config.password = credential.password;
    else {
      config.privateKey = Buffer.from(credential.privateKey, 'utf8');
      if (credential.passphrase) config.passphrase = credential.passphrase;
    }

    client.connect(config);
  });
}
