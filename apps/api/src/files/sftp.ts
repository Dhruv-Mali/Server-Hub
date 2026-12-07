import crypto from 'node:crypto';
import type { Readable, Writable } from 'node:stream';
import { Client, type ConnectConfig, type SFTPWrapper } from 'ssh2';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';

export interface RemoteFileEntry {
  name: string;
  path: string;
  type: 'directory' | 'file' | 'symlink' | 'other';
  size: number;
  permissions: string;
  modeOctal: string;
  owner: string;
  group: string;
  uid: number;
  gid: number;
  mtime: string;
}

export interface SftpAttrsLike {
  mode: number;
  uid: number;
  gid: number;
  size: number;
  atime: number;
  mtime: number;
}

export interface SftpDirEntryLike {
  filename: string;
  longname: string;
  attrs: SftpAttrsLike;
}

export interface SftpClientLike {
  readdir(
    path: string,
    cb: (err: Error | null | undefined, list: SftpDirEntryLike[]) => void,
  ): void;
  stat(path: string, cb: (err: Error | null | undefined, stats: SftpAttrsLike) => void): void;
  lstat(path: string, cb: (err: Error | null | undefined, stats: SftpAttrsLike) => void): void;
  mkdir(path: string, cb: (err: Error | null | undefined) => void): void;
  rename(srcPath: string, destPath: string, cb: (err: Error | null | undefined) => void): void;
  unlink(path: string, cb: (err: Error | null | undefined) => void): void;
  rmdir(path: string, cb: (err: Error | null | undefined) => void): void;
  createReadStream(path: string): Readable;
  createWriteStream(path: string, options?: { flags?: string }): Writable;
}

export interface ServerConnectionInfo {
  id: string;
  hostname: string;
  port: number;
  username: string;
  host_key_fingerprint: string | null;
}

export type SftpSessionRunner = <T>(
  server: ServerConnectionInfo,
  auth: CredentialPlaintext,
  fn: (sftp: SftpClientLike) => Promise<T>,
) => Promise<T>;

export function formatModePermissions(mode: number): {
  type: RemoteFileEntry['type'];
  permissions: string;
  modeOctal: string;
} {
  const fileTypeBits = mode & 0o170000;
  let typeChar = '-';
  let type: RemoteFileEntry['type'] = 'other';
  if (fileTypeBits === 0o040000) {
    typeChar = 'd';
    type = 'directory';
  } else if (fileTypeBits === 0o120000) {
    typeChar = 'l';
    type = 'symlink';
  } else if (fileTypeBits === 0o100000 || fileTypeBits === 0) {
    typeChar = '-';
    type = 'file';
  }

  const rwx = (bits: number, specialBit: number, specialChar: string, lowerChar: string) => {
    const r = bits & 4 ? 'r' : '-';
    const w = bits & 2 ? 'w' : '-';
    let x = bits & 1 ? 'x' : '-';
    if (specialBit) {
      x = bits & 1 ? lowerChar : specialChar;
    }
    return `${r}${w}${x}`;
  };

  const permissions =
    typeChar +
    rwx((mode >> 6) & 7, mode & 0o4000, 'S', 's') +
    rwx((mode >> 3) & 7, mode & 0o2000, 'S', 's') +
    rwx(mode & 7, mode & 0o1000, 'T', 't');

  return {
    type,
    permissions,
    modeOctal: `0${(mode & 0o7777).toString(8).padStart(3, '0')}`,
  };
}

export function parseOwnerGroupFromLongname(
  longname: string | undefined,
  uid: number,
  gid: number,
): { owner: string; group: string } {
  if (longname) {
    const parts = longname.trim().split(/\s+/);
    if (parts.length >= 4 && parts[2] && parts[3]) {
      return { owner: parts[2], group: parts[3] };
    }
  }
  return { owner: String(uid), group: String(gid) };
}

export const defaultSftpSessionRunner: SftpSessionRunner = async <T>(
  server: ServerConnectionInfo,
  auth: CredentialPlaintext,
  fn: (sftp: SftpClientLike) => Promise<T>,
): Promise<T> => {
  const client = new Client();

  try {
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      client.on('keyboard-interactive', (_name, _instr, _lang, _prompts, finish) => {
        if (auth.type === 'password') finish([auth.password]);
        else finish([]);
      });
      client.on('ready', () => {
        if (settled) return;
        settled = true;
        resolve();
      });
      client.on('error', (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });

      const cfg: ConnectConfig = {
        host: server.hostname,
        port: server.port,
        username: server.username || 'testuser',
        readyTimeout: 10_000,
        hostVerifier: (key: Buffer) => {
          if (!server.host_key_fingerprint) return true;
          const digest = crypto
            .createHash('sha256')
            .update(key)
            .digest('base64')
            .replace(/=+$/, '');
          return server.host_key_fingerprint === `SHA256:${digest}`;
        },
      };
      if (auth.type === 'password') {
        cfg.password = auth.password;
      } else {
        cfg.privateKey = Buffer.from(auth.privateKey, 'utf8');
        if (auth.passphrase) cfg.passphrase = auth.passphrase;
      }
      client.connect(cfg);
    });

    const sftp = await new Promise<SFTPWrapper>((resolve, reject) => {
      client.sftp((err, wrapper) => {
        if (err || !wrapper) reject(err ?? new Error('SFTP subsystem failed'));
        else resolve(wrapper);
      });
    });

    return await fn(sftp as unknown as SftpClientLike);
  } finally {
    client.end();
  }
};

export function createSftpRunner(
  credentials: CredentialsService,
  runner: SftpSessionRunner = defaultSftpSessionRunner,
) {
  return async function withSftp<T>(
    server: ServerConnectionInfo,
    fn: (sftp: SftpClientLike) => Promise<T>,
  ): Promise<T> {
    return credentials.useCredential(server.id, (auth) => runner(server, auth, fn));
  };
}

export function sftpReaddir(sftp: SftpClientLike, remotePath: string): Promise<SftpDirEntryLike[]> {
  return new Promise((resolve, reject) => {
    sftp.readdir(remotePath, (err, list) => (err ? reject(err) : resolve(list)));
  });
}

export function sftpStat(sftp: SftpClientLike, remotePath: string): Promise<SftpAttrsLike> {
  return new Promise((resolve, reject) => {
    sftp.stat(remotePath, (err, stats) => (err ? reject(err) : resolve(stats)));
  });
}

export function sftpLstat(sftp: SftpClientLike, remotePath: string): Promise<SftpAttrsLike> {
  return new Promise((resolve, reject) => {
    sftp.lstat(remotePath, (err, stats) => (err ? reject(err) : resolve(stats)));
  });
}

export function sftpMkdir(sftp: SftpClientLike, remotePath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.mkdir(remotePath, (err) => (err ? reject(err) : resolve()));
  });
}

export function sftpRename(sftp: SftpClientLike, src: string, dest: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.rename(src, dest, (err) => (err ? reject(err) : resolve()));
  });
}

export function sftpUnlink(sftp: SftpClientLike, remotePath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.unlink(remotePath, (err) => (err ? reject(err) : resolve()));
  });
}

export function sftpRmdir(sftp: SftpClientLike, remotePath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.rmdir(remotePath, (err) => (err ? reject(err) : resolve()));
  });
}

export async function sftpRemoveRecursive(sftp: SftpClientLike, remotePath: string): Promise<void> {
  const attrs = await sftpLstat(sftp, remotePath);
  const { type } = formatModePermissions(attrs.mode);
  if (type !== 'directory') {
    await sftpUnlink(sftp, remotePath);
    return;
  }
  const entries = await sftpReaddir(sftp, remotePath);
  for (const entry of entries) {
    if (entry.filename === '.' || entry.filename === '..') continue;
    const child = remotePath === '/' ? `/${entry.filename}` : `${remotePath}/${entry.filename}`;
    await sftpRemoveRecursive(sftp, child);
  }
  await sftpRmdir(sftp, remotePath);
}
