import { Readable, Writable } from 'node:stream';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import {
  InvalidPathError,
  joinRemotePath,
  normalizeRemotePath,
  validateFileName,
} from '../files/paths.js';
import { registerFileRoutes } from '../files/routes.js';
import type { SftpAttrsLike, SftpClientLike, SftpDirEntryLike } from '../files/sftp.js';
import {
  TransferProgressBus,
  type TransferProgressEvent,
  registerTransfersWebSocketGateway,
} from '../files/ws.js';

interface MemNode {
  type: 'directory' | 'file';
  mode: number;
  uid: number;
  gid: number;
  owner: string;
  group: string;
  mtime: number;
  content: Buffer;
}

class InMemorySftpFs {
  private readonly nodes = new Map<string, MemNode>();
  private clock = 1_733_000_000;

  constructor() {
    this.nodes.set('/', {
      type: 'directory',
      mode: 0o040755,
      uid: 0,
      gid: 0,
      owner: 'root',
      group: 'root',
      mtime: this.clock,
      content: Buffer.alloc(0),
    });
    this.seedDir('/etc', 'root', 'root');
    this.seedDir('/var', 'root', 'root');
    this.seedDir('/var/log', 'syslog', 'adm');
    this.seedFile('/etc/nginx.conf', 'worker_processes auto;\n', 'root', 'root');
    this.seedFile('/var/log/app.log', 'started ok\n', 'ubuntu', 'ubuntu');
  }

  seedDir(dirPath: string, owner = 'ubuntu', group = 'ubuntu') {
    this.nodes.set(dirPath, {
      type: 'directory',
      mode: 0o040755,
      uid: owner === 'root' ? 0 : 1000,
      gid: group === 'root' ? 0 : 1000,
      owner,
      group,
      mtime: ++this.clock,
      content: Buffer.alloc(0),
    });
  }

  seedFile(filePath: string, body: string | Buffer, owner = 'ubuntu', group = 'ubuntu') {
    const content = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
    this.nodes.set(filePath, {
      type: 'file',
      mode: 0o100644,
      uid: owner === 'root' ? 0 : 1000,
      gid: group === 'root' ? 0 : 1000,
      owner,
      group,
      mtime: ++this.clock,
      content,
    });
  }

  getNode(p: string) {
    return this.nodes.get(p);
  }

  private makeAttrs(node: MemNode): SftpAttrsLike {
    return {
      mode: node.mode,
      uid: node.uid,
      gid: node.gid,
      size: node.type === 'directory' ? 4096 : node.content.length,
      atime: node.mtime,
      mtime: node.mtime,
    };
  }

  private parentOf(p: string): string {
    const idx = p.lastIndexOf('/');
    return idx <= 0 ? '/' : p.slice(0, idx);
  }

  createClient(): SftpClientLike {
    // eslint-disable-next-line @typescript-eslint/no-this-alias
    const fs = this;
    const enoent = (p: string) => Object.assign(new Error(`No such file: ${p}`), { code: 2 });

    return {
      readdir(dirPath, cb) {
        const node = fs.nodes.get(dirPath);
        if (!node || node.type !== 'directory') {
          cb(enoent(dirPath), []);
          return;
        }
        const prefix = dirPath === '/' ? '/' : `${dirPath}/`;
        const entries: SftpDirEntryLike[] = [];
        for (const [candidate, child] of fs.nodes.entries()) {
          if (candidate === dirPath || !candidate.startsWith(prefix)) continue;
          const rest = candidate.slice(prefix.length);
          if (!rest || rest.includes('/')) continue;
          const modePrefix = child.type === 'directory' ? 'drwxr-xr-x' : '-rw-r--r--';
          const size = child.type === 'directory' ? 4096 : child.content.length;
          entries.push({
            filename: rest,
            longname: `${modePrefix} 1 ${child.owner} ${child.group} ${size} Dec  2 10:00 ${rest}`,
            attrs: fs.makeAttrs(child),
          });
        }
        cb(null, entries);
      },
      stat(p, cb) {
        const node = fs.nodes.get(p);
        if (!node) {
          cb(enoent(p), undefined as unknown as SftpAttrsLike);
          return;
        }
        cb(null, fs.makeAttrs(node));
      },
      lstat(p, cb) {
        const node = fs.nodes.get(p);
        if (!node) {
          cb(enoent(p), undefined as unknown as SftpAttrsLike);
          return;
        }
        cb(null, fs.makeAttrs(node));
      },
      mkdir(p, cb) {
        if (fs.nodes.has(p)) {
          cb(new Error('File exists'));
          return;
        }
        const parent = fs.nodes.get(fs.parentOf(p));
        if (!parent || parent.type !== 'directory') {
          cb(enoent(p));
          return;
        }
        fs.seedDir(p, 'ubuntu', 'ubuntu');
        cb(null);
      },
      rename(src, dest, cb) {
        const node = fs.nodes.get(src);
        if (!node) {
          cb(enoent(src));
          return;
        }
        fs.nodes.delete(src);
        fs.nodes.set(dest, { ...node, mtime: ++fs.clock });
        if (node.type === 'directory') {
          const oldPrefix = `${src}/`;
          for (const [k, v] of [...fs.nodes.entries()]) {
            if (k.startsWith(oldPrefix)) {
              fs.nodes.delete(k);
              fs.nodes.set(`${dest}/${k.slice(oldPrefix.length)}`, v);
            }
          }
        }
        cb(null);
      },
      unlink(p, cb) {
        const node = fs.nodes.get(p);
        if (!node || node.type === 'directory') {
          cb(enoent(p));
          return;
        }
        fs.nodes.delete(p);
        cb(null);
      },
      rmdir(p, cb) {
        const node = fs.nodes.get(p);
        if (!node || node.type !== 'directory') {
          cb(enoent(p));
          return;
        }
        const prefix = `${p}/`;
        for (const key of fs.nodes.keys()) {
          if (key.startsWith(prefix)) {
            cb(new Error('Directory not empty'));
            return;
          }
        }
        fs.nodes.delete(p);
        cb(null);
      },
      createReadStream(p) {
        const node = fs.nodes.get(p);
        if (!node || node.type !== 'file') {
          return new Readable({
            read() {
              this.destroy(enoent(p));
            },
          });
        }
        const chunkSize = 32_768;
        let offset = 0;
        return new Readable({
          read() {
            if (offset >= node.content.length) {
              this.push(null);
              return;
            }
            const slice = node.content.subarray(offset, offset + chunkSize);
            offset += slice.length;
            this.push(slice);
          },
        });
      },
      createWriteStream(p) {
        const chunks: Buffer[] = [];
        return new Writable({
          write(chunk, _enc, cb) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            cb();
          },
          final(cb) {
            fs.seedFile(p, Buffer.concat(chunks), 'ubuntu', 'ubuntu');
            cb();
          },
        });
      },
    };
  }
}

function buildMultipartPayload(files: Array<{ name: string; filename: string; content: Buffer }>) {
  const boundary = '----ServerHubTestBoundary7d9f2a';
  const parts: Buffer[] = [];
  for (const file of files) {
    parts.push(
      Buffer.from(
        `--${boundary}\r\n` +
          `Content-Disposition: form-data; name="${file.name}"; filename="${file.filename}"\r\n` +
          `Content-Type: application/octet-stream\r\n\r\n`,
        'utf8',
      ),
    );
    parts.push(file.content);
    parts.push(Buffer.from('\r\n', 'utf8'));
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(parts),
  };
}

describe('SFTP files module, streaming transfers, editor conflicts, RBAC, and audit trail', () => {
  it('normalizes valid POSIX paths and rejects traversal, control chars, backslashes, and invalid filenames', () => {
    expect(normalizeRemotePath('/')).toBe('/');
    expect(normalizeRemotePath('/etc//nginx/')).toBe('/etc/nginx');
    expect(joinRemotePath('/etc', 'hosts')).toBe('/etc/hosts');
    expect(joinRemotePath('/', 'tmp')).toBe('/tmp');
    expect(validateFileName('nginx.conf')).toBe('nginx.conf');

    expect(() => normalizeRemotePath('../etc/passwd')).toThrow(InvalidPathError);
    expect(() => normalizeRemotePath('/etc/../shadow')).toThrow(InvalidPathError);
    expect(() => normalizeRemotePath('/etc/./hosts')).toThrow(InvalidPathError);
    expect(() => normalizeRemotePath('relative/path')).toThrow(InvalidPathError);
    expect(() => normalizeRemotePath('/etc\\hosts')).toThrow(InvalidPathError);
    expect(() => normalizeRemotePath('/etc/\x00passwd')).toThrow(InvalidPathError);
    expect(() => validateFileName('a/b')).toThrow(InvalidPathError);
    expect(() => validateFileName('..')).toThrow(InvalidPathError);
  });

  const tenantId = '00000000-0000-4000-8000-000000000010';
  const serverId = '00000000-0000-4000-8000-000000000021';
  const deniedServerId = '00000000-0000-4000-8000-000000000022';
  const operatorId = '00000000-0000-4000-8000-000000000002';
  const readonlyId = '00000000-0000-4000-8000-000000000003';

  async function createHarness() {
    const fs = new InMemorySftpFs();
    const auditLogs: Array<Record<string, unknown>> = [];

    const roleMap: Record<string, string[]> = {
      [operatorId]: [...(DEFAULT_ROLE_MATRIX.Operator ?? [])],
      [readonlyId]: [...(DEFAULT_ROLE_MATRIX['Read-only User'] ?? [])],
    };

    const fakeDbClient = {
      async query(sql: string, params: unknown[] = []) {
        if (sql.includes('SELECT entry_hash FROM audit_logs')) {
          const last = auditLogs[auditLogs.length - 1];
          return { rows: last ? [{ entry_hash: last.entry_hash }] : [] };
        }
        if (sql.includes('SELECT COALESCE(MAX(sequence_no), 0) + 1')) {
          return { rows: [{ sequence: auditLogs.length + 1 }] };
        }
        if (sql.includes('INSERT INTO audit_logs')) {
          auditLogs.push({
            tenant_id: params[0],
            actor_id: params[1],
            action: params[2],
            resource_type: params[3],
            resource_id: params[4],
            metadata: JSON.parse(String(params[5])),
            previous_hash: params[6],
            entry_hash: params[7],
            sequence_no: params[8],
          });
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };

    const mockPool = {
      connect: async () => fakeDbClient,
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('SELECT DISTINCT p.name')) {
          const uid = String(params[1]);
          return { rows: (roleMap[uid] ?? []).map((name) => ({ name })) };
        }
        if (sql.includes("p.name = 'servers.read'")) {
          const uid = String(params[1]);
          const perms = roleMap[uid] ?? [];
          return { rows: perms.includes('servers.read') ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('AND p.name = $3')) {
          const uid = String(params[1]);
          const perm = String(params[2]);
          const perms = roleMap[uid] ?? [];
          return { rows: perms.includes(perm) ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT 1 FROM servers WHERE tenant_id = $1 AND id = $2')) {
          const sid = String(params[1]);
          return { rows: sid === serverId || sid === deniedServerId ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (sql.includes('FROM server_permissions')) {
          const sid = String(params[2]);
          return { rows: sid === serverId ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('SELECT id, hostname, port, username, host_key_fingerprint')) {
          const sid = String(params[1]);
          if (sid !== serverId && sid !== deniedServerId) return { rows: [] };
          return {
            rows: [
              {
                id: sid,
                hostname: 'ubuntu-target',
                port: 22,
                username: 'ubuntu',
                host_key_fingerprint: null,
              },
            ],
          };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const fakeCredentials = {
      useCredential: async <T>(_sid: string, cb: (cred: CredentialPlaintext) => Promise<T>) =>
        cb({ type: 'password', password: 'secret-password' }),
    } as unknown as CredentialsService;

    const transferBus = new TransferProgressBus();
    const app = Fastify();
    app.addHook('onRequest', async (request, reply) => {
      const auth = request.headers.authorization;
      if (!auth?.startsWith('Bearer ')) {
        return reply.status(401).send({ error: 'Unauthorized' });
      }
      const verified = await verifyAccessToken(auth.slice(7));
      request.serverAuth = {
        id: String(verified.payload.sub),
        tenantId: String(verified.payload.tenantId),
        email: String(verified.payload.email ?? ''),
      };
    });
    await registerFileRoutes(app, mockPool, fakeCredentials, {
      maxUploadBytes: 150_000,
      maxEditBytes: 64_000,
      transferBus,
      sftpRunner: async (_server, _auth, fn) => fn(fs.createClient()),
    });
    const gateway = registerTransfersWebSocketGateway(app, mockPool, transferBus);
    await app.listen({ port: 0, host: '127.0.0.1' });
    const addr = app.server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected TCP port');

    return {
      fs,
      auditLogs,
      app,
      gateway,
      baseUrl: `http://127.0.0.1:${addr.port}`,
      wsBaseUrl: `ws://127.0.0.1:${addr.port}`,
    };
  }

  it('supports browsing, multi-file upload with /ws/transfers progress, download, edit with 409 conflict, mkdir, rename, delete token, RBAC, and audit logging', async () => {
    const h = await createHarness();
    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      // 1. Connect WebSocket to /ws/transfers for authorized server & verify forbidden server error
      const wsEvents: TransferProgressEvent[] = [];
      const ws = new WebSocket(`${h.wsBaseUrl}/ws/transfers?serverId=${serverId}`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve());
        ws.on('error', reject);
      });

      const deniedErrorPromise = new Promise<Record<string, unknown>>((resolve) => {
        ws.on('message', (raw) => {
          const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
          if (parsed.type === 'transfer_progress') {
            wsEvents.push(parsed as unknown as TransferProgressEvent);
          } else if (parsed.type === 'error' && parsed.serverId === deniedServerId) {
            resolve(parsed);
          }
        });
      });

      ws.send(JSON.stringify({ action: 'subscribe', serverId: deniedServerId }));
      const deniedMsg = await deniedErrorPromise;
      expect(deniedMsg.code).toBe('forbidden');

      // 2. Browse / and /etc and reject path traversal
      const listRes = await fetch(`${h.baseUrl}/servers/${serverId}/files?path=/etc`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as {
        path: string;
        entries: Array<{
          name: string;
          permissions: string;
          owner: string;
          group: string;
          size: number;
        }>;
      };
      expect(listJson.path).toBe('/etc');
      expect(listJson.entries[0]).toMatchObject({
        name: 'nginx.conf',
        permissions: '-rw-r--r--',
        owner: 'root',
        group: 'root',
        size: 23,
      });

      const traversalRes = await fetch(
        `${h.baseUrl}/servers/${serverId}/files?path=${encodeURIComponent('/etc/../root')}`,
        { headers: { Authorization: `Bearer ${opToken}` } },
      );
      expect(traversalRes.status).toBe(400);

      // 3. Create folder & multi-file upload (> 65 KiB to trigger running + completed progress frames)
      const mkdirRes = await fetch(`${h.baseUrl}/servers/${serverId}/files/mkdir`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ parentPath: '/var', name: 'uploads' }),
      });
      expect(mkdirRes.status).toBe(201);

      const largeBuf = Buffer.alloc(90_000, 'A');
      const smallBuf = Buffer.from('hello world\n', 'utf8');
      const multi = buildMultipartPayload([
        { name: 'files', filename: 'bundle.bin', content: largeBuf },
        { name: 'files', filename: 'notes.txt', content: smallBuf },
      ]);
      const uploadRes = await fetch(
        `${h.baseUrl}/servers/${serverId}/files/upload?path=/var/uploads&transferId=tr-batch-1`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${opToken}`,
            'Content-Type': multi.contentType,
          },
          body: multi.body,
        },
      );
      expect(uploadRes.status).toBe(201);
      const uploadJson = (await uploadRes.json()) as {
        uploaded: Array<{ name: string; path: string; size: number }>;
      };
      expect(uploadJson.uploaded.map((f) => [f.name, f.size])).toEqual([
        ['bundle.bin', 90_000],
        ['notes.txt', 12],
      ]);

      // Oversized upload rejected with 413
      const huge = buildMultipartPayload([
        { name: 'files', filename: 'too-big.bin', content: Buffer.alloc(200_000, 'Z') },
      ]);
      const hugeRes = await fetch(
        `${h.baseUrl}/servers/${serverId}/files/upload?path=/var/uploads`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${opToken}`,
            'Content-Type': huge.contentType,
          },
          body: huge.body,
        },
      );
      expect(hugeRes.status).toBe(413);

      // Wait briefly for WS frames to flush
      await new Promise((r) => setTimeout(r, 40));
      expect(
        wsEvents.some(
          (e) =>
            e.direction === 'upload' &&
            e.transferId === 'tr-batch-1:1' &&
            e.status === 'running' &&
            e.bytesTransferred >= 65_536,
        ),
      ).toBe(true);
      expect(
        wsEvents.some(
          (e) =>
            e.direction === 'upload' &&
            e.transferId === 'tr-batch-1:1' &&
            e.status === 'completed' &&
            e.percent === 100,
        ),
      ).toBe(true);

      // 4. Streaming download verifies payload & download WS completion event
      const dlRes = await fetch(
        `${h.baseUrl}/servers/${serverId}/files/download?path=/var/uploads/bundle.bin&transferId=dl-1`,
        { headers: { Authorization: `Bearer ${opToken}` } },
      );
      expect(dlRes.status).toBe(200);
      expect(dlRes.headers.get('content-disposition')).toContain('bundle.bin');
      const dlBuf = Buffer.from(await dlRes.arrayBuffer());
      expect(dlBuf.length).toBe(90_000);
      await new Promise((r) => setTimeout(r, 40));
      expect(
        wsEvents.some(
          (e) => e.direction === 'download' && e.transferId === 'dl-1' && e.status === 'completed',
        ),
      ).toBe(true);

      // 5. Text editor load, external conflict (409), and force overwrite
      const openRes = await fetch(
        `${h.baseUrl}/servers/${serverId}/files/content?path=/etc/nginx.conf`,
        { headers: { Authorization: `Bearer ${opToken}` } },
      );
      expect(openRes.status).toBe(200);
      const opened = (await openRes.json()) as { content: string; etag: string; mtime: number };
      expect(opened.content).toBe('worker_processes auto;\n');

      // Simulate concurrent external edit before operator saves
      h.fs.seedFile('/etc/nginx.conf', 'worker_processes 4;\n', 'root', 'root');

      const conflictRes = await fetch(`${h.baseUrl}/servers/${serverId}/files/content`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          path: '/etc/nginx.conf',
          content: 'worker_processes 2;\n',
          expectedEtag: opened.etag,
        }),
      });
      expect(conflictRes.status).toBe(409);
      const conflictBody = (await conflictRes.json()) as { code: string; currentContent: string };
      expect(conflictBody.code).toBe('conflict');
      expect(conflictBody.currentContent).toBe('worker_processes 4;\n');

      const forceRes = await fetch(`${h.baseUrl}/servers/${serverId}/files/content`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          path: '/etc/nginx.conf',
          content: 'worker_processes 2;\n',
          expectedEtag: opened.etag,
          force: true,
        }),
      });
      expect(forceRes.status).toBe(200);
      expect(h.fs.getNode('/etc/nginx.conf')?.content.toString('utf8')).toBe(
        'worker_processes 2;\n',
      );

      // 6. Rename and two-step confirmed delete
      const renameRes = await fetch(`${h.baseUrl}/servers/${serverId}/files/rename`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: '/var/uploads/notes.txt', newName: 'readme.txt' }),
      });
      expect(renameRes.status).toBe(200);
      expect(h.fs.getNode('/var/uploads/readme.txt')).toBeDefined();
      expect(h.fs.getNode('/var/uploads/notes.txt')).toBeUndefined();

      const badDeleteRes = await fetch(`${h.baseUrl}/servers/${serverId}/files`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          path: '/var/uploads/readme.txt',
          confirmToken: 'del_invalid_token_value',
        }),
      });
      expect(badDeleteRes.status).toBe(400);

      const tokRes = await fetch(`${h.baseUrl}/servers/${serverId}/files/delete-token`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: '/var/uploads' }),
      });
      expect(tokRes.status).toBe(200);
      const { confirmToken } = (await tokRes.json()) as { confirmToken: string };

      const delRes = await fetch(`${h.baseUrl}/servers/${serverId}/files`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: '/var/uploads', confirmToken }),
      });
      expect(delRes.status).toBe(200);
      expect(h.fs.getNode('/var/uploads')).toBeUndefined();

      // 7. RBAC: Read-only user can list and download, but gets 403 on write/delete operations
      const roList = await fetch(`${h.baseUrl}/servers/${serverId}/files?path=/etc`, {
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(roList.status).toBe(200);

      const roEdit = await fetch(`${h.baseUrl}/servers/${serverId}/files/content`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${roToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: '/etc/nginx.conf', content: 'hacked\n' }),
      });
      expect(roEdit.status).toBe(403);

      const roDeleteTok = await fetch(`${h.baseUrl}/servers/${serverId}/files/delete-token`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${roToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: '/etc/nginx.conf' }),
      });
      expect(roDeleteTok.status).toBe(403);

      // 8. Verify audit trail recorded every file operation
      const actions = h.auditLogs.map((entry) => entry.action);
      expect(actions).toEqual(
        expect.arrayContaining([
          'files.list',
          'files.mkdir',
          'files.upload',
          'files.download',
          'files.read',
          'files.edit',
          'files.rename',
          'files.delete',
        ]),
      );

      ws.close();
    } finally {
      await h.gateway.close();
      await h.app.close();
    }
  });
});
