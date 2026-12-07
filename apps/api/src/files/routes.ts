import crypto from 'node:crypto';
import path from 'node:path';
import { PassThrough, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import multipart from '@fastify/multipart';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import type { CredentialsService } from '../credentials/credentials.js';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import {
  InvalidPathError,
  joinRemotePath,
  normalizeRemotePath,
  validateFileName,
} from './paths.js';
import {
  createSftpRunner,
  defaultSftpSessionRunner,
  formatModePermissions,
  parseOwnerGroupFromLongname,
  sftpLstat,
  sftpMkdir,
  sftpReaddir,
  sftpRemoveRecursive,
  sftpRename,
  sftpStat,
  type RemoteFileEntry,
  type ServerConnectionInfo,
  type SftpClientLike,
  type SftpSessionRunner,
} from './sftp.js';
import type { TransferProgressBus } from './ws.js';

export interface FileRouteOptions {
  maxUploadBytes: number;
  maxEditBytes: number;
  transferBus: TransferProgressBus;
  sftpRunner?: SftpSessionRunner;
}

interface DeleteTokenRecord {
  tenantId: string;
  userId: string;
  serverId: string;
  path: string;
  expiresAt: number;
}

async function loadServer(
  pool: Pool,
  tenantId: string,
  serverId: string,
): Promise<ServerConnectionInfo | null> {
  const row = await pool.query(
    `SELECT id, hostname, port, username, host_key_fingerprint
     FROM servers
     WHERE tenant_id = $1 AND id = $2
     LIMIT 1`,
    [tenantId, serverId],
  );
  return (row.rows[0] as ServerConnectionInfo | undefined) ?? null;
}

function readSftpFileText(
  sftp: SftpClientLike,
  remotePath: string,
  maxBytes: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const stream = sftp.createReadStream(remotePath);
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    stream.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        settled = true;
        stream.destroy();
        reject(
          Object.assign(new Error(`File exceeds max edit limit (${maxBytes} bytes)`), {
            statusCode: 413,
          }),
        );
        return;
      }
      chunks.push(buf);
    });
    stream.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    stream.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });
  });
}

function writeSftpFileText(
  sftp: SftpClientLike,
  remotePath: string,
  content: Buffer,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const stream = sftp.createWriteStream(remotePath, { flags: 'w' });
    let settled = false;
    stream.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    stream.on('finish', () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    });
    stream.on('close', () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    });
    stream.end(content);
  });
}

export async function registerFileRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: FileRouteOptions,
) {
  await app.register(multipart, {
    limits: {
      fileSize: options.maxUploadBytes,
      files: 20,
    },
  });

  const withSftp = createSftpRunner(credentials, options.sftpRunner ?? defaultSftpSessionRunner);
  const deleteTokens = new Map<string, DeleteTokenRecord>();

  const handlePathError = (
    error: unknown,
    reply: { status: (code: number) => { send: (body: unknown) => unknown } },
  ) => {
    if (error instanceof InvalidPathError) {
      return reply.status(400).send({ error: error.message, code: 'invalid_path' });
    }
    const status = (error as { statusCode?: number }).statusCode;
    if (status) {
      return reply.status(status).send({ error: (error as Error).message });
    }
    const msg = error instanceof Error ? error.message : 'SFTP operation failed';
    if (msg.toLowerCase().includes('no such file')) {
      return reply.status(404).send({ error: 'Remote path not found' });
    }
    if (msg.toLowerCase().includes('permission denied')) {
      return reply.status(403).send({ error: 'Remote permission denied' });
    }
    return reply.status(502).send({ error: msg });
  };

  app.get(
    '/servers/:id/files',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z.object({ path: z.string().default('/') }).parse(request.query);

      let remotePath: string;
      try {
        remotePath = normalizeRemotePath(query.path);
      } catch (error) {
        return handlePathError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const entries = await withSftp(server, async (sftp) => {
          const list = await sftpReaddir(sftp, remotePath);
          const mapped: RemoteFileEntry[] = list
            .filter((item) => item.filename !== '.' && item.filename !== '..')
            .map((item) => {
              const { type, permissions, modeOctal } = formatModePermissions(item.attrs.mode);
              const { owner, group } = parseOwnerGroupFromLongname(
                item.longname,
                item.attrs.uid,
                item.attrs.gid,
              );
              const fullPath =
                remotePath === '/' ? `/${item.filename}` : `${remotePath}/${item.filename}`;
              return {
                name: item.filename,
                path: fullPath,
                type,
                size: Number(item.attrs.size ?? 0),
                permissions,
                modeOctal,
                owner,
                group,
                uid: item.attrs.uid,
                gid: item.attrs.gid,
                mtime: new Date((item.attrs.mtime ?? 0) * 1000).toISOString(),
              };
            })
            .sort((a, b) => {
              if (a.type === 'directory' && b.type !== 'directory') return -1;
              if (a.type !== 'directory' && b.type === 'directory') return 1;
              return a.name.localeCompare(b.name);
            });
          return mapped;
        });

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'files.list',
          resourceType: 'server_file',
          resourceId: `${params.id}:${remotePath}`,
          metadata: { serverId: params.id, path: remotePath, count: entries.length, status: 200 },
        }).catch(() => undefined);

        return reply.send({ path: remotePath, entries });
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );

  app.get(
    '/servers/:id/files/content',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z.object({ path: z.string().min(1) }).parse(request.query);

      let remotePath: string;
      try {
        remotePath = normalizeRemotePath(query.path);
      } catch (error) {
        return handlePathError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const result = await withSftp(server, async (sftp) => {
          const stats = await sftpStat(sftp, remotePath);
          const { type, permissions, modeOctal } = formatModePermissions(stats.mode);
          if (type === 'directory') {
            throw Object.assign(new Error('Cannot edit a directory'), { statusCode: 400 });
          }
          if (stats.size > options.maxEditBytes) {
            throw Object.assign(
              new Error(`File too large to edit (${stats.size} > ${options.maxEditBytes} bytes)`),
              { statusCode: 413 },
            );
          }
          const buf = await readSftpFileText(sftp, remotePath, options.maxEditBytes);
          const sample = buf.subarray(0, 8192);
          if (sample.includes(0)) {
            throw Object.assign(new Error('Binary files cannot be opened in the text editor'), {
              statusCode: 415,
            });
          }
          const content = buf.toString('utf8');
          const etag = crypto.createHash('sha256').update(buf).digest('hex');
          return {
            path: remotePath,
            content,
            size: buf.length,
            mtime: stats.mtime,
            etag,
            permissions,
            modeOctal,
          };
        });

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'files.read',
          resourceType: 'server_file',
          resourceId: `${params.id}:${remotePath}`,
          metadata: { serverId: params.id, path: remotePath, size: result.size, status: 200 },
        }).catch(() => undefined);

        return reply.send(result);
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );

  app.put(
    '/servers/:id/files/content',
    { preHandler: [permissionsGuard(pool, 'files.write'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          path: z.string().min(1),
          content: z.string(),
          expectedEtag: z.string().optional(),
          expectedMtime: z.number().optional(),
          force: z.boolean().default(false),
        })
        .parse(request.body);

      let remotePath: string;
      try {
        remotePath = normalizeRemotePath(body.path);
      } catch (error) {
        return handlePathError(error, reply);
      }

      const contentBuf = Buffer.from(body.content, 'utf8');
      if (contentBuf.length > options.maxEditBytes) {
        return reply
          .status(413)
          .send({ error: `Content exceeds max edit limit (${options.maxEditBytes} bytes)` });
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const outcome = await withSftp(server, async (sftp) => {
          if (
            !body.force &&
            (body.expectedEtag !== undefined || body.expectedMtime !== undefined)
          ) {
            let currentStats: Awaited<ReturnType<typeof sftpStat>> | null = null;
            try {
              currentStats = await sftpStat(sftp, remotePath);
            } catch {
              currentStats = null;
            }
            if (currentStats) {
              const currentBuf = await readSftpFileText(sftp, remotePath, options.maxEditBytes);
              const currentEtag = crypto.createHash('sha256').update(currentBuf).digest('hex');
              if (
                (body.expectedEtag !== undefined && currentEtag !== body.expectedEtag) ||
                (body.expectedMtime !== undefined &&
                  body.expectedEtag === undefined &&
                  currentStats.mtime !== body.expectedMtime)
              ) {
                return {
                  conflict: true as const,
                  currentEtag,
                  currentMtime: currentStats.mtime,
                  currentContent: currentBuf.toString('utf8'),
                };
              }
            }
          }

          await writeSftpFileText(sftp, remotePath, contentBuf);
          const updatedStats = await sftpStat(sftp, remotePath);
          const etag = crypto.createHash('sha256').update(contentBuf).digest('hex');
          return {
            conflict: false as const,
            path: remotePath,
            size: contentBuf.length,
            mtime: updatedStats.mtime,
            etag,
          };
        });

        if (outcome.conflict) {
          return reply.status(409).send({
            error: 'File was modified remotely since it was opened',
            code: 'conflict',
            currentEtag: outcome.currentEtag,
            currentMtime: outcome.currentMtime,
            currentContent: outcome.currentContent,
          });
        }

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'files.edit',
          resourceType: 'server_file',
          resourceId: `${params.id}:${remotePath}`,
          metadata: {
            serverId: params.id,
            path: remotePath,
            size: outcome.size,
            forced: body.force,
            status: 200,
          },
        }).catch(() => undefined);

        return reply.send({ ok: true, ...outcome });
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );

  app.get(
    '/servers/:id/files/download',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({ path: z.string().min(1), transferId: z.string().optional() })
        .parse(request.query);

      let remotePath: string;
      try {
        remotePath = normalizeRemotePath(query.path);
      } catch (error) {
        return handlePathError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const transferId = query.transferId || crypto.randomUUID();
      const filename = path.posix.basename(remotePath) || 'download';

      try {
        let totalDownloaded = 0;
        await withSftp(server, async (sftp) => {
          const stats = await sftpStat(sftp, remotePath);
          const { type } = formatModePermissions(stats.mode);
          if (type === 'directory') {
            throw Object.assign(new Error('Cannot download a directory directly'), {
              statusCode: 400,
            });
          }
          const totalBytes = Number(stats.size ?? 0);
          const readStream = sftp.createReadStream(remotePath);
          const pass = new PassThrough();

          let lastEmitted = 0;
          const emitProgress = (status: 'running' | 'completed' | 'failed', errMsg?: string) => {
            options.transferBus.publish({
              type: 'transfer_progress',
              transferId,
              serverId: params.id,
              tenantId: user.tenantId,
              direction: 'download',
              filename,
              path: remotePath,
              status,
              bytesTransferred: totalDownloaded,
              totalBytes,
              percent:
                totalBytes > 0
                  ? Math.min(100, Math.round((totalDownloaded / totalBytes) * 100))
                  : 100,
              error: errMsg,
              timestamp: new Date().toISOString(),
            });
          };

          const counter = new Transform({
            transform(chunk: Buffer, _enc, cb) {
              totalDownloaded += chunk.length;
              if (totalDownloaded - lastEmitted >= 65_536) {
                lastEmitted = totalDownloaded;
                emitProgress('running');
              }
              cb(null, chunk);
            },
          });

          reply.raw.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Disposition': `attachment; filename="${filename.replace(/"/g, '')}"`,
            ...(totalBytes > 0 ? { 'Content-Length': String(totalBytes) } : {}),
            'X-Transfer-Id': transferId,
          });

          const pipePromise = pipeline(readStream, counter, pass);
          pass.pipe(reply.raw);
          try {
            await pipePromise;
            emitProgress('completed');
          } catch (err) {
            emitProgress('failed', err instanceof Error ? err.message : 'Download failed');
            throw err;
          }
        });

        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'files.download',
          resourceType: 'server_file',
          resourceId: `${params.id}:${remotePath}`,
          metadata: {
            serverId: params.id,
            path: remotePath,
            bytes: totalDownloaded,
            transferId,
            status: 200,
          },
        }).catch(() => undefined);

        return reply.hijack();
      } catch (error) {
        if (!reply.raw.headersSent) {
          return handlePathError(error, reply);
        }
        return reply;
      }
    },
  );

  app.post(
    '/servers/:id/files/upload',
    { preHandler: [permissionsGuard(pool, 'files.write'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const query = z
        .object({
          path: z.string().default('/'),
          transferId: z.string().optional(),
        })
        .parse(request.query);

      let targetDir: string;
      try {
        targetDir = normalizeRemotePath(query.path);
      } catch (error) {
        return handlePathError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      const uploaded: Array<{ name: string; path: string; size: number; transferId: string }> = [];
      try {
        await withSftp(server, async (sftp) => {
          const dirStats = await sftpStat(sftp, targetDir);
          if (formatModePermissions(dirStats.mode).type !== 'directory') {
            throw Object.assign(new Error('Target path is not a directory'), { statusCode: 400 });
          }

          let fileIndex = 0;
          for await (const part of request.parts()) {
            if (part.type !== 'file') continue;
            fileIndex += 1;
            const safeName = validateFileName(
              path.posix.basename(part.filename || `upload-${fileIndex}`),
            );
            const destPath = joinRemotePath(targetDir, safeName);
            const transferId = query.transferId
              ? `${query.transferId}:${fileIndex}`
              : crypto.randomUUID();

            let bytesTransferred = 0;
            let lastEmitted = 0;
            const emitProgress = (status: 'running' | 'completed' | 'failed', errMsg?: string) => {
              options.transferBus.publish({
                type: 'transfer_progress',
                transferId,
                serverId: params.id,
                tenantId: user.tenantId,
                direction: 'upload',
                filename: safeName,
                path: destPath,
                status,
                bytesTransferred,
                totalBytes: null,
                percent: status === 'completed' ? 100 : null,
                error: errMsg,
                timestamp: new Date().toISOString(),
              });
            };

            const limiter = new Transform({
              transform(chunk: Buffer, _enc, cb) {
                bytesTransferred += chunk.length;
                if (bytesTransferred > options.maxUploadBytes) {
                  cb(
                    Object.assign(
                      new Error(
                        `File exceeds maximum upload size (${options.maxUploadBytes} bytes)`,
                      ),
                      { statusCode: 413 },
                    ),
                  );
                  return;
                }
                if (bytesTransferred - lastEmitted >= 65_536) {
                  lastEmitted = bytesTransferred;
                  emitProgress('running');
                }
                cb(null, chunk);
              },
            });

            const writeStream = sftp.createWriteStream(destPath, { flags: 'w' });
            try {
              await pipeline(part.file, limiter, writeStream);
              emitProgress('completed');
              uploaded.push({ name: safeName, path: destPath, size: bytesTransferred, transferId });
            } catch (err) {
              emitProgress('failed', err instanceof Error ? err.message : 'Upload failed');
              throw err;
            }
          }
        });

        for (const item of uploaded) {
          await appendAuditLog(pool, {
            tenantId: user.tenantId,
            actorId: user.id,
            action: 'files.upload',
            resourceType: 'server_file',
            resourceId: `${params.id}:${item.path}`,
            metadata: {
              serverId: params.id,
              path: item.path,
              size: item.size,
              transferId: item.transferId,
              status: 201,
            },
          }).catch(() => undefined);
        }

        return reply.status(201).send({ uploaded });
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );

  app.post(
    '/servers/:id/files/mkdir',
    { preHandler: [permissionsGuard(pool, 'files.write'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          parentPath: z.string().default('/'),
          name: z.string().min(1),
        })
        .parse(request.body);

      let targetPath: string;
      try {
        targetPath = joinRemotePath(body.parentPath, body.name);
      } catch (error) {
        return handlePathError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        await withSftp(server, (sftp) => sftpMkdir(sftp, targetPath));
        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'files.mkdir',
          resourceType: 'server_file',
          resourceId: `${params.id}:${targetPath}`,
          metadata: { serverId: params.id, path: targetPath, status: 201 },
        }).catch(() => undefined);
        return reply.status(201).send({ ok: true, path: targetPath });
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );

  app.post(
    '/servers/:id/files/rename',
    { preHandler: [permissionsGuard(pool, 'files.write'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .object({
          path: z.string().min(1),
          newName: z.string().min(1),
        })
        .parse(request.body);

      let oldPath: string;
      let newPath: string;
      try {
        oldPath = normalizeRemotePath(body.path);
        if (oldPath === '/') {
          throw new InvalidPathError('Cannot rename root directory');
        }
        const parent = path.posix.dirname(oldPath) || '/';
        newPath = joinRemotePath(parent, body.newName);
      } catch (error) {
        return handlePathError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        await withSftp(server, (sftp) => sftpRename(sftp, oldPath, newPath));
        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'files.rename',
          resourceType: 'server_file',
          resourceId: `${params.id}:${newPath}`,
          metadata: { serverId: params.id, oldPath, newPath, status: 200 },
        }).catch(() => undefined);
        return reply.send({ ok: true, oldPath, newPath });
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );

  app.post(
    '/servers/:id/files/delete-token',
    { preHandler: [permissionsGuard(pool, 'files.delete'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z.object({ path: z.string().min(1) }).parse(request.body);

      let remotePath: string;
      try {
        remotePath = normalizeRemotePath(body.path);
        if (remotePath === '/') {
          throw new InvalidPathError('Cannot delete root directory');
        }
      } catch (error) {
        return handlePathError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const info = await withSftp(server, async (sftp) => {
          const stats = await sftpLstat(sftp, remotePath);
          const { type } = formatModePermissions(stats.mode);
          return { type, size: Number(stats.size ?? 0) };
        });

        const confirmToken = `del_${crypto.randomBytes(24).toString('base64url')}`;
        const expiresAt = Date.now() + 5 * 60_000;
        deleteTokens.set(confirmToken, {
          tenantId: user.tenantId,
          userId: user.id,
          serverId: params.id,
          path: remotePath,
          expiresAt,
        });

        return reply.send({
          confirmToken,
          expiresAt: new Date(expiresAt).toISOString(),
          path: remotePath,
          type: info.type,
          size: info.size,
        });
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );

  app.delete(
    '/servers/:id/files',
    { preHandler: [permissionsGuard(pool, 'files.delete'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const payload = z
        .object({
          path: z.string().min(1),
          confirmToken: z.string().min(10),
        })
        .parse(request.body ?? request.query);

      let remotePath: string;
      try {
        remotePath = normalizeRemotePath(payload.path);
        if (remotePath === '/') {
          throw new InvalidPathError('Cannot delete root directory');
        }
      } catch (error) {
        return handlePathError(error, reply);
      }

      const record = deleteTokens.get(payload.confirmToken);
      if (
        !record ||
        record.expiresAt < Date.now() ||
        record.tenantId !== user.tenantId ||
        record.userId !== user.id ||
        record.serverId !== params.id ||
        record.path !== remotePath
      ) {
        return reply
          .status(400)
          .send({ error: 'Invalid or expired delete confirmation token', code: 'invalid_token' });
      }
      deleteTokens.delete(payload.confirmToken);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        await withSftp(server, (sftp) => sftpRemoveRecursive(sftp, remotePath));
        await appendAuditLog(pool, {
          tenantId: user.tenantId,
          actorId: user.id,
          action: 'files.delete',
          resourceType: 'server_file',
          resourceId: `${params.id}:${remotePath}`,
          metadata: { serverId: params.id, path: remotePath, status: 200 },
        }).catch(() => undefined);

        return reply.send({ ok: true, deleted: remotePath });
      } catch (error) {
        return handlePathError(error, reply);
      }
    },
  );
}
