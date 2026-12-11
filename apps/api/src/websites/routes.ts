import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import type { CredentialsService } from '../credentials/credentials.js';
import type { ServerConnectionInfo } from '../files/sftp.js';
import { permissionsGuard, serverAccessGuard } from '../rbac/guard.js';
import {
  createSshCommandRunner,
  defaultSshCommandRunner,
  type SshCommandRunner,
} from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';
import {
  buildHostedWebsitesScanCommand,
  buildWebsiteProbeCommand,
  parseHostedWebsitesOutput,
  parseWebsiteProbeOutput,
} from './service.js';

export interface WebsiteRouteOptions {
  commandRunner?: SshCommandRunner;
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

function handleWebsiteError(error: unknown, reply: FastifyReply) {
  if (error instanceof CommandValidationError) {
    return reply.status(400).send({ error: error.message, code: error.code });
  }
  const err = error as Error & { statusCode?: number };
  const statusCode =
    typeof err?.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
      ? err.statusCode
      : 500;
  return reply.status(statusCode).send({ error: err?.message || 'Website scan failed' });
}

export function registerWebsiteRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
  options: WebsiteRouteOptions = {},
) {
  const runCommand = createSshCommandRunner(
    credentials,
    options.commandRunner ?? defaultSshCommandRunner,
  );

  app.get(
    '/servers/:id/websites',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, buildHostedWebsitesScanCommand(), 20_000);
        if (!res.stdout.includes('---NGINX---')) {
          return reply.status(502).send({
            error: res.stderr.trim() || 'Remote website scan command failed before returning data.',
          });
        }
        const websites = parseHostedWebsitesOutput(res.stdout, server.hostname);
        return reply.send({
          websites,
          summary: {
            total: websites.length,
            nginx: websites.filter((w) => w.webServer === 'nginx').length,
            apache: websites.filter((w) => w.webServer === 'apache').length,
            tomcat: websites.filter((w) => w.webServer === 'tomcat').length,
            appPorts: websites.filter((w) => w.webServer === 'app-port').length,
            ssl: websites.filter((w) => w.sslEnabled).length,
          },
          fetchedAt: new Date().toISOString(),
        });
      } catch (error) {
        return handleWebsiteError(error, reply);
      }
    },
  );

  app.post(
    '/servers/:id/websites/probe',
    { preHandler: [permissionsGuard(pool, 'servers.read'), serverAccessGuard(pool)] },
    async (request, reply) => {
      const user = request.serverAuth!;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z.object({ url: z.string() }).parse(request.body ?? {});

      let built: ReturnType<typeof buildWebsiteProbeCommand>;
      try {
        built = buildWebsiteProbeCommand(body.url);
      } catch (error) {
        return handleWebsiteError(error, reply);
      }

      const server = await loadServer(pool, user.tenantId, params.id);
      if (!server) return reply.status(404).send({ error: 'Server not found' });

      try {
        const res = await runCommand(server, built.command, 10_000);
        const status = parseWebsiteProbeOutput(res.stdout, res.stderr);
        return reply.send({ url: built.url, ...status });
      } catch (error) {
        return handleWebsiteError(error, reply);
      }
    },
  );
}
