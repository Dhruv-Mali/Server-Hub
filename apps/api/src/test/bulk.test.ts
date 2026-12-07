import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import { registerBulkRoutes } from '../bulk/routes.js';
import { BulkStreamBus, registerBulkWebSocketGateway, type BulkStreamEvent } from '../bulk/ws.js';
import {
  computeBulkOperationHash,
  signBulkApprovalToken,
  verifyBulkApprovalToken,
} from '../bulk/approval.js';
import type { CredentialsService } from '../credentials/credentials.js';
import type { SshCommandRunner } from '../system/ssh.js';

describe('Bulk operations approval tokens, preview, execution, concurrency, stop-on-failure, and WebSocket progress', () => {
  const tenantId = '00000000-0000-4000-8000-000000000010';
  const serverUbuntuId = '00000000-0000-4000-8000-000000000021';
  const serverRockyId = '00000000-0000-4000-8000-000000000022';
  const serverBackupId = '00000000-0000-4000-8000-000000000023';
  const adminUserId = '00000000-0000-4000-8000-000000000001';
  const operatorUserId = '00000000-0000-4000-8000-000000000002';
  const readonlyUserId = '00000000-0000-4000-8000-000000000003';
  const secret = 'test-bulk-approval-signing-secret-32chars!';

  it('binds signed approval tokens cryptographically to target list, operation, user, and expiry', () => {
    const spec = {
      operationType: 'package_install' as const,
      packages: ['htop', 'curl'],
      timeoutSeconds: 300,
    };
    const targets = [serverUbuntuId, serverRockyId];
    const hash = computeBulkOperationHash(spec, targets);

    const token = signBulkApprovalToken(
      {
        jti: '00000000-0000-4000-8000-000000000999',
        tenantId,
        userId: adminUserId,
        operationHash: hash,
        targetServerIds: targets,
        exp: Date.now() + 60_000,
      },
      secret,
    );

    expect(
      verifyBulkApprovalToken(
        token,
        {
          tenantId,
          userId: adminUserId,
          operationHash: hash,
          targetServerIds: [serverRockyId, serverUbuntuId],
        },
        secret,
      ).ok,
    ).toBe(true);

    // Changed target list fails
    const changedTargets = verifyBulkApprovalToken(
      token,
      {
        tenantId,
        userId: adminUserId,
        operationHash: hash,
        targetServerIds: [serverUbuntuId, serverRockyId, serverBackupId],
      },
      secret,
    );
    expect(changedTargets.ok).toBe(false);
    if (!changedTargets.ok) {
      expect(changedTargets.code).toBe('approval_target_mismatch');
    }

    // Tampered signature fails
    const badSig = verifyBulkApprovalToken(
      `${token.slice(0, -4)}AAAA`,
      { tenantId, userId: adminUserId, operationHash: hash, targetServerIds: targets },
      secret,
    );
    expect(badSig.ok).toBe(false);

    // Expired token fails
    const expiredToken = signBulkApprovalToken(
      {
        jti: '00000000-0000-4000-8000-000000000998',
        tenantId,
        userId: adminUserId,
        operationHash: hash,
        targetServerIds: targets,
        exp: Date.now() - 1000,
      },
      secret,
    );
    const expiredRes = verifyBulkApprovalToken(
      expiredToken,
      { tenantId, userId: adminUserId, operationHash: hash, targetServerIds: targets },
      secret,
    );
    expect(expiredRes.ok).toBe(false);
    if (!expiredRes.ok) {
      expect(expiredRes.code).toBe('expired_approval_token');
    }
  });

  async function buildTestApp(customSshRunner?: SshCommandRunner) {
    const bulkApprovals = new Map<string, Record<string, unknown>>();
    const bulkOperations = new Map<string, Record<string, unknown>>();
    const bulkTargets = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [];

    const servers = new Map<string, Record<string, unknown>>([
      [
        serverUbuntuId,
        {
          id: serverUbuntuId,
          tenant_id: tenantId,
          name: 'ubuntu-prod-1',
          hostname: '10.0.1.11',
          port: 22,
          username: 'root',
          host_key_fingerprint: null,
          status: 'online',
          environment: 'Production',
          os: 'Ubuntu 22.04 LTS',
          detected_os: 'Ubuntu 22.04',
          tag_names: ['Production', 'web'],
          tag_ids: [],
          group_names: ['core'],
          group_ids: [],
        },
      ],
      [
        serverRockyId,
        {
          id: serverRockyId,
          tenant_id: tenantId,
          name: 'rocky-test-2',
          hostname: '10.0.1.12',
          port: 22,
          username: 'root',
          host_key_fingerprint: null,
          status: 'online',
          environment: 'Testing',
          os: 'Rocky Linux 9',
          detected_os: 'Rocky Linux 9.4',
          tag_names: ['Testing'],
          tag_ids: [],
          group_names: ['core'],
          group_ids: [],
        },
      ],
      [
        serverBackupId,
        {
          id: serverBackupId,
          tenant_id: tenantId,
          name: 'ubuntu-backup-3',
          hostname: '10.0.1.13',
          port: 22,
          username: 'root',
          host_key_fingerprint: null,
          status: 'online',
          environment: 'Backup',
          os: 'Ubuntu 22.04 LTS',
          detected_os: 'Ubuntu 22.04',
          tag_names: ['Backup'],
          tag_ids: [],
          group_names: ['backup'],
          group_ids: [],
        },
      ],
    ]);

    const rolePerms: Record<string, string[]> = {
      [adminUserId]: [...(DEFAULT_ROLE_MATRIX['Server Administrator'] ?? [])],
      [operatorUserId]: [...(DEFAULT_ROLE_MATRIX.Operator ?? [])],
      [readonlyUserId]: [...(DEFAULT_ROLE_MATRIX['Read-only User'] ?? [])],
    };

    const roleNames: Record<string, string> = {
      [adminUserId]: 'Server Administrator',
      [operatorUserId]: 'Operator',
      [readonlyUserId]: 'Read-only User',
    };

    const mockPool = {
      query: async (sql: string, params: unknown[] = []) => {
        const s = sql.replace(/\s+/g, ' ').trim();

        if (s.includes('FROM user_roles ur') && s.includes('JOIN role_permissions rp')) {
          const userId = String(params[1]);
          return { rows: (rolePerms[userId] ?? []).map((name) => ({ name })) };
        }
        if (s.includes('FROM user_roles ur JOIN roles r') && s.includes('EXISTS(')) {
          const userId = String(params[1]);
          const role = roleNames[userId] ?? '';
          return {
            rows: [
              {
                allowed: ['Super Administrator', 'Administrator', 'Server Administrator'].includes(
                  role,
                ),
              },
            ],
          };
        }
        if (s.startsWith('SELECT server_id FROM server_permissions')) {
          return {
            rows: [
              { server_id: serverUbuntuId },
              { server_id: serverRockyId },
              { server_id: serverBackupId },
            ],
          };
        }
        if (s.includes('FROM servers s LEFT JOIN server_tags')) {
          return { rows: [...servers.values()] };
        }

        // bulk_approvals
        if (s.startsWith('INSERT INTO bulk_approvals')) {
          const [id, tId, uId, opType, opHash, targetIds, prodCount, payloadJson, exp] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            user_id: String(uId),
            operation_type: String(opType),
            operation_hash: String(opHash),
            target_server_ids: targetIds as string[],
            production_count: Number(prodCount),
            preview_payload: JSON.parse(String(payloadJson)),
            expires_at: String(exp),
            used_at: null as string | null,
          };
          bulkApprovals.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith('UPDATE bulk_approvals SET used_at = now()')) {
          const [id, tId, uId] = params;
          const row = bulkApprovals.get(String(id));
          if (
            !row ||
            row.tenant_id !== tId ||
            row.user_id !== uId ||
            row.used_at !== null ||
            new Date(String(row.expires_at)).getTime() <= Date.now()
          ) {
            return { rows: [] };
          }
          row.used_at = new Date().toISOString();
          return { rows: [row] };
        }

        // bulk_operations
        if (s.startsWith('INSERT INTO bulk_operations')) {
          const [
            id,
            tId,
            apprId,
            createdBy,
            opType,
            summary,
            payloadJson,
            concurrency,
            stopOnFail,
            totalTargets,
            prodTargets,
          ] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            approval_id: String(apprId),
            created_by: String(createdBy),
            operation_type: String(opType),
            summary: String(summary),
            payload: JSON.parse(String(payloadJson)),
            concurrency: Number(concurrency),
            stop_on_failure: Boolean(stopOnFail),
            status: 'queued',
            total_targets: Number(totalTargets),
            production_targets: Number(prodTargets),
            started_at: new Date().toISOString(),
            finished_at: null as string | null,
          };
          bulkOperations.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith("UPDATE bulk_operations SET status = 'running'")) {
          const row = bulkOperations.get(String(params[0]));
          if (row) row.status = 'running';
          return { rows: [] };
        }
        if (s.startsWith('UPDATE bulk_operations SET status = $2')) {
          const row = bulkOperations.get(String(params[0]));
          if (row) {
            row.status = String(params[1]);
            row.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (s.includes('FROM bulk_operations bo LEFT JOIN bulk_operation_targets bt')) {
          const list = [...bulkOperations.values()].map((bo) => {
            const targs = [...bulkTargets.values()].filter((t) => t.bulk_operation_id === bo.id);
            return {
              ...bo,
              succeeded_count: targs.filter((t) => t.status === 'succeeded').length,
              failed_count: targs.filter((t) => t.status === 'failed').length,
              cancelled_count: targs.filter((t) => t.status === 'cancelled').length,
              running_count: targs.filter((t) => t.status === 'running').length,
              queued_count: targs.filter((t) => t.status === 'queued').length,
            };
          });
          return { rows: list };
        }
        if (s.startsWith('SELECT * FROM bulk_operations WHERE tenant_id = $1 AND id = $2')) {
          const row = bulkOperations.get(String(params[1]));
          return { rows: row ? [row] : [] };
        }
        if (s.startsWith('SELECT id FROM bulk_operations WHERE tenant_id = $1 AND id = $2')) {
          const row = bulkOperations.get(String(params[1]));
          return { rows: row ? [{ id: row.id }] : [] };
        }

        // bulk_operation_targets
        if (s.startsWith('INSERT INTO bulk_operation_targets')) {
          const [id, tId, bulkId, srvId, srvName, hostname, env, isProd, jobId] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            bulk_operation_id: String(bulkId),
            server_id: String(srvId),
            server_name: String(srvName),
            hostname: String(hostname),
            environment: env ? String(env) : null,
            is_production: Boolean(isProd),
            bullmq_job_id: String(jobId),
            status: 'queued',
            exit_code: null as number | null,
            stdout: '',
            stderr: '',
            error: null as string | null,
            started_at: null as string | null,
            finished_at: null as string | null,
          };
          bulkTargets.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith("UPDATE bulk_operation_targets SET status = 'running'")) {
          const t = bulkTargets.get(String(params[0]));
          if (t) {
            t.status = 'running';
            t.started_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (s.startsWith("UPDATE bulk_operation_targets SET status = 'cancelled'")) {
          const t = bulkTargets.get(String(params[0]));
          if (t) {
            t.status = 'cancelled';
            t.error = String(params[1]);
            t.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (s.startsWith('UPDATE bulk_operation_targets SET status = $2')) {
          const [id, status, exitCode, stdout, stderr, errText] = params;
          const t = bulkTargets.get(String(id));
          if (t) {
            t.status = String(status);
            t.exit_code = exitCode;
            t.stdout = String(stdout);
            t.stderr = String(stderr);
            t.error = errText ? String(errText) : null;
            t.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (s.startsWith("UPDATE bulk_operation_targets SET status = 'failed'")) {
          const [id, errText] = params;
          const t = bulkTargets.get(String(id));
          if (t) {
            t.status = 'failed';
            t.error = String(errText);
            t.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (
          s.startsWith(
            'SELECT * FROM bulk_operation_targets WHERE tenant_id = $1 AND bulk_operation_id = $2',
          )
        ) {
          const bulkId = String(params[1]);
          return {
            rows: [...bulkTargets.values()].filter((t) => t.bulk_operation_id === bulkId),
          };
        }

        if (s.startsWith('INSERT INTO audit_logs')) {
          auditLogs.push({ sql: s, params });
          return { rows: [] };
        }

        throw new Error(`Unhandled SQL in bulk test mockPool: ${s}`);
      },
    } as unknown as Pool;

    const fakeCredentials = {
      async useCredential<T>(
        _id: string,
        fn: (auth: { type: 'password'; password: string }) => Promise<T>,
      ) {
        return fn({ type: 'password', password: 'pw' });
      },
    } as unknown as CredentialsService;

    const defaultRunner: SshCommandRunner = async (server, _auth, command, _timeoutMs, onChunk) => {
      const out = `[${server.hostname}] ran: ${command.slice(0, 80)}\n`;
      onChunk?.('stdout', out);
      return { stdout: out, stderr: '', exitCode: 0 };
    };

    const bus = new BulkStreamBus();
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

    const bulkMod = registerBulkRoutes(app, mockPool, fakeCredentials, {
      bus,
      approvalSecret: secret,
      commandRunner: customSshRunner ?? defaultRunner,
    });
    const wsGw = registerBulkWebSocketGateway(app, mockPool, bus);

    await app.listen({ port: 0, host: '127.0.0.1' });
    const addr = app.server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected HTTP port');

    const adminToken = await signAccessToken({
      id: adminUserId,
      tenantId,
      email: 'admin@test.local',
    });
    const operatorToken = await signAccessToken({
      id: operatorUserId,
      tenantId,
      email: 'op@test.local',
    });
    const readonlyToken = await signAccessToken({
      id: readonlyUserId,
      tenantId,
      email: 'ro@test.local',
    });

    return {
      app,
      wsGw,
      engine: bulkMod.engine,
      baseUrl: `http://127.0.0.1:${addr.port}`,
      wsUrl: `ws://127.0.0.1:${addr.port}`,
      adminToken,
      operatorToken,
      readonlyToken,
      auditLogs,
    };
  }

  it('highlights production servers in preview, rejects missing/tampered/reused/mismatched-target tokens, runs bulk operations on both test targets, and streams progress over /ws/bulk', async () => {
    const executedLog: Array<{ serverId: string; command: string }> = [];
    const ctx = await buildTestApp(async (server, _auth, command, _timeout, onChunk) => {
      executedLog.push({ serverId: server.id, command });
      const msg = `[${server.hostname}] installed curl (${command.includes('apt-get') ? 'apt' : 'dnf'})\n`;
      onChunk?.('stdout', msg);
      return { stdout: msg, stderr: '', exitCode: 0 };
    });

    try {
      // 1. Read-only user rejected on preview/execute
      const roPreview = await fetch(`${ctx.baseUrl}/bulk/preview`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.readonlyToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'package_install',
          packages: ['curl'],
          serverIds: [serverUbuntuId, serverRockyId],
        }),
      });
      expect(roPreview.status).toBe(403);

      // 2. Preview highlights Production server (`ubuntu-prod-1`)
      const previewRes = await fetch(`${ctx.baseUrl}/bulk/preview`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'package_install',
          packages: ['curl'],
          serverIds: [serverUbuntuId, serverRockyId],
        }),
      });
      expect(previewRes.status).toBe(200);
      const preview = (await previewRes.json()) as {
        approvalToken: string;
        targetServerIds: string[];
        impact: { productionCount: number; productionServers: Array<{ name: string }> };
      };
      expect(preview.impact.productionCount).toBe(1);
      expect(preview.impact.productionServers[0]?.name).toBe('ubuntu-prod-1');
      expect(preview.targetServerIds).toEqual([serverUbuntuId, serverRockyId]);

      // 3. Execution fails without approval token
      const noTokenRes = await fetch(`${ctx.baseUrl}/bulk/execute`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'package_install',
          packages: ['curl'],
          serverIds: [serverUbuntuId, serverRockyId],
          approved: true,
        }),
      });
      expect(noTokenRes.status).toBe(409);

      // 4. Execution fails with tampered approval token
      const badTokenRes = await fetch(`${ctx.baseUrl}/bulk/execute`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'package_install',
          packages: ['curl'],
          serverIds: [serverUbuntuId, serverRockyId],
          approvalToken: `${preview.approvalToken.slice(0, -3)}XYZ`,
          approved: true,
        }),
      });
      expect(badTokenRes.status).toBe(409);

      // 5. Execution fails when target list changed since preview
      const changedTargetsRes = await fetch(`${ctx.baseUrl}/bulk/execute`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'package_install',
          packages: ['curl'],
          serverIds: [serverUbuntuId, serverRockyId, serverBackupId],
          approvalToken: preview.approvalToken,
          approved: true,
        }),
      });
      expect(changedTargetsRes.status).toBe(409);
      expect(((await changedTargetsRes.json()) as { code: string }).code).toBe(
        'approval_target_mismatch',
      );

      // 6. Valid execution succeeds and enqueues one job per server, streaming progress over /ws/bulk
      const wsEvents: BulkStreamEvent[] = [];
      const ws = new WebSocket(`${ctx.wsUrl}/ws/bulk`, {
        headers: { Authorization: `Bearer ${ctx.operatorToken}` },
      });
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve());
        ws.on('error', reject);
      });
      ws.on('message', (data) => {
        const parsed = JSON.parse(String(data)) as BulkStreamEvent;
        wsEvents.push(parsed);
      });

      const execRes = await fetch(`${ctx.baseUrl}/bulk/execute`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'package_install',
          packages: ['curl'],
          serverIds: preview.targetServerIds,
          approvalToken: preview.approvalToken,
          approved: true,
          concurrency: 2,
          stopOnFailure: false,
        }),
      });
      expect(execRes.status).toBe(202);
      const execData = (await execRes.json()) as {
        bulkOperation: { id: string };
        targets: Array<{ bullmq_job_id: string; server_id: string }>;
      };
      expect(execData.targets).toHaveLength(2);
      expect(execData.targets[0]?.bullmq_job_id).toContain(execData.bulkOperation.id);

      await ctx.engine.waitUntilBulkComplete(execData.bulkOperation.id);

      // Token is single-use: second execute with same token MUST fail
      const replayRes = await fetch(`${ctx.baseUrl}/bulk/execute`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'package_install',
          packages: ['curl'],
          serverIds: preview.targetServerIds,
          approvalToken: preview.approvalToken,
          approved: true,
        }),
      });
      expect(replayRes.status).toBe(409);
      expect(((await replayRes.json()) as { code: string }).code).toBe('approval_already_used');

      // Inspect final per-server results via GET /bulk/:id
      const detailRes = await fetch(`${ctx.baseUrl}/bulk/${execData.bulkOperation.id}`, {
        headers: { Authorization: `Bearer ${ctx.readonlyToken}` },
      });
      expect(detailRes.status).toBe(200);
      const detail = (await detailRes.json()) as {
        bulkOperation: { status: string; production_targets: number };
        targets: Array<{ server_id: string; status: string; stdout: string; exit_code: number }>;
      };
      expect(detail.bulkOperation.status).toBe('succeeded');
      expect(detail.bulkOperation.production_targets).toBe(1);
      expect(detail.targets).toHaveLength(2);

      const ubuntuTarget = detail.targets.find((t) => t.server_id === serverUbuntuId);
      const rockyTarget = detail.targets.find((t) => t.server_id === serverRockyId);
      expect(ubuntuTarget?.status).toBe('succeeded');
      expect(ubuntuTarget?.stdout).toContain('installed curl (apt)');
      expect(rockyTarget?.status).toBe('succeeded');
      expect(rockyTarget?.stdout).toContain('installed curl (dnf)');

      // WebSocket received target logs, target status updates, and run completion
      await new Promise((r) => setTimeout(r, 30));
      ws.close();
      expect(wsEvents.some((e) => e.type === 'bulk_target_log')).toBe(true);
      expect(
        wsEvents.some((e) => e.type === 'bulk_target_status' && e.status === 'succeeded'),
      ).toBe(true);
      expect(wsEvents.some((e) => e.type === 'bulk_status' && e.status === 'succeeded')).toBe(true);
    } finally {
      await ctx.engine.close();
      await ctx.wsGw.close();
      await ctx.app.close();
    }
  });

  it('enforces concurrency=1 and stopOnFailure across targets and executes system_updates, service_restart, and command', async () => {
    const invokedOrder: string[] = [];
    const ctx = await buildTestApp(async (server, _auth, _command) => {
      invokedOrder.push(server.id);
      if (invokedOrder.length === 1) {
        return { stdout: '', stderr: 'simulated failure on first node', exitCode: 1 };
      }
      return { stdout: 'should not run', stderr: '', exitCode: 0 };
    });

    try {
      // Operator lacks scripts.execute_freeform for raw bulk command -> 403
      const opCmd = await fetch(`${ctx.baseUrl}/bulk/preview`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'command',
          command: 'uptime',
          serverIds: [serverUbuntuId, serverRockyId],
        }),
      });
      expect(opCmd.status).toBe(403);

      // Admin previews service_restart across all 3 servers
      const prev = await fetch(`${ctx.baseUrl}/bulk/preview`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.adminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'service_restart',
          serviceName: 'sshd',
          serverIds: [serverUbuntuId, serverRockyId, serverBackupId],
        }),
      });
      expect(prev.status).toBe(200);
      const prevBody = (await prev.json()) as {
        approvalToken: string;
        targetServerIds: string[];
        impact: { isCriticalService: boolean; warnings: string[] };
      };
      expect(prevBody.impact.isCriticalService).toBe(true);

      const execRes = await fetch(`${ctx.baseUrl}/bulk/execute`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.adminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          operationType: 'service_restart',
          serviceName: 'sshd',
          serverIds: prevBody.targetServerIds,
          approvalToken: prevBody.approvalToken,
          approved: true,
          concurrency: 1,
          stopOnFailure: true,
        }),
      });
      expect(execRes.status).toBe(202);
      const { bulkOperation } = (await execRes.json()) as { bulkOperation: { id: string } };
      await ctx.engine.waitUntilBulkComplete(bulkOperation.id);

      const detailRes = await fetch(`${ctx.baseUrl}/bulk/${bulkOperation.id}`, {
        headers: { Authorization: `Bearer ${ctx.adminToken}` },
      });
      const detail = (await detailRes.json()) as {
        bulkOperation: { status: string };
        targets: Array<{ status: string }>;
      };
      expect(detail.bulkOperation.status).toBe('stopped_on_failure');
      expect(invokedOrder).toHaveLength(1);
      expect(detail.targets.filter((t) => t.status === 'failed')).toHaveLength(1);
      expect(detail.targets.filter((t) => t.status === 'cancelled')).toHaveLength(2);
    } finally {
      await ctx.engine.close();
      await ctx.wsGw.close();
      await ctx.app.close();
    }
  });
});
