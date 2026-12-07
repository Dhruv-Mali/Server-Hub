import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialsService } from '../credentials/credentials.js';
import { registerScriptRoutes } from '../scripts/routes.js';
import {
  computeNextCronRun,
  parseCrontabOutput,
  serializeCrontab,
  validateAndRenderTemplate,
  validateCronExpression,
  validateTemplateSchema,
} from '../scripts/validator.js';
import type { SshCommandRunner } from '../system/ssh.js';

describe('Scripts validator, templates, cron parsing & serialization', () => {
  it('validates template schema and rejects injection attempts in variables', () => {
    const vars = [
      { name: 'service', type: 'identifier' as const, required: true },
      { name: 'lines', type: 'number' as const, required: true, defaultValue: '20' },
      { name: 'logPath', type: 'path' as const, required: false, defaultValue: '/var/log/syslog' },
    ];
    const body = 'journalctl -u {{service}} -n {{lines}} && tail -n 5 {{logPath}}';

    expect(() => validateTemplateSchema(body, vars)).not.toThrow();
    expect(() => validateTemplateSchema('echo {{undeclared}}', vars)).toThrow(
      /undeclared variable/i,
    );

    const ok = validateAndRenderTemplate(body, vars, {
      service: 'nginx.service',
      lines: '15',
    });
    expect(ok.renderedScript).toBe(
      'journalctl -u nginx.service -n 15 && tail -n 5 /var/log/syslog',
    );
    expect(ok.resolvedVariables).toEqual({
      service: 'nginx.service',
      lines: '15',
      logPath: '/var/log/syslog',
    });

    // Injection payloads must be rejected
    expect(() =>
      validateAndRenderTemplate(body, vars, { service: 'nginx; rm -rf /', lines: '10' }),
    ).toThrow();
    expect(() =>
      validateAndRenderTemplate(body, vars, { service: '$(whoami)', lines: '10' }),
    ).toThrow();
    expect(() =>
      validateAndRenderTemplate(body, vars, {
        service: 'nginx',
        lines: '10',
        logPath: '/var/log/syslog;id',
      }),
    ).toThrow();
    expect(() =>
      validateAndRenderTemplate(body, vars, { service: 'nginx', lines: 'abc' }),
    ).toThrow();
  });

  it('validates 5-field cron expressions and computes next run', () => {
    expect(() => validateCronExpression('*/5 * * * *')).not.toThrow();
    expect(() => validateCronExpression('0 2 * * 1-5')).not.toThrow();
    expect(() => validateCronExpression('* * *')).toThrow(/5 space-separated fields/i);
    expect(() => validateCronExpression('99 * * * *')).toThrow();

    const base = new Date('2026-01-01T10:03:20.000Z');
    const next = computeNextCronRun('*/5 * * * *', base);
    expect(next.toISOString()).toBe('2026-01-01T10:05:00.000Z');
  });

  it('parses host crontab preserving unmanaged jobs and round-trips ServerHub-managed entries', () => {
    const raw = [
      'SHELL=/bin/bash',
      '0 3 * * * /usr/local/bin/host-backup.sh',
      '# serverhub-cron:cron_abc123:Health Check',
      '*/5 * * * * echo ok',
      '# serverhub-cron:cron_paused1:Paused Job',
      '# 0 * * * * echo paused',
    ].join('\n');

    const parsed = parseCrontabOutput(raw);
    expect(parsed.preservedHeaderLines).toEqual(['SHELL=/bin/bash']);
    expect(parsed.entries).toHaveLength(3);
    expect(parsed.entries[0]?.managed).toBe(false);
    expect(parsed.entries[1]).toMatchObject({
      id: 'cron_abc123',
      name: 'Health Check',
      schedule: '*/5 * * * *',
      command: 'echo ok',
      enabled: true,
      managed: true,
    });
    expect(parsed.entries[2]).toMatchObject({
      id: 'cron_paused1',
      name: 'Paused Job',
      enabled: false,
      managed: true,
    });

    const cmd = serializeCrontab(parsed.entries, parsed.preservedHeaderLines);
    expect(cmd).toContain('base64 -d | crontab -');
  });
});

describe('Scripts, templates, scheduled commands, host cron, and executions API', () => {
  const tenantId = '00000000-0000-4000-8000-000000000010';
  const server1Id = '00000000-0000-4000-8000-000000000021';
  const server2Id = '00000000-0000-4000-8000-000000000022';
  const adminUserId = '00000000-0000-4000-8000-000000000001';
  const operatorUserId = '00000000-0000-4000-8000-000000000002';
  const readonlyUserId = '00000000-0000-4000-8000-000000000003';

  async function buildTestApp() {
    const savedScripts = new Map<string, Record<string, unknown>>();
    const scheduledCommands = new Map<string, Record<string, unknown>>();
    const executions = new Map<string, Record<string, unknown>>();
    const executionTargets = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [];

    const servers = new Map<string, Record<string, unknown>>([
      [
        server1Id,
        {
          id: server1Id,
          tenant_id: tenantId,
          name: 'ubuntu-node-1',
          hostname: '10.0.1.11',
          port: 22,
          username: 'root',
          host_key_fingerprint: null,
          status: 'online',
        },
      ],
      [
        server2Id,
        {
          id: server2Id,
          tenant_id: tenantId,
          name: 'rocky-node-2',
          hostname: '10.0.1.12',
          port: 22,
          username: 'root',
          host_key_fingerprint: null,
          status: 'online',
        },
      ],
    ]);

    const rolePerms: Record<string, string[]> = {
      [adminUserId]: [...(DEFAULT_ROLE_MATRIX['Server Administrator'] ?? [])],
      [operatorUserId]: [...(DEFAULT_ROLE_MATRIX.Operator ?? [])],
      [readonlyUserId]: [...(DEFAULT_ROLE_MATRIX['Read-only User'] ?? [])],
    };

    const userRoleNames: Record<string, string> = {
      [adminUserId]: 'Server Administrator',
      [operatorUserId]: 'Operator',
      [readonlyUserId]: 'Read-only User',
    };

    const crontabs = new Map<string, string>([
      [server1Id, 'SHELL=/bin/sh\n15 4 * * * /usr/local/bin/unmanaged.sh\n'],
      [server2Id, ''],
    ]);

    const mockPool = {
      query: async (sql: string, params: unknown[] = []) => {
        const s = sql.replace(/\s+/g, ' ').trim();

        // Permission check for permissionsGuard and getUserPermissions
        if (s.includes('FROM user_roles ur') && s.includes('JOIN role_permissions rp')) {
          const userId = String(params[1]);
          const perms = rolePerms[userId] ?? [];
          return { rows: perms.map((name) => ({ name })) };
        }

        // Role check for serverAccessGuard / privileged role checks
        if (s.includes('FROM user_roles ur JOIN roles r') && s.includes('EXISTS(')) {
          const userId = String(params[1]);
          const role = userRoleNames[userId] ?? '';
          const allowed = ['Super Administrator', 'Administrator', 'Server Administrator'].includes(
            role,
          );
          return { rows: [{ allowed }] };
        }

        // Per-server permission lookup (grant operator & readonly access to both test servers)
        if (
          s.startsWith('SELECT server_id FROM server_permissions') ||
          s.startsWith('SELECT 1 FROM server_permissions')
        ) {
          return {
            rows: [{ server_id: server1Id }, { server_id: server2Id }],
          };
        }

        // Servers lookup
        if (s.includes('FROM servers') && s.includes('ANY($2::uuid[])')) {
          const ids = (params[1] as string[]) ?? [];
          return {
            rows: ids
              .map((id) => servers.get(id))
              .filter((r): r is Record<string, unknown> => Boolean(r)),
          };
        }
        if (s.includes('FROM servers WHERE tenant_id = $1 AND id = $2')) {
          const srv = servers.get(String(params[1]));
          return { rows: srv ? [srv] : [] };
        }

        // Saved scripts CRUD
        if (
          s.startsWith('SELECT id, name, description, is_template') &&
          s.includes('FROM saved_scripts')
        ) {
          const typeFilter = String(params[1]);
          const rows = [...savedScripts.values()].filter((r) => {
            if (typeFilter === 'template') return Boolean(r.is_template);
            if (typeFilter === 'script') return !r.is_template;
            return true;
          });
          return { rows };
        }
        if (s.startsWith('SELECT * FROM saved_scripts WHERE tenant_id = $1 AND id = $2')) {
          const found = savedScripts.get(String(params[1]));
          return { rows: found ? [found] : [] };
        }
        if (s.startsWith('INSERT INTO saved_scripts')) {
          const [
            id,
            tId,
            name,
            description,
            isTemplate,
            interpreter,
            scriptBody,
            varsJson,
            timeoutSeconds,
            createdBy,
          ] = params;
          const now = new Date().toISOString();
          const row = {
            id: String(id),
            tenant_id: String(tId),
            name: String(name),
            description: String(description ?? ''),
            is_template: Boolean(isTemplate),
            interpreter: String(interpreter),
            script_body: String(scriptBody),
            variables: JSON.parse(String(varsJson ?? '[]')),
            timeout_seconds: Number(timeoutSeconds),
            created_by: String(createdBy),
            created_at: now,
            updated_at: now,
          };
          savedScripts.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith('DELETE FROM saved_scripts')) {
          savedScripts.delete(String(params[1]));
          return { rows: [] };
        }

        // Scheduled commands
        if (s.includes('FROM scheduled_commands sc') && s.includes('LEFT JOIN saved_scripts s')) {
          if (s.includes('WHERE sc.enabled = true')) {
            const nowMs = Date.now();
            const due = [...scheduledCommands.values()]
              .filter(
                (r) =>
                  r.enabled &&
                  (!r.next_run_at || new Date(String(r.next_run_at)).getTime() <= nowMs),
              )
              .map((r) => {
                const sc = r.script_id ? savedScripts.get(String(r.script_id)) : undefined;
                return {
                  ...r,
                  saved_body: sc?.script_body ?? null,
                  is_template: sc?.is_template ?? null,
                  saved_var_defs: sc?.variables ?? null,
                  saved_interpreter: sc?.interpreter ?? null,
                  timeout_seconds: sc?.timeout_seconds ?? 120,
                };
              });
            return { rows: due };
          }
          const rows = [...scheduledCommands.values()].map((r) => {
            const sc = r.script_id ? savedScripts.get(String(r.script_id)) : undefined;
            return {
              ...r,
              script_name: sc?.name ?? null,
              is_template: sc?.is_template ?? null,
            };
          });
          return { rows };
        }
        if (s.startsWith('INSERT INTO scheduled_commands')) {
          const [
            id,
            tId,
            name,
            scriptId,
            commandBody,
            interpreter,
            varsJson,
            serverIds,
            cronExpr,
            enabled,
            nextRunAt,
            createdBy,
          ] = params;
          const now = new Date().toISOString();
          const row = {
            id: String(id),
            tenant_id: String(tId),
            name: String(name),
            script_id: scriptId ? String(scriptId) : null,
            command_body: commandBody ? String(commandBody) : null,
            interpreter: String(interpreter),
            variables: JSON.parse(String(varsJson ?? '{}')),
            server_ids: serverIds as string[],
            cron_expression: String(cronExpr),
            enabled: Boolean(enabled),
            last_run_at: null,
            next_run_at: String(nextRunAt),
            created_by: String(createdBy),
            created_at: now,
            updated_at: now,
          };
          scheduledCommands.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith('UPDATE scheduled_commands SET last_run_at')) {
          const row = scheduledCommands.get(String(params[0]));
          if (row) {
            row.last_run_at = new Date().toISOString();
            row.next_run_at = String(params[1]);
          }
          return { rows: row ? [row] : [] };
        }
        if (s.startsWith('UPDATE scheduled_commands')) {
          const row = scheduledCommands.get(String(params[1]));
          if (!row) return { rows: [] };
          if (params[2] !== null && params[2] !== undefined) row.enabled = Boolean(params[2]);
          if (params[3] !== null && params[3] !== undefined)
            row.cron_expression = String(params[3]);
          if (params[4] !== null && params[4] !== undefined) row.next_run_at = String(params[4]);
          row.updated_at = new Date().toISOString();
          return { rows: [row] };
        }
        if (s.startsWith('DELETE FROM scheduled_commands')) {
          scheduledCommands.delete(String(params[1]));
          return { rows: [] };
        }

        // Executions & targets
        if (s.startsWith('INSERT INTO executions')) {
          const [
            id,
            tId,
            scriptId,
            scheduleId,
            triggeredBy,
            sourceType,
            name,
            interpreter,
            renderedScript,
            varsJson,
          ] = params;
          const now = new Date().toISOString();
          executions.set(String(id), {
            id: String(id),
            tenant_id: String(tId),
            script_id: scriptId ? String(scriptId) : null,
            schedule_id: scheduleId ? String(scheduleId) : null,
            triggered_by: triggeredBy ? String(triggeredBy) : null,
            source_type: String(sourceType),
            name: String(name),
            interpreter: String(interpreter),
            rendered_script: String(renderedScript),
            variables: JSON.parse(String(varsJson ?? '{}')),
            status: 'running',
            started_at: now,
            finished_at: null,
          });
          return { rows: [] };
        }
        if (s.startsWith('INSERT INTO execution_targets')) {
          const [id, tId, executionId, serverId] = params;
          executionTargets.set(String(id), {
            id: String(id),
            tenant_id: String(tId),
            execution_id: String(executionId),
            server_id: String(serverId),
            status: 'running',
            exit_code: null,
            stdout: '',
            stderr: '',
            error: null,
            started_at: new Date().toISOString(),
            finished_at: null,
          });
          return { rows: [] };
        }
        if (s.startsWith('UPDATE execution_targets SET status = $2')) {
          const [id, status, exitCode, stdout, stderr, errText] = params;
          const t = executionTargets.get(String(id));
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
        if (s.startsWith("UPDATE execution_targets SET status = 'failed'")) {
          const [id, errText] = params;
          const t = executionTargets.get(String(id));
          if (t) {
            t.status = 'failed';
            t.error = String(errText);
            t.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (s.startsWith('UPDATE executions SET status = $2')) {
          const e = executions.get(String(params[0]));
          if (e) {
            e.status = String(params[1]);
            e.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (s.includes('FROM executions e LEFT JOIN execution_targets et')) {
          const [, serverFilter, scriptFilter, sourceFilter, statusFilter] = params;
          const list = [...executions.values()]
            .filter((e) => {
              if (scriptFilter && e.script_id !== scriptFilter) return false;
              if (sourceFilter && e.source_type !== sourceFilter) return false;
              if (statusFilter && e.status !== statusFilter) return false;
              if (serverFilter) {
                const match = [...executionTargets.values()].some(
                  (t) => t.execution_id === e.id && t.server_id === serverFilter,
                );
                if (!match) return false;
              }
              return true;
            })
            .map((e) => {
              const targs = [...executionTargets.values()].filter((t) => t.execution_id === e.id);
              return {
                ...e,
                target_count: targs.length,
                succeeded_count: targs.filter((t) => t.status === 'succeeded').length,
                failed_count: targs.filter((t) => t.status === 'failed').length,
              };
            });
          return { rows: list };
        }
        if (s.startsWith('SELECT * FROM executions WHERE tenant_id = $1 AND id = $2')) {
          const e = executions.get(String(params[1]));
          return { rows: e ? [e] : [] };
        }
        if (s.includes('FROM execution_targets et LEFT JOIN servers s')) {
          const execId = String(params[1]);
          const rows = [...executionTargets.values()]
            .filter((t) => t.execution_id === execId)
            .map((t) => {
              const srv = servers.get(String(t.server_id));
              return {
                ...t,
                server_name: srv?.name ?? null,
                hostname: srv?.hostname ?? null,
              };
            });
          return { rows };
        }

        // Audit logs
        if (s.startsWith('INSERT INTO audit_logs')) {
          auditLogs.push({ sql: s, params });
          return { rows: [] };
        }

        throw new Error(`Unhandled SQL in scripts test mockPool: ${s}`);
      },
    } as unknown as Pool;

    const fakeCredentials = {
      async useCredential<T>(
        _serverId: string,
        fn: (auth: { type: 'password'; password: string }) => Promise<T>,
      ) {
        return fn({ type: 'password', password: 'test-password' });
      },
    } as unknown as CredentialsService;

    const executedRemoteCommands: Array<{ serverId: string; scriptText: string }> = [];

    const mockRunner: SshCommandRunner = async (server, _auth, command) => {
      if (command.startsWith('LANG=C crontab -l')) {
        return { stdout: crontabs.get(server.id) ?? '', stderr: '', exitCode: 0 };
      }

      const cronWriteMatch = command.match(/^printf '%s' '([^']+)' \| base64 -d \| crontab -$/);
      if (cronWriteMatch?.[1]) {
        const nextCrontab = Buffer.from(cronWriteMatch[1], 'base64').toString('utf8');
        crontabs.set(server.id, nextCrontab);
        return { stdout: '', stderr: '', exitCode: 0 };
      }

      const scriptExecMatch = command.match(
        /^(?:bash -s|sh -s|python3 -) <<'([^']+)'\n([\s\S]*)\n\1$/,
      );
      if (scriptExecMatch?.[2] !== undefined) {
        const scriptText = scriptExecMatch[2];
        executedRemoteCommands.push({ serverId: server.id, scriptText });
        return {
          stdout: `[${server.hostname}] executed: ${scriptText.trim()}\n`,
          stderr: '',
          exitCode: 0,
        };
      }

      return { stdout: 'ok', stderr: '', exitCode: 0 };
    };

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

    registerScriptRoutes(app, mockPool, fakeCredentials, { commandRunner: mockRunner });
    await app.ready();

    const adminToken = await signAccessToken({
      id: adminUserId,
      tenantId,
      email: 'admin@example.com',
    });
    const operatorToken = await signAccessToken({
      id: operatorUserId,
      tenantId,
      email: 'operator@example.com',
    });
    const readonlyToken = await signAccessToken({
      id: readonlyUserId,
      tenantId,
      email: 'readonly@example.com',
    });

    return {
      app,
      adminToken,
      operatorToken,
      readonlyToken,
      scheduledCommands,
      executions,
      executionTargets,
      crontabs,
      executedRemoteCommands,
      auditLogs,
    };
  }

  it('creates a template, rejects invalid variables, runs and schedules it, records executions & targets, restricts free-form scripts, and manages host crontabs', async () => {
    const ctx = await buildTestApp();
    try {
      // 1. Operator creates a script template
      const createTpl = await ctx.app.inject({
        method: 'POST',
        url: '/scripts',
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          name: 'Inspect Unit Logs',
          description: 'Show tail of a systemd service',
          isTemplate: true,
          interpreter: 'bash',
          scriptBody: 'journalctl -u {{service}} -n {{lines}} --no-pager',
          variables: [
            { name: 'service', type: 'identifier', required: true },
            { name: 'lines', type: 'number', required: true, defaultValue: '25' },
          ],
          timeoutSeconds: 60,
        },
      });
      expect(createTpl.statusCode).toBe(201);
      const template = createTpl.json() as { id: string; is_template: boolean };
      expect(template.is_template).toBe(true);

      // Read-only user cannot create or run scripts, nor execute free-form commands
      const roCreate = await ctx.app.inject({
        method: 'POST',
        url: '/scripts',
        headers: { authorization: `Bearer ${ctx.readonlyToken}` },
        payload: {
          name: 'Blocked',
          isTemplate: false,
          interpreter: 'bash',
          scriptBody: 'uptime',
        },
      });
      expect(roCreate.statusCode).toBe(403);

      // Read-only user CAN inspect saved scripts list
      const roList = await ctx.app.inject({
        method: 'GET',
        url: '/scripts',
        headers: { authorization: `Bearer ${ctx.readonlyToken}` },
      });
      expect(roList.statusCode).toBe(200);
      expect((roList.json() as unknown[]).length).toBe(1);

      // 2. Injection attempt via template variable is rejected with 400
      const badRun = await ctx.app.inject({
        method: 'POST',
        url: `/scripts/${template.id}/run`,
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          serverIds: [server1Id],
          variables: { service: 'sshd; cat /etc/shadow', lines: '10' },
        },
      });
      expect(badRun.statusCode).toBe(400);

      // 3. Valid template execution runs across servers and persists executions + execution_targets
      const goodRun = await ctx.app.inject({
        method: 'POST',
        url: `/scripts/${template.id}/run`,
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          serverIds: [server1Id, server2Id],
          variables: { service: 'sshd', lines: '15' },
        },
      });
      expect(goodRun.statusCode).toBe(201);
      const runPayload = goodRun.json() as {
        execution: { id: string; status: string; source_type: string; rendered_script: string };
        targets: Array<{ server_id: string; status: string; stdout: string; exit_code: number }>;
      };
      expect(runPayload.execution.status).toBe('succeeded');
      expect(runPayload.execution.source_type).toBe('template');
      expect(runPayload.execution.rendered_script).toBe('journalctl -u sshd -n 15 --no-pager');
      expect(runPayload.targets).toHaveLength(2);
      expect(runPayload.targets[0]?.stdout).toContain('[10.0.1.11] executed: journalctl -u sshd');

      // 4. Operator is restricted (403) from free-form execution, free-form schedules, and raw cron commands
      const opFreeform = await ctx.app.inject({
        method: 'POST',
        url: '/scripts/execute-freeform',
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          name: 'Unauthorized raw bash',
          interpreter: 'bash',
          scriptBody: 'id',
          serverIds: [server1Id],
        },
      });
      expect(opFreeform.statusCode).toBe(403);

      const opRawSchedule = await ctx.app.inject({
        method: 'POST',
        url: '/scripts/schedules',
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          name: 'Unauthorized scheduled raw cmd',
          commandBody: 'rm -rf /tmp/test',
          interpreter: 'bash',
          serverIds: [server1Id],
          cronExpression: '0 * * * *',
        },
      });
      expect(opRawSchedule.statusCode).toBe(403);

      const opRawCron = await ctx.app.inject({
        method: 'POST',
        url: `/servers/${server1Id}/cron`,
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          name: 'Raw host cron',
          schedule: '0 * * * *',
          command: 'echo raw',
        },
      });
      expect(opRawCron.statusCode).toBe(403);

      // 5. Server Administrator CAN run free-form scripts and records execution
      const adminFreeform = await ctx.app.inject({
        method: 'POST',
        url: '/scripts/execute-freeform',
        headers: { authorization: `Bearer ${ctx.adminToken}` },
        payload: {
          name: 'Kernel check',
          interpreter: 'sh',
          scriptBody: 'uname -r',
          serverIds: [server1Id],
        },
      });
      expect(adminFreeform.statusCode).toBe(201);
      expect(
        (adminFreeform.json() as { execution: { source_type: string } }).execution.source_type,
      ).toBe('freeform');

      // 6. Operator schedules the template, runs due schedules, and checks execution history
      const createSched = await ctx.app.inject({
        method: 'POST',
        url: '/scripts/schedules',
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          name: 'Scheduled sshd log check',
          scriptId: template.id,
          variables: { service: 'sshd', lines: '5' },
          serverIds: [server1Id],
          cronExpression: '*/5 * * * *',
          enabled: true,
        },
      });
      expect(createSched.statusCode).toBe(201);
      const sched = createSched.json() as { id: string };

      // Force due and trigger run-due endpoint
      const storedSched = ctx.scheduledCommands.get(sched.id)!;
      storedSched.next_run_at = new Date(Date.now() - 60_000).toISOString();

      const runDueRes = await ctx.app.inject({
        method: 'POST',
        url: '/scripts/schedules/run-due',
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
      });
      expect(runDueRes.statusCode).toBe(200);
      expect(runDueRes.json()).toEqual({ executedCount: 1 });

      // Pause schedule via PATCH
      const pauseSched = await ctx.app.inject({
        method: 'PATCH',
        url: `/scripts/schedules/${sched.id}`,
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: { enabled: false },
      });
      expect(pauseSched.statusCode).toBe(200);
      expect((pauseSched.json() as { enabled: boolean }).enabled).toBe(false);

      // Inspect executions list & detail view
      const historyRes = await ctx.app.inject({
        method: 'GET',
        url: '/executions?sourceType=scheduled',
        headers: { authorization: `Bearer ${ctx.readonlyToken}` },
      });
      expect(historyRes.statusCode).toBe(200);
      const scheduledExecs = historyRes.json() as Array<{
        id: string;
        source_type: string;
        target_count: number;
        succeeded_count: number;
      }>;
      expect(scheduledExecs).toHaveLength(1);
      expect(scheduledExecs[0]?.target_count).toBe(1);
      expect(scheduledExecs[0]?.succeeded_count).toBe(1);

      const detailRes = await ctx.app.inject({
        method: 'GET',
        url: `/executions/${scheduledExecs[0]!.id}`,
        headers: { authorization: `Bearer ${ctx.readonlyToken}` },
      });
      expect(detailRes.statusCode).toBe(200);
      const detail = detailRes.json() as {
        execution: { rendered_script: string; status: string };
        targets: Array<{ server_name: string; stdout: string }>;
      };
      expect(detail.execution.rendered_script).toBe('journalctl -u sshd -n 5 --no-pager');
      expect(detail.targets[0]?.server_name).toBe('ubuntu-node-1');
      expect(detail.targets[0]?.stdout).toContain('journalctl -u sshd -n 5');

      // 7. Per-server crontab management: preserve existing unmanaged job while creating, toggling, deleting managed job
      const initialCron = await ctx.app.inject({
        method: 'GET',
        url: `/servers/${server1Id}/cron`,
        headers: { authorization: `Bearer ${ctx.readonlyToken}` },
      });
      expect(initialCron.statusCode).toBe(200);
      expect((initialCron.json() as { entries: Array<{ managed: boolean }> }).entries).toHaveLength(
        1,
      );

      const addCron = await ctx.app.inject({
        method: 'POST',
        url: `/servers/${server1Id}/cron`,
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: {
          name: 'SSHD Cron Template',
          schedule: '0 * * * *',
          scriptId: template.id,
          variables: { service: 'sshd', lines: '10' },
        },
      });
      expect(addCron.statusCode).toBe(201);
      const createdCron = addCron.json() as {
        entry: { id: string; enabled: boolean; managed: boolean };
        entries: unknown[];
      };
      expect(createdCron.entry.managed).toBe(true);
      expect(createdCron.entry.enabled).toBe(true);
      expect(createdCron.entries).toHaveLength(2);

      const disableCron = await ctx.app.inject({
        method: 'PATCH',
        url: `/servers/${server1Id}/cron/${createdCron.entry.id}`,
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
        payload: { enabled: false },
      });
      expect(disableCron.statusCode).toBe(200);
      expect((disableCron.json() as { entry: { enabled: boolean } }).entry.enabled).toBe(false);
      expect(ctx.crontabs.get(server1Id)).toContain('# 0 * * * * echo');
      expect(ctx.crontabs.get(server1Id)).toContain('/usr/local/bin/unmanaged.sh');

      const deleteCron = await ctx.app.inject({
        method: 'DELETE',
        url: `/servers/${server1Id}/cron/${createdCron.entry.id}`,
        headers: { authorization: `Bearer ${ctx.operatorToken}` },
      });
      expect(deleteCron.statusCode).toBe(200);
      expect((deleteCron.json() as { entries: Array<{ command: string }> }).entries).toHaveLength(
        1,
      );
      expect(ctx.crontabs.get(server1Id)).toContain('/usr/local/bin/unmanaged.sh');
      expect(ctx.crontabs.get(server1Id)).not.toContain('SSHD Cron Template');
    } finally {
      await ctx.app.close();
    }
  });
});
