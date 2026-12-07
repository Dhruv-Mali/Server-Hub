import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { appendAuditLog } from '../audit/writer.js';
import type { ServerConnectionInfo } from '../files/sftp.js';
import type { ServerCommandExecFn } from '../security/service.js';
import {
  buildRemoteScriptCommand,
  computeNextCronRun,
  validateAndRenderTemplate,
  type ScriptInterpreter,
  type TemplateVariableDef,
} from './validator.js';

export interface ExecutionTargetResult {
  id: string;
  server_id: string;
  server_name?: string;
  hostname?: string;
  status: 'succeeded' | 'failed';
  exit_code: number | null;
  stdout: string;
  stderr: string;
  error: string | null;
}

export async function executeScriptAcrossTargets(
  pool: Pool,
  runCommand: ServerCommandExecFn,
  params: {
    tenantId: string;
    actorId: string | null;
    scriptId: string | null;
    scheduleId: string | null;
    sourceType: 'saved_script' | 'template' | 'freeform' | 'scheduled';
    name: string;
    interpreter: ScriptInterpreter;
    renderedScript: string;
    variables: Record<string, string>;
    timeoutSeconds: number;
    servers: Array<ServerConnectionInfo & { name?: string }>;
  },
): Promise<{
  execution: Record<string, unknown>;
  targets: ExecutionTargetResult[];
}> {
  const executionId = crypto.randomUUID();
  const startedAt = new Date().toISOString();

  await pool.query(
    `INSERT INTO executions
     (id, tenant_id, script_id, schedule_id, triggered_by, source_type, name, interpreter, rendered_script, variables, status, started_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, 'running', now())`,
    [
      executionId,
      params.tenantId,
      params.scriptId,
      params.scheduleId,
      params.actorId,
      params.sourceType,
      params.name,
      params.interpreter,
      params.renderedScript,
      JSON.stringify(params.variables),
    ],
  );

  const remoteCmd = buildRemoteScriptCommand(params.interpreter, params.renderedScript);
  const timeoutMs = Math.max(5_000, Math.min(3_600_000, params.timeoutSeconds * 1000));

  const targetResults: ExecutionTargetResult[] = [];
  for (const srv of params.servers) {
    const targetId = crypto.randomUUID();
    await pool.query(
      `INSERT INTO execution_targets (id, tenant_id, execution_id, server_id, status, started_at)
       VALUES ($1, $2, $3, $4, 'running', now())`,
      [targetId, params.tenantId, executionId, srv.id],
    );

    try {
      const res = await runCommand(srv, remoteCmd, timeoutMs);
      const status: 'succeeded' | 'failed' = res.exitCode === 0 ? 'succeeded' : 'failed';
      const errText =
        status === 'failed' ? res.stderr.trim() || `Exited with code ${res.exitCode}` : null;

      await pool.query(
        `UPDATE execution_targets
         SET status = $2, exit_code = $3, stdout = $4, stderr = $5, error = $6, finished_at = now()
         WHERE id = $1`,
        [targetId, status, res.exitCode, res.stdout, res.stderr, errText],
      );

      targetResults.push({
        id: targetId,
        server_id: srv.id,
        server_name: srv.name,
        hostname: srv.hostname,
        status,
        exit_code: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        error: errText,
      });
    } catch (err) {
      const errText = err instanceof Error ? err.message : 'Remote script execution error';
      await pool.query(
        `UPDATE execution_targets
         SET status = 'failed', exit_code = NULL, stdout = '', stderr = '', error = $2, finished_at = now()
         WHERE id = $1`,
        [targetId, errText],
      );

      targetResults.push({
        id: targetId,
        server_id: srv.id,
        server_name: srv.name,
        hostname: srv.hostname,
        status: 'failed',
        exit_code: null,
        stdout: '',
        stderr: '',
        error: errText,
      });
    }
  }

  const succeededCount = targetResults.filter((t) => t.status === 'succeeded').length;
  const finalStatus =
    succeededCount === targetResults.length
      ? 'succeeded'
      : succeededCount === 0
        ? 'failed'
        : 'partial_failed';
  const finishedAt = new Date().toISOString();

  await pool.query(`UPDATE executions SET status = $2, finished_at = now() WHERE id = $1`, [
    executionId,
    finalStatus,
  ]);

  await appendAuditLog(pool, {
    tenantId: params.tenantId,
    actorId: params.actorId,
    action: `scripts.execute.${params.sourceType}`,
    resourceType: 'execution',
    resourceId: executionId,
    metadata: {
      executionId,
      name: params.name,
      sourceType: params.sourceType,
      targetCount: params.servers.length,
      succeededCount,
      finalStatus,
      status: finalStatus === 'failed' ? 500 : 200,
    },
  }).catch(() => undefined);

  return {
    execution: {
      id: executionId,
      tenant_id: params.tenantId,
      script_id: params.scriptId,
      schedule_id: params.scheduleId,
      triggered_by: params.actorId,
      source_type: params.sourceType,
      name: params.name,
      interpreter: params.interpreter,
      rendered_script: params.renderedScript,
      variables: params.variables,
      status: finalStatus,
      started_at: startedAt,
      finished_at: finishedAt,
    },
    targets: targetResults,
  };
}

export async function runDueScheduledCommands(
  pool: Pool,
  runCommand: ServerCommandExecFn,
): Promise<number> {
  const due = await pool.query(
    `SELECT sc.id, sc.tenant_id, sc.name, sc.script_id, sc.command_body, sc.interpreter,
            sc.variables, sc.server_ids, sc.cron_expression, sc.created_by,
            s.script_body AS saved_body, s.is_template, s.variables AS saved_var_defs,
            s.interpreter AS saved_interpreter, s.timeout_seconds
     FROM scheduled_commands sc
     LEFT JOIN saved_scripts s ON s.id = sc.script_id AND s.tenant_id = sc.tenant_id
     WHERE sc.enabled = true AND (sc.next_run_at IS NULL OR sc.next_run_at <= now())
     LIMIT 25`,
  );

  let executed = 0;
  for (const row of due.rows as Array<{
    id: string;
    tenant_id: string;
    name: string;
    script_id: string | null;
    command_body: string | null;
    interpreter: ScriptInterpreter;
    variables: Record<string, unknown>;
    server_ids: string[];
    cron_expression: string;
    created_by: string | null;
    saved_body: string | null;
    is_template: boolean | null;
    saved_var_defs: TemplateVariableDef[] | null;
    saved_interpreter: ScriptInterpreter | null;
    timeout_seconds: number | null;
  }>) {
    const srvRows =
      row.server_ids && row.server_ids.length > 0
        ? await pool.query(
            `SELECT id, name, hostname, port, username, host_key_fingerprint
             FROM servers
             WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND status <> 'maintenance'`,
            [row.tenant_id, row.server_ids],
          )
        : await pool.query(
            `SELECT id, name, hostname, port, username, host_key_fingerprint
             FROM servers
             WHERE tenant_id = $1 AND status <> 'maintenance'`,
            [row.tenant_id],
          );

    const servers = srvRows.rows as Array<ServerConnectionInfo & { name: string }>;
    if (servers.length > 0) {
      let renderedScript = row.command_body ?? '';
      let resolvedVars: Record<string, string> = {};
      const interpreter = row.saved_interpreter ?? row.interpreter ?? 'bash';

      if (row.script_id && row.saved_body !== null) {
        if (row.is_template) {
          const rendered = validateAndRenderTemplate(
            row.saved_body,
            row.saved_var_defs ?? [],
            row.variables ?? {},
          );
          renderedScript = rendered.renderedScript;
          resolvedVars = rendered.resolvedVariables;
        } else {
          renderedScript = row.saved_body;
        }
      }

      if (renderedScript.trim()) {
        await executeScriptAcrossTargets(pool, runCommand, {
          tenantId: row.tenant_id,
          actorId: row.created_by,
          scriptId: row.script_id,
          scheduleId: row.id,
          sourceType: 'scheduled',
          name: row.name,
          interpreter,
          renderedScript,
          variables: resolvedVars,
          timeoutSeconds: row.timeout_seconds ?? 120,
          servers,
        });
        executed += 1;
      }
    }

    const nextRun = computeNextCronRun(row.cron_expression, new Date());
    await pool.query(
      `UPDATE scheduled_commands SET last_run_at = now(), next_run_at = $2, updated_at = now() WHERE id = $1`,
      [row.id, nextRun.toISOString()],
    );
  }

  return executed;
}

export function startExecutionScheduler(
  pool: Pool,
  runCommand: ServerCommandExecFn,
  pollIntervalMs = 30_000,
) {
  const timer = setInterval(() => {
    void runDueScheduledCommands(pool, runCommand).catch(() => undefined);
  }, pollIntervalMs);
  return () => clearInterval(timer);
}
