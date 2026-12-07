import { Queue, Worker, type ConnectionOptions } from 'bullmq';
import type { Pool } from 'pg';
import { appendAuditLog } from '../audit/writer.js';
import type { ServerConnectionInfo } from '../files/sftp.js';
import {
  DETECT_PACKAGE_MANAGER_COMMAND,
  buildPackageExecuteCommand,
  inferPackageManagerFromOs,
  parseDetectedPackageManager,
  validatePackageList,
} from '../packages/managers.js';
import {
  buildRemoteScriptCommand,
  validateAndRenderTemplate,
  type ScriptInterpreter,
  type TemplateVariableDef,
} from '../scripts/validator.js';
import type { SshStreamChunkCallback } from '../system/ssh.js';
import { CommandValidationError, validateServiceName } from '../system/templates.js';
import type { CanonicalBulkOperationSpec } from './approval.js';
import type { BulkRunStatus, BulkStreamBus, BulkTargetStatus } from './ws.js';

export type ServerCommandStreamExecFn = (
  server: ServerConnectionInfo,
  command: string,
  timeoutMs?: number,
  onChunk?: SshStreamChunkCallback,
) => Promise<{ stdout: string; stderr: string; exitCode: number }>;

export interface ResolvedBulkTarget extends ServerConnectionInfo {
  name: string;
  status: string;
  environment: string | null;
  os: string | null;
  detected_os: string | null;
  tags: string[];
  groups: string[];
  isProduction: boolean;
}

export interface BulkTargetSelector {
  serverIds?: string[];
  groupIds?: string[];
  tagIds?: string[];
  environments?: string[];
}

export interface BulkOperationInput {
  operationType: 'command' | 'package_install' | 'system_updates' | 'service_restart';
  command?: string;
  interpreter?: ScriptInterpreter;
  scriptId?: string;
  variables?: Record<string, unknown>;
  packages?: string[];
  serviceName?: string;
  timeoutSeconds?: number;
}

export interface PreparedBulkOperation {
  canonicalSpec: CanonicalBulkOperationSpec;
  summary: string;
  warnings: string[];
  isCriticalService: boolean;
  requiredPermissions: string[];
}

export async function isPrivilegedBulkRole(
  pool: Pool,
  tenantId: string,
  userId: string,
): Promise<boolean> {
  const res = await pool.query(
    `SELECT EXISTS(
       SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
       WHERE ur.tenant_id = $1 AND ur.user_id = $2
         AND r.name IN ('Super Administrator', 'Administrator', 'Server Administrator')
     ) AS allowed`,
    [tenantId, userId],
  );
  return Boolean(res.rows[0]?.allowed);
}

export async function getUserPermissionsSet(
  pool: Pool,
  tenantId: string,
  userId: string,
): Promise<Set<string>> {
  const res = await pool.query(
    `SELECT DISTINCT p.name
     FROM user_roles ur
     JOIN role_permissions rp ON rp.role_id = ur.role_id
     JOIN permissions p ON p.id = rp.permission_id
     WHERE ur.tenant_id = $1 AND ur.user_id = $2`,
    [tenantId, userId],
  );
  return new Set(res.rows.map((r) => String(r.name)));
}

export async function resolveBulkTargets(
  pool: Pool,
  tenantId: string,
  userId: string,
  selector: BulkTargetSelector,
): Promise<
  | { ok: true; targets: ResolvedBulkTarget[] }
  | { ok: false; status: number; code: string; error: string }
> {
  const explicitIds = [...new Set(selector.serverIds ?? [])];
  const hasGroupFilter = (selector.groupIds?.length ?? 0) > 0;
  const hasTagFilter = (selector.tagIds?.length ?? 0) > 0;
  const hasEnvFilter = (selector.environments?.length ?? 0) > 0;

  if (explicitIds.length === 0 && !hasGroupFilter && !hasTagFilter && !hasEnvFilter) {
    return {
      ok: false,
      status: 400,
      code: 'no_targets',
      error: 'Select at least one target server, group, tag, or environment',
    };
  }

  const res = await pool.query(
    `SELECT s.id, s.name, s.hostname, s.port, s.username, s.host_key_fingerprint,
            s.status, s.environment, s.os, s.detected_os,
            COALESCE(ARRAY_AGG(DISTINCT t.name) FILTER (WHERE t.name IS NOT NULL), '{}') AS tag_names,
            COALESCE(ARRAY_AGG(DISTINCT t.id::text) FILTER (WHERE t.id IS NOT NULL), '{}') AS tag_ids,
            COALESCE(ARRAY_AGG(DISTINCT g.name) FILTER (WHERE g.name IS NOT NULL), '{}') AS group_names,
            COALESCE(ARRAY_AGG(DISTINCT g.id::text) FILTER (WHERE g.id IS NOT NULL), '{}') AS group_ids
     FROM servers s
     LEFT JOIN server_tags st ON st.server_id = s.id AND st.tenant_id = s.tenant_id
     LEFT JOIN tags t ON t.id = st.tag_id AND t.tenant_id = s.tenant_id
     LEFT JOIN server_group_members sgm ON sgm.server_id = s.id AND sgm.tenant_id = s.tenant_id
     LEFT JOIN server_groups g ON g.id = sgm.group_id AND g.tenant_id = s.tenant_id
     WHERE s.tenant_id = $1
     GROUP BY s.id
     ORDER BY s.name ASC, s.id ASC`,
    [tenantId],
  );

  const allRows = res.rows as Array<{
    id: string;
    name: string;
    hostname: string;
    port: number;
    username: string;
    host_key_fingerprint: string | null;
    status: string;
    environment: string | null;
    os: string | null;
    detected_os: string | null;
    tag_names: string[];
    tag_ids: string[];
    group_names: string[];
    group_ids: string[];
  }>;

  const byId = new Map(allRows.map((r) => [r.id, r]));
  let selectedRows: typeof allRows = [];

  if (explicitIds.length > 0) {
    for (const id of explicitIds) {
      const row = byId.get(id);
      if (!row) {
        return {
          ok: false,
          status: 404,
          code: 'target_not_found',
          error: `Target server ${id} was not found`,
        };
      }
      selectedRows.push(row);
    }
  } else {
    const groupSet = new Set(selector.groupIds ?? []);
    const tagSet = new Set(selector.tagIds ?? []);
    const envSet = new Set((selector.environments ?? []).map((e) => e.trim().toLowerCase()));
    selectedRows = allRows.filter((row) => {
      if (hasGroupFilter && !(row.group_ids ?? []).some((g) => groupSet.has(g))) return false;
      if (hasTagFilter && !(row.tag_ids ?? []).some((t) => tagSet.has(t))) return false;
      if (hasEnvFilter && !envSet.has((row.environment ?? '').trim().toLowerCase())) return false;
      return true;
    });
  }

  if (selectedRows.length === 0) {
    return {
      ok: false,
      status: 400,
      code: 'no_matching_targets',
      error: 'No servers matched the selected bulk targets',
    };
  }
  if (selectedRows.length > 500) {
    return {
      ok: false,
      status: 400,
      code: 'too_many_targets',
      error: 'Bulk operation cannot target more than 500 servers at once',
    };
  }

  const privileged = await isPrivilegedBulkRole(pool, tenantId, userId);
  if (!privileged) {
    const candidateIds = selectedRows.map((r) => r.id);
    const perms = await pool.query(
      `SELECT server_id FROM server_permissions
       WHERE tenant_id = $1 AND user_id = $2 AND server_id = ANY($3::uuid[])`,
      [tenantId, userId, candidateIds],
    );
    const allowedSet = new Set(perms.rows.map((r) => String(r.server_id)));
    if (candidateIds.some((id) => !allowedSet.has(id))) {
      return {
        ok: false,
        status: 403,
        code: 'forbidden_target',
        error: 'You do not have server-level access to one or more selected target servers',
      };
    }
  }

  const targets: ResolvedBulkTarget[] = selectedRows
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((r) => {
      const tags = r.tag_names ?? [];
      const envNorm = (r.environment ?? '').trim().toLowerCase();
      const isProduction =
        envNorm === 'production' ||
        envNorm === 'prod' ||
        tags.some((t) => t.trim().toLowerCase() === 'production');
      return {
        id: r.id,
        name: r.name,
        hostname: r.hostname,
        port: Number(r.port),
        username: r.username,
        host_key_fingerprint: r.host_key_fingerprint,
        status: r.status,
        environment: r.environment,
        os: r.os,
        detected_os: r.detected_os,
        tags,
        groups: r.group_names ?? [],
        isProduction,
      };
    });

  return { ok: true, targets };
}

export async function prepareBulkOperation(
  pool: Pool,
  tenantId: string,
  grantedPerms: Set<string>,
  input: BulkOperationInput,
): Promise<PreparedBulkOperation> {
  const timeoutSeconds = Math.max(10, Math.min(3600, input.timeoutSeconds ?? 300));
  const warnings: string[] = [];

  if (input.operationType === 'command') {
    const interpreter: ScriptInterpreter = input.interpreter ?? 'bash';
    if (input.scriptId) {
      if (!grantedPerms.has('scripts.manage')) {
        throw Object.assign(new Error('Running saved scripts requires scripts.manage'), {
          statusCode: 403,
        });
      }
      const scriptRes = await pool.query(
        `SELECT id, name, is_template, interpreter, script_body, variables, timeout_seconds
         FROM saved_scripts WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [tenantId, input.scriptId],
      );
      const script = scriptRes.rows[0] as
        | {
            id: string;
            name: string;
            is_template: boolean;
            interpreter: ScriptInterpreter;
            script_body: string;
            variables: TemplateVariableDef[];
            timeout_seconds: number;
          }
        | undefined;
      if (!script) {
        throw Object.assign(new Error('Saved script or template not found'), { statusCode: 404 });
      }
      let rendered = script.script_body;
      let resolvedVars: Record<string, string> = {};
      if (script.is_template || (script.variables && script.variables.length > 0)) {
        const res = validateAndRenderTemplate(
          script.script_body,
          script.variables ?? [],
          input.variables ?? {},
        );
        rendered = res.renderedScript;
        resolvedVars = res.resolvedVariables;
      }
      return {
        canonicalSpec: {
          operationType: 'command',
          scriptId: script.id,
          interpreter: script.interpreter,
          command: rendered,
          variables: resolvedVars,
          timeoutSeconds: input.timeoutSeconds ?? script.timeout_seconds ?? timeoutSeconds,
        },
        summary: `Execute ${script.is_template ? 'template' : 'saved script'} "${script.name}" across targets`,
        warnings,
        isCriticalService: false,
        requiredPermissions: ['scripts.manage'],
      };
    }

    if (!grantedPerms.has('scripts.execute_freeform')) {
      throw Object.assign(
        new Error('Bulk free-form command execution requires scripts.execute_freeform'),
        { statusCode: 403 },
      );
    }
    const rawCmd = (input.command ?? '').trim();
    if (!rawCmd) {
      throw new CommandValidationError('command is required for bulk command execution');
    }
    return {
      canonicalSpec: {
        operationType: 'command',
        interpreter,
        command: rawCmd,
        timeoutSeconds,
      },
      summary: `Run ${interpreter} command: ${rawCmd.split(/\r?\n/)[0]!.slice(0, 80)}`,
      warnings: ['Arbitrary command will execute across all selected targets.'],
      isCriticalService: false,
      requiredPermissions: ['scripts.execute_freeform'],
    };
  }

  if (input.operationType === 'package_install') {
    if (!grantedPerms.has('packages.manage')) {
      throw Object.assign(new Error('Bulk package install requires packages.manage'), {
        statusCode: 403,
      });
    }
    const packages = validatePackageList(input.packages, true);
    return {
      canonicalSpec: {
        operationType: 'package_install',
        packages,
        timeoutSeconds,
      },
      summary: `Install package(s): ${packages.join(', ')}`,
      warnings,
      isCriticalService: false,
      requiredPermissions: ['packages.manage'],
    };
  }

  if (input.operationType === 'system_updates') {
    if (!grantedPerms.has('packages.manage')) {
      throw Object.assign(new Error('Bulk system updates require packages.manage'), {
        statusCode: 403,
      });
    }
    const packages = validatePackageList(input.packages ?? [], false);
    if (packages.length === 0) {
      warnings.push(
        'Full OS package upgrade will install all available updates on selected targets.',
      );
    }
    return {
      canonicalSpec: {
        operationType: 'system_updates',
        packages,
        timeoutSeconds,
      },
      summary:
        packages.length > 0
          ? `Upgrade package(s): ${packages.join(', ')}`
          : 'Apply all pending OS system updates across targets',
      warnings,
      isCriticalService: false,
      requiredPermissions: ['packages.manage'],
    };
  }

  // service_restart
  if (!grantedPerms.has('services.manage')) {
    throw Object.assign(new Error('Bulk service restart requires services.manage'), {
      statusCode: 403,
    });
  }
  const validated = validateServiceName(input.serviceName);
  if (validated.isCritical) {
    warnings.push(
      `Service "${validated.unitName}" is critical infrastructure; restarting it may temporarily disrupt availability.`,
    );
  }
  return {
    canonicalSpec: {
      operationType: 'service_restart',
      serviceName: validated.unitName,
      timeoutSeconds,
    },
    summary: `Restart systemd service ${validated.unitName}`,
    warnings,
    isCriticalService: validated.isCritical,
    requiredPermissions: ['services.manage'],
  };
}

export async function buildRemoteOperationCommand(
  server: Pick<
    ResolvedBulkTarget,
    'id' | 'hostname' | 'port' | 'username' | 'host_key_fingerprint' | 'os' | 'detected_os'
  >,
  spec: CanonicalBulkOperationSpec,
  runCommand: ServerCommandStreamExecFn,
): Promise<string> {
  if (spec.operationType === 'command') {
    return buildRemoteScriptCommand(spec.interpreter ?? 'bash', spec.command ?? '');
  }

  if (spec.operationType === 'service_restart') {
    const unit = validateServiceName(spec.serviceName).unitName;
    const raw = `LANG=C systemctl restart '${unit}'`;
    return `if [ "$(id -u)" -eq 0 ]; then ${raw}; else sudo -n ${raw}; fi`;
  }

  let manager = inferPackageManagerFromOs(server.detected_os ?? server.os);
  if (!manager) {
    const detected = await runCommand(server, DETECT_PACKAGE_MANAGER_COMMAND, 15_000);
    manager = parseDetectedPackageManager(detected.stdout);
  }

  if (spec.operationType === 'package_install') {
    return buildPackageExecuteCommand(manager, 'install', spec.packages ?? []);
  }

  const pkgs = spec.packages ?? [];
  return buildPackageExecuteCommand(manager, pkgs.length > 0 ? 'upgrade' : 'upgrade_all', pkgs);
}

export interface BulkTargetJobData {
  bulkId: string;
  targetId: string;
  tenantId: string;
  actorId: string | null;
  serverId: string;
  serverName: string;
  hostname: string;
  port: number;
  username: string;
  host_key_fingerprint: string | null;
  os: string | null;
  detected_os: string | null;
  isProduction: boolean;
  spec: CanonicalBulkOperationSpec;
  concurrency: number;
  stopOnFailure: boolean;
}

interface BulkRunCoordinator {
  tenantId: string;
  actorId: string | null;
  concurrency: number;
  stopOnFailure: boolean;
  activeCount: number;
  abortTriggered: boolean;
  abortReason: string | null;
  waiters: Array<() => void>;
  idleResolvers: Array<() => void>;
  statuses: Map<string, BulkTargetStatus>;
}

export interface BulkQueueManagerOptions {
  redisConnection?: ConnectionOptions;
}

const BULK_QUEUE_NAME = 'serverhub-bulk-operations';

export class BulkExecutionEngine {
  private readonly queue: Queue<BulkTargetJobData> | null;
  private readonly worker: Worker<BulkTargetJobData> | null;
  private readonly coordinators = new Map<string, BulkRunCoordinator>();
  private readonly fallbackQueue: Array<{ jobId: string; data: BulkTargetJobData }> = [];
  private fallbackDraining = false;

  constructor(
    private readonly pool: Pool,
    private readonly runCommand: ServerCommandStreamExecFn,
    private readonly bus: BulkStreamBus,
    options: BulkQueueManagerOptions = {},
  ) {
    if (options.redisConnection) {
      this.queue = new Queue<BulkTargetJobData>(BULK_QUEUE_NAME, {
        connection: options.redisConnection,
      });
      this.worker = new Worker<BulkTargetJobData>(
        BULK_QUEUE_NAME,
        async (job) => {
          await this.processTargetJob(String(job.id ?? ''), job.data);
        },
        {
          connection: options.redisConnection,
          concurrency: 25,
        },
      );
    } else {
      this.queue = null;
      this.worker = null;
    }
  }

  get usingBullMq(): boolean {
    return this.queue !== null;
  }

  async enqueueBulkRun(params: {
    bulkId: string;
    tenantId: string;
    actorId: string | null;
    operationType: string;
    summary: string;
    concurrency: number;
    stopOnFailure: boolean;
    spec: CanonicalBulkOperationSpec;
    targets: Array<{
      targetId: string;
      bullmqJobId: string;
      server: ResolvedBulkTarget;
    }>;
  }): Promise<void> {
    const coord: BulkRunCoordinator = {
      tenantId: params.tenantId,
      actorId: params.actorId,
      concurrency: params.concurrency,
      stopOnFailure: params.stopOnFailure,
      activeCount: 0,
      abortTriggered: false,
      abortReason: null,
      waiters: [],
      idleResolvers: [],
      statuses: new Map(params.targets.map((t) => [t.targetId, 'queued'])),
    };
    this.coordinators.set(params.bulkId, coord);

    await this.pool.query(`UPDATE bulk_operations SET status = 'running' WHERE id = $1`, [
      params.bulkId,
    ]);
    this.emitRunStatus(params.bulkId, coord, 'running', null);

    for (const item of params.targets) {
      const jobData: BulkTargetJobData = {
        bulkId: params.bulkId,
        targetId: item.targetId,
        tenantId: params.tenantId,
        actorId: params.actorId,
        serverId: item.server.id,
        serverName: item.server.name,
        hostname: item.server.hostname,
        port: item.server.port,
        username: item.server.username,
        host_key_fingerprint: item.server.host_key_fingerprint,
        os: item.server.os,
        detected_os: item.server.detected_os,
        isProduction: item.server.isProduction,
        spec: params.spec,
        concurrency: params.concurrency,
        stopOnFailure: params.stopOnFailure,
      };

      if (this.queue) {
        await this.queue.add('bulk-target', jobData, {
          jobId: item.bullmqJobId,
          removeOnComplete: 500,
          removeOnFail: 500,
        });
      } else {
        this.fallbackQueue.push({ jobId: item.bullmqJobId, data: jobData });
      }
    }

    if (!this.queue) {
      this.scheduleFallbackDrain();
    }
  }

  async waitUntilBulkComplete(bulkId: string, timeoutMs = 15_000): Promise<void> {
    const coord = this.coordinators.get(bulkId);
    if (!coord) return;
    const unfinished = [...coord.statuses.values()].some((s) => s === 'queued' || s === 'running');
    if (!unfinished) return;

    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`Timed out waiting for bulk operation ${bulkId}`)),
        timeoutMs,
      );
      coord.idleResolvers.push(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  async close(): Promise<void> {
    if (this.worker) await this.worker.close();
    if (this.queue) await this.queue.close();
  }

  private scheduleFallbackDrain(): void {
    if (this.fallbackDraining) return;
    this.fallbackDraining = true;
    setImmediate(() => {
      this.fallbackDraining = false;
      while (this.fallbackQueue.length > 0) {
        const next = this.fallbackQueue.shift()!;
        void this.processTargetJob(next.jobId, next.data);
      }
    });
  }

  private async acquireSlot(coord: BulkRunCoordinator): Promise<void> {
    if (coord.activeCount < coord.concurrency) {
      coord.activeCount += 1;
      return;
    }
    await new Promise<void>((resolve) => {
      coord.waiters.push(() => {
        coord.activeCount += 1;
        resolve();
      });
    });
  }

  private releaseSlot(coord: BulkRunCoordinator): void {
    coord.activeCount = Math.max(0, coord.activeCount - 1);
    const nextWaiter = coord.waiters.shift();
    if (nextWaiter) nextWaiter();
  }

  private emitRunStatus(
    bulkId: string,
    coord: BulkRunCoordinator,
    status: BulkRunStatus,
    finishedAt: string | null,
  ) {
    const values = [...coord.statuses.values()];
    this.bus.publish({
      type: 'bulk_status',
      bulkId,
      tenantId: coord.tenantId,
      status,
      counts: {
        total: values.length,
        queued: values.filter((s) => s === 'queued').length,
        running: values.filter((s) => s === 'running').length,
        succeeded: values.filter((s) => s === 'succeeded').length,
        failed: values.filter((s) => s === 'failed').length,
        cancelled: values.filter((s) => s === 'cancelled').length,
      },
      finishedAt,
      timestamp: new Date().toISOString(),
    });
  }

  private async processTargetJob(jobId: string, data: BulkTargetJobData): Promise<void> {
    const coord = this.coordinators.get(data.bulkId);
    if (!coord) return;

    await this.acquireSlot(coord);
    const startedAt = new Date().toISOString();

    try {
      if (coord.abortTriggered) {
        const reason =
          coord.abortReason ?? 'Cancelled due to stop-on-failure after an earlier target failed';
        coord.statuses.set(data.targetId, 'cancelled');
        await this.pool.query(
          `UPDATE bulk_operation_targets
           SET status = 'cancelled', error = $2, finished_at = now()
           WHERE id = $1`,
          [data.targetId, reason],
        );
        this.bus.publish({
          type: 'bulk_target_status',
          bulkId: data.bulkId,
          targetId: data.targetId,
          serverId: data.serverId,
          serverName: data.serverName,
          hostname: data.hostname,
          isProduction: data.isProduction,
          bullmqJobId: jobId || `bulk:${data.bulkId}:${data.serverId}`,
          tenantId: data.tenantId,
          status: 'cancelled',
          exitCode: null,
          error: reason,
          startedAt: null,
          finishedAt: new Date().toISOString(),
          timestamp: new Date().toISOString(),
        });
        await this.checkAndFinalizeRun(data.bulkId, coord);
        return;
      }

      coord.statuses.set(data.targetId, 'running');
      await this.pool.query(
        `UPDATE bulk_operation_targets SET status = 'running', started_at = now() WHERE id = $1`,
        [data.targetId],
      );
      this.bus.publish({
        type: 'bulk_target_status',
        bulkId: data.bulkId,
        targetId: data.targetId,
        serverId: data.serverId,
        serverName: data.serverName,
        hostname: data.hostname,
        isProduction: data.isProduction,
        bullmqJobId: jobId || `bulk:${data.bulkId}:${data.serverId}`,
        tenantId: data.tenantId,
        status: 'running',
        exitCode: null,
        error: null,
        startedAt,
        finishedAt: null,
        timestamp: new Date().toISOString(),
      });
      this.emitRunStatus(data.bulkId, coord, 'running', null);

      const timeoutMs = Math.max(10_000, (data.spec.timeoutSeconds ?? 300) * 1000);
      const command = await buildRemoteOperationCommand(
        {
          id: data.serverId,
          hostname: data.hostname,
          port: data.port,
          username: data.username,
          host_key_fingerprint: data.host_key_fingerprint,
          os: data.os,
          detected_os: data.detected_os,
        },
        data.spec,
        this.runCommand,
      );
      let stdoutAcc = '';
      let stderrAcc = '';

      const res = await this.runCommand(
        {
          id: data.serverId,
          hostname: data.hostname,
          port: data.port,
          username: data.username,
          host_key_fingerprint: data.host_key_fingerprint,
        },
        command,
        timeoutMs,
        (stream, chunk) => {
          if (stream === 'stdout') stdoutAcc += chunk;
          else stderrAcc += chunk;
          this.bus.publish({
            type: 'bulk_target_log',
            bulkId: data.bulkId,
            targetId: data.targetId,
            serverId: data.serverId,
            serverName: data.serverName,
            tenantId: data.tenantId,
            stream,
            chunk,
            timestamp: new Date().toISOString(),
          });
        },
      );

      const finalStdout = res.stdout || stdoutAcc;
      const finalStderr = res.stderr || stderrAcc;
      const targetStatus: BulkTargetStatus = res.exitCode === 0 ? 'succeeded' : 'failed';
      const errText =
        targetStatus === 'failed'
          ? finalStderr.trim() || `Exited with status code ${res.exitCode}`
          : null;

      if (finalStdout && !stdoutAcc) {
        this.bus.publish({
          type: 'bulk_target_log',
          bulkId: data.bulkId,
          targetId: data.targetId,
          serverId: data.serverId,
          serverName: data.serverName,
          tenantId: data.tenantId,
          stream: 'stdout',
          chunk: finalStdout,
          timestamp: new Date().toISOString(),
        });
      }
      if (finalStderr && !stderrAcc) {
        this.bus.publish({
          type: 'bulk_target_log',
          bulkId: data.bulkId,
          targetId: data.targetId,
          serverId: data.serverId,
          serverName: data.serverName,
          tenantId: data.tenantId,
          stream: 'stderr',
          chunk: finalStderr,
          timestamp: new Date().toISOString(),
        });
      }

      if (targetStatus === 'failed' && coord.stopOnFailure && !coord.abortTriggered) {
        coord.abortTriggered = true;
        coord.abortReason = `Stopped on failure after ${data.serverName} failed: ${errText}`;
      }

      coord.statuses.set(data.targetId, targetStatus);
      const finishedAt = new Date().toISOString();
      await this.pool.query(
        `UPDATE bulk_operation_targets
         SET status = $2, exit_code = $3, stdout = $4, stderr = $5, error = $6, finished_at = now()
         WHERE id = $1`,
        [data.targetId, targetStatus, res.exitCode, finalStdout, finalStderr, errText],
      );

      this.bus.publish({
        type: 'bulk_target_status',
        bulkId: data.bulkId,
        targetId: data.targetId,
        serverId: data.serverId,
        serverName: data.serverName,
        hostname: data.hostname,
        isProduction: data.isProduction,
        bullmqJobId: jobId || `bulk:${data.bulkId}:${data.serverId}`,
        tenantId: data.tenantId,
        status: targetStatus,
        exitCode: res.exitCode,
        error: errText,
        startedAt,
        finishedAt,
        timestamp: finishedAt,
      });

      await this.checkAndFinalizeRun(data.bulkId, coord);
    } catch (err) {
      const errText = err instanceof Error ? err.message : 'Bulk target execution failed';
      if (coord.stopOnFailure && !coord.abortTriggered) {
        coord.abortTriggered = true;
        coord.abortReason = `Stopped on failure after ${data.serverName} failed: ${errText}`;
      }
      coord.statuses.set(data.targetId, 'failed');
      const finishedAt = new Date().toISOString();
      await this.pool.query(
        `UPDATE bulk_operation_targets
         SET status = 'failed', exit_code = NULL, error = $2, finished_at = now()
         WHERE id = $1`,
        [data.targetId, errText],
      );
      this.bus.publish({
        type: 'bulk_target_status',
        bulkId: data.bulkId,
        targetId: data.targetId,
        serverId: data.serverId,
        serverName: data.serverName,
        hostname: data.hostname,
        isProduction: data.isProduction,
        bullmqJobId: jobId || `bulk:${data.bulkId}:${data.serverId}`,
        tenantId: data.tenantId,
        status: 'failed',
        exitCode: null,
        error: errText,
        startedAt,
        finishedAt,
        timestamp: finishedAt,
      });
      await this.checkAndFinalizeRun(data.bulkId, coord);
    } finally {
      this.releaseSlot(coord);
    }
  }

  private async checkAndFinalizeRun(bulkId: string, coord: BulkRunCoordinator): Promise<void> {
    const statuses = [...coord.statuses.values()];
    const hasPending = statuses.some((s) => s === 'queued' || s === 'running');
    if (hasPending) {
      this.emitRunStatus(bulkId, coord, 'running', null);
      return;
    }

    const succeeded = statuses.filter((s) => s === 'succeeded').length;
    const cancelled = statuses.filter((s) => s === 'cancelled').length;
    const finalStatus: BulkRunStatus =
      coord.abortTriggered && cancelled > 0
        ? 'stopped_on_failure'
        : succeeded === statuses.length
          ? 'succeeded'
          : succeeded === 0
            ? 'failed'
            : 'partial_failed';

    const finishedAt = new Date().toISOString();
    await this.pool.query(
      `UPDATE bulk_operations SET status = $2, finished_at = now() WHERE id = $1`,
      [bulkId, finalStatus],
    );
    this.emitRunStatus(bulkId, coord, finalStatus, finishedAt);

    await appendAuditLog(this.pool, {
      tenantId: coord.tenantId,
      actorId: coord.actorId,
      action: 'bulk.operation.complete',
      resourceType: 'bulk_operation',
      resourceId: bulkId,
      metadata: {
        finalStatus,
        total: statuses.length,
        succeeded,
        cancelled,
        status: finalStatus === 'failed' ? 500 : 200,
      },
    }).catch(() => undefined);

    const resolvers = coord.idleResolvers.splice(0, coord.idleResolvers.length);
    for (const resolve of resolvers) resolve();
  }
}
