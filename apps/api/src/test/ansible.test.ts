import fs from 'node:fs/promises';
import path from 'node:path';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import {
  buildDynamicInventory,
  parsePlayRecap,
  validatePlaybookYaml,
} from '../ansible/inventory.js';
import { registerAnsibleRoutes } from '../ansible/routes.js';
import type { ContainerRunInvocation } from '../ansible/runner.js';
import {
  AnsibleStreamBus,
  registerAnsibleWebSocketGateway,
  type AnsibleStreamEvent,
} from '../ansible/ws.js';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';

describe('Ansible playbook validation, dynamic inventory, and PLAY RECAP parsing', () => {
  it('validates playbook YAML and rejects missing hosts or tasks', () => {
    expect(() =>
      validatePlaybookYaml('---\n- hosts: all\n  tasks:\n    - ansible.builtin.ping:\n'),
    ).not.toThrow();
    expect(() => validatePlaybookYaml('just some text')).toThrow(/hosts/i);
    expect(() => validatePlaybookYaml('---\n- hosts: all\n')).toThrow(/tasks|roles/i);
  });

  it('builds dynamic inventory groups and parses PLAY RECAP cleanly', () => {
    const { runtimeInventory, sanitizedSummary } = buildDynamicInventory([
      {
        id: '11111111-1111-4111-8111-111111111111',
        name: 'ubuntu-prod-1',
        hostname: '10.0.1.11',
        port: 22,
        username: 'ubuntu',
        host_key_fingerprint: null,
        status: 'online',
        environment: 'Production',
        os: 'Ubuntu 22.04',
        detected_os: 'Ubuntu 22.04',
        tags: ['Production', 'web'],
        groups: ['frontend'],
        isProduction: true,
      },
      {
        id: '22222222-2222-4222-8222-222222222222',
        name: 'rocky-test-2',
        hostname: '10.0.1.12',
        port: 2223,
        username: 'rocky',
        host_key_fingerprint: null,
        status: 'online',
        environment: 'Testing',
        os: 'Rocky Linux 9',
        detected_os: 'Rocky Linux 9',
        tags: ['Testing'],
        groups: ['backend'],
        isProduction: false,
      },
    ]);

    expect(Object.keys(runtimeInventory.all.children)).toEqual(
      expect.arrayContaining([
        'env_production',
        'env_testing',
        'os_ubuntu',
        'os_rocky',
        'group_frontend',
        'group_backend',
        'tag_production',
        'tag_web',
      ]),
    );
    expect(sanitizedSummary.hostCount).toBe(2);
    expect(JSON.stringify(sanitizedSummary)).not.toContain('password');

    const recap = parsePlayRecap(
      [
        'PLAY [Baseline] ***',
        'TASK [ping] ***',
        'ok: [ubuntu-prod-1]',
        'PLAY RECAP *********************************************************************',
        'ubuntu-prod-1              : ok=3    changed=1    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0',
        'rocky-test-2               : ok=3    changed=1    unreachable=0    failed=0    skipped=1    rescued=0    ignored=0',
      ].join('\n'),
    );
    expect(recap.totals).toEqual({
      ok: 6,
      changed: 2,
      unreachable: 0,
      failed: 0,
      skipped: 1,
    });
  });
});

describe('Ansible isolated container execution, ephemeral credential wipe, check -> approved apply workflow, streaming & history', () => {
  const tenantId = '00000000-0000-4000-8000-000000000010';
  const serverUbuntuId = '00000000-0000-4000-8000-000000000021';
  const serverRockyId = '00000000-0000-4000-8000-000000000022';
  const operatorUserId = '00000000-0000-4000-8000-000000000002';
  const readonlyUserId = '00000000-0000-4000-8000-000000000003';
  const secret = 'test-ansible-approval-secret-32chars!';

  const samplePlaybook = [
    '---',
    '- name: Sample Check and Apply Playbook',
    '  hosts: all',
    '  tasks:',
    '    - name: Ping target',
    '      ansible.builtin.ping:',
    '    - name: Write marker',
    '      ansible.builtin.copy:',
    '        dest: /tmp/serverhub-marker',
    '        content: "hello {{ env_label | default(\'test\') }}"',
  ].join('\n');

  async function buildTestApp(
    executorImpl: (inv: ContainerRunInvocation) => Promise<{
      exitCode: number;
      stdout: string;
      stderr: string;
    }>,
  ) {
    const playbooks = new Map<string, Record<string, unknown>>();
    const approvals = new Map<string, Record<string, unknown>>();
    const runs = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [];

    const servers = new Map<string, Record<string, unknown>>([
      [
        serverUbuntuId,
        {
          id: serverUbuntuId,
          tenant_id: tenantId,
          name: 'ubuntu-target',
          hostname: '10.0.1.11',
          port: 22,
          username: 'ubuntu',
          host_key_fingerprint: null,
          status: 'online',
          environment: 'Testing',
          os: 'Ubuntu 22.04 LTS',
          detected_os: 'Ubuntu 22.04',
          tag_names: ['Testing'],
          tag_ids: [],
          group_names: ['targets'],
          group_ids: [],
        },
      ],
      [
        serverRockyId,
        {
          id: serverRockyId,
          tenant_id: tenantId,
          name: 'rocky-target',
          hostname: '10.0.1.12',
          port: 22,
          username: 'rocky',
          host_key_fingerprint: null,
          status: 'online',
          environment: 'Testing',
          os: 'Rocky Linux 9',
          detected_os: 'Rocky Linux 9',
          tag_names: ['Testing'],
          tag_ids: [],
          group_names: ['targets'],
          group_ids: [],
        },
      ],
    ]);

    const credByServer: Record<string, CredentialPlaintext> = {
      [serverUbuntuId]: {
        type: 'private_key',
        privateKey:
          '-----BEGIN OPENSSH PRIVATE KEY-----\nEPHEMERAL_TEST_KEY\n-----END OPENSSH PRIVATE KEY-----',
      },
      [serverRockyId]: {
        type: 'password',
        password: 'EPHEMERAL_TEST_PASSWORD',
      },
    };

    const rolePerms: Record<string, string[]> = {
      [operatorUserId]: [...(DEFAULT_ROLE_MATRIX.Operator ?? [])],
      [readonlyUserId]: [...(DEFAULT_ROLE_MATRIX['Read-only User'] ?? [])],
    };

    const mockPool = {
      query: async (sql: string, params: unknown[] = []) => {
        const s = sql.replace(/\s+/g, ' ').trim();

        if (s.includes('FROM user_roles ur') && s.includes('JOIN role_permissions rp')) {
          return { rows: (rolePerms[String(params[1])] ?? []).map((name) => ({ name })) };
        }
        if (s.includes('FROM user_roles ur JOIN roles r') && s.includes('EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (s.startsWith('SELECT server_id FROM server_permissions')) {
          return { rows: [{ server_id: serverUbuntuId }, { server_id: serverRockyId }] };
        }
        if (s.includes('FROM servers s LEFT JOIN server_tags')) {
          return { rows: [...servers.values()] };
        }

        // Playbooks CRUD
        if (s.startsWith('SELECT id, name, description, playbook_yaml')) {
          return { rows: [...playbooks.values()] };
        }
        if (s.startsWith('SELECT * FROM ansible_playbooks WHERE tenant_id = $1 AND id = $2')) {
          const pb = playbooks.get(String(params[1]));
          return { rows: pb ? [pb] : [] };
        }
        if (s.startsWith('INSERT INTO ansible_playbooks')) {
          const [id, tId, name, description, yaml, varsJson, tags, createdBy] = params;
          const now = new Date().toISOString();
          const row = {
            id: String(id),
            tenant_id: String(tId),
            name: String(name),
            description: String(description),
            playbook_yaml: String(yaml),
            default_extra_vars: JSON.parse(String(varsJson ?? '{}')),
            tags: tags as string[],
            created_by: String(createdBy),
            created_at: now,
            updated_at: now,
          };
          playbooks.set(row.id, row);
          return { rows: [row] };
        }

        // Approvals
        if (s.startsWith('INSERT INTO ansible_approvals')) {
          const [id, tId, uId, pbId, checkRunId, hash, targetIds, exp] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            user_id: String(uId),
            playbook_id: String(pbId),
            check_run_id: String(checkRunId),
            approval_hash: String(hash),
            target_server_ids: targetIds as string[],
            expires_at: String(exp),
            used_at: null as string | null,
          };
          approvals.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith('UPDATE ansible_approvals SET used_at = now()')) {
          const [id, tId, uId] = params;
          const row = approvals.get(String(id));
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

        // Runs
        if (
          s.includes('FROM ansible_runs WHERE tenant_id = $1 AND id = $2') &&
          s.includes("mode = 'check'")
        ) {
          const r = runs.get(String(params[1]));
          if (!r || r.mode !== 'check' || r.status !== 'succeeded' || r.playbook_id !== params[2]) {
            return { rows: [] };
          }
          return { rows: [r] };
        }
        if (s.startsWith('INSERT INTO ansible_runs')) {
          const [
            id,
            tId,
            pbId,
            pbName,
            pbSnap,
            createdBy,
            mode,
            serverIds,
            invJson,
            varsJson,
            checkRunId,
            apprId,
            image,
          ] = params;
          const row = {
            id: String(id),
            tenant_id: String(tId),
            playbook_id: String(pbId),
            playbook_name: String(pbName),
            playbook_snapshot: String(pbSnap),
            created_by: String(createdBy),
            mode: String(mode),
            status: 'running',
            server_ids: serverIds as string[],
            inventory_summary: JSON.parse(String(invJson ?? '{}')),
            extra_vars: JSON.parse(String(varsJson ?? '{}')),
            check_run_id: checkRunId ? String(checkRunId) : null,
            approval_id: apprId ? String(apprId) : null,
            container_image: String(image),
            ephemeral_creds_cleaned: false,
            exit_code: null as number | null,
            stdout: '',
            stderr: '',
            stats: {},
            started_at: new Date().toISOString(),
            finished_at: null as string | null,
          };
          runs.set(row.id, row);
          return { rows: [row] };
        }
        if (s.startsWith('UPDATE ansible_runs SET status = $2')) {
          const [id, status, invJson, cleaned, exitCode, stdout, stderr, statsJson] = params;
          const r = runs.get(String(id));
          if (r) {
            r.status = String(status);
            r.inventory_summary = JSON.parse(String(invJson));
            r.ephemeral_creds_cleaned = Boolean(cleaned);
            r.exit_code = Number(exitCode);
            r.stdout = String(stdout);
            r.stderr = String(stderr);
            r.stats = JSON.parse(String(statsJson));
            r.finished_at = new Date().toISOString();
          }
          return { rows: r ? [r] : [] };
        }
        if (s.startsWith("UPDATE ansible_runs SET status = 'failed'")) {
          const r = runs.get(String(params[0]));
          if (r) {
            r.status = 'failed';
            r.stderr = String(params[1]);
            r.ephemeral_creds_cleaned = true;
            r.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (s.startsWith('SELECT id, playbook_id, playbook_name, mode, status')) {
          const [, pbFilter, modeFilter, statusFilter] = params;
          return {
            rows: [...runs.values()].filter((r) => {
              if (pbFilter && r.playbook_id !== pbFilter) return false;
              if (modeFilter && r.mode !== modeFilter) return false;
              if (statusFilter && r.status !== statusFilter) return false;
              return true;
            }),
          };
        }
        if (s.startsWith('SELECT * FROM ansible_runs WHERE tenant_id = $1 AND id = $2')) {
          const r = runs.get(String(params[1]));
          return { rows: r ? [r] : [] };
        }
        if (s.startsWith('SELECT id FROM ansible_runs WHERE tenant_id = $1 AND id = $2')) {
          const r = runs.get(String(params[1]));
          return { rows: r ? [{ id: r.id }] : [] };
        }
        if (s.startsWith('INSERT INTO audit_logs')) {
          auditLogs.push({ sql: s, params });
          return { rows: [] };
        }

        throw new Error(`Unhandled SQL in ansible test mockPool: ${s}`);
      },
    } as unknown as Pool;

    const fakeCredentials = {
      async useCredential<T>(serverId: string, fn: (c: CredentialPlaintext) => Promise<T>) {
        const cred = credByServer[serverId];
        if (!cred) throw new Error('No credential');
        return fn(cred);
      },
    } as unknown as CredentialsService;

    const bus = new AnsibleStreamBus();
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

    registerAnsibleRoutes(app, mockPool, fakeCredentials, {
      bus,
      approvalSecret: secret,
      containerExecutor: executorImpl,
      runnerImage: 'serverhub-ansible-runner:test',
    });
    const wsGw = registerAnsibleWebSocketGateway(app, mockPool, bus);

    await app.listen({ port: 0, host: '127.0.0.1' });
    const addr = app.server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected HTTP port');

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
      baseUrl: `http://127.0.0.1:${addr.port}`,
      wsUrl: `ws://127.0.0.1:${addr.port}`,
      operatorToken,
      readonlyToken,
    };
  }

  it('runs sample playbook in check mode then approved real apply mode on both targets, streams output, records history, and leaves zero credentials on disk', async () => {
    const capturedInvocations: Array<{
      workDir: string;
      args: string[];
      keyExistedDuringRun: boolean;
      inventoryContainedPasswordDuringRun: boolean;
    }> = [];

    const ctx = await buildTestApp(async (inv) => {
      const ubuntuKeyFile = path.join(inv.workDir, 'keys', `${serverUbuntuId}.key`);
      const inventoryFile = path.join(inv.workDir, 'inventory.json');

      const keyContents = await fs.readFile(ubuntuKeyFile, 'utf8');
      const invContents = await fs.readFile(inventoryFile, 'utf8');

      capturedInvocations.push({
        workDir: inv.workDir,
        args: inv.args,
        keyExistedDuringRun: keyContents.includes('EPHEMERAL_TEST_KEY'),
        inventoryContainedPasswordDuringRun: invContents.includes('EPHEMERAL_TEST_PASSWORD'),
      });

      const isCheck = inv.args.includes('--check');
      const out = [
        `PLAY [Sample Check and Apply Playbook] *** (${isCheck ? 'CHECK MODE' : 'APPLY'})`,
        'TASK [Ping target] ***',
        'ok: [ubuntu-target]',
        'ok: [rocky-target]',
        'TASK [Write marker] ***',
        isCheck ? 'changed: [ubuntu-target] (check)' : 'changed: [ubuntu-target]',
        isCheck ? 'changed: [rocky-target] (check)' : 'changed: [rocky-target]',
        'PLAY RECAP *********************************************************************',
        'ubuntu-target              : ok=2    changed=1    unreachable=0    failed=0    skipped=0',
        'rocky-target               : ok=2    changed=1    unreachable=0    failed=0    skipped=0',
        '',
      ].join('\n');

      inv.onChunk?.('stdout', out);
      return { exitCode: 0, stdout: out, stderr: '' };
    });

    try {
      // Read-only user cannot create playbooks
      const roCreate = await fetch(`${ctx.baseUrl}/ansible/playbooks`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.readonlyToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Denied', playbookYaml: samplePlaybook }),
      });
      expect(roCreate.status).toBe(403);

      // 1. Operator stores playbook
      const createPb = await fetch(`${ctx.baseUrl}/ansible/playbooks`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: 'Sample Fleet Baseline',
          description: 'Ping and marker test',
          playbookYaml: samplePlaybook,
          defaultExtraVars: { env_label: 'ci' },
          tags: ['baseline'],
        }),
      });
      expect(createPb.status).toBe(201);
      const playbook = (await createPb.json()) as { id: string };

      // 2. Preview dynamic inventory without exposing secrets
      const invRes = await fetch(`${ctx.baseUrl}/ansible/inventory/preview`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ serverIds: [serverUbuntuId, serverRockyId] }),
      });
      expect(invRes.status).toBe(200);
      const invData = (await invRes.json()) as {
        summary: { hostCount: number; groups: Record<string, string[]> };
      };
      expect(invData.summary.hostCount).toBe(2);
      expect(invData.summary.groups.os_ubuntu).toEqual(['ubuntu-target']);
      expect(invData.summary.groups.os_rocky).toEqual(['rocky-target']);
      expect(JSON.stringify(invData)).not.toContain('EPHEMERAL_TEST');

      // 3. Real apply WITHOUT prior check mode MUST fail (409)
      const unapprovedApply = await fetch(`${ctx.baseUrl}/ansible/playbooks/${playbook.id}/run`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          mode: 'apply',
          serverIds: [serverUbuntuId, serverRockyId],
          approved: true,
        }),
      });
      expect(unapprovedApply.status).toBe(409);

      // 4. Connect /ws/ansible and execute CHECK MODE (dry run)
      const wsEvents: AnsibleStreamEvent[] = [];
      const ws = new WebSocket(`${ctx.wsUrl}/ws/ansible`, {
        headers: { Authorization: `Bearer ${ctx.operatorToken}` },
      });
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve());
        ws.on('error', reject);
      });
      ws.on('message', (d) => wsEvents.push(JSON.parse(String(d)) as AnsibleStreamEvent));

      const checkRes = await fetch(`${ctx.baseUrl}/ansible/playbooks/${playbook.id}/run`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          mode: 'check',
          serverIds: [serverUbuntuId, serverRockyId],
          extraVars: { env_label: 'staging' },
        }),
      });
      expect(checkRes.status).toBe(201);
      const checkPayload = (await checkRes.json()) as {
        run: {
          id: string;
          mode: string;
          status: string;
          ephemeral_creds_cleaned: boolean;
          stats: { totals: { ok: number; changed: number; failed: number } };
        };
        approvalToken: string;
      };
      expect(checkPayload.run.mode).toBe('check');
      expect(checkPayload.run.status).toBe('succeeded');
      expect(checkPayload.run.ephemeral_creds_cleaned).toBe(true);
      expect(checkPayload.run.stats.totals).toMatchObject({ ok: 4, changed: 2, failed: 0 });
      expect(checkPayload.approvalToken).toMatch(/^ans_appr\./);

      // Verify container isolation args & ephemeral creds existed during run AND are GONE after
      expect(capturedInvocations).toHaveLength(1);
      const checkInv = capturedInvocations[0]!;
      expect(checkInv.args).toContain('--rm');
      expect(checkInv.args).toContain('--cap-drop=ALL');
      expect(checkInv.args).toContain('HOME=/tmp');
      expect(checkInv.args).toContain('ANSIBLE_HOME=/tmp/.ansible');
      expect(checkInv.args).toContain('ANSIBLE_SSH_CONTROL_PATH_DIR=/tmp/.ansible/cp');
      expect(checkInv.args).toContain('--check');
      expect(checkInv.args).toContain('--diff');
      expect(checkInv.keyExistedDuringRun).toBe(true);
      expect(checkInv.inventoryContainedPasswordDuringRun).toBe(true);
      await expect(fs.access(checkInv.workDir)).rejects.toThrow();

      // 5. Real apply with mismatched target list rejected (409)
      const mismatchedApply = await fetch(`${ctx.baseUrl}/ansible/playbooks/${playbook.id}/run`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          mode: 'apply',
          serverIds: [serverUbuntuId],
          extraVars: { env_label: 'staging' },
          checkRunId: checkPayload.run.id,
          approvalToken: checkPayload.approvalToken,
          approved: true,
        }),
      });
      expect(mismatchedApply.status).toBe(409);

      // 6. Approved real apply run executes against both targets and wipes creds
      const applyRes = await fetch(`${ctx.baseUrl}/ansible/playbooks/${playbook.id}/run`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          mode: 'apply',
          serverIds: [serverUbuntuId, serverRockyId],
          extraVars: { env_label: 'staging' },
          checkRunId: checkPayload.run.id,
          approvalToken: checkPayload.approvalToken,
          approved: true,
        }),
      });
      expect(applyRes.status).toBe(201);
      const applyPayload = (await applyRes.json()) as {
        run: {
          id: string;
          mode: string;
          status: string;
          check_run_id: string;
          ephemeral_creds_cleaned: boolean;
        };
      };
      expect(applyPayload.run.mode).toBe('apply');
      expect(applyPayload.run.status).toBe('succeeded');
      expect(applyPayload.run.check_run_id).toBe(checkPayload.run.id);
      expect(applyPayload.run.ephemeral_creds_cleaned).toBe(true);

      const applyInv = capturedInvocations[1]!;
      expect(applyInv.args).not.toContain('--check');
      await expect(fs.access(applyInv.workDir)).rejects.toThrow();

      // Replaying single-use token fails (409)
      const replayRes = await fetch(`${ctx.baseUrl}/ansible/playbooks/${playbook.id}/run`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          mode: 'apply',
          serverIds: [serverUbuntuId, serverRockyId],
          extraVars: { env_label: 'staging' },
          checkRunId: checkPayload.run.id,
          approvalToken: checkPayload.approvalToken,
          approved: true,
        }),
      });
      expect(replayRes.status).toBe(409);

      // 7. History & streamed logs check
      const historyRes = await fetch(`${ctx.baseUrl}/ansible/runs`, {
        headers: { Authorization: `Bearer ${ctx.readonlyToken}` },
      });
      expect(historyRes.status).toBe(200);
      const runsList = (await historyRes.json()) as Array<{ id: string; mode: string }>;
      expect(runsList).toHaveLength(2);
      expect(runsList.map((r) => r.mode)).toEqual(expect.arrayContaining(['check', 'apply']));

      await new Promise((r) => setTimeout(r, 30));
      ws.close();
      expect(wsEvents.some((e) => e.type === 'ansible_log' && e.mode === 'check')).toBe(true);
      expect(wsEvents.some((e) => e.type === 'ansible_log' && e.mode === 'apply')).toBe(true);
      expect(wsEvents.some((e) => e.type === 'ansible_status' && e.status === 'succeeded')).toBe(
        true,
      );
    } finally {
      await ctx.wsGw.close();
      await ctx.app.close();
    }
  });

  it('wipes ephemeral credentials from disk even when the isolated container run fails', async () => {
    let failedWorkDir = '';
    const ctx = await buildTestApp(async (inv) => {
      failedWorkDir = inv.workDir;
      return { exitCode: 2, stdout: 'FAILED!', stderr: 'unreachable host' };
    });

    try {
      const createPb = await fetch(`${ctx.baseUrl}/ansible/playbooks`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ name: 'Failing Playbook', playbookYaml: samplePlaybook }),
      });
      const pb = (await createPb.json()) as { id: string };

      const failRes = await fetch(`${ctx.baseUrl}/ansible/playbooks/${pb.id}/run`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ctx.operatorToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          mode: 'check',
          serverIds: [serverUbuntuId],
        }),
      });
      expect(failRes.status).toBe(201);
      const failBody = (await failRes.json()) as {
        run: { status: string; ephemeral_creds_cleaned: boolean };
        approvalToken?: string;
      };
      expect(failBody.run.status).toBe('failed');
      expect(failBody.run.ephemeral_creds_cleaned).toBe(true);
      expect(failBody.approvalToken).toBeUndefined();
      expect(failedWorkDir).not.toBe('');
      await expect(fs.access(failedWorkDir)).rejects.toThrow();
    } finally {
      await ctx.wsGw.close();
      await ctx.app.close();
    }
  });
});
