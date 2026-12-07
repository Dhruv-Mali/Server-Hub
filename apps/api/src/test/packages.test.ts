import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import {
  buildPackageExecuteCommand,
  parseInstalledPackages,
  parseNativeHistory,
  parseOutdatedPackages,
  parsePackagePreviewOutput,
  validatePackageName,
} from '../packages/managers.js';
import { registerPackageRoutes } from '../packages/routes.js';
import { JobStreamBus, type JobStreamEvent, registerJobsWebSocketGateway } from '../packages/ws.js';
import type { SshCommandRunner } from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';

describe('Packages module (APT & DNF/YUM), dry-run approval, job streaming, and RBAC', () => {
  it('validates package names against injection and parses APT & DNF/YUM installed, outdated, preview, and history outputs', () => {
    expect(validatePackageName('htop')).toBe('htop');
    expect(validatePackageName('python3-pip')).toBe('python3-pip');
    expect(validatePackageName('libssl3t64')).toBe('libssl3t64');

    for (const bad of [
      'htop; id',
      'curl && rm -rf /',
      '-y',
      '$(whoami)',
      'pkg`id`',
      '../curl',
      '',
    ]) {
      expect(() => validatePackageName(bad)).toThrow(CommandValidationError);
      expect(() => buildPackageExecuteCommand('apt', 'install', [bad])).toThrow(
        CommandValidationError,
      );
    }

    const aptInstalled = parseInstalledPackages(
      'apt',
      'curl\t8.5.0-2ubuntu10.5\tamd64\tii \tcommand line tool for transferring data\nhtop\t3.3.0-4\tamd64\trc \tremoved',
    );
    expect(aptInstalled).toEqual([
      {
        name: 'curl',
        version: '8.5.0-2ubuntu10.5',
        arch: 'amd64',
        summary: 'command line tool for transferring data',
      },
    ]);

    const aptOutdated = parseOutdatedPackages(
      'apt',
      'Listing... Done\ncurl/noble-updates,noble-security 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]\n',
    );
    expect(aptOutdated).toEqual([
      {
        name: 'curl',
        repository: 'noble-updates,noble-security',
        newVersion: '8.5.0-2ubuntu10.6',
        arch: 'amd64',
        currentVersion: '8.5.0-2ubuntu10.5',
        security: true,
      },
    ]);

    const dnfOutdated = parseOutdatedPackages(
      'dnf',
      'curl.x86_64   7.76.1-29.el9_4.1   baseos\n---RPM_INSTALLED---\ncurl.x86_64\t7.76.1-28.el9\n',
    );
    expect(dnfOutdated).toEqual([
      {
        name: 'curl',
        arch: 'x86_64',
        newVersion: '7.76.1-29.el9_4.1',
        currentVersion: '7.76.1-28.el9',
        repository: 'baseos',
        security: false,
      },
    ]);

    const aptPreview = parsePackagePreviewOutput(
      'apt',
      'install',
      ['htop'],
      'Inst htop (3.3.0-4build1 Ubuntu:24.04/noble [amd64])\n0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.',
      '',
    );
    expect(aptPreview.summary.installCount).toBe(1);
    expect(aptPreview.toInstall[0]?.name).toBe('htop');

    const dnfPreview = parsePackagePreviewOutput(
      'dnf',
      'upgrade',
      ['kernel'],
      [
        'Upgrading:',
        ' kernel-core  x86_64  5.14.0-427.el9  baseos  16 M',
        'Transaction Summary',
        'Upgrade 1 Package',
      ].join('\n'),
      '',
    );
    expect(dnfPreview.summary.upgradeCount).toBe(1);
    expect(dnfPreview.summary.rebootRecommended).toBe(true);

    const aptHist = parseNativeHistory(
      'apt',
      'Start-Date: 2026-12-01  12:00:00\nCommandline: apt-get -y install htop\nInstall: htop:amd64 (3.3.0-4build1)\n',
    );
    expect(aptHist[0]?.command).toContain('apt-get -y install htop');
  });

  const tenantId = '00000000-0000-4000-8000-000000000010';
  const ubuntuId = '00000000-0000-4000-8000-000000000021';
  const rockyId = '00000000-0000-4000-8000-000000000022';
  const deniedServerId = '00000000-0000-4000-8000-000000000023';
  const operatorId = '00000000-0000-4000-8000-000000000002';
  const readonlyId = '00000000-0000-4000-8000-000000000003';

  async function createHarness() {
    const executedCommands: Array<{ serverId: string; command: string }> = [];
    const jobs = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [];

    const ubuntuInstalled = new Map<string, { version: string; arch: string; summary: string }>([
      ['curl', { version: '8.5.0-2ubuntu10.5', arch: 'amd64', summary: 'URL transfer tool' }],
    ]);
    const rockyInstalled = new Map<string, { version: string; arch: string; summary: string }>([
      ['curl', { version: '7.76.1-28.el9', arch: 'x86_64', summary: 'URL transfer tool' }],
    ]);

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
        if (sql.includes('SELECT 1 FROM servers WHERE tenant_id = $1 AND id = $2')) {
          const sid = String(params[1]);
          return {
            rows:
              sid === ubuntuId || sid === rockyId || sid === deniedServerId
                ? [{ '?column?': 1 }]
                : [],
          };
        }
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (sql.includes('FROM server_permissions')) {
          const sid = String(params[2]);
          return { rows: sid === ubuntuId || sid === rockyId ? [{ '?column?': 1 }] : [] };
        }
        if (
          sql.includes('SELECT id, hostname, port, username, host_key_fingerprint, os, detected_os')
        ) {
          const sid = String(params[1]);
          if (sid === ubuntuId) {
            return {
              rows: [
                {
                  id: ubuntuId,
                  hostname: 'ubuntu-target',
                  port: 22,
                  username: 'testuser',
                  host_key_fingerprint: null,
                  os: 'Ubuntu',
                  detected_os: 'Ubuntu',
                },
              ],
            };
          }
          if (sid === rockyId) {
            return {
              rows: [
                {
                  id: rockyId,
                  hostname: 'rocky-target',
                  port: 22,
                  username: 'testuser',
                  host_key_fingerprint: null,
                  os: 'Rocky Linux',
                  detected_os: 'Rocky Linux',
                },
              ],
            };
          }
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO jobs')) {
          const row = {
            id: String(params[0]),
            tenant_id: String(params[1]),
            server_id: String(params[2]),
            created_by: String(params[3]),
            type: String(params[4]),
            status: 'running',
            payload: JSON.parse(String(params[5])),
            approval_summary: params[6] ? JSON.parse(String(params[6])) : null,
            output_log: '',
            result: null,
            created_at: new Date().toISOString(),
            finished_at: null,
          };
          jobs.set(row.id, row);
          return { rows: [] };
        }
        if (sql.includes('UPDATE jobs')) {
          const existing = jobs.get(String(params[0]));
          if (existing) {
            existing.status = params[1];
            existing.output_log = params[2];
            existing.result = JSON.parse(String(params[3]));
            existing.finished_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (sql.includes('FROM jobs') && sql.includes('ORDER BY created_at DESC')) {
          const sid = String(params[1]);
          return { rows: [...jobs.values()].filter((j) => j.server_id === sid).reverse() };
        }
        if (sql.includes('FROM jobs') && sql.includes('AND id = $3')) {
          const j = jobs.get(String(params[2]));
          return { rows: j && j.server_id === String(params[1]) ? [j] : [] };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const fakeCredentials = {
      useCredential: async <T>(_sid: string, cb: (cred: CredentialPlaintext) => Promise<T>) =>
        cb({ type: 'password', password: 'secret-password' }),
    } as unknown as CredentialsService;

    const runner: SshCommandRunner = async (server, _auth, command, _timeoutMs, onChunk) => {
      executedCommands.push({ serverId: server.id, command });

      if (server.id === ubuntuId) {
        if (command.includes('dpkg-query')) {
          const lines = [...ubuntuInstalled.entries()].map(
            ([name, p]) => `${name}\t${p.version}\t${p.arch}\tii \t${p.summary}`,
          );
          return { exitCode: 0, stdout: lines.join('\n'), stderr: '' };
        }
        if (command.includes('apt list --upgradable')) {
          return {
            exitCode: 0,
            stdout:
              'Listing... Done\ncurl/noble-updates,noble-security 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]\n',
            stderr: '',
          };
        }
        if (command.includes('apt-get -s -y install') && command.includes("'htop'")) {
          return {
            exitCode: 0,
            stdout:
              'Reading package lists...\nThe following NEW packages will be installed:\n  htop\nInst htop (3.3.0-4build1 Ubuntu:24.04/noble [amd64])\n0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n',
            stderr: '',
          };
        }
        if (command.includes('apt-get -y install') && command.includes("'htop'")) {
          onChunk?.('stdout', 'Reading package lists...\n');
          await new Promise((r) => setTimeout(r, 15));
          onChunk?.('stdout', 'Setting up htop (3.3.0-4build1) ...\n');
          ubuntuInstalled.set('htop', {
            version: '3.3.0-4build1',
            arch: 'amd64',
            summary: 'interactive processes viewer',
          });
          return { exitCode: 0, stdout: 'Setting up htop (3.3.0-4build1) ...\n', stderr: '' };
        }
        if (command.includes('apt-get -s -y remove') && command.includes("'htop'")) {
          return {
            exitCode: 0,
            stdout: 'Remv htop [3.3.0-4build1]\n0 upgraded, 0 newly installed, 1 to remove.\n',
            stderr: '',
          };
        }
        if (command.includes('apt-get -y remove') && command.includes("'htop'")) {
          onChunk?.('stdout', 'Removing htop (3.3.0-4build1) ...\n');
          ubuntuInstalled.delete('htop');
          return { exitCode: 0, stdout: 'Removing htop ...\n', stderr: '' };
        }
        if (command.includes('tail -n 120 /var/log/apt/history.log')) {
          return {
            exitCode: 0,
            stdout:
              'Start-Date: 2026-12-02  10:00:00\nCommandline: apt-get -y install htop\nInstall: htop:amd64 (3.3.0-4build1)\n',
            stderr: '',
          };
        }
      }

      if (server.id === rockyId) {
        if (command.startsWith('LANG=C rpm -qa')) {
          const lines = [...rockyInstalled.entries()].map(
            ([name, p]) => `${name}\t${p.version}\t${p.arch}\t${p.summary}`,
          );
          return { exitCode: 0, stdout: lines.join('\n'), stderr: '' };
        }
        if (command.includes('dnf check-update')) {
          return {
            exitCode: 0,
            stdout:
              'curl.x86_64 7.76.1-29.el9_4.1 baseos\n---RPM_INSTALLED---\ncurl.x86_64\t7.76.1-28.el9\n',
            stderr: '',
          };
        }
        if (command.includes('dnf --assumeno install') && command.includes("'htop'")) {
          return {
            exitCode: 1,
            stdout:
              'Installing:\n htop  x86_64  3.3.0-2.el9  epel  165 k\nTransaction Summary\nInstall 1 Package\nOperation aborted.\n',
            stderr: '',
          };
        }
        if (command.includes('dnf -y install') && command.includes("'htop'")) {
          onChunk?.('stdout', 'Installing : htop-3.3.0-2.el9.x86_64\nComplete!\n');
          rockyInstalled.set('htop', {
            version: '3.3.0-2.el9',
            arch: 'x86_64',
            summary: 'Interactive process viewer',
          });
          return { exitCode: 0, stdout: 'Complete!\n', stderr: '' };
        }
      }

      if (command.startsWith("printf 'UPTIME=")) {
        return { exitCode: 0, stdout: 'UPTIME=up 2 hours\nUSERS=1\n', stderr: '' };
      }

      return { exitCode: 0, stdout: '', stderr: '' };
    };

    const jobBus = new JobStreamBus();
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
    registerPackageRoutes(app, mockPool, fakeCredentials, { jobBus, commandRunner: runner });
    const gateway = registerJobsWebSocketGateway(app, mockPool, jobBus);
    await app.listen({ port: 0, host: '127.0.0.1' });
    const addr = app.server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected TCP port');

    return {
      app,
      gateway,
      executedCommands,
      auditLogs,
      baseUrl: `http://127.0.0.1:${addr.port}`,
      wsBaseUrl: `ws://127.0.0.1:${addr.port}`,
    };
  }

  it('lists updates on both Ubuntu (APT) and Rocky (DNF), enforces approval, streams job logs over /ws/jobs for approved installs, and checks RBAC', async () => {
    const h = await createHarness();
    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      // 1. Connect /ws/jobs for Ubuntu target & verify unauthorized server denial
      const events: JobStreamEvent[] = [];
      const ws = new WebSocket(`${h.wsBaseUrl}/ws/jobs?serverId=${ubuntuId}`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve());
        ws.on('error', reject);
      });

      const deniedPromise = new Promise<Record<string, unknown>>((resolve) => {
        ws.on('message', (raw) => {
          const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
          if (msg.type === 'job_log' || msg.type === 'job_status') {
            events.push(msg as unknown as JobStreamEvent);
          } else if (msg.type === 'error' && msg.serverId === deniedServerId) {
            resolve(msg);
          }
        });
      });
      ws.send(JSON.stringify({ action: 'subscribe', serverId: deniedServerId }));
      expect((await deniedPromise).code).toBe('forbidden');

      // 2. List updates on both Ubuntu (APT) and Rocky (DNF)
      const ubuntuListRes = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(ubuntuListRes.status).toBe(200);
      const ubuntuData = (await ubuntuListRes.json()) as {
        manager: string;
        outdated: Array<{ name: string; security: boolean }>;
      };
      expect(ubuntuData.manager).toBe('apt');
      expect(ubuntuData.outdated[0]).toMatchObject({ name: 'curl', security: true });

      const rockyListRes = await fetch(`${h.baseUrl}/servers/${rockyId}/packages`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(rockyListRes.status).toBe(200);
      const rockyData = (await rockyListRes.json()) as {
        manager: string;
        outdated: Array<{ name: string; newVersion: string }>;
      };
      expect(rockyData.manager).toBe('dnf');
      expect(rockyData.outdated[0]?.name).toBe('curl');

      // 3. Unapproved install, remove, upgrade, or reboot is blocked (409) and never runs SSH
      const cmdCountBefore = h.executedCommands.length;
      const noApprovalInstall = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages/install`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ packages: ['htop'] }),
      });
      expect(noApprovalInstall.status).toBe(409);
      expect((await noApprovalInstall.json()).code).toBe('approval_required');

      const noApprovalReboot = await fetch(`${h.baseUrl}/servers/${ubuntuId}/power`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'reboot', approved: false }),
      });
      expect(noApprovalReboot.status).toBe(409);
      expect(h.executedCommands.length).toBe(cmdCountBefore);

      // 4. Preview -> Approve -> Install small package (`htop`) on Ubuntu (APT) with streamed /ws/jobs output
      const previewRes = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages/preview`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'install', packages: ['htop'] }),
      });
      expect(previewRes.status).toBe(200);
      const previewJson = (await previewRes.json()) as {
        approvalToken: string;
        plan: { summary: { installCount: number }; toInstall: Array<{ name: string }> };
      };
      expect(previewJson.plan.summary.installCount).toBe(1);
      expect(previewJson.plan.toInstall[0]?.name).toBe('htop');

      const execRes = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages/install`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packages: ['htop'],
          approvalToken: previewJson.approvalToken,
          approved: true,
        }),
      });
      expect(execRes.status).toBe(202);
      const { jobId } = (await execRes.json()) as { jobId: string };

      // Single-use approvalToken cannot be replayed
      const replayRes = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages/install`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packages: ['htop'],
          approvalToken: previewJson.approvalToken,
          approved: true,
        }),
      });
      expect(replayRes.status).toBe(409);

      // Wait for background job completion & verify streamed logs + status
      await new Promise((r) => setTimeout(r, 80));
      expect(
        events.some(
          (e) => e.type === 'job_log' && e.jobId === jobId && e.chunk.includes('Setting up htop'),
        ),
      ).toBe(true);
      expect(
        events.some(
          (e) => e.type === 'job_status' && e.jobId === jobId && e.status === 'succeeded',
        ),
      ).toBe(true);

      // Installed list now includes htop
      const afterInstall = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages?tab=installed`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      const afterJson = (await afterInstall.json()) as { installed: Array<{ name: string }> };
      expect(afterJson.installed.some((p) => p.name === 'htop')).toBe(true);

      // 5. Preview -> Approve -> Install `htop` on Rocky (DNF) end-to-end
      const rockyPreview = await fetch(`${h.baseUrl}/servers/${rockyId}/packages/preview`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'install', packages: ['htop'] }),
      });
      expect(rockyPreview.status).toBe(200);
      const rockyPreviewJson = (await rockyPreview.json()) as { approvalToken: string };

      const rockyExec = await fetch(`${h.baseUrl}/servers/${rockyId}/packages/execute`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${opToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'install',
          packages: ['htop'],
          approvalToken: rockyPreviewJson.approvalToken,
          approved: true,
        }),
      });
      expect(rockyExec.status).toBe(202);
      await new Promise((r) => setTimeout(r, 40));

      const rockyAfter = await fetch(`${h.baseUrl}/servers/${rockyId}/packages?tab=installed`, {
        headers: { Authorization: `Bearer ${opToken}` },
      });
      const rockyAfterJson = (await rockyAfter.json()) as { installed: Array<{ name: string }> };
      expect(rockyAfterJson.installed.some((p) => p.name === 'htop')).toBe(true);

      // 6. Job & native history endpoint
      const historyRes = await fetch(
        `${h.baseUrl}/servers/${ubuntuId}/packages/jobs?includeNative=true`,
        { headers: { Authorization: `Bearer ${opToken}` } },
      );
      expect(historyRes.status).toBe(200);
      const histJson = (await historyRes.json()) as {
        jobs: Array<{ id: string; status: string; output_log: string }>;
        nativeHistory: Array<{ command: string }>;
      };
      expect(histJson.jobs[0]).toMatchObject({ id: jobId, status: 'succeeded' });
      expect(histJson.nativeHistory[0]?.command).toContain('apt-get -y install htop');

      // 7. RBAC: Read-only User can view packages/history (200), denied on install/power (403)
      const roList = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages`, {
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(roList.status).toBe(200);

      const roInstall = await fetch(`${h.baseUrl}/servers/${ubuntuId}/packages/install`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${roToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ packages: ['htop'], approved: true, approvalToken: 'appr_fake' }),
      });
      expect(roInstall.status).toBe(403);

      const roReboot = await fetch(`${h.baseUrl}/servers/${ubuntuId}/power`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${roToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'reboot', approved: true, approvalToken: 'appr_fake' }),
      });
      expect(roReboot.status).toBe(403);

      expect(h.auditLogs.map((a) => a.action)).toEqual(
        expect.arrayContaining(['package.install.approved', 'package.install.succeeded']),
      );

      ws.close();
    } finally {
      await h.gateway.close();
      await h.app.close();
    }
  });
});
