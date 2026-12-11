import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import { registerSystemRoutes } from '../system/routes.js';
import type { SshCommandRunner } from '../system/ssh.js';
import {
  CommandValidationError,
  buildCustomServiceDefinition,
  buildProcessKillCommand,
  buildServiceActionCommand,
  buildServiceLogsCommand,
  buildSystemLogsCommand,
  parseProcessListOutput,
  parseServiceListOutput,
  validatePid,
  validateServiceName,
} from '../system/templates.js';

describe('Service and process management, command templates, critical protection, and RBAC', () => {
  it('validates service names, PIDs, and journalctl options and blocks shell injection attempts', () => {
    expect(validateServiceName('nginx')).toEqual({
      unitName: 'nginx.service',
      baseName: 'nginx',
      isCritical: false,
    });
    expect(validateServiceName('sshd.service')).toEqual({
      unitName: 'sshd.service',
      baseName: 'sshd',
      isCritical: true,
    });
    expect(validateServiceName('postgresql@16-main')).toEqual({
      unitName: 'postgresql@16-main.service',
      baseName: 'postgresql@16-main',
      isCritical: true,
    });

    const injectionPayloads = [
      'sshd; rm -rf /',
      'nginx && id',
      'sshd | cat /etc/passwd',
      'nginx`whoami`',
      '$(id)',
      "sshd'\nwhoami",
      '../sshd',
      '-Hevil',
      'docker.socket',
      'ssh name',
      '',
    ];
    for (const payload of injectionPayloads) {
      expect(() => validateServiceName(payload)).toThrow(CommandValidationError);
      expect(() => buildServiceActionCommand('restart', payload)).toThrow(CommandValidationError);
    }

    expect(validatePid('1234')).toBe(1234);
    expect(() => validatePid('1')).toThrow(CommandValidationError);
    expect(() => validatePid('0')).toThrow(CommandValidationError);
    expect(() => validatePid('-9')).toThrow(CommandValidationError);
    expect(() => validatePid('123; id')).toThrow(CommandValidationError);
    expect(() => buildProcessKillCommand('123 && reboot', 'SIGTERM')).toThrow(
      CommandValidationError,
    );
    expect(() => buildProcessKillCommand(42, 'SIGEVIL')).toThrow(CommandValidationError);

    const safeLogs = buildServiceLogsCommand('nginx', {
      lines: '150',
      since: '1h',
      priority: 'err',
    });
    expect(safeLogs.command).toBe(
      "LANG=C journalctl -u 'nginx.service' --no-pager -n 150 --output=short-iso --since '1 hour ago' -p err",
    );
    expect(buildSystemLogsCommand({ source: 'journal', lines: '100', since: '15m' }).command).toBe(
      "LANG=C journalctl --no-pager --output=short-iso --since '15 minutes ago' -n 100",
    );
    expect(() => buildServiceLogsCommand('nginx', { lines: 100, since: "1h'; id #" })).toThrow(
      CommandValidationError,
    );
  });

  const tenantId = '00000000-0000-4000-8000-000000000010';
  const serverId = '00000000-0000-4000-8000-000000000021';
  const deniedServerId = '00000000-0000-4000-8000-000000000022';
  const operatorId = '00000000-0000-4000-8000-000000000002';
  const readonlyId = '00000000-0000-4000-8000-000000000003';

  async function createHarness() {
    const executedCommands: string[] = [];
    const receivedStdin: string[] = [];
    const auditLogs: Array<Record<string, unknown>> = [];
    const customServicesStore: Array<{
      id: string;
      tenant_id: string;
      server_id: string;
      name: string;
      service_type: string;
      install_path: string;
      start_command: string;
      stop_command: string;
      status_pattern: string;
      use_sudo: boolean;
      created_at: string;
      updated_at: string;
    }> = [];
    let tomcatRunning = true;
    let nginxActive = 'active';
    let nginxSub = 'running';
    let nginxEnabled = 'enabled';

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
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (sql.includes('FROM server_permissions')) {
          const sid = String(params[2]);
          return { rows: sid === serverId ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('INSERT INTO server_custom_services')) {
          const row = {
            id: '00000000-0000-4000-8000-000000000099',
            tenant_id: String(params[0]),
            server_id: String(params[1]),
            name: String(params[2]),
            service_type: String(params[3]),
            install_path: String(params[4]),
            start_command: String(params[5]),
            stop_command: String(params[6]),
            status_pattern: String(params[7]),
            use_sudo: Boolean(params[8]),
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          };
          customServicesStore.push(row);
          return { rows: [row] };
        }
        if (sql.includes('FROM server_custom_services') && sql.includes('ORDER BY name ASC')) {
          return {
            rows: customServicesStore.filter(
              (r) => r.tenant_id === String(params[0]) && r.server_id === String(params[1]),
            ),
          };
        }
        if (
          sql.includes('FROM server_custom_services') &&
          sql.includes('WHERE tenant_id = $1 AND server_id = $2 AND id = $3')
        ) {
          return {
            rows: customServicesStore.filter(
              (r) =>
                r.tenant_id === String(params[0]) &&
                r.server_id === String(params[1]) &&
                r.id === String(params[2]),
            ),
          };
        }
        if (sql.includes('DELETE FROM server_custom_services')) {
          const idx = customServicesStore.findIndex(
            (r) =>
              r.tenant_id === String(params[0]) &&
              r.server_id === String(params[1]) &&
              r.id === String(params[2]),
          );
          if (idx === -1) return { rows: [] };
          const [removed] = customServicesStore.splice(idx, 1);
          return { rows: [{ id: removed!.id, name: removed!.name }] };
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
                username: 'testuser',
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

    const runner: SshCommandRunner = async (
      _server,
      _auth,
      command,
      _timeoutMs,
      _onChunk,
      stdinText,
    ) => {
      executedCommands.push(command);
      if (stdinText !== undefined) {
        receivedStdin.push(stdinText);
      }

      if (command.includes('systemctl list-units')) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            'sshd.service             loaded active   running OpenBSD Secure Shell server',
            `nginx.service            loaded ${nginxActive}   ${nginxSub} A high performance web server`,
            'cron.service             loaded failed   failed Regular background program processing daemon',
            '---UNIT_FILES---',
            'sshd.service             enabled enabled',
            `nginx.service            ${nginxEnabled} enabled`,
            'cron.service             disabled enabled',
          ].join('\n'),
        };
      }

      if (command.includes("systemctl status 'nginx.service'")) {
        return {
          exitCode: nginxActive === 'active' ? 0 : 3,
          stderr: '',
          stdout: [
            '● nginx.service - A high performance web server',
            '   Loaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)',
            `   Active: ${nginxActive} (${nginxSub}) since Mon 2026-12-01 10:00:00 UTC`,
            ' Main PID: 412 (nginx)',
            '   Memory: 14.2M',
            '---IS_ENABLED---',
            nginxEnabled,
          ].join('\n'),
        };
      }

      if (command.includes("systemctl status 'sshd.service'")) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            '● sshd.service - OpenBSD Secure Shell server',
            '   Loaded: loaded (/lib/systemd/system/sshd.service; enabled)',
            '   Active: active (running) since Mon 2026-12-01 10:00:00 UTC',
            ' Main PID: 199 (sshd)',
            '   Memory: 6.4M',
            '---IS_ENABLED---',
            'enabled',
          ].join('\n'),
        };
      }

      if (command.startsWith('LANG=C journalctl --no-pager')) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            '2026-12-07T09:00:00+0000 host systemd[1]: Started sshd.service.',
            '2026-12-07T09:00:12+0000 host sshd[102]: Accepted publickey for ubuntu',
          ].join('\n'),
        };
      }

      if (command.startsWith("LANG=C journalctl -u 'nginx.service'")) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            '2026-12-02T10:01:00+0000 ubuntu-target systemd[1]: Started nginx.service.',
            '2026-12-02T10:02:15+0000 ubuntu-target nginx[412]: 127.0.0.1 GET /health 200',
          ].join('\n'),
        };
      }

      if (
        command === "LANG=C systemctl stop 'nginx.service'" ||
        command.includes("LANG=C systemctl stop 'nginx.service'")
      ) {
        nginxActive = 'inactive';
        nginxSub = 'dead';
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (command.includes("LANG=C systemctl start 'nginx.service'")) {
        nginxActive = 'active';
        nginxSub = 'running';
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (command.includes("LANG=C systemctl disable 'nginx.service'")) {
        nginxEnabled = 'disabled';
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (command.includes("LANG=C systemctl enable 'nginx.service'")) {
        nginxEnabled = 'enabled';
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (command.includes("LANG=C systemctl restart 'sshd.service'")) {
        return { exitCode: 0, stdout: '', stderr: '' };
      }

      if (command.startsWith('LANG=C ps -eo pid=,args=')) {
        const lines = ['    1 /sbin/init'];
        if (tomcatRunning) {
          lines.push(
            '  777 /usr/bin/java -Dcatalina.base=/opt/tomcat -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start',
          );
        }
        return { exitCode: 0, stderr: '', stdout: lines.join('\n') };
      }

      if (command.includes('---TOMCAT---')) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            '---TOMCAT---',
            '/opt/tomcat/bin/catalina.sh',
            '---SOLR---',
            '/opt/solr/bin/solr',
            '---INITD---',
            'apache2',
            '---PROCS---',
            '  777 /usr/bin/java -Dcatalina.home=/opt/tomcat',
          ].join('\n'),
        };
      }

      if (
        command.includes("'/opt/tomcat/bin/shutdown.sh'") &&
        command.includes("'/opt/tomcat/bin/startup.sh'")
      ) {
        tomcatRunning = true;
        return { exitCode: 0, stdout: 'Tomcat restarted', stderr: '' };
      }
      if (command.includes("'/opt/tomcat/bin/shutdown.sh'")) {
        tomcatRunning = false;
        return { exitCode: 0, stdout: 'Tomcat stopped', stderr: '' };
      }
      if (command.includes("'/opt/tomcat/bin/startup.sh'")) {
        tomcatRunning = true;
        return { exitCode: 0, stdout: 'Tomcat started', stderr: '' };
      }

      if (command.startsWith('LANG=C ps -eo')) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            '    1 root      0.1  0.2  11200 Ss   systemd         /sbin/init',
            '  199 root      0.4  0.3   8400 Ss   sshd            sshd: /usr/sbin/sshd -D',
            '  412 www-data 12.5  1.8  32768 S    nginx           nginx: worker process',
            '  990 testuser  2.1  4.2  65536 R    node            node /opt/app/server.js',
          ].join('\n'),
        };
      }

      if (command === 'kill -s SIGTERM 990') {
        return { exitCode: 0, stdout: '', stderr: '' };
      }

      return { exitCode: 1, stdout: '', stderr: `Unexpected command: ${command}` };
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
    registerSystemRoutes(app, mockPool, fakeCredentials, { commandRunner: runner });

    return { app, executedCommands, receivedStdin, auditLogs };
  }

  it('supports service list, status, journalctl logs, lifecycle actions, critical-service extra confirmation, process sort/search/kill, injection protection, RBAC, and audit logging', async () => {
    const h = await createHarness();
    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      // 1. List services & verify critical flagging
      const svcRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/services`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(svcRes.statusCode).toBe(200);
      const svcJson = svcRes.json() as {
        systemdAvailable: boolean;
        services: Array<{
          unit: string;
          activeState: string;
          enabledState: string;
          isCritical: boolean;
        }>;
      };
      expect(svcJson.systemdAvailable).toBe(true);
      expect(svcJson.services.find((s) => s.unit === 'sshd.service')?.isCritical).toBe(true);
      expect(svcJson.services.find((s) => s.unit === 'nginx.service')?.isCritical).toBe(false);

      // 2. Injection attempts over HTTP never reach commandRunner
      const cmdCountBefore = h.executedCommands.length;
      const injSvc = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/${encodeURIComponent('nginx;id')}/restart`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });
      expect(injSvc.statusCode).toBe(400);
      const injLogs = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/services/nginx/logs?lines=50&since=${encodeURIComponent('1h;rm -rf /')}`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(injLogs.statusCode).toBe(400);
      expect(h.executedCommands.length).toBe(cmdCountBefore);

      // 3. Status and journalctl logs
      const statusRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/services/nginx/status`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(statusRes.statusCode).toBe(200);
      expect(statusRes.json().mainPid).toBe(412);

      const logsRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/services/nginx/logs?lines=50`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(logsRes.statusCode).toBe(200);
      expect(logsRes.json().entries).toHaveLength(2);

      // 4. Lifecycle actions on non-critical unit
      const stopRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/nginx/stop`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });
      expect(stopRes.statusCode).toBe(200);
      expect(stopRes.json().status.activeState).toBe('inactive');

      const disableRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/nginx/disable`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });
      expect(disableRes.statusCode).toBe(200);
      expect(disableRes.json().status.enabledState).toBe('disabled');

      // 5. Critical service extra confirmation enforcement
      const beforeCritical = h.executedCommands.length;
      const sshdUnconfirmed = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/sshd/restart`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });
      expect(sshdUnconfirmed.statusCode).toBe(409);
      expect(sshdUnconfirmed.json().code).toBe('critical_service_confirmation_required');
      expect(h.executedCommands.length).toBe(beforeCritical);

      const sshdConfirmed = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/sshd/restart`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { confirmCritical: true, confirmService: 'sshd' },
      });
      expect(sshdConfirmed.statusCode).toBe(200);

      // 6. Processes list (search + sort) & terminate
      const procRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/processes?sort=mem&order=desc`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(procRes.statusCode).toBe(200);
      const procs = procRes.json().processes as Array<{
        pid: number;
        command: string;
        memPercent: number;
      }>;
      expect(procs[0]).toMatchObject({ pid: 990, command: 'node', memPercent: 4.2 });

      const killPid1 = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/processes/1/kill`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { signal: 'SIGTERM' },
      });
      expect(killPid1.statusCode).toBe(400);

      const killOk = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/processes/990/kill`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { signal: 'SIGTERM' },
      });
      expect(killOk.statusCode).toBe(200);

      // 7. RBAC: Read-only user can list, but gets 403 on mutations; unauthorized server denied
      const roList = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/processes`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(roList.statusCode).toBe(200);

      const roAction = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/nginx/start`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: {},
      });
      expect(roAction.statusCode).toBe(403);

      const roKill = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/processes/990/kill`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: {},
      });
      expect(roKill.statusCode).toBe(403);

      const deniedServer = await h.app.inject({
        method: 'GET',
        url: `/servers/${deniedServerId}/services`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(deniedServer.statusCode).toBe(403);

      // 8. Verify non-systemd host message parser & process parser
      const noSystemd = parseServiceListOutput(
        '',
        'System has not been booted with systemd as init system (PID 1).',
        1,
      );
      expect(noSystemd.systemdAvailable).toBe(false);
      expect(
        parseProcessListOutput(' 42 ubuntu 1.5 2.0 4096 S bash /bin/bash -l')[0]?.rssBytes,
      ).toBe(4096 * 1024);

      // 9. Verify audit trail entries
      const actions = h.auditLogs.map((a) => a.action);
      expect(actions).toEqual(
        expect.arrayContaining([
          'services.stop',
          'services.disable',
          'services.restart',
          'processes.kill',
        ]),
      );

      // 10. Verify system-wide logs route and safe command construction
      const sysLogsRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/logs?source=journal&lines=50&priority=info`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(sysLogsRes.statusCode).toBe(200);
      expect(sysLogsRes.json().entries).toHaveLength(2);
      expect(sysLogsRes.json().source).toBe('journal');

      const badSourceRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/logs?source=etc_passwd`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(badSourceRes.statusCode).toBe(400);

      const safeDmesg = buildSystemLogsCommand({ source: 'dmesg', lines: 25, search: "O'Brien" });
      expect(safeDmesg.command).toContain("grep -i -F -- 'O'\\''Brien'");
      expect(() => buildSystemLogsCommand({ source: 'invalid' })).toThrow(CommandValidationError);
      expect(() => buildSystemLogsCommand({ source: 'journal', unit: 'sshd; id' })).toThrow(
        CommandValidationError,
      );

      // 11. Verify optional sudo password via SSH stdin without leaking secret to command or audit logs
      const sudoPassRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/nginx/start`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { sudoPassword: 'custom-sudo-pw' },
      });
      expect(sudoPassRes.statusCode).toBe(200);
      expect(h.receivedStdin).toContain('custom-sudo-pw\n');
      expect(h.executedCommands.some((c) => c.includes("sudo -S -p ''"))).toBe(true);
      expect(JSON.stringify(h.executedCommands)).not.toContain('custom-sudo-pw');
      expect(JSON.stringify(h.auditLogs)).not.toContain('custom-sudo-pw');

      const sshPassSudoRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/services/nginx/stop`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { useSshPasswordForSudo: true },
      });
      expect(sshPassSudoRes.statusCode).toBe(200);
      expect(h.receivedStdin).toContain('secret-password\n');

      // 12. Verify custom path-based services validation, discovery, lifecycle actions, and RBAC
      expect(() =>
        buildCustomServiceDefinition({
          name: 'Bad Path',
          serviceType: 'tomcat',
          installPath: 'relative/tomcat',
        }),
      ).toThrow(CommandValidationError);
      expect(() =>
        buildCustomServiceDefinition({
          name: 'Traversal',
          serviceType: 'tomcat',
          installPath: '/opt/../etc/tomcat',
        }),
      ).toThrow(CommandValidationError);

      const discoverRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/custom-services/discover`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });
      expect(discoverRes.statusCode).toBe(200);
      const discovered = discoverRes.json() as {
        suggestions: Array<{
          name: string;
          serviceType: string;
          installPath: string;
          running: boolean;
        }>;
      };
      expect(
        discovered.suggestions.some(
          (s) => s.serviceType === 'tomcat' && s.installPath === '/opt/tomcat',
        ),
      ).toBe(true);
      expect(
        discovered.suggestions.some(
          (s) => s.serviceType === 'solr' && s.installPath === '/opt/solr',
        ),
      ).toBe(true);

      const roCreateCustom = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/custom-services`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: { name: 'Custom Tomcat', serviceType: 'tomcat', installPath: '/opt/tomcat' },
      });
      expect(roCreateCustom.statusCode).toBe(403);

      const createCustomRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/custom-services`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {
          name: 'Custom Tomcat',
          serviceType: 'tomcat',
          installPath: '/opt/tomcat',
          useSudo: true,
        },
      });
      expect(createCustomRes.statusCode).toBe(201);
      const customId = String(createCustomRes.json().id);

      const listCustomRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/custom-services`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(listCustomRes.statusCode).toBe(200);
      expect(listCustomRes.json().services[0]).toMatchObject({
        name: 'Custom Tomcat',
        running: true,
        pids: [777],
      });

      const stopCustomRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/custom-services/${customId}/stop`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { sudoPassword: 'custom-sudo-pw' },
      });
      expect(stopCustomRes.statusCode).toBe(200);

      const listAfterStop = await h.app.inject({
        method: 'GET',
        url: `/servers/${serverId}/custom-services`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(listAfterStop.json().services[0].running).toBe(false);

      const startCustomRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${serverId}/custom-services/${customId}/start`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { useSshPasswordForSudo: true },
      });
      expect(startCustomRes.statusCode).toBe(200);

      const delCustomRes = await h.app.inject({
        method: 'DELETE',
        url: `/servers/${serverId}/custom-services/${customId}`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(delCustomRes.statusCode).toBe(200);
    } finally {
      await h.app.close();
    }
  });
});
