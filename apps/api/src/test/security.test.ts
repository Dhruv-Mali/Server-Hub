import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import { registerSecurityRoutes } from '../security/routes.js';
import { analyzeSecurityProbe, compareVersions } from '../security/scanner.js';
import { formatSecurityReport } from '../security/service.js';
import type { SshCommandRunner } from '../system/ssh.js';

function buildTargetProbe(opts: {
  permitRootLogin: string;
  passwordAuth: string;
  shadowMode: string;
  fwEnabled: boolean;
  pkgMgr: 'apt' | 'dnf';
  installedPkgs: string;
  updates: string;
  extraProcess?: string;
  extraPort?: string;
  failedLogins?: string[];
}) {
  return [
    '---FAILED_SSH---',
    ...(opts.failedLogins ?? [
      'Dec  2 10:01:01 target sshd[101]: Failed password for invalid user admin from 203.0.113.55 port 44123 ssh2',
      'Dec  2 10:01:05 target sshd[102]: Failed password for root from 203.0.113.55 port 44124 ssh2',
      'Dec  2 10:01:09 target sshd[103]: Failed password for root from 203.0.113.55 port 44125 ssh2',
      'Dec  2 10:01:12 target sshd[104]: Failed password for ubuntu from 203.0.113.55 port 44126 ssh2',
      'Dec  2 10:01:15 target sshd[105]: Failed password for test from 203.0.113.55 port 44127 ssh2',
    ]),
    '---LOGIN_HISTORY---',
    'testuser pts/0        172.18.0.5       Mon Dec  2 09:55   still logged in',
    '---ACTIVE_SESSIONS---',
    'testuser pts/0        2026-12-02 09:55   .         412 (172.18.0.5)',
    '---PROCESSES---',
    '  199 root      0.4  0.3 Ss   sshd            sshd: /usr/sbin/sshd -D',
    ...(opts.extraProcess ? [opts.extraProcess] : []),
    '---PORTS---',
    'tcp   LISTEN 0      128    0.0.0.0:22       0.0.0.0:*    users:(("sshd",pid=199,fd=3))',
    ...(opts.extraPort ? [opts.extraPort] : []),
    '---SSHD_CONFIG---',
    `permitrootlogin ${opts.permitRootLogin}`,
    `passwordauthentication ${opts.passwordAuth}`,
    'permitemptypasswords no',
    'x11forwarding yes',
    'maxauthtries 4',
    '---SSHD_FILES---',
    `PermitRootLogin ${opts.permitRootLogin}`,
    `PasswordAuthentication ${opts.passwordAuth}`,
    '---FILE_PERMS---',
    `/etc/shadow|${opts.shadowMode}|root|shadow`,
    '/etc/ssh/sshd_config|600|root|root',
    '---SYSCTL---',
    'net.ipv4.ip_forward = 0',
    'kernel.randomize_va_space = 2',
    '---SSH_CTX---',
    'SSH_CONN=172.18.0.5 51234 172.18.0.2 22',
    '---SSHD_PORTS---',
    'Port 22',
    '---FW_PROBE---',
    opts.fwEnabled
      ? 'BACKEND=ufw\nStatus: active\n---UFW_VERBOSE---\nStatus: active\nDefault: deny (incoming), allow (outgoing)'
      : 'BACKEND=none',
    '---PKG_MGR---',
    opts.pkgMgr,
    '---PKG_UPDATES---',
    opts.updates,
    '---PKG_INSTALLED---',
    opts.installedPkgs,
  ].join('\n');
}

describe('Security module: scans, hardening checks, CVE matching, fleet findings, schedules, and exports', () => {
  it('detects weak SSH/file config, CVEs, failed logins, suspicious processes, exposed ports, firewall gaps, and formats reports', () => {
    expect(compareVersions('1.8.31', '1.9.5')).toBe(-1);
    expect(compareVersions('1:9.8p1-1', '9.8p1')).toBe(0);
    expect(compareVersions('1:9.8p1-1', '9.8')).toBe(1);

    const probe = buildTargetProbe({
      permitRootLogin: 'yes',
      passwordAuth: 'yes',
      shadowMode: '644',
      fwEnabled: false,
      pkgMgr: 'apt',
      extraProcess: ' 888 ubuntu 85.0  4.0 R    miner           /tmp/xmrig --coin=xmr',
      extraPort:
        'tcp   LISTEN 0      511    0.0.0.0:6379     0.0.0.0:*    users:(("redis-server",pid=501,fd=6))',
      updates:
        'openssl/noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\n',
      installedPkgs: [
        'openssh-server\t1:9.6p1-3ubuntu13.1\tamd64\tii \tOpenSSH server',
        'xz-utils\t5.6.1-1\tamd64\tii \tXZ utilities',
      ].join('\n'),
    });

    const analyzed = analyzeSecurityProbe(probe, 22);
    expect(analyzed.telemetry.failedLogins).toHaveLength(5);
    expect(analyzed.telemetry.loginHistory).toHaveLength(1);
    expect(analyzed.telemetry.activeSessions).toHaveLength(1);
    expect(analyzed.telemetry.suspiciousProcesses[0]?.pid).toBe(888);
    expect(analyzed.telemetry.exposedPorts.some((p) => p.localPort === 6379)).toBe(true);

    const ruleIds = analyzed.findings.map((f) => f.ruleId);
    expect(ruleIds).toEqual(
      expect.arrayContaining([
        'ssh.permit_root_login',
        'ssh.password_authentication',
        'ssh.x11_forwarding',
        'file.perms./etc/shadow',
        'firewall.inactive',
        'auth.failed_ssh',
        'process.suspicious.888',
        'network.exposed_port.tcp.6379',
        'updates.security.openssl',
        'cve.xz_utils_backdoor.xz-utils',
        'cve.openssh_regresshion.openssh-server',
      ]),
    );

    const rootFinding = analyzed.findings.find((f) => f.ruleId === 'ssh.permit_root_login');
    expect(rootFinding?.severity).toBe('Critical');
    expect(rootFinding?.remediation).toContain('PermitRootLogin no');

    const csv = formatSecurityReport('csv', 'Test Report', [
      {
        id: 'f1',
        server_id: 's1',
        server_name: 'ubuntu-target',
        hostname: 'ubuntu-target',
        rule_id: 'ssh.permit_root_login',
        category: 'ssh_config',
        severity: 'Critical',
        title: rootFinding!.title,
        description: rootFinding!.description,
        remediation: rootFinding!.remediation,
        status: 'open',
        last_seen_at: '2026-12-02T14:00:00.000Z',
      },
    ]);
    expect(csv.body).toContain('PermitRootLogin');
    const md = formatSecurityReport('markdown', 'Test Report', [
      {
        id: 'f1',
        server_id: 's1',
        server_name: 'ubuntu-target',
        hostname: 'ubuntu-target',
        rule_id: 'ssh.permit_root_login',
        category: 'ssh_config',
        severity: 'Critical',
        title: rootFinding!.title,
        description: rootFinding!.description,
        remediation: rootFinding!.remediation,
        status: 'open',
        last_seen_at: '2026-12-02T14:00:00.000Z',
      },
    ]);
    expect(md.body).toContain('# Test Report');
  });

  const tenantId = '00000000-0000-4000-8000-000000000010';
  const ubuntuId = '00000000-0000-4000-8000-000000000021';
  const rockyId = '00000000-0000-4000-8000-000000000022';
  const operatorId = '00000000-0000-4000-8000-000000000002';
  const readonlyId = '00000000-0000-4000-8000-000000000003';

  async function createHarness() {
    const scans = new Map<string, Record<string, unknown>>();
    const findings = new Map<string, Record<string, unknown>>();
    const schedules = new Map<string, Record<string, unknown>>();
    const auditLogs: Array<Record<string, unknown>> = [];

    let ubuntuRootLogin = 'yes';
    const roleMap: Record<string, string[]> = {
      [operatorId]: [...(DEFAULT_ROLE_MATRIX.Operator ?? [])],
      [readonlyId]: [...(DEFAULT_ROLE_MATRIX['Read-only User'] ?? [])],
    };

    const serverRecords = new Map<string, Record<string, unknown>>([
      [
        ubuntuId,
        {
          id: ubuntuId,
          tenant_id: tenantId,
          name: 'ubuntu-target',
          hostname: 'ubuntu-target',
          port: 22,
          username: 'testuser',
          host_key_fingerprint: null,
          status: 'online',
        },
      ],
      [
        rockyId,
        {
          id: rockyId,
          tenant_id: tenantId,
          name: 'rocky-target',
          hostname: 'rocky-target',
          port: 22,
          username: 'testuser',
          host_key_fingerprint: null,
          status: 'online',
        },
      ],
    ]);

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
            action: params[2],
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
        if (sql.includes('SELECT id, name, hostname, port, username, host_key_fingerprint')) {
          if (sql.includes('AND id = $2')) {
            const srv = serverRecords.get(String(params[1]));
            return { rows: srv ? [srv] : [] };
          }
          return { rows: [...serverRecords.values()] };
        }
        if (sql.includes('SELECT id, tenant_id, hostname, port, username, host_key_fingerprint')) {
          return { rows: [...serverRecords.values()] };
        }
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (sql.includes('FROM server_permissions') && !sql.includes('FROM security_findings')) {
          const sid = String(params[2]);
          return { rows: serverRecords.has(sid) ? [{ '?column?': 1 }] : [] };
        }
        if (sql.includes('INSERT INTO security_scans')) {
          scans.set(String(params[0]), {
            id: params[0],
            tenant_id: params[1],
            server_id: params[2],
            triggered_by: params[3],
            trigger_type: params[4],
            status: 'running',
            summary: {},
            telemetry: {},
            started_at: new Date().toISOString(),
            completed_at: null,
          });
          return { rows: [] };
        }
        if (sql.includes('UPDATE security_scans') && sql.includes("status = 'completed'")) {
          const rec = scans.get(String(params[0]));
          if (rec) {
            rec.status = 'completed';
            rec.summary = JSON.parse(String(params[1]));
            rec.telemetry = JSON.parse(String(params[2]));
            rec.completed_at = new Date().toISOString();
          }
          return { rows: [] };
        }
        if (sql.includes('SELECT id, rule_id FROM security_findings')) {
          const sid = String(params[1]);
          return {
            rows: [...findings.values()]
              .filter((f) => f.server_id === sid && f.status !== 'resolved')
              .map((f) => ({ id: f.id, rule_id: f.rule_id })),
          };
        }
        if (sql.includes("UPDATE security_findings SET status = 'resolved'")) {
          const f = findings.get(String(params[0]));
          if (f) f.status = 'resolved';
          return { rows: [] };
        }
        if (
          sql.includes('UPDATE security_findings') &&
          sql.includes('RETURNING id') &&
          sql.includes('rule_id = $9')
        ) {
          const sid = String(params[1]);
          const ruleId = String(params[8]);
          const found = [...findings.values()].find(
            (f) => f.server_id === sid && f.rule_id === ruleId && f.status !== 'resolved',
          );
          if (!found) return { rows: [] };
          found.scan_id = params[2];
          found.severity = params[3];
          found.title = params[4];
          found.description = params[5];
          found.remediation = params[6];
          found.evidence = JSON.parse(String(params[7]));
          found.last_seen_at = new Date().toISOString();
          return { rows: [{ id: found.id }] };
        }
        if (sql.includes('INSERT INTO security_findings')) {
          const row = {
            id: String(params[0]),
            tenant_id: params[1],
            server_id: params[2],
            scan_id: params[3],
            rule_id: params[4],
            category: params[5],
            severity: params[6],
            title: params[7],
            description: params[8],
            remediation: params[9],
            evidence: JSON.parse(String(params[10])),
            status: 'open',
            first_seen_at: new Date().toISOString(),
            last_seen_at: new Date().toISOString(),
          };
          findings.set(row.id, row);
          return { rows: [] };
        }
        if (sql.includes('FROM security_scans') && sql.includes('ORDER BY started_at DESC')) {
          const sid = String(params[1]);
          return {
            rows: [...scans.values()].filter((s) => s.server_id === sid).reverse(),
          };
        }
        if (sql.includes('FROM security_findings f') && sql.includes('ILIKE $8')) {
          const sev = params[3] ? String(params[3]) : null;
          const status = String(params[4]);
          const sid = params[6] ? String(params[6]) : null;
          const searchTerm = String(params[7] ?? '')
            .replace(/%/g, '')
            .toLowerCase();
          const list = [...findings.values()]
            .filter((f) => {
              if (sev && f.severity !== sev) return false;
              if (status !== 'all' && f.status !== status) return false;
              if (sid && f.server_id !== sid) return false;
              if (searchTerm) {
                const hay = `${f.title} ${f.description} ${f.remediation}`.toLowerCase();
                if (!hay.includes(searchTerm)) return false;
              }
              return true;
            })
            .map((f) => {
              const srv = serverRecords.get(String(f.server_id));
              return { ...f, server_name: srv?.name, hostname: srv?.hostname };
            });
          return { rows: list };
        }
        if (sql.includes('FROM security_findings f')) {
          const sid = params[3] ? String(params[3]) : null;
          const sev = params[4] ? String(params[4]) : null;
          const status = String(params[5] ?? 'open');
          const list = [...findings.values()]
            .filter((f) => {
              if (sid && f.server_id !== sid) return false;
              if (sev && f.severity !== sev) return false;
              if (status !== 'all' && f.status !== status) return false;
              return true;
            })
            .map((f) => {
              const srv = serverRecords.get(String(f.server_id));
              return { ...f, server_name: srv?.name, hostname: srv?.hostname };
            });
          return { rows: list };
        }
        if (sql.includes('FROM security_findings') && sql.includes('ORDER BY CASE severity')) {
          const sid = String(params[1]);
          const incResolved = Boolean(params[2]);
          return {
            rows: [...findings.values()].filter(
              (f) => f.server_id === sid && (incResolved || f.status !== 'resolved'),
            ),
          };
        }
        if (sql.includes('UPDATE security_findings') && sql.includes('SET status = $3')) {
          const f = findings.get(String(params[1]));
          if (!f) return { rows: [] };
          f.status = params[2];
          return {
            rows: [{ id: f.id, server_id: f.server_id, rule_id: f.rule_id, status: f.status }],
          };
        }
        if (sql.includes('INSERT INTO security_scan_schedules')) {
          const sched = {
            id: String(params[0]),
            tenant_id: params[1],
            server_id: params[2],
            interval_minutes: params[3],
            enabled: params[4],
            last_run_at: null,
            next_run_at: new Date().toISOString(),
            created_by: params[5],
            created_at: new Date().toISOString(),
          };
          schedules.set(sched.id, sched);
          return { rows: [sched] };
        }
        if (sql.includes('FROM security_scan_schedules') && sql.includes('WHERE enabled = true')) {
          return { rows: [...schedules.values()].filter((s) => s.enabled) };
        }
        if (sql.includes('UPDATE security_scan_schedules') && sql.includes('last_run_at = now()')) {
          const s = schedules.get(String(params[0]));
          if (s) s.last_run_at = new Date().toISOString();
          return { rows: [] };
        }
        if (sql.includes('FROM security_scan_schedules sc')) {
          return { rows: [...schedules.values()] };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const fakeCredentials = {
      useCredential: async <T>(_sid: string, cb: (cred: CredentialPlaintext) => Promise<T>) =>
        cb({ type: 'password', password: 'secret-password' }),
    } as unknown as CredentialsService;

    const runner: SshCommandRunner = async (server) => {
      if (server.id === ubuntuId) {
        return {
          exitCode: 0,
          stderr: '',
          stdout: buildTargetProbe({
            permitRootLogin: ubuntuRootLogin,
            passwordAuth: 'no',
            shadowMode: '640',
            fwEnabled: true,
            pkgMgr: 'apt',
            updates: '',
            installedPkgs: 'openssh-server\t1:9.8p1-1\tamd64\tii \tOpenSSH server',
          }),
        };
      }
      return {
        exitCode: 0,
        stderr: '',
        stdout: buildTargetProbe({
          permitRootLogin: 'no',
          passwordAuth: 'yes',
          shadowMode: '000',
          fwEnabled: false,
          pkgMgr: 'dnf',
          updates:
            'openssl.x86_64 3.0.7-28.el9_4 security\n---RPM_INSTALLED---\nopenssl.x86_64\t3.0.7-25.el9',
          installedPkgs: 'openssl\t3.0.7-25.el9\tx86_64\tCryptography library',
        }),
      };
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
    registerSecurityRoutes(app, mockPool, fakeCredentials, { commandRunner: runner });

    return {
      app,
      auditLogs,
      setUbuntuRootLogin: (val: string) => {
        ubuntuRootLogin = val;
      },
    };
  }

  it('scans both test targets, flags PermitRootLogin yes with remediation, resolves after hardening, runs scheduled scans, exports reports, and enforces RBAC', async () => {
    const h = await createHarness();
    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      // 1. Run fleet scan across ubuntu-target & rocky-target
      const fleetScan = await h.app.inject({
        method: 'POST',
        url: '/security/scans/run-fleet',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(fleetScan.statusCode).toBe(200);
      expect(fleetScan.json().scannedCount).toBe(2);

      // 2. Fleet findings contain Critical PermitRootLogin yes finding on ubuntu-target with remediation
      const fleetRes = await h.app.inject({
        method: 'GET',
        url: '/security/findings?severity=Critical',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(fleetRes.statusCode).toBe(200);
      const critFindings = fleetRes.json().findings as Array<{
        id: string;
        server_id: string;
        rule_id: string;
        remediation: string;
      }>;
      const rootFinding = critFindings.find(
        (f) => f.server_id === ubuntuId && f.rule_id === 'ssh.permit_root_login',
      );
      expect(rootFinding).toBeDefined();
      expect(rootFinding?.remediation).toContain('PermitRootLogin no');

      // Rocky-target findings show PasswordAuthentication yes + disabled firewall + security update
      const rockyState = await h.app.inject({
        method: 'GET',
        url: `/servers/${rockyId}/security`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(rockyState.statusCode).toBe(200);
      const rockyRules = (rockyState.json().findings as Array<{ rule_id: string }>).map(
        (f) => f.rule_id,
      );
      expect(rockyRules).toEqual(
        expect.arrayContaining([
          'ssh.password_authentication',
          'firewall.inactive',
          'updates.security.openssl',
        ]),
      );

      // 3. Triage finding (Acknowledge)
      const ackRes = await h.app.inject({
        method: 'PATCH',
        url: `/security/findings/${rootFinding!.id}`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { status: 'acknowledged' },
      });
      expect(ackRes.statusCode).toBe(200);
      expect(ackRes.json().status).toBe('acknowledged');

      // 4. Harden PermitRootLogin -> no on ubuntu-target and re-scan -> finding auto-resolves
      h.setUbuntuRootLogin('no');
      const rescanRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${ubuntuId}/security/scan`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(rescanRes.statusCode).toBe(200);
      expect(
        (rescanRes.json().findings as Array<{ rule_id: string }>).some(
          (f) => f.rule_id === 'ssh.permit_root_login',
        ),
      ).toBe(false);

      // 5. Scheduled scan creation & execution
      const schedCreate = await h.app.inject({
        method: 'POST',
        url: '/security/schedules',
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { intervalMinutes: 60 },
      });
      expect(schedCreate.statusCode).toBe(201);

      const schedRun = await h.app.inject({
        method: 'POST',
        url: '/security/schedules/run-due',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(schedRun.statusCode).toBe(200);
      expect(schedRun.json().scannedServers).toBe(2);
      expect(h.auditLogs.some((a) => a.action === 'security.scan.scheduled')).toBe(true);

      // 6. Exportable reports (CSV & Markdown)
      const csvExport = await h.app.inject({
        method: 'GET',
        url: '/security/reports/export?format=csv&status=all',
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(csvExport.statusCode).toBe(200);
      expect(csvExport.headers['content-type']).toContain('text/csv');
      expect(csvExport.body).toContain('ssh.permit_root_login');

      const mdExport = await h.app.inject({
        method: 'GET',
        url: '/security/reports/export?format=markdown&status=open',
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(mdExport.statusCode).toBe(200);
      expect(mdExport.body).toContain('Remediation');

      // 7. RBAC: Read-only User denied (403) on scan/schedule/triage
      const roScan = await h.app.inject({
        method: 'POST',
        url: `/servers/${ubuntuId}/security/scan`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(roScan.statusCode).toBe(403);

      const roSchedule = await h.app.inject({
        method: 'POST',
        url: '/security/schedules',
        headers: { Authorization: `Bearer ${roToken}` },
        payload: { intervalMinutes: 60 },
      });
      expect(roSchedule.statusCode).toBe(403);
    } finally {
      await h.app.close();
    }
  });
});
