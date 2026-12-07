import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { signAccessToken, verifyAccessToken } from '../auth/auth.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import {
  parseFirewallInspection,
  sourceCoversIp,
  validateCidrOrIp,
  validatePortSpec,
  validateRuleComment,
} from '../network/firewall.js';
import { parseNetworkSnapshot } from '../network/network.js';
import { registerNetworkAndFirewallRoutes } from '../network/routes.js';
import type { SshCommandRunner } from '../system/ssh.js';
import { CommandValidationError } from '../system/templates.js';

describe('Network inspection, unified firewall (UFW/firewalld/iptables), SSH lockout protection, and auto-revert', () => {
  it('parses network state (interfaces, routes, DNS, ports, connections, traffic) and validates firewall inputs cleanly', () => {
    const netStdout = [
      '---IP_LINK---',
      '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT link/loopback 00:00:00:00:00:00',
      '2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT link/ether 02:42:ac:12:00:02',
      '---IP_ADDR---',
      '2: eth0    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth0',
      '2: eth0    inet6 fe80::42:acff:fe12:2/64 scope link',
      '---ROUTES---',
      'default via 172.18.0.1 dev eth0 proto static metric 100',
      '---ROUTES6---',
      'fe80::/64 dev eth0 proto kernel metric 256',
      '---DNS---',
      'nameserver 1.1.1.1',
      'nameserver 8.8.8.8',
      'search corp.local',
      '---PORTS---',
      'tcp   LISTEN 0      128    0.0.0.0:22       0.0.0.0:*    users:(("sshd",pid=199,fd=3))',
      '---CONNS---',
      'tcp   ESTAB  0      0      172.18.0.2:22    172.18.0.5:51234  users:(("sshd",pid=412,fd=4))',
      '---NET_DEV---',
      '  eth0: 1048576 1200 1 2 0 0 0 0 524288 900 0 0 0 0 0 0',
    ].join('\n');

    const snapshot = parseNetworkSnapshot(netStdout);
    expect(snapshot.interfaces[0]).toMatchObject({
      name: 'eth0',
      state: 'UP',
      mtu: 1500,
      mac: '02:42:ac:12:00:02',
      rxBytes: 1_048_576,
      txBytes: 524_288,
      rxErrors: 1,
      rxDrops: 2,
    });
    expect(snapshot.interfaces[0]?.addresses).toHaveLength(2);
    expect(snapshot.routes[0]).toMatchObject({
      destination: 'default',
      via: '172.18.0.1',
      dev: 'eth0',
    });
    expect(snapshot.dns).toEqual({
      nameservers: ['1.1.1.1', '8.8.8.8'],
      searchDomains: ['corp.local'],
      options: [],
    });
    expect(snapshot.listeningPorts[0]).toMatchObject({ localPort: 22, process: 'sshd', pid: 199 });
    expect(snapshot.activeConnections[0]).toMatchObject({
      localPort: 22,
      peerAddress: '172.18.0.5',
      peerPort: 51234,
      pid: 412,
    });

    expect(validatePortSpec('443')).toBe('443');
    expect(validatePortSpec('8000-8080')).toBe('8000:8080');
    expect(() => validatePortSpec('22; rm -rf /')).toThrow(CommandValidationError);
    expect(() => validateCidrOrIp('10.0.0.1 && id')).toThrow(CommandValidationError);
    expect(() => validateRuleComment("bad'quote")).toThrow(CommandValidationError);
    expect(sourceCoversIp('172.18.0.0/16', '172.18.0.5')).toBe(true);
    expect(sourceCoversIp('10.0.0.0/8', '172.18.0.5')).toBe(false);

    // Parses UFW, firewalld, and iptables uniformly
    const fwIpt = parseFirewallInspection(
      [
        '---SSH_CTX---',
        'SSH_CONN=172.18.0.5 51234 172.18.0.2 22',
        '---SSHD_PORTS---',
        'Port 22',
        '---FW_PROBE---',
        'BACKEND=iptables',
        'Chain INPUT (policy DROP)',
        'num  target     prot opt source               destination',
        '1    ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:22',
      ].join('\n'),
      22,
    );
    expect(fwIpt.backend).toBe('iptables');
    expect(fwIpt.rules[0]).toMatchObject({
      id: 'INPUT:1',
      action: 'allow',
      port: '22',
      protectsSsh: true,
    });
  });

  const tenantId = '00000000-0000-4000-8000-000000000010';
  const ufwServerId = '00000000-0000-4000-8000-000000000021';
  const firewalldServerId = '00000000-0000-4000-8000-000000000022';
  const operatorId = '00000000-0000-4000-8000-000000000002';
  const readonlyId = '00000000-0000-4000-8000-000000000003';

  async function createHarness() {
    const executedCommands: string[] = [];
    const auditLogs: Array<Record<string, unknown>> = [];

    let ufwRules = [{ id: '1', spec: '22/tcp                     ALLOW IN    Anywhere' }];
    let ufwSnapshot: typeof ufwRules = [];
    let fwRuntimeRules = ['rule family="ipv4" port port="80" protocol="tcp" accept'];
    let fwPermanentRules = [...fwRuntimeRules];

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
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: false }] };
        }
        if (sql.includes('FROM server_permissions')) {
          const sid = String(params[2]);
          return {
            rows: sid === ufwServerId || sid === firewalldServerId ? [{ '?column?': 1 }] : [],
          };
        }
        if (sql.includes('SELECT id, hostname, port, username, host_key_fingerprint')) {
          const sid = String(params[1]);
          return {
            rows: [
              {
                id: sid,
                hostname: sid === ufwServerId ? 'ubuntu-target' : 'rocky-target',
                port: 2222,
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

    const runner: SshCommandRunner = async (server, _auth, command) => {
      executedCommands.push(command);

      if (command.includes('---FW_PROBE---')) {
        if (server.id === ufwServerId) {
          const rulesText = ufwRules.map((r) => `[ ${r.id}] ${r.spec}`).join('\n');
          return {
            exitCode: 0,
            stderr: '',
            stdout: [
              '---SSH_CTX---',
              'SSH_CONN=172.18.0.5 51234 172.18.0.2 2222',
              '---SSHD_PORTS---',
              'Port 22',
              '---FW_PROBE---',
              'BACKEND=ufw',
              'Status: active',
              rulesText,
              '---UFW_VERBOSE---',
              'Status: active',
              'Default: deny (incoming), allow (outgoing), disabled (routed)',
            ].join('\n'),
          };
        }

        return {
          exitCode: 0,
          stderr: '',
          stdout: [
            '---SSH_CTX---',
            'SSH_CONN=172.18.0.5 51234 172.18.0.3 22',
            '---SSHD_PORTS---',
            'Port 22',
            '---FW_PROBE---',
            'BACKEND=firewalld',
            'public (active)',
            '  target: default',
            '  services: ssh',
            '  ports: 80/tcp',
            '  rich rules:',
            ...fwRuntimeRules.map((r) => `    ${r}`),
          ].join('\n'),
        };
      }

      if (server.id === ufwServerId) {
        if (command.includes('ufw allow in proto tcp from any to any port 443')) {
          ufwSnapshot = [...ufwRules];
          ufwRules.push({ id: '2', spec: '443/tcp                    ALLOW IN    Anywhere' });
          return { exitCode: 0, stdout: 'Rule added', stderr: '' };
        }
        if (command.includes('ufw allow in proto tcp from any to any port 8080')) {
          ufwSnapshot = [...ufwRules];
          ufwRules.push({ id: '2', spec: '8080/tcp                   ALLOW IN    Anywhere' });
          return { exitCode: 0, stdout: 'Rule added', stderr: '' };
        }
        if (command.includes('ufw --force delete 2 && ufw allow')) {
          ufwSnapshot = [...ufwRules];
          ufwRules = [
            ufwRules[0]!,
            { id: '2', spec: '8443/tcp                   ALLOW IN    10.0.0.0/8' },
          ];
          return { exitCode: 0, stdout: 'Rule updated', stderr: '' };
        }
        if (command.includes('ufw reload') && command.includes('cp /tmp/sh-fw-backup')) {
          ufwRules = [...ufwSnapshot];
          return { exitCode: 0, stdout: 'Firewall reloaded', stderr: '' };
        }
        if (command.includes('rm -f /tmp/sh-fw-pending')) {
          return { exitCode: 0, stdout: '', stderr: '' };
        }
      }

      if (server.id === firewalldServerId) {
        if (command.includes('--add-rich-rule')) {
          fwRuntimeRules = [
            ...fwRuntimeRules,
            'rule family="ipv4" port port="8443" protocol="tcp" accept',
          ];
          return { exitCode: 0, stdout: 'success', stderr: '' };
        }
        if (command.includes('--runtime-to-permanent')) {
          fwPermanentRules = [...fwRuntimeRules];
          return { exitCode: 0, stdout: 'success', stderr: '' };
        }
        if (command.includes('firewall-cmd --reload')) {
          fwRuntimeRules = [...fwPermanentRules];
          return { exitCode: 0, stdout: 'success', stderr: '' };
        }
      }

      return { exitCode: 0, stdout: '', stderr: '' };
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
    registerNetworkAndFirewallRoutes(app, mockPool, fakeCredentials, { commandRunner: runner });

    return { app, executedCommands, auditLogs, getUfwRules: () => ufwRules };
  }

  it('refuses rules blocking detected SSH ports or platform access IP and auto-reverts unconfirmed changes while persisting confirmed ones', async () => {
    const h = await createHarness();
    const opToken = await signAccessToken({ id: operatorId, tenantId, email: 'op@test.local' });
    const roToken = await signAccessToken({ id: readonlyId, tenantId, email: 'ro@test.local' });

    try {
      // 1. Inspect UFW firewall -> detects both port 22 & custom port 2222 + platform IP 172.18.0.5
      const fwRes = await h.app.inject({
        method: 'GET',
        url: `/servers/${ufwServerId}/firewall`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(fwRes.statusCode).toBe(200);
      expect(fwRes.json().accessContext).toMatchObject({
        configuredSshPort: 2222,
        detectedSshPorts: [22, 2222],
        platformClientIp: '172.18.0.5',
      });

      // 2. Lockout protection REFUSES rules blocking SSH (22, 2222, or platform CIDR catch-all) and removing SSH allow rule
      const isMutatingFwCmd = (c: string) =>
        !c.includes('---FW_PROBE---') &&
        (c.includes('ufw allow') ||
          c.includes('ufw deny') ||
          c.includes('ufw reject') ||
          c.includes('ufw --force delete'));
      const cmdsBeforeRefusal = h.executedCommands.filter(isMutatingFwCmd).length;

      const block22 = await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/rules`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { action: 'deny', direction: 'in', protocol: 'tcp', port: '22', source: 'any' },
      });
      expect(block22.statusCode).toBe(409);
      expect(block22.json().code).toBe('ssh_lockout_blocked');

      const blockCustomPortAndIp = await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/rules`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {
          action: 'drop',
          direction: 'in',
          protocol: 'tcp',
          port: '2200:2300',
          source: '172.18.0.0/16',
        },
      });
      expect(blockCustomPortAndIp.statusCode).toBe(409);
      expect(blockCustomPortAndIp.json().code).toBe('ssh_lockout_blocked');

      const deleteSshAllow = await h.app.inject({
        method: 'DELETE',
        url: `/servers/${ufwServerId}/firewall/rules/1`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(deleteSshAllow.statusCode).toBe(409);
      expect(deleteSshAllow.json().code).toBe('ssh_lockout_blocked');

      // No mutating UFW commands were ever dispatched for refused requests
      const cmdsAfterRefusal = h.executedCommands.filter(isMutatingFwCmd).length;
      expect(cmdsAfterRefusal).toBe(cmdsBeforeRefusal);

      // 3. Auto-revert test: apply allow 443 with short TTL (0.15s) and DO NOT confirm -> auto-reverts
      const addForRevert = await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/rules`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {
          action: 'allow',
          direction: 'in',
          protocol: 'tcp',
          port: '443',
          source: 'any',
          confirmTtlSeconds: 0.15,
        },
      });
      expect(addForRevert.statusCode).toBe(202);
      expect(addForRevert.json().pendingChange.status).toBe('pending_confirmation');
      expect(h.getUfwRules()).toHaveLength(2);

      // Wait past TTL -> rules must automatically restore back to 1 rule
      await new Promise((r) => setTimeout(r, 320));
      expect(h.getUfwRules()).toHaveLength(1);

      const stateAfterRevert = await h.app.inject({
        method: 'GET',
        url: `/servers/${ufwServerId}/firewall`,
        headers: { Authorization: `Bearer ${opToken}` },
      });
      expect(stateAfterRevert.json().pendingChange).toBeNull();
      expect(stateAfterRevert.json().lastOutcome.status).toBe('auto_reverted');
      expect(h.auditLogs.some((a) => a.action === 'firewall.auto_reverted')).toBe(true);

      // Confirming after auto-revert returns 409 already_reverted
      const lateConfirm = await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/confirm`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });
      expect(lateConfirm.statusCode).toBe(409);
      expect(lateConfirm.json().code).toBe('already_reverted');

      // 4. Confirm workflow on UFW (add + modify + confirm) & firewalld runtime-to-permanent
      const addForConfirm = await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/rules`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {
          action: 'allow',
          direction: 'in',
          protocol: 'tcp',
          port: '8080',
          source: 'any',
          confirmTtlSeconds: 0.25,
        },
      });
      expect(addForConfirm.statusCode).toBe(202);

      const confirmRes = await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/confirm`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { changeId: addForConfirm.json().pendingChange.changeId },
      });
      expect(confirmRes.statusCode).toBe(200);
      expect(confirmRes.json().status).toBe('confirmed');

      // Even after waiting past original TTL, confirmed rule stays intact!
      await new Promise((r) => setTimeout(r, 300));
      expect(h.getUfwRules()).toHaveLength(2);

      // Modify rule 2 + confirm
      const modRes = await h.app.inject({
        method: 'PATCH',
        url: `/servers/${ufwServerId}/firewall/rules/2`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {
          action: 'allow',
          direction: 'in',
          protocol: 'tcp',
          port: '8443',
          source: '10.0.0.0/8',
        },
      });
      expect(modRes.statusCode).toBe(202);
      await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/confirm`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });

      // Firewalld runtime change -> confirm persists with --runtime-to-permanent
      const fwAdd = await h.app.inject({
        method: 'POST',
        url: `/servers/${firewalldServerId}/firewall/rules`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: { action: 'allow', direction: 'in', protocol: 'tcp', port: '8443', source: 'any' },
      });
      expect(fwAdd.statusCode).toBe(202);
      const fwConfirm = await h.app.inject({
        method: 'POST',
        url: `/servers/${firewalldServerId}/firewall/confirm`,
        headers: { Authorization: `Bearer ${opToken}` },
        payload: {},
      });
      expect(fwConfirm.statusCode).toBe(200);
      expect(h.executedCommands.some((c) => c.includes('--runtime-to-permanent'))).toBe(true);

      // 5. RBAC: Read-only User can inspect firewall, denied 403 on mutations
      const roFw = await h.app.inject({
        method: 'GET',
        url: `/servers/${ufwServerId}/firewall`,
        headers: { Authorization: `Bearer ${roToken}` },
      });
      expect(roFw.statusCode).toBe(200);

      const roAdd = await h.app.inject({
        method: 'POST',
        url: `/servers/${ufwServerId}/firewall/rules`,
        headers: { Authorization: `Bearer ${roToken}` },
        payload: { action: 'allow', direction: 'in', protocol: 'tcp', port: '80' },
      });
      expect(roAdd.statusCode).toBe(403);
    } finally {
      await h.app.close();
    }
  });
});
