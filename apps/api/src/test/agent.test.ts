import crypto from 'node:crypto';
import https from 'node:https';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import {
  AgentPkiService,
  createSelfSignedCa,
  issueClientCertificateFromCsr,
  issueServerCertificate,
} from '../agent/pki.js';
import { registerAgentControlPlaneRoutes, registerAgentIngestRoutes } from '../agent/routes.js';

function createTestCsrPem(): { csrPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;

  // Build minimal valid PKCS#10 CertificationRequest in DER for testing.
  const encodeLen = (n: number) => (n < 128 ? Buffer.from([n]) : Buffer.from([0x81, n]));
  const tlv = (tag: number, content: Buffer) =>
    Buffer.concat([Buffer.from([tag]), encodeLen(content.length), content]);

  const cnOid = Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]);
  const cnVal = tlv(0x0c, Buffer.from('test-agent', 'utf8'));
  const name = tlv(0x30, tlv(0x31, tlv(0x30, Buffer.concat([cnOid, cnVal]))));
  const version = Buffer.from([0x02, 0x01, 0x00]);
  const attrs = Buffer.from([0xa0, 0x00]);
  const reqInfo = tlv(0x30, Buffer.concat([version, name, spkiDer, attrs]));
  const sigAlg = Buffer.from([
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
  ]);
  const sig = crypto.sign('sha256', reqInfo, privateKey);
  const sigBitString = tlv(0x03, Buffer.concat([Buffer.from([0x00]), sig]));
  const csrDer = tlv(0x30, Buffer.concat([reqInfo, sigAlg, sigBitString]));
  const lines = csrDer.toString('base64').match(/.{1,64}/g) ?? [];

  return {
    csrPem: `-----BEGIN CERTIFICATE REQUEST-----\n${lines.join('\n')}\n-----END CERTIFICATE REQUEST-----\n`,
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }) as string,
  };
}

describe('Agent PKI and mTLS endpoints', () => {
  it('generates CA, server cert, and signs client CSR verifiable with X509Certificate', () => {
    const ca = createSelfSignedCa();
    const srv = issueServerCertificate({
      caCertPem: ca.caCertPem,
      caKeyPem: ca.caKeyPem,
      dnsNames: ['localhost', 'api'],
      ipAddresses: ['127.0.0.1'],
    });
    const { csrPem } = createTestCsrPem();
    const clientCert = issueClientCertificateFromCsr({
      caCertPem: ca.caCertPem,
      caKeyPem: ca.caKeyPem,
      csrPem,
      tenantId: '00000000-0000-4000-8000-000000000010',
      serverId: '00000000-0000-4000-8000-000000000020',
      ttlDays: 30,
    });

    const caX509 = new crypto.X509Certificate(ca.caCertPem);
    const srvX509 = new crypto.X509Certificate(srv.serverCertPem);
    const cliX509 = new crypto.X509Certificate(clientCert.certificatePem);

    expect(caX509.ca).toBe(true);
    expect(srvX509.verify(caX509.publicKey)).toBe(true);
    expect(srvX509.checkHost('localhost')).toBe('localhost');
    expect(srvX509.checkIP('127.0.0.1')).toBe('127.0.0.1');
    expect(cliX509.verify(caX509.publicKey)).toBe(true);
    expect(cliX509.subject).toContain('server:00000000-0000-4000-8000-000000000020');
  });

  it('supports one-time enrollment, mTLS ingest, and certificate renewal end-to-end', async () => {
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const serverId = '00000000-0000-4000-8000-000000000020';
    let caRow: Record<string, string> | null = null;
    const tokens = new Map<string, { tenantId: string; serverId: string; usedAt: string | null }>();
    const certs = new Map<
      string,
      { id: string; tenantId: string; serverId: string; revokedAt: string | null; notAfter: Date }
    >();
    let ingestedMetricsCount = 0;
    let ingestedTelemetryCount = 0;

    const fakeClient = {
      async query(sql: string, params: unknown[] = []) {
        if (sql.includes('UPDATE agent_enrollment_tokens')) {
          const entry = tokens.get(String(params[0]));
          if (!entry || entry.usedAt) return { rows: [] };
          entry.usedAt = new Date().toISOString();
          return { rows: [{ tenant_id: entry.tenantId, server_id: entry.serverId }] };
        }
        if (sql.includes('INSERT INTO agent_certificates')) {
          certs.set(String(params[3]), {
            id: crypto.randomUUID(),
            tenantId: String(params[0]),
            serverId: String(params[1]),
            revokedAt: null,
            notAfter: new Date(String(params[6])),
          });
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO server_metrics_latest')) {
          ingestedMetricsCount += 1;
          return { rows: [] };
        }
        if (sql.includes('INSERT INTO server_agent_telemetry')) {
          ingestedTelemetryCount += 1;
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };

    const mockPool = {
      connect: async () => fakeClient,
      query: async (sql: string, params: unknown[] = []) => {
        if (sql.includes('SELECT DISTINCT p.name')) {
          return { rows: DEFAULT_ROLE_MATRIX['Super Administrator']!.map((name) => ({ name })) };
        }
        if (sql.includes('SELECT EXISTS(')) {
          return { rows: [{ allowed: true }] };
        }
        if (sql.includes('SELECT id FROM servers')) {
          return { rows: [{ id: serverId }] };
        }
        if (sql.includes('INSERT INTO agent_enrollment_tokens')) {
          tokens.set(String(params[2]), {
            tenantId: String(params[0]),
            serverId: String(params[1]),
            usedAt: null,
          });
          return { rows: [] };
        }
        if (sql.includes('SELECT ca_cert_pem')) {
          return { rows: caRow ? [caRow] : [] };
        }
        if (sql.includes('INSERT INTO agent_ca')) {
          caRow = {
            ca_cert_pem: String(params[0]),
            ca_key_encrypted: String(params[1]),
            server_cert_pem: String(params[2]),
            server_key_encrypted: String(params[3]),
          };
          return { rows: [] };
        }
        if (sql.includes('FROM agent_certificates ac')) {
          const found = certs.get(String(params[0]));
          if (!found || found.revokedAt) return { rows: [] };
          return {
            rows: [{ cert_id: found.id, tenant_id: found.tenantId, server_id: found.serverId }],
          };
        }
        return { rows: [] };
      },
    } as unknown as Pool;

    const pki = new AgentPkiService(mockPool, 'test-secret-material-at-least-32-chars');
    const caBundle = await pki.ensureInitialized();

    const controlApp = Fastify();
    controlApp.addHook('preHandler', async (request) => {
      request.serverAuth = { id: 'user-1', tenantId, email: 'admin@serverhub.local' };
    });
    registerAgentControlPlaneRoutes(controlApp, mockPool, pki, {
      agentMtlsPort: 3443,
      certTtlDays: 30,
      enrollTtlMinutes: 60,
      pushIntervalSeconds: 5,
    });

    const enrollTokenRes = await controlApp.inject({
      method: 'POST',
      url: `/servers/${serverId}/agent/enroll`,
      payload: {},
    });
    expect(enrollTokenRes.statusCode).toBe(201);
    const { token, installCommand } = enrollTokenRes.json();
    expect(token).toMatch(/^shb_enroll_/);
    expect(installCommand).toContain(token);

    const agentApp = Fastify({
      https: {
        key: caBundle.serverKeyPem,
        cert: caBundle.serverCertPem,
        ca: caBundle.caCertPem,
        requestCert: true,
        rejectUnauthorized: false,
      },
    });
    registerAgentIngestRoutes(agentApp, mockPool, pki, {
      agentMtlsPort: 3443,
      certTtlDays: 30,
      enrollTtlMinutes: 60,
      pushIntervalSeconds: 5,
    });
    await agentApp.listen({ host: '127.0.0.1', port: 0 });
    const address = agentApp.server.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    // 1. Reject ingest without mTLS client cert.
    const unauthStatus = await new Promise<number>((resolve, reject) => {
      const req = https.request(
        {
          hostname: '127.0.0.1',
          port,
          path: '/agent/ingest',
          method: 'POST',
          ca: caBundle.caCertPem,
          headers: { 'Content-Type': 'application/json' },
        },
        (res) => resolve(res.statusCode ?? 0),
      );
      req.on('error', reject);
      req.end('{}');
    });
    expect(unauthStatus).toBe(401);

    // 2. Enroll over HTTPS using one-time token + CSR.
    const { csrPem, privateKeyPem } = createTestCsrPem();
    const enrollRes = await new Promise<{ status: number; body: Record<string, string> }>(
      (resolve, reject) => {
        const payload = JSON.stringify({ token, csrPem, agentVersion: '0.1.0' });
        const req = https.request(
          {
            hostname: '127.0.0.1',
            port,
            path: '/agent/enroll',
            method: 'POST',
            ca: caBundle.caCertPem,
            headers: {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(payload),
            },
          },
          (res) => {
            let raw = '';
            res.on('data', (c) => (raw += c));
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(raw) }));
          },
        );
        req.on('error', reject);
        req.end(payload);
      },
    );
    expect(enrollRes.status).toBe(201);
    expect(enrollRes.body.certificatePem).toContain('BEGIN CERTIFICATE');

    // 3. Reusing the same one-time token fails.
    const reuseRes = await controlApp.inject({
      method: 'POST',
      url: '/agent/enroll',
      payload: { token, csrPem },
    });
    expect(reuseRes.statusCode).toBe(401);

    // 4. Push telemetry batch over mTLS.
    const batchPayload = JSON.stringify({
      agentVersion: '0.1.0',
      sentAt: new Date().toISOString(),
      samples: [
        {
          collectedAt: new Date().toISOString(),
          uptimeSeconds: 1234,
          load: { load1: 0.12, load5: 0.1, load15: 0.08 },
          cpu: {
            usagePercent: 12.5,
            userPercent: 8.5,
            systemPercent: 3.5,
            iowaitPercent: 0.5,
            cores: 4,
          },
          memory: {
            totalBytes: 4_000_000_000,
            availableBytes: 3_000_000_000,
            usedBytes: 1_000_000_000,
            freeBytes: 2_500_000_000,
            usedPercent: 25,
          },
          swap: {
            totalBytes: 1_000_000_000,
            usedBytes: 0,
            freeBytes: 1_000_000_000,
            usedPercent: 0,
          },
          mounts: [
            {
              device: '/dev/sda1',
              mountpoint: '/',
              fsType: 'ext4',
              totalBytes: 20_000_000_000,
              usedBytes: 5_000_000_000,
              availableBytes: 15_000_000_000,
              usedPercent: 25,
            },
          ],
          diskIo: [],
          network: [],
          processes: [],
          listeningPorts: [],
          systemdServices: [],
          sshSessions: [],
        },
      ],
    });

    const ingestRes = await new Promise<{ status: number; body: Record<string, unknown> }>(
      (resolve, reject) => {
        const req = https.request(
          {
            hostname: '127.0.0.1',
            port,
            path: '/agent/ingest',
            method: 'POST',
            ca: caBundle.caCertPem,
            cert: enrollRes.body.certificatePem,
            key: privateKeyPem,
            headers: {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(batchPayload),
            },
          },
          (res) => {
            let raw = '';
            res.on('data', (c) => (raw += c));
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(raw) }));
          },
        );
        req.on('error', reject);
        req.end(batchPayload);
      },
    );
    expect(ingestRes.status).toBe(200);
    expect(ingestRes.body.accepted).toBe(1);
    expect(ingestedMetricsCount).toBe(1);
    expect(ingestedTelemetryCount).toBe(1);

    // 5. Renew client certificate over mTLS.
    const nextCsr = createTestCsrPem();
    const renewRes = await new Promise<{ status: number; body: Record<string, string> }>(
      (resolve, reject) => {
        const payload = JSON.stringify({ csrPem: nextCsr.csrPem, agentVersion: '0.1.0' });
        const req = https.request(
          {
            hostname: '127.0.0.1',
            port,
            path: '/agent/renew',
            method: 'POST',
            ca: caBundle.caCertPem,
            cert: enrollRes.body.certificatePem,
            key: privateKeyPem,
            headers: {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(payload),
            },
          },
          (res) => {
            let raw = '';
            res.on('data', (c) => (raw += c));
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(raw) }));
          },
        );
        req.on('error', reject);
        req.end(payload);
      },
    );
    expect(renewRes.status).toBe(200);
    expect(renewRes.body.serialNumber).not.toBe(enrollRes.body.serialNumber);

    await agentApp.close();
    await controlApp.close();
  });
});
