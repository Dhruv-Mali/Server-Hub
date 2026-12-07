import crypto from 'node:crypto';
import ExcelJS from 'exceljs';
import Fastify from 'fastify';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ROLE_MATRIX } from '@serverhub/shared';
import { CredentialsService } from '../credentials/credentials.js';
import type { KmsInterface } from '../credentials/kms.js';
import { parseCsvText, parseExcelBuffer, registerServerImportRoutes } from '../servers/import.js';
import { registerOrganizationRoutes } from '../servers/organization.js';
import { registerServerRoutes } from '../servers/routes.js';
import { PooledSshGateway } from '../servers/ssh-gateway.js';

describe('Server organization, bulk edit, and CSV/Excel bulk import', () => {
  const tenantId = '00000000-0000-4000-8000-000000000010';
  const adminId = '00000000-0000-4000-8000-000000000001';

  function createHarness() {
    const servers = new Map<string, Record<string, unknown>>();
    const groups = new Map<
      string,
      { id: string; parent_id: string | null; name: string; kind: string }
    >();
    const groupMembers = new Set<string>(); // `${groupId}:${serverId}`
    const tags = new Map<string, { id: string; name: string; color: string; is_system: boolean }>();
    const serverTags = new Set<string>(); // `${tagId}:${serverId}`
    const credentialsMap = new Map<string, Record<string, unknown>>();
    const assignments = new Set<string>();

    const existingId = '00000000-0000-4000-8000-000000000099';
    servers.set(existingId, {
      id: existingId,
      tenant_id: tenantId,
      name: 'existing-db',
      hostname: '10.0.0.99',
      port: 22,
      username: 'testuser',
      status: 'online',
      environment: 'Production',
      project: 'Core',
      category: 'Database',
    });

    const handleQuery = async (sql: string, params: unknown[] = []) => {
      if (sql.includes('SELECT DISTINCT p.name')) {
        return { rows: DEFAULT_ROLE_MATRIX['Super Administrator']!.map((name) => ({ name })) };
      }
      if (
        sql.includes('SELECT lower(name) AS name_lc, lower(hostname) AS host_lc, port FROM servers')
      ) {
        return {
          rows: [...servers.values()].map((s) => ({
            name_lc: String(s.name).toLowerCase(),
            host_lc: String(s.hostname).toLowerCase(),
            port: Number(s.port),
          })),
        };
      }
      if (sql.includes('INSERT INTO tags')) {
        const name = String(params[1]);
        const existing = [...tags.values()].find(
          (t) => t.name.toLowerCase() === name.toLowerCase(),
        );
        if (existing) return { rows: [existing] };
        const created = {
          id: crypto.randomUUID(),
          name,
          color: String(params[2] ?? '#315efb'),
          is_system: Boolean(params[3]),
        };
        tags.set(created.id, created);
        return { rows: [created] };
      }
      if (sql.includes('FROM tags t')) {
        return { rows: [...tags.values()].map((t) => ({ ...t, server_count: 0 })) };
      }
      if (sql.includes('SELECT id, lower(name) AS name_lc FROM server_groups')) {
        return {
          rows: [...groups.values()].map((g) => ({ id: g.id, name_lc: g.name.toLowerCase() })),
        };
      }
      if (sql.includes('SELECT id, lower(name) AS name_lc FROM tags')) {
        return {
          rows: [...tags.values()].map((t) => ({ id: t.id, name_lc: t.name.toLowerCase() })),
        };
      }
      if (sql.includes('INSERT INTO server_groups')) {
        const id = crypto.randomUUID();
        const created = {
          id,
          parent_id: params[1] ? String(params[1]) : null,
          name: String(params[2] ?? params[1]),
          kind: String(params[3] ?? 'group'),
        };
        groups.set(id, created);
        return { rows: [created] };
      }
      if (sql.includes('INSERT INTO servers (')) {
        const id = crypto.randomUUID();
        const row = {
          id,
          tenant_id: tenantId,
          name: String(params[1]),
          hostname: String(params[2]),
          port: Number(params[3]),
          username: String(params[4]),
          os: params[5] ?? null,
          project: params[6] ?? null,
          environment: params[7] ?? null,
          category: params[8] ?? null,
          status: 'unknown',
        };
        servers.set(id, row);
        return { rows: [row] };
      }
      if (sql.includes('INSERT INTO credentials')) {
        credentialsMap.set(String(params[0]), { id: params[0], name: params[2], type: params[3] });
        return { rows: [] };
      }
      if (sql.includes('INSERT INTO credential_assignments')) {
        assignments.add(`${params[1]}:${params[2]}`);
        return { rows: [] };
      }
      if (sql.includes('INSERT INTO server_group_members')) {
        groupMembers.add(`${params[1]}:${params[2]}`);
        return { rows: [] };
      }
      if (
        sql.includes(
          'DELETE FROM server_group_members WHERE tenant_id = $1 AND server_id = $2 AND group_id',
        )
      ) {
        for (const gid of (params[2] as string[]) ?? []) groupMembers.delete(`${gid}:${params[1]}`);
        return { rows: [] };
      }
      if (sql.includes('INSERT INTO server_tags')) {
        serverTags.add(`${params[1]}:${params[2]}`);
        return { rows: [] };
      }
      if (
        sql.includes('DELETE FROM server_tags WHERE tenant_id = $1 AND server_id = $2 AND tag_id')
      ) {
        for (const tid of (params[2] as string[]) ?? []) serverTags.delete(`${tid}:${params[1]}`);
        return { rows: [] };
      }
      if (sql.includes('UPDATE servers') && sql.includes('environment = CASE')) {
        const srv = servers.get(String(params[1]));
        if (srv) {
          if (params[2]) srv.environment = params[3];
          if (params[4]) srv.project = params[5];
          if (params[6]) srv.category = params[7];
        }
        return { rows: [] };
      }
      if (sql.includes('WITH RECURSIVE selected_groups')) {
        const envFilter = params[3] ? String(params[3]).toLowerCase() : null;
        const tagFilter = params[7] ? String(params[7]) : null;
        const filtered = [...servers.values()]
          .filter((s) => {
            if (envFilter && String(s.environment ?? '').toLowerCase() !== envFilter) return false;
            if (tagFilter && !serverTags.has(`${tagFilter}:${s.id}`)) return false;
            return true;
          })
          .map((s) => ({
            ...s,
            groups: [...groupMembers]
              .filter((k) => k.endsWith(`:${s.id}`))
              .map((k) => groups.get(k.split(':')[0]!))
              .filter(Boolean),
            tags: [...serverTags]
              .filter((k) => k.endsWith(`:${s.id}`))
              .map((k) => tags.get(k.split(':')[0]!))
              .filter(Boolean),
          }));
        return { rows: filtered };
      }
      return { rows: [] };
    };

    const fakeClient = { query: handleQuery, release() {} };
    const mockPool = {
      connect: async () => fakeClient,
      query: handleQuery,
    } as unknown as Pool;

    const fakeKms: KmsInterface = {
      provider: 'vault-transit',
      keyName: 'serverhub-credentials',
      async wrap(dk) {
        return { ciphertext: `vault:v1:${dk.toString('base64')}`, keyVersion: 1 };
      },
      async unwrap(w) {
        return Buffer.from(w.ciphertext.replace('vault:v1:', ''), 'base64');
      },
      async rotateKey() {
        return { keyName: 'serverhub-credentials', keyVersion: 2 };
      },
    };
    const credentials = new CredentialsService(mockPool, fakeKms);

    const app = Fastify();
    app.addHook('preHandler', async (request) => {
      request.serverAuth = { id: adminId, tenantId, email: 'admin@serverhub.local' };
    });
    registerServerRoutes(app, mockPool, new PooledSshGateway(100), credentials);
    registerOrganizationRoutes(app, mockPool);
    registerServerImportRoutes(app, mockPool, credentials);

    return { app, servers, groups, groupMembers, tags, serverTags, credentialsMap, assignments };
  }

  it('parses CSV and Excel files accurately', async () => {
    const csv =
      'name,hostname,port,username,password,environment,tags\n"api,1",10.0.0.1,22,ubuntu,pass123,Production,"Production,Web"\n';
    const parsedCsv = parseCsvText(csv);
    expect(parsedCsv.length).toBe(1);
    expect(parsedCsv[0]!.name).toBe('api,1');
    expect(parsedCsv[0]!.environment).toBe('Production');

    const wb = new ExcelJS.Workbook();
    const sheet = wb.addWorksheet('Servers');
    sheet.addRow(['name', 'hostname', 'port', 'username', 'password', 'environment', 'tags']);
    sheet.addRow(['rocky-1', '10.0.0.2', 2223, 'testuser', 'testpassword', 'Testing', 'Testing']);
    const buf = Buffer.from(await wb.xlsx.writeBuffer());
    const parsedXlsx = await parseExcelBuffer(buf);
    expect(parsedXlsx.length).toBe(1);
    expect(parsedXlsx[0]!.name).toBe('rocky-1');
    expect(parsedXlsx[0]!.port).toBe('2223');
  });

  it('previews CSV/Excel import, flags per-row errors and duplicates, commits fixed rows, and filters by environment and tag', async () => {
    const h = createHarness();

    // 1. Upload CSV with 1 valid row, 1 invalid row (bad port & missing password), and 1 DB duplicate.
    const csv = [
      'name,hostname,port,username,authType,password,environment,project,category,groups,tags',
      'app-dev-1,10.0.1.10,22,testuser,password,secret1,Development,Platform,Web,Frontend,Development',
      'bad-row,bad host,99999,testuser,password,,Staging,Platform,Web,Frontend,Testing',
      'existing-db,10.0.0.99,22,testuser,password,secret2,Production,Core,Database,DBs,Production',
    ].join('\n');

    const previewRes = await h.app.inject({
      method: 'POST',
      url: '/servers/import/preview',
      payload: {
        filename: 'servers.csv',
        contentBase64: Buffer.from(csv, 'utf8').toString('base64'),
      },
    });
    expect(previewRes.statusCode).toBe(200);
    const preview = previewRes.json();
    expect(preview.summary.total).toBe(3);
    expect(preview.summary.validCount).toBe(1);
    expect(preview.summary.errorCount).toBe(1);
    expect(preview.summary.duplicateCount).toBe(1);
    expect(preview.rows[1].errors.length).toBeGreaterThanOrEqual(3);
    expect(preview.rows[2].duplicate.reason).toBe('db_name');

    // 2. Fix errors on row 2 inline and re-validate.
    const editedRows = preview.rows.map(
      (r: { rowNumber: number; data: Record<string, unknown> }) =>
        r.rowNumber === 3
          ? {
              rowNumber: r.rowNumber,
              ...r.data,
              hostname: '10.0.1.11',
              port: 2222,
              password: 'fixed-password',
              environment: 'Testing',
            }
          : { rowNumber: r.rowNumber, ...r.data },
    );

    const validateRes = await h.app.inject({
      method: 'POST',
      url: '/servers/import/validate',
      payload: { rows: editedRows },
    });
    expect(validateRes.statusCode).toBe(200);
    expect(validateRes.json().summary.errorCount).toBe(0);
    expect(validateRes.json().summary.validCount).toBe(2);

    // 3. Commit import (skipping DB duplicate).
    const commitRes = await h.app.inject({
      method: 'POST',
      url: '/servers/import/commit',
      payload: { rows: editedRows, duplicateStrategy: 'skip' },
    });
    expect(commitRes.statusCode).toBe(201);
    const commit = commitRes.json();
    expect(commit.importedCount).toBe(2);
    expect(commit.skippedCount).toBe(1);
    expect(h.credentialsMap.size).toBe(2);
    expect(h.assignments.size).toBe(2);

    // 4. Verify default tags exist and bulk update adds Production tag & environment.
    const tagsRes = await h.app.inject({ method: 'GET', url: '/tags' });
    const allTags = tagsRes.json() as Array<{ id: string; name: string }>;
    const devTag = allTags.find((t) => t.name === 'Development')!;
    const testingTag = allTags.find((t) => t.name === 'Testing')!;
    expect(devTag).toBeDefined();
    expect(testingTag).toBeDefined();

    const importedIds = commit.servers.map((s: { id: string }) => s.id);
    const bulkRes = await h.app.inject({
      method: 'POST',
      url: '/servers/bulk-update',
      payload: {
        serverIds: [importedIds[1]],
        environment: 'Testing',
        addTagIds: [testingTag.id],
      },
    });
    expect(bulkRes.statusCode).toBe(200);

    // 5. Filter by environment=Testing and tagId=testingTag.id.
    const filteredRes = await h.app.inject({
      method: 'GET',
      url: `/servers?environment=Testing&tagId=${testingTag.id}`,
    });
    expect(filteredRes.statusCode).toBe(200);
    const filtered = filteredRes.json() as Array<{ name: string; environment: string }>;
    expect(filtered.length).toBe(1);
    expect(filtered[0]!.name).toBe('bad-row');
    expect(filtered[0]!.environment).toBe('Testing');

    await h.app.close();
  });
});
