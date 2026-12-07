import crypto from 'node:crypto';
import ExcelJS from 'exceljs';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { appendAuditLog } from '../audit/writer.js';
import type { CredentialPlaintext, CredentialsService } from '../credentials/credentials.js';
import { permissionsGuard } from '../rbac/guard.js';
import { DEFAULT_TAGS, ENVIRONMENTS, ensureDefaultTags } from './organization.js';

export interface ImportRowInput {
  rowNumber?: number;
  name: string;
  hostname: string;
  port: number | string;
  username: string;
  authType: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  environment?: string;
  project?: string;
  category?: string;
  os?: string;
  groups?: string | string[];
  tags?: string | string[];
}

export interface RowError {
  field: string;
  message: string;
}

export interface DuplicateInfo {
  reason: 'db_name' | 'db_host_port' | 'batch_name' | 'batch_host_port';
  message: string;
}

export interface ValidatedImportRow {
  rowNumber: number;
  data: {
    name: string;
    hostname: string;
    port: number;
    username: string;
    authType: 'password' | 'private_key';
    password: string;
    privateKey: string;
    passphrase: string;
    environment: string;
    project: string;
    category: string;
    os: string;
    groups: string[];
    tags: string[];
  };
  errors: RowError[];
  duplicate: DuplicateInfo | null;
  valid: boolean;
}

const VALID_ENVIRONMENTS = new Map<string, string>(
  ENVIRONMENTS.map((envName) => [envName.toLowerCase(), envName]),
);

export function parseCsvText(csvText: string): Array<Record<string, string>> {
  const clean = csvText.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let current: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      current.push(field);
      field = '';
    } else if (ch === '\r') {
      if (clean[i + 1] === '\n') i += 1;
      current.push(field);
      rows.push(current);
      current = [];
      field = '';
    } else if (ch === '\n') {
      current.push(field);
      rows.push(current);
      current = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || current.length > 0) {
    current.push(field);
    rows.push(current);
  }

  const nonEmpty = rows.filter((r) => r.some((cell) => cell.trim() !== ''));
  if (nonEmpty.length < 2) return [];
  const headers = nonEmpty[0]!.map((h) =>
    h
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]/g, ''),
  );
  return nonEmpty.slice(1).map((cells) => {
    const record: Record<string, string> = {};
    headers.forEach((h, idx) => {
      if (h) record[h] = (cells[idx] ?? '').trim();
    });
    return record;
  });
}

function cellToString(val: ExcelJS.CellValue): string {
  if (val == null) return '';
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
    return String(val).trim();
  }
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'object') {
    if ('text' in val && typeof val.text === 'string') return val.text.trim();
    if ('richText' in val && Array.isArray(val.richText)) {
      return val.richText
        .map((part) => part.text)
        .join('')
        .trim();
    }
    if ('result' in val && val.result != null) return String(val.result).trim();
  }
  return '';
}

export async function parseExcelBuffer(buffer: Buffer): Promise<Array<Record<string, string>>> {
  const wb = new ExcelJS.Workbook();
  const arrayBuffer = buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
  await wb.xlsx.load(arrayBuffer as ArrayBuffer);
  const sheet = wb.worksheets[0];
  if (!sheet) return [];

  const headerRow = sheet.getRow(1);
  const headers: string[] = [];
  headerRow.eachCell({ includeEmpty: true }, (cell, colNumber) => {
    headers[colNumber] = cellToString(cell.value)
      .toLowerCase()
      .replace(/[^a-z0-9]/g, '');
  });

  const records: Array<Record<string, string>> = [];
  sheet.eachRow({ includeEmpty: false }, (row, rowIndex) => {
    if (rowIndex === 1) return;
    const record: Record<string, string> = {};
    let hasValue = false;
    for (let c = 1; c < headers.length; c += 1) {
      const key = headers[c];
      if (!key) continue;
      const val = cellToString(row.getCell(c).value);
      if (val) hasValue = true;
      record[key] = val;
    }
    if (hasValue) records.push(record);
  });
  return records;
}

function splitList(val: string | string[] | undefined): string[] {
  if (!val) return [];
  const raw = Array.isArray(val) ? val : val.split(/[;|,]/);
  return [...new Set(raw.map((item) => item.trim()).filter(Boolean))];
}

function mapRawRecordToInput(raw: Record<string, string>, idx: number): ImportRowInput {
  return {
    rowNumber: idx + 2,
    name: raw.name ?? raw.servername ?? '',
    hostname: raw.hostname ?? raw.host ?? raw.ip ?? '',
    port: raw.port || '22',
    username: raw.username ?? raw.user ?? raw.sshuser ?? 'testuser',
    authType: raw.authtype ?? raw.auth ?? (raw.privatekey ? 'private_key' : 'password'),
    password: raw.password ?? raw.pass ?? '',
    privateKey: raw.privatekey ?? raw.sshkey ?? '',
    passphrase: raw.passphrase ?? '',
    environment: raw.environment ?? raw.env ?? '',
    project: raw.project ?? '',
    category: raw.category ?? '',
    os: raw.os ?? '',
    groups: raw.groups ?? raw.group ?? '',
    tags: raw.tags ?? raw.tag ?? '',
  };
}

export async function validateImportRows(
  pool: Pool,
  tenantId: string,
  inputs: ImportRowInput[],
): Promise<{
  rows: ValidatedImportRow[];
  summary: { total: number; validCount: number; errorCount: number; duplicateCount: number };
}> {
  const existingResult = await pool.query(
    'SELECT lower(name) AS name_lc, lower(hostname) AS host_lc, port FROM servers WHERE tenant_id = $1',
    [tenantId],
  );
  const existingNames = new Set<string>();
  const existingHostPorts = new Set<string>();
  for (const r of existingResult.rows as Array<{
    name_lc: string;
    host_lc: string;
    port: number;
  }>) {
    existingNames.add(String(r.name_lc));
    existingHostPorts.add(`${r.host_lc}:${r.port}`);
  }

  const seenNames = new Set<string>();
  const seenHostPorts = new Set<string>();
  const validated: ValidatedImportRow[] = [];

  for (let i = 0; i < inputs.length; i += 1) {
    const raw = inputs[i]!;
    const rowNumber = raw.rowNumber ?? i + 2;
    const name = String(raw.name ?? '').trim();
    const hostname = String(raw.hostname ?? '').trim();
    const portNum = Number(raw.port === '' || raw.port === undefined ? 22 : raw.port);
    const username = String(raw.username ?? '').trim() || 'testuser';
    const rawAuth = String(raw.authType ?? 'password')
      .trim()
      .toLowerCase();
    const authType: 'password' | 'private_key' =
      rawAuth === 'private_key' || rawAuth === 'ssh_key' || rawAuth === 'key'
        ? 'private_key'
        : 'password';
    const password = String(raw.password ?? '');
    const privateKey = String(raw.privateKey ?? '').trim();
    const passphrase = String(raw.passphrase ?? '');
    const rawEnv = String(raw.environment ?? '').trim();
    const normalizedEnv = rawEnv ? (VALID_ENVIRONMENTS.get(rawEnv.toLowerCase()) ?? rawEnv) : '';
    const project = String(raw.project ?? '').trim();
    const category = String(raw.category ?? '').trim();
    const os = String(raw.os ?? '').trim();
    const groups = splitList(raw.groups);
    const tags = splitList(raw.tags);

    const errors: RowError[] = [];
    if (!name) errors.push({ field: 'name', message: 'Server name is required' });
    if (!hostname) {
      errors.push({ field: 'hostname', message: 'Hostname or IP is required' });
    } else if (/\s/.test(hostname)) {
      errors.push({ field: 'hostname', message: 'Hostname cannot contain whitespace' });
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      errors.push({ field: 'port', message: 'Port must be an integer between 1 and 65535' });
    }
    if (!username) errors.push({ field: 'username', message: 'SSH username is required' });

    if (
      rawAuth !== '' &&
      rawAuth !== 'password' &&
      rawAuth !== 'private_key' &&
      rawAuth !== 'ssh_key' &&
      rawAuth !== 'key'
    ) {
      errors.push({ field: 'authType', message: 'authType must be password or private_key' });
    }
    if (authType === 'password' && !password) {
      errors.push({ field: 'password', message: 'Password is required for password auth' });
    }
    if (authType === 'private_key' && !privateKey.includes('PRIVATE KEY')) {
      errors.push({ field: 'privateKey', message: 'Valid PEM private key is required' });
    }
    if (rawEnv && !VALID_ENVIRONMENTS.has(rawEnv.toLowerCase())) {
      errors.push({
        field: 'environment',
        message: 'Environment must be Production, Development, Testing, or Backup',
      });
    }

    let duplicate: DuplicateInfo | null = null;
    const nameKey = name.toLowerCase();
    const hostPortKey = `${hostname.toLowerCase()}:${Number.isInteger(portNum) ? portNum : 22}`;
    if (name && existingNames.has(nameKey)) {
      duplicate = {
        reason: 'db_name',
        message: `Server name "${name}" already exists`,
      };
    } else if (hostname && existingHostPorts.has(hostPortKey)) {
      duplicate = {
        reason: 'db_host_port',
        message: `Host ${hostname}:${portNum} already exists`,
      };
    } else if (name && seenNames.has(nameKey)) {
      duplicate = {
        reason: 'batch_name',
        message: `Duplicate server name "${name}" in import batch`,
      };
    } else if (hostname && seenHostPorts.has(hostPortKey)) {
      duplicate = {
        reason: 'batch_host_port',
        message: `Duplicate host ${hostname}:${portNum} in import batch`,
      };
    }

    if (name) seenNames.add(nameKey);
    if (hostname) seenHostPorts.add(hostPortKey);

    validated.push({
      rowNumber,
      data: {
        name,
        hostname,
        port: Number.isInteger(portNum) ? portNum : 22,
        username,
        authType,
        password,
        privateKey,
        passphrase,
        environment: normalizedEnv,
        project,
        category,
        os,
        groups,
        tags,
      },
      errors,
      duplicate,
      valid: errors.length === 0 && duplicate === null,
    });
  }

  const errorCount = validated.filter((r) => r.errors.length > 0).length;
  const duplicateCount = validated.filter((r) => r.duplicate !== null).length;
  const validCount = validated.filter((r) => r.valid).length;
  return {
    rows: validated,
    summary: {
      total: validated.length,
      validCount,
      errorCount,
      duplicateCount,
    },
  };
}

const rowInputSchema = z.object({
  rowNumber: z.coerce.number().int().optional(),
  name: z.string().default(''),
  hostname: z.string().default(''),
  port: z.union([z.number(), z.string()]).default(22),
  username: z.string().default('testuser'),
  authType: z.string().default('password'),
  password: z.string().optional(),
  privateKey: z.string().optional(),
  passphrase: z.string().optional(),
  environment: z.string().optional(),
  project: z.string().optional(),
  category: z.string().optional(),
  os: z.string().optional(),
  groups: z.union([z.string(), z.array(z.string())]).optional(),
  tags: z.union([z.string(), z.array(z.string())]).optional(),
});

export function registerServerImportRoutes(
  app: FastifyInstance,
  pool: Pool,
  credentials: CredentialsService,
) {
  app.post(
    '/servers/import/preview',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          filename: z.string().min(1),
          contentBase64: z.string().min(1),
        })
        .parse(request.body);

      const buffer = Buffer.from(body.contentBase64, 'base64');
      const lower = body.filename.toLowerCase();
      let rawRecords: Array<Record<string, string>>;
      if (lower.endsWith('.xlsx') || lower.endsWith('.xls')) {
        rawRecords = await parseExcelBuffer(buffer);
      } else if (lower.endsWith('.csv')) {
        rawRecords = parseCsvText(buffer.toString('utf8'));
      } else {
        return reply.status(400).send({ error: 'Only .csv and .xlsx files are supported' });
      }

      if (rawRecords.length === 0) {
        return reply.status(400).send({ error: 'Import file contains no data rows' });
      }

      const inputs = rawRecords.map((rec, idx) => mapRawRecordToInput(rec, idx));
      const report = await validateImportRows(pool, user.tenantId, inputs);
      return reply.send(report);
    },
  );

  app.post(
    '/servers/import/validate',
    { preHandler: permissionsGuard(pool, 'servers.write') },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z.object({ rows: z.array(rowInputSchema).min(1).max(500) }).parse(request.body);
      const report = await validateImportRows(pool, user.tenantId, body.rows);
      return reply.send(report);
    },
  );

  app.post(
    '/servers/import/commit',
    { preHandler: permissionsGuard(pool, ['servers.write', 'credentials.write']) },
    async (request, reply) => {
      const user = request.serverAuth!;
      const body = z
        .object({
          rows: z.array(rowInputSchema).min(1).max(500),
          duplicateStrategy: z.enum(['skip', 'error']).default('skip'),
        })
        .parse(request.body);

      const report = await validateImportRows(pool, user.tenantId, body.rows);
      const hasFieldErrors = report.rows.some((r) => r.errors.length > 0);
      const hasBlockingDuplicates =
        body.duplicateStrategy === 'error' && report.rows.some((r) => r.duplicate !== null);

      if (hasFieldErrors || hasBlockingDuplicates) {
        return reply.status(400).send({
          error: 'Import contains validation or duplicate errors',
          ...report,
        });
      }

      await ensureDefaultTags(pool, user.tenantId);

      const toImport = report.rows.filter((r) => r.valid);
      const skippedCount = report.rows.length - toImport.length;

      const importedServers: Array<{ id: string; name: string; hostname: string; port: number }> =
        [];
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [user.tenantId]);

        const groupCache = new Map<string, string>();
        const existingGroups = await client.query(
          'SELECT id, lower(name) AS name_lc FROM server_groups WHERE tenant_id = $1',
          [user.tenantId],
        );
        for (const g of existingGroups.rows as Array<{ id: string; name_lc: string }>) {
          groupCache.set(g.name_lc, g.id);
        }

        const tagCache = new Map<string, string>();
        const existingTags = await client.query(
          'SELECT id, lower(name) AS name_lc FROM tags WHERE tenant_id = $1',
          [user.tenantId],
        );
        for (const t of existingTags.rows as Array<{ id: string; name_lc: string }>) {
          tagCache.set(t.name_lc, t.id);
        }

        for (const row of toImport) {
          const d = row.data;
          const serverRes = await client.query(
            `INSERT INTO servers (tenant_id, name, hostname, port, username, os, project, environment, category, status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'unknown')
             RETURNING id, name, hostname, port`,
            [
              user.tenantId,
              d.name,
              d.hostname,
              d.port,
              d.username,
              d.os || null,
              d.project || null,
              d.environment || null,
              d.category || null,
            ],
          );
          const server = serverRes.rows[0] as {
            id: string;
            name: string;
            hostname: string;
            port: number;
          };
          importedServers.push(server);

          const credentialId = crypto.randomUUID();
          const plaintext: CredentialPlaintext =
            d.authType === 'private_key'
              ? {
                  type: 'private_key',
                  privateKey: d.privateKey,
                  passphrase: d.passphrase || undefined,
                }
              : { type: 'password', password: d.password };
          const envelope = await credentials.encrypt(user.tenantId, credentialId, plaintext);
          const credName = `${d.name} SSH (${credentialId.slice(0, 8)})`;

          await client.query(
            `INSERT INTO credentials
             (id, tenant_id, name, type, encrypted_secret, encrypted_data_key, data_key_nonce,
              aad_context, key_version, kms_provider, kms_key_name, last_rotated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'vault-transit', $10, now())`,
            [
              credentialId,
              user.tenantId,
              credName,
              d.authType === 'private_key' ? 'ssh_key' : 'password',
              envelope.encryptedSecret,
              envelope.wrappedDataKey,
              envelope.aesNonce,
              envelope.aadContext,
              envelope.keyVersion,
              'serverhub-credentials',
            ],
          );
          await client.query(
            `INSERT INTO credential_assignments (tenant_id, credential_id, server_id)
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
            [user.tenantId, credentialId, server.id],
          );

          for (const groupName of d.groups) {
            const key = groupName.toLowerCase();
            let groupId = groupCache.get(key);
            if (!groupId) {
              const gRes = await client.query(
                `INSERT INTO server_groups (tenant_id, name, kind)
                 VALUES ($1, $2, 'group')
                 RETURNING id`,
                [user.tenantId, groupName],
              );
              groupId = String(gRes.rows[0].id);
              groupCache.set(key, groupId);
            }
            await client.query(
              `INSERT INTO server_group_members (tenant_id, group_id, server_id)
               VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
              [user.tenantId, groupId, server.id],
            );
          }

          for (const tagName of d.tags) {
            const key = tagName.toLowerCase();
            let tagId = tagCache.get(key);
            if (!tagId) {
              const defaultMatch = DEFAULT_TAGS.find((t) => t.name.toLowerCase() === key);
              const tRes = await client.query(
                `INSERT INTO tags (tenant_id, name, color, is_system)
                 VALUES ($1, $2, $3, $4)
                 RETURNING id`,
                [
                  user.tenantId,
                  defaultMatch?.name ?? tagName,
                  defaultMatch?.color ?? '#315efb',
                  Boolean(defaultMatch),
                ],
              );
              tagId = String(tRes.rows[0].id);
              tagCache.set(key, tagId);
            }
            await client.query(
              `INSERT INTO server_tags (tenant_id, tag_id, server_id)
               VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
              [user.tenantId, tagId, server.id],
            );
          }
        }

        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }

      await appendAuditLog(pool, {
        tenantId: user.tenantId,
        actorId: user.id,
        action: 'servers.bulk_import',
        resourceType: 'server',
        resourceId: null,
        metadata: { importedCount: importedServers.length, skippedCount, status: 201 },
      }).catch(() => undefined);

      return reply.status(201).send({
        importedCount: importedServers.length,
        skippedCount,
        servers: importedServers,
      });
    },
  );

  app.get(
    '/servers/import/template',
    { preHandler: permissionsGuard(pool, 'servers.read') },
    async (request, reply) => {
      const query = z
        .object({ format: z.enum(['csv', 'xlsx']).default('csv') })
        .parse(request.query);
      const headers = [
        'name',
        'hostname',
        'port',
        'username',
        'authType',
        'password',
        'privateKey',
        'environment',
        'project',
        'category',
        'groups',
        'tags',
      ];
      const sample = [
        'web-prod-01',
        '10.0.1.10',
        '22',
        'testuser',
        'password',
        'testpassword',
        '',
        'Production',
        'Core Platform',
        'Web',
        'Web Tier;EU West',
        'Production',
      ];

      if (query.format === 'csv') {
        const csv = `${headers.join(',')}\n${sample.join(',')}\n`;
        return reply
          .header('content-type', 'text/csv; charset=utf-8')
          .header('content-disposition', 'attachment; filename="servers-import-template.csv"')
          .send(csv);
      }

      const wb = new ExcelJS.Workbook();
      const ws = wb.addWorksheet('Servers');
      ws.addRow(headers);
      ws.addRow(sample);
      const buf = Buffer.from(await wb.xlsx.writeBuffer());
      return reply
        .header('content-type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
        .header('content-disposition', 'attachment; filename="servers-import-template.xlsx"')
        .send(buf);
    },
  );
}
