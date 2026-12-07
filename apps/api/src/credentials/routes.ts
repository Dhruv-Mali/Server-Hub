import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { permissionsGuard } from '../rbac/guard.js';
import { CredentialsService, type CredentialPlaintext } from './credentials.js';
import crypto from 'node:crypto';

export function registerCredentialRoutes(
  app: FastifyInstance,
  pool: Pool,
  service: CredentialsService,
) {
  app.get(
    '/credentials',
    { preHandler: permissionsGuard(pool, 'credentials.read') },
    async (request, reply) => {
      const user = request.serverAuth;
      const result = await pool.query(
        `SELECT id,tenant_id,name,type,kms_provider,kms_key_name,key_version,last_rotated_at,created_at,updated_at
       FROM credentials WHERE tenant_id=$1 ORDER BY name`,
        [user?.tenantId],
      );
      return reply.send(result.rows);
    },
  );

  app.post(
    '/credentials',
    { preHandler: permissionsGuard(pool, 'credentials.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      if (!user) return reply.status(401).send({ error: 'Unauthorized' });
      const body = z
        .discriminatedUnion('type', [
          z.object({
            name: z.string().min(1),
            type: z.literal('password'),
            password: z.string().min(1),
          }),
          z.object({
            name: z.string().min(1),
            type: z.literal('private_key'),
            privateKey: z.string().min(1),
            passphrase: z.string().optional(),
          }),
        ])
        .parse(request.body);

      const credentialId = crypto.randomUUID();
      const plaintext: CredentialPlaintext =
        body.type === 'password'
          ? { type: 'password', password: body.password }
          : { type: 'private_key', privateKey: body.privateKey, passphrase: body.passphrase };
      const envelope = await service.encrypt(user.tenantId, credentialId, plaintext);

      await pool.query(
        `INSERT INTO credentials
       (id,tenant_id,name,type,encrypted_secret,encrypted_data_key,data_key_nonce,aad_context,
        key_version,kms_provider,kms_key_name,last_rotated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'vault-transit',$10,now())`,
        [
          credentialId,
          user.tenantId,
          body.name,
          body.type === 'private_key' ? 'ssh_key' : 'password',
          envelope.encryptedSecret,
          envelope.wrappedDataKey,
          envelope.aesNonce,
          envelope.aadContext,
          envelope.keyVersion,
          'serverhub-credentials',
        ],
      );

      return reply.status(201).send({
        id: credentialId,
        name: body.name,
        type: body.type,
        keyVersion: envelope.keyVersion,
      });
    },
  );

  app.put(
    '/credentials/:id',
    { preHandler: permissionsGuard(pool, 'credentials.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      if (!user) return reply.status(401).send({ error: 'Unauthorized' });
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      const body = z
        .discriminatedUnion('type', [
          z.object({
            name: z.string().min(1).optional(),
            type: z.literal('password'),
            password: z.string().min(1),
          }),
          z.object({
            name: z.string().min(1).optional(),
            type: z.literal('private_key'),
            privateKey: z.string().min(1),
            passphrase: z.string().optional(),
          }),
        ])
        .parse(request.body);

      const plaintext: CredentialPlaintext =
        body.type === 'password'
          ? { type: 'password', password: body.password }
          : { type: 'private_key', privateKey: body.privateKey, passphrase: body.passphrase };
      const envelope = await service.encrypt(user.tenantId, params.id, plaintext);
      await pool.query(
        `UPDATE credentials SET name=COALESCE($3,name),type=$4,encrypted_secret=$5,
       encrypted_data_key=$6,data_key_nonce=$7,aad_context=$8,key_version=$9,
       kms_provider='vault-transit',kms_key_name=$10,last_rotated_at=now(),updated_at=now()
       WHERE tenant_id=$1 AND id=$2`,
        [
          user.tenantId,
          params.id,
          body.name,
          body.type === 'private_key' ? 'ssh_key' : 'password',
          envelope.encryptedSecret,
          envelope.wrappedDataKey,
          envelope.aesNonce,
          envelope.aadContext,
          envelope.keyVersion,
          'serverhub-credentials',
        ],
      );
      return reply.send({ id: params.id, keyVersion: envelope.keyVersion });
    },
  );

  app.delete(
    '/credentials/:id',
    { preHandler: permissionsGuard(pool, 'credentials.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z.object({ id: z.string().uuid() }).parse(request.params);
      await pool.query('DELETE FROM credentials WHERE tenant_id=$1 AND id=$2', [
        user?.tenantId,
        params.id,
      ]);
      return reply.send({ ok: true });
    },
  );

  app.put(
    '/credentials/:id/servers/:serverId',
    { preHandler: permissionsGuard(pool, 'credentials.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z
        .object({ id: z.string().uuid(), serverId: z.string().uuid() })
        .parse(request.params);
      await pool.query(
        `INSERT INTO credential_assignments(tenant_id,credential_id,server_id)
       VALUES ($1,$2,$3) ON CONFLICT (credential_id,server_id) DO NOTHING`,
        [user?.tenantId, params.id, params.serverId],
      );
      return reply.send({ ok: true });
    },
  );

  app.delete(
    '/credentials/:id/servers/:serverId',
    { preHandler: permissionsGuard(pool, 'credentials.write') },
    async (request, reply) => {
      const user = request.serverAuth;
      const params = z
        .object({ id: z.string().uuid(), serverId: z.string().uuid() })
        .parse(request.params);
      await pool.query(
        'DELETE FROM credential_assignments WHERE tenant_id=$1 AND credential_id=$2 AND server_id=$3',
        [user?.tenantId, params.id, params.serverId],
      );
      return reply.send({ ok: true });
    },
  );

  app.post(
    '/credentials/rotate',
    { preHandler: permissionsGuard(pool, 'credentials.write') },
    async (_request, reply) => {
      const result = await service.rotateCredentialRows();
      return reply.send(result);
    },
  );
}
