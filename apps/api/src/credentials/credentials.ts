import crypto from 'node:crypto';
import type { Pool } from 'pg';
import type { KmsInterface, WrappedDataKey } from './kms.js';

export type CredentialPlaintext =
  | { type: 'password'; password: string }
  | { type: 'private_key'; privateKey: string; passphrase?: string };

interface EnvelopeRow {
  id: string;
  tenant_id: string;
  type: 'password' | 'ssh_key';
  encrypted_secret: string;
  encrypted_data_key: string | null;
  data_key_nonce: string | null;
  aad_context: string | null;
  key_version: number;
  kms_key_name: string;
}

export class CredentialsService {
  constructor(
    private readonly pool: Pool,
    private readonly kms: KmsInterface,
  ) {}

  private aad(row: EnvelopeRow) {
    return Buffer.from(row.aad_context ?? `serverhub:${row.tenant_id}:${row.id}`, 'utf8');
  }

  private encodeEnvelope(ciphertext: Buffer, iv: Buffer, tag: Buffer) {
    return JSON.stringify({
      ciphertext: ciphertext.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
    });
  }

  async encrypt(
    tenantId: string,
    credentialId: string,
    plaintext: CredentialPlaintext,
  ): Promise<{
    encryptedSecret: string;
    wrappedDataKey: string;
    aesNonce: string;
    aadContext: string;
    keyVersion: number;
  }> {
    const dataKey = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const aadContext = `serverhub:${tenantId}:${credentialId}`;
    const cipher = crypto.createCipheriv('aes-256-gcm', dataKey, iv);
    cipher.setAAD(Buffer.from(aadContext, 'utf8'));
    const plainBuffer = Buffer.from(JSON.stringify(plaintext), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
    const tag = cipher.getAuthTag();

    const wrapped = await this.kms.wrap(dataKey);
    dataKey.fill(0);
    plainBuffer.fill(0);

    return {
      encryptedSecret: this.encodeEnvelope(ciphertext, iv, tag),
      wrappedDataKey: wrapped.ciphertext,
      aesNonce: iv.toString('base64'),
      aadContext,
      keyVersion: wrapped.keyVersion,
    };
  }

  async decrypt(row: EnvelopeRow): Promise<CredentialPlaintext> {
    if (!row.encrypted_data_key) throw new Error('Credential envelope is incomplete');
    if (!row.data_key_nonce) throw new Error('Credential nonce is missing');

    const envelope = JSON.parse(row.encrypted_secret) as {
      ciphertext: string;
      iv: string;
      tag: string;
    };
    const wrapped: WrappedDataKey = {
      ciphertext: row.encrypted_data_key,
      keyVersion: row.key_version,
    };
    const dataKey = await this.kms.unwrap(wrapped);
    const iv = Buffer.from(envelope.iv || row.data_key_nonce, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', dataKey, iv);
    decipher.setAAD(this.aad(row));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));

    try {
      const plaintext = Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
        decipher.final(),
      ]);
      dataKey.fill(0);
      const parsed = JSON.parse(plaintext.toString('utf8')) as CredentialPlaintext;
      plaintext.fill(0);
      return parsed;
    } catch {
      dataKey.fill(0);
      throw new Error('Credential decryption failed');
    }
  }

  async useCredential<T>(
    serverId: string,
    callback: (credential: CredentialPlaintext) => Promise<T>,
  ): Promise<T> {
    const result = await this.pool.query(
      `SELECT c.id,c.tenant_id,c.type,c.encrypted_secret,c.encrypted_data_key,
              c.data_key_nonce,c.aad_context,c.key_version,c.kms_key_name
       FROM credential_assignments ca
       JOIN credentials c ON c.id=ca.credential_id AND c.tenant_id=ca.tenant_id
       JOIN servers s ON s.id=ca.server_id AND s.tenant_id=ca.tenant_id
       WHERE ca.server_id=$1
       LIMIT 1`,
      [serverId],
    );
    if (!result.rows[0]) throw new Error('No usable credential is assigned to this server');

    const row = result.rows[0] as EnvelopeRow;
    const plaintext = await this.decrypt(row);
    try {
      return await callback(plaintext);
    } finally {
      if (plaintext.type === 'password') {
        plaintext.password = '';
      } else {
        plaintext.privateKey = '';
        plaintext.passphrase = '';
      }
    }
  }

  async rotateCredentialRows(limit = 500) {
    const rotated = await this.kms.rotateKey();
    const result = await this.pool.query(
      `SELECT id,tenant_id,type,encrypted_secret,encrypted_data_key,data_key_nonce,
              aad_context,key_version,kms_key_name
       FROM credentials
       WHERE kms_key_name=$1
       ORDER BY updated_at ASC
       LIMIT $2`,
      [rotated.keyName, limit],
    );

    for (const row of result.rows as EnvelopeRow[]) {
      const plaintext = await this.decrypt(row);
      const encrypted = await this.encrypt(row.tenant_id, row.id, plaintext);
      await this.pool.query(
        `UPDATE credentials SET encrypted_secret=$2,encrypted_data_key=$3,data_key_nonce=$4,
         aad_context=$5,key_version=$6,kms_key_name=$7,kms_provider='vault-transit',
         last_rotated_at=now(),updated_at=now()
         WHERE id=$1`,
        [
          row.id,
          encrypted.encryptedSecret,
          encrypted.wrappedDataKey,
          encrypted.aesNonce,
          encrypted.aadContext,
          encrypted.keyVersion,
          encryptedKeyName(rotated.keyName),
        ],
      );
      if (plaintext.type === 'password') plaintext.password = '';
      else {
        plaintext.privateKey = '';
        plaintext.passphrase = '';
      }
    }

    await this.pool.query(
      `INSERT INTO kms_key_versions(provider,key_name,version,status)
       VALUES ('vault-transit',$1,$2,'active')
       ON CONFLICT (provider,key_name,version) DO UPDATE SET status='active'`,
      [rotated.keyName, rotated.keyVersion],
    );
    return {
      keyName: rotated.keyName,
      keyVersion: rotated.keyVersion,
      credentialsRotated: result.rows.length,
    };
  }
}

function encryptedKeyName(keyName: string) {
  return keyName;
}
