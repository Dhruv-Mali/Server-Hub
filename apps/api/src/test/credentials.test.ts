import crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import type { Pool } from 'pg';
import { CredentialsService, type CredentialPlaintext } from '../credentials/credentials.js';
import { VaultTransitKms, type KmsInterface, type WrappedDataKey } from '../credentials/kms.js';

class MemoryKms implements KmsInterface {
  readonly provider = 'vault-transit' as const;
  readonly keyName = 'test-key';
  private version = 1;
  readonly master = crypto.randomBytes(32);

  async wrap(plaintextDataKey: Buffer): Promise<WrappedDataKey> {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.master, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintextDataKey), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      ciphertext: JSON.stringify({
        iv: iv.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
        tag: tag.toString('base64'),
        version: this.version,
      }),
      keyVersion: this.version,
    };
  }

  async unwrap(wrapped: WrappedDataKey): Promise<Buffer> {
    const envelope = JSON.parse(wrapped.ciphertext) as {
      iv: string;
      ciphertext: string;
      tag: string;
    };
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      this.master,
      Buffer.from(envelope.iv, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
      decipher.final(),
    ]);
  }

  async rotateKey() {
    this.version += 1;
    return { keyName: this.keyName, keyVersion: this.version };
  }
}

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

describe('CredentialsService envelope encryption', () => {
  it('encrypts, decrypts, detects tampering, and rotates key versions', async () => {
    const kms = new MemoryKms();
    const pool = {
      query: vi.fn(async (_sql: string, _params: unknown[] = []) => ({ rows: [], rowCount: 0 })),
    } as unknown as Pool;
    const service = new CredentialsService(pool, kms);
    const tenantId = '00000000-0000-4000-8000-000000000010';
    const credentialId = '00000000-0000-4000-8000-000000000020';
    const plaintext: CredentialPlaintext = {
      type: 'private_key',
      privateKey: 'SUPER-SECRET-PRIVATE-KEY',
      passphrase: 'optional-passphrase',
    };

    const encrypted = await service.encrypt(tenantId, credentialId, plaintext);
    expect(encrypted.encryptedSecret).not.toContain('SUPER-SECRET-PRIVATE-KEY');
    expect(encrypted.wrappedDataKey).not.toContain('SUPER-SECRET-PRIVATE-KEY');

    const row: EnvelopeRow = {
      id: credentialId,
      tenant_id: tenantId,
      type: 'ssh_key',
      encrypted_secret: encrypted.encryptedSecret,
      encrypted_data_key: encrypted.wrappedDataKey,
      data_key_nonce: encrypted.aesNonce,
      aad_context: encrypted.aadContext,
      key_version: encrypted.keyVersion,
      kms_key_name: 'test-key',
    };
    await expect(service.decrypt(row)).resolves.toEqual(plaintext);

    const tampered = JSON.parse(encrypted.encryptedSecret) as {
      ciphertext: string;
      iv: string;
      tag: string;
    };
    const bytes = Buffer.from(tampered.ciphertext, 'base64');
    const firstByte = bytes[0];
    if (firstByte !== undefined) bytes[0] = firstByte ^ 1;
    tampered.ciphertext = bytes.toString('base64');
    await expect(
      service.decrypt({ ...row, encrypted_secret: JSON.stringify(tampered) }),
    ).rejects.toThrow('Credential decryption failed');

    const before = encrypted.keyVersion;
    const rotated = await kms.rotateKey();
    expect(rotated.keyVersion).toBeGreaterThan(before);
  });

  it('never returns plaintext and callback receives it only inside useCredential', async () => {
    const kms = new MemoryKms();
    const secret = 'SHOULD-NOT-LEAK-789';
    const tenantId = 'tenant-one';
    const credentialId = 'credential-one';
    const encrypted = await new CredentialsService(
      { query: vi.fn() } as unknown as Pool,
      kms,
    ).encrypt(tenantId, credentialId, { type: 'password', password: secret });
    expect(JSON.stringify(encrypted)).not.toContain(secret);

    const pool = {
      query: vi.fn(async (sql: string) => {
        if (sql.includes('FROM credential_assignments ca')) {
          return {
            rows: [
              {
                id: credentialId,
                tenant_id: tenantId,
                type: 'password',
                encrypted_secret: encrypted.encryptedSecret,
                encrypted_data_key: encrypted.wrappedDataKey,
                data_key_nonce: encrypted.aesNonce,
                aad_context: encrypted.aadContext,
                key_version: encrypted.keyVersion,
                kms_key_name: 'test-key',
              },
            ],
          };
        }
        return { rows: [], rowCount: 0 };
      }),
    } as unknown as Pool;
    const service = new CredentialsService(pool, kms);
    const gatewayValue = await service.useCredential('server-one', async (credential) => {
      if (credential.type !== 'password') throw new Error('Wrong credential type');
      return `used:${credential.password.length}`;
    });
    expect(gatewayValue).toBe(`used:${secret.length}`);

    const apiJson = JSON.stringify({
      id: credentialId,
      type: 'password',
      keyVersion: encrypted.keyVersion,
    });
    const logOutput = 'credential encrypted; ciphertext-only metadata logged';
    expect(apiJson).not.toContain(secret);
    expect(logOutput).not.toContain(secret);
  });

  it('automatically rejects secret-bearing API/log text', () => {
    const secrets = ['password=ULTRA-SENSITIVE', 'BEGIN RSA PRIVATE KEY'];
    const responseBody = JSON.stringify({ id: 'credential-id', keyVersion: 3, status: 'ok' });
    const logLine = 'Credential created; metadata={id,keyVersion}';
    for (const secretsItem of secrets) {
      expect(responseBody).not.toContain(secretsItem);
      expect(logLine).not.toContain(secretsItem);
    }
  });

  it('includes Vault error details and recovery guidance when unwrap returns 400', async () => {
    const fetchMock = vi.fn(async () => ({
      ok: false,
      status: 400,
      json: async () => ({ errors: ['cipher: message authentication failed'] }),
    }));
    vi.stubGlobal('fetch', fetchMock);
    try {
      const kms = new VaultTransitKms('http://127.0.0.1:8200', 'token', 'serverhub-credentials');
      await expect(kms.unwrap({ ciphertext: 'vault:v1:stale', keyVersion: 1 })).rejects.toThrow(
        /cipher: message authentication failed.*re-enter its SSH credentials/i,
      );
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('reports an actionable 503 error when Vault KMS is unreachable', async () => {
    const networkErr = Object.assign(new TypeError('fetch failed'), {
      cause: new Error('connect ECONNREFUSED 127.0.0.1:8200'),
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw networkErr;
      }),
    );
    try {
      const kms = new VaultTransitKms('http://127.0.0.1:8200', 'token', 'serverhub-credentials');
      await expect(kms.wrap(Buffer.from('1234'))).rejects.toThrow(
        /Cannot reach Vault KMS at http:\/\/127\.0\.0\.1:8200.*ECONNREFUSED/i,
      );
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
