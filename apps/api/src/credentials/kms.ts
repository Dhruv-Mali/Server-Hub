export interface WrappedDataKey {
  ciphertext: string;
  keyVersion: number;
}

export interface KmsInterface {
  readonly provider: 'vault-transit';
  readonly keyName: string;
  wrap(plaintextDataKey: Buffer): Promise<WrappedDataKey>;
  unwrap(wrapped: WrappedDataKey): Promise<Buffer>;
  rotateKey(): Promise<{ keyName: string; keyVersion: number }>;
}

class KmsHttpError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export class VaultTransitKms implements KmsInterface {
  readonly provider = 'vault-transit' as const;

  constructor(
    private readonly address: string,
    private readonly token: string,
    readonly keyName = 'serverhub-credentials',
  ) {}

  private async fetchVault(path: string, init: RequestInit): Promise<Response> {
    try {
      return await fetch(`${this.address}/v1/${path}`, {
        ...init,
        signal: AbortSignal.timeout(10_000),
      });
    } catch (error) {
      const causeMsg =
        error && typeof error === 'object' && 'cause' in error && error.cause instanceof Error
          ? error.cause.message
          : error instanceof Error
            ? error.message
            : 'network error';
      throw new KmsHttpError(
        503,
        `Cannot reach Vault KMS at ${this.address} (${causeMsg}). Ensure Vault is running and unsealed.`,
      );
    }
  }

  private async post(path: string, body: Record<string, unknown>) {
    const response = await this.fetchVault(path, {
      method: 'POST',
      headers: { 'X-Vault-Token': this.token, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      let detail = '';
      try {
        const errJson = (await response.json()) as { errors?: unknown };
        if (Array.isArray(errJson.errors) && errJson.errors.length > 0) {
          detail = errJson.errors.map((e) => String(e)).join('; ');
        }
      } catch {
        // Ignore non-JSON error bodies
      }
      const suffix = detail ? `: ${detail}` : '';
      throw new KmsHttpError(response.status, `KMS operation failed (${response.status})${suffix}`);
    }
    const json = (await response.json()) as {
      data?: { ciphertext?: string; plaintext?: string; latest_version?: number };
    };
    return json.data;
  }

  async wrap(plaintextDataKey: Buffer): Promise<WrappedDataKey> {
    const encrypt = () =>
      this.post(`transit/encrypt/${encodeURIComponent(this.keyName)}`, {
        plaintext: plaintextDataKey.toString('base64'),
      });
    let data;
    try {
      data = await encrypt();
    } catch (error) {
      if (error instanceof KmsHttpError && error.status === 404) {
        await this.ensureKey();
        data = await encrypt();
      } else {
        throw error;
      }
    }
    if (!data?.ciphertext) throw new Error('KMS returned no wrapped key');
    const match = /vault:v([0-9]+):/.exec(data.ciphertext);
    return { ciphertext: data.ciphertext, keyVersion: match ? Number(match[1]) : 1 };
  }

  async unwrap(wrapped: WrappedDataKey): Promise<Buffer> {
    let data;
    try {
      data = await this.post(`transit/decrypt/${encodeURIComponent(this.keyName)}`, {
        ciphertext: wrapped.ciphertext,
      });
    } catch (error) {
      if (error instanceof KmsHttpError && error.status === 400) {
        throw new KmsHttpError(
          400,
          `${error.message}. Vault could not decrypt this saved credential (this happens if Vault dev mode restarted and lost its in-memory key). Edit the server and re-enter its SSH credentials.`,
        );
      }
      throw error;
    }
    if (!data?.plaintext) throw new Error('KMS returned no data key');
    return Buffer.from(data.plaintext, 'base64');
  }

  async rotateKey(): Promise<{ keyName: string; keyVersion: number }> {
    const data = await this.post(`transit/keys/${encodeURIComponent(this.keyName)}/rotate`, {});
    const versions = await this.fetchVault(`transit/keys/${encodeURIComponent(this.keyName)}`, {
      headers: { 'X-Vault-Token': this.token },
    });
    if (!versions.ok) throw new Error(`KMS key lookup failed (${versions.status})`);
    const body = (await versions.json()) as { data?: { latest_version?: number } };
    const keyVersion = body.data?.latest_version ?? data?.latest_version ?? 1;
    return { keyName: this.keyName, keyVersion };
  }

  async ensureKey() {
    const createKey = () =>
      this.fetchVault(`transit/keys/${encodeURIComponent(this.keyName)}`, {
        method: 'POST',
        headers: { 'X-Vault-Token': this.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'aes256-gcm96' }),
      });

    let response = await createKey();
    if (response.status === 404) {
      const mount = await this.fetchVault('sys/mounts/transit', {
        method: 'POST',
        headers: { 'X-Vault-Token': this.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'transit' }),
      });
      if (!mount.ok && mount.status !== 204 && mount.status !== 400) {
        throw new Error(`Unable to enable Vault transit mount (${mount.status})`);
      }
      response = await createKey();
    }
    if (!response.ok && response.status !== 204) {
      throw new Error(`Unable to initialize KMS key (${response.status})`);
    }
  }
}
