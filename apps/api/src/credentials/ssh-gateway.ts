import type { CredentialsService, CredentialPlaintext } from './credentials.js';

export class SshGateway {
  constructor(private readonly credentials: CredentialsService) {}

  async connectWithCredential<T>(
    serverId: string,
    callback: (credential: CredentialPlaintext) => Promise<T>,
  ) {
    return this.credentials.useCredential(serverId, callback);
  }
}
