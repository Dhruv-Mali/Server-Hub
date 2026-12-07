import type { CredentialsService } from './credentials.js';
import { env } from '../env.js';

export function startCredentialRotationJob(service: CredentialsService) {
  const interval = setInterval(() => {
    void service.rotateCredentialRows().catch(() => {
      // Deliberately omit provider, secret, and credential details from logs.
    });
  }, env.CREDENTIAL_ROTATION_INTERVAL_SECONDS * 1000);
  return () => clearInterval(interval);
}
