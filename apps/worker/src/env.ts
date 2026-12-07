import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';

if (process.env.NODE_ENV !== 'test') {
  const rootEnvPath = path.resolve(import.meta.dirname, '..', '..', '..', '.env');
  if (fs.existsSync(rootEnvPath) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(rootEnvPath);
  }
}
export const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  REDIS_HOST: z.string().default('redis'),
  REDIS_PORT: z.coerce.number().int().positive().default(6379),
  API_URL: z.string().url().default('http://api:3001'),
  INTERNAL_POLL_TOKEN: z.string().min(16).default('development-internal-poll-token'),
  DATABASE_URL: z
    .string()
    .url()
    .default('postgres://serverhub:serverhub-dev-password@localhost:5432/serverhub'),
  VAULT_ADDR: z.string().url().default('http://vault:8200'),
  VAULT_TOKEN: z.string().min(1).default('serverhub-dev-root'),
  VAULT_TRANSIT_KEY: z.string().min(1).default('serverhub-credentials'),
  SSH_POLL_TIMEOUT_MS: z.coerce.number().int().min(1000).max(120000).default(10000),
  SSH_OFFLINE_FAILURE_THRESHOLD: z.coerce.number().int().min(1).max(20).default(3),
  SSH_POLL_INTERVAL_SECONDS: z.coerce.number().int().min(5).max(3600).default(30),
});
export type Env = z.infer<typeof envSchema>;
export const env = envSchema.parse(process.env);
