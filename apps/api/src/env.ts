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
  PORT: z.coerce.number().int().positive().default(3001),
  DATABASE_URL: z
    .string()
    .url()
    .default('postgres://serverhub:serverhub-dev-password@localhost:5432/serverhub'),
  REDIS_HOST: z.string().default('redis'),
  REDIS_PORT: z.coerce.number().int().positive().default(6379),
  VAULT_ADDR: z.string().url().default('http://vault:8200'),
  VAULT_TOKEN: z.string().min(1).default('serverhub-dev-root'),
  SUPER_ADMIN_EMAIL: z.string().email().default('admin@serverhub.local'),
  SUPER_ADMIN_PASSWORD: z.string().min(8).default('ChangeMe123!'),
  INTERNAL_POLL_TOKEN: z.string().min(16).default('development-internal-poll-token'),
  JWT_ACCESS_SECRET: z.string().min(32).default('development-access-secret-change-in-production'),
  JWT_REFRESH_SECRET: z.string().min(32).default('development-refresh-secret-change-in-production'),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().positive().default(900),
  REFRESH_TOKEN_TTL_SECONDS: z.coerce.number().int().positive().default(2592000),
  LOGIN_FAIL_LIMIT: z.coerce.number().int().positive().default(5),
  LOGIN_LOCKOUT_SECONDS: z.coerce.number().int().positive().default(900),
  VAULT_TRANSIT_KEY: z.string().min(1).default('serverhub-credentials'),
  CREDENTIAL_ROTATION_INTERVAL_SECONDS: z.coerce.number().int().positive().default(86400),
  SSH_CONNECTION_TIMEOUT_MS: z.coerce.number().int().min(500).max(120000).default(10000),
  AGENT_MTLS_PORT: z.coerce.number().int().min(1).max(65535).default(3443),
  AGENT_PUBLIC_HOST: z.string().optional(),
  AGENT_CERT_TTL_DAYS: z.coerce.number().int().min(1).max(365).default(30),
  AGENT_ENROLL_TTL_MINUTES: z.coerce.number().int().min(5).max(1440).default(60),
  AGENT_PUSH_INTERVAL_SECONDS: z.coerce.number().int().min(1).max(300).default(5),
  AGENT_OFFLINE_MISSED_INTERVALS: z.coerce.number().int().min(1).max(20).default(3),
  PROMETHEUS_URL: z.string().url().default('http://prometheus:9090'),
  TERMINAL_IDLE_TIMEOUT_SECONDS: z.coerce.number().int().min(10).max(86400).default(900),
  TERMINAL_MAX_SESSION_SECONDS: z.coerce.number().int().min(30).max(86400).default(14400),
  FILES_MAX_UPLOAD_BYTES: z.coerce.number().int().min(1024).default(104857600),
  FILES_MAX_EDIT_BYTES: z.coerce.number().int().min(1024).default(2097152),
  ANSIBLE_RUNNER_IMAGE: z.string().min(1).default('serverhub-ansible-runner:latest'),
  ANSIBLE_DOCKER_NETWORK: z.string().min(1).default('bridge'),
  SERVERHUB_SERVICE_ROLE: z
    .enum(['all', 'api', 'realtime', 'ssh-gateway', 'ingest', 'workers'])
    .default('all'),
  CORS_ORIGINS: z.string().default('http://localhost:3000,http://127.0.0.1:3000'),
  CSRF_ENABLED: z
    .enum(['true', 'false'])
    .optional()
    .transform((v) => (v === undefined ? undefined : v === 'true')),
  GLOBAL_IP_ALLOWLIST: z.string().default(''),
  ADMIN_IP_ALLOWLIST: z.string().default(''),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).default(60_000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(10).default(300),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().min(5).default(30),
  TRUST_PROXY: z
    .enum(['true', 'false'])
    .optional()
    .transform((v) => v === 'true'),
  CSRF_SECRET: z.string().min(32).optional(),
  AGENT_CA_SEALING_SECRET: z.string().min(32).optional(),
  TLS_CERT_PATH: z.string().optional(),
  TLS_KEY_PATH: z.string().optional(),
});

const INSECURE_PRODUCTION_SECRETS = new Map<keyof Env, string[]>([
  ['JWT_ACCESS_SECRET', ['development-access-secret-change-in-production', 'CHANGE_ME']],
  ['JWT_REFRESH_SECRET', ['development-refresh-secret-change-in-production', 'CHANGE_ME']],
  ['INTERNAL_POLL_TOKEN', ['development-internal-poll-token', 'CHANGE_ME']],
  ['VAULT_TOKEN', ['serverhub-dev-root', 'CHANGE_ME']],
  ['SUPER_ADMIN_PASSWORD', ['ChangeMe123!', 'CHANGE_ME']],
]);

export const productionSafeEnvSchema = envSchema.superRefine((val, ctx) => {
  if (val.NODE_ENV !== 'production') return;
  for (const [key, forbidden] of INSECURE_PRODUCTION_SECRETS.entries()) {
    const raw = String(val[key] ?? '');
    if (forbidden.some((bad) => raw === bad || raw.includes('CHANGE_ME'))) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [key],
        message: `${String(key)} must be explicitly configured with a non-default secret in production`,
      });
    }
  }
  if (
    val.DATABASE_URL.includes('serverhub-dev-password') ||
    val.DATABASE_URL.includes('CHANGE_ME')
  ) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['DATABASE_URL'],
      message: 'DATABASE_URL must not use development/placeholder credentials in production',
    });
  }
});

export type Env = z.infer<typeof envSchema>;
export const env = productionSafeEnvSchema.parse(process.env);
