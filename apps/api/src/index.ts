import crypto from 'node:crypto';
import fs from 'node:fs';
import Fastify from 'fastify';
import { ZodError } from 'zod';
import { Pool } from 'pg';
import { Redis } from 'ioredis';
import { env } from './env.js';
import cookie from '@fastify/cookie';
import { registerAuthRoutes } from './auth/routes.js';
import { registerManagementRoutes } from './management/routes.js';
import { registerAuditInterceptor } from './audit/interceptor.js';
import { VaultTransitKms } from './credentials/kms.js';
import { CredentialsService } from './credentials/credentials.js';
import { registerCredentialRoutes } from './credentials/routes.js';
import { startCredentialRotationJob } from './credentials/rotation.js';
import { PooledSshGateway } from './servers/ssh-gateway.js';
import { registerServerRoutes } from './servers/routes.js';
import { registerOrganizationRoutes } from './servers/organization.js';
import { registerServerImportRoutes } from './servers/import.js';
import { AgentPkiService } from './agent/pki.js';
import { startAgentOfflineMonitor } from './agent/monitor.js';
import {
  registerAgentControlPlaneRoutes,
  registerAgentIngestRoutes,
  type AgentRouteOptions,
} from './agent/routes.js';
import { PrometheusClient } from './metrics/prometheus.js';
import { registerMetricsWebSocketGateway } from './metrics/ws.js';
import { registerTerminalRoutes } from './terminal/ws.js';
import { registerFileRoutes } from './files/routes.js';
import { registerTransfersWebSocketGateway, TransferProgressBus } from './files/ws.js';
import { registerSystemRoutes } from './system/routes.js';
import { registerContainerRoutes } from './containers/routes.js';
import { registerEndpointRoutes } from './endpoints/routes.js';
import { registerWebsiteRoutes } from './websites/routes.js';
import { registerPackageRoutes } from './packages/routes.js';
import { JobStreamBus, registerJobsWebSocketGateway } from './packages/ws.js';
import { registerNetworkAndFirewallRoutes } from './network/routes.js';
import { registerSecurityRoutes } from './security/routes.js';
import { startSecurityScanScheduler } from './security/service.js';
import { createSshCommandRunner } from './system/ssh.js';
import { ChannelEncryptionService } from './alerts/channels.js';
import { AlertEngine, startAlertScheduler } from './alerts/engine.js';
import { registerAlertRoutes } from './alerts/routes.js';
import { AlertStreamBus, registerAlertsWebSocketGateway } from './alerts/ws.js';
import { registerScriptRoutes } from './scripts/routes.js';
import { startExecutionScheduler } from './scripts/service.js';
import { registerBulkRoutes } from './bulk/routes.js';
import { BulkStreamBus, registerBulkWebSocketGateway } from './bulk/ws.js';
import { registerAnsibleRoutes } from './ansible/routes.js';
import { AnsibleStreamBus, registerAnsibleWebSocketGateway } from './ansible/ws.js';
import { registerApiKeyAuthHook, registerApiKeyRoutes } from './api-keys/routes.js';
import { registerReportRoutes } from './reports/routes.js';
import { startReportScheduler } from './reports/service.js';
import { registerOpenApiRoutes } from './docs/openapi.js';
import { createTenantScopedPool, registerTenantContextHook } from './tenancy/rls.js';
import { registerTenantAndPlatformRoutes } from './tenancy/routes.js';
import {
  registerProductionHttpHardening,
  registerRateLimiter,
  registerSecurityHeadersHook,
} from './security/http-hardening.js';

const role = env.SERVERHUB_SERVICE_ROLE;
const enableControlPlane = role === 'all' || role === 'api';
const enableRealtime = role === 'all' || role === 'realtime';
const enableSshGateway = role === 'all' || role === 'ssh-gateway';
const enableIngest = role === 'all' || role === 'ingest';
const enableWorkers = role === 'all' || role === 'workers';

const tlsOptions =
  env.TLS_CERT_PATH && env.TLS_KEY_PATH
    ? {
        cert: fs.readFileSync(env.TLS_CERT_PATH, 'utf8'),
        key: fs.readFileSync(env.TLS_KEY_PATH, 'utf8'),
      }
    : undefined;

const app = Fastify({
  logger: true,
  trustProxy: env.TRUST_PROXY,
  ...(tlsOptions ? { https: tlsOptions } : {}),
});
app.setErrorHandler((error, request, reply) => {
  if (error instanceof ZodError) {
    const first = error.issues[0];
    const path = first?.path?.length ? `${first.path.join('.')}: ` : '';
    return reply.status(400).send({
      error: `${path}${first?.message ?? 'Validation failed'}`,
      code: 'validation_error',
      issues: error.issues,
    });
  }
  const err = error as Error & { statusCode?: number; code?: string };
  if (err.code === '23505') {
    return reply.status(409).send({
      error: 'A record with that name or identifier already exists',
      code: 'duplicate_record',
    });
  }
  const status = typeof err.statusCode === 'number' && err.statusCode >= 400 ? err.statusCode : 500;
  if (status >= 500) request.log.error(err);
  return reply.status(status).send({
    error: err.message || 'Internal Server Error',
    ...(err.code ? { code: err.code } : {}),
  });
});
const rawPool = new Pool({ connectionString: env.DATABASE_URL, max: 20 });
const pool = createTenantScopedPool(rawPool);
const redis = new Redis({ host: env.REDIS_HOST, port: env.REDIS_PORT, lazyConnect: true });
redis.on('error', (error) => {
  app.log.warn({ err: error.message, host: env.REDIS_HOST }, 'Redis client error');
});
await redis.connect().catch(() => undefined);
const redisSubscriber = redis.duplicate();
redisSubscriber.on('error', (error) => {
  app.log.warn({ err: error.message, host: env.REDIS_HOST }, 'Redis subscriber error');
});
await redisSubscriber.connect().catch(() => undefined);

const corsOrigins = env.CORS_ORIGINS.split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const csrfSecret =
  env.CSRF_SECRET ??
  Buffer.from(
    crypto.hkdfSync('sha256', env.JWT_ACCESS_SECRET, 'serverhub', 'csrf-v1', 32),
  ).toString('base64url');

const agentCaSealingSecret =
  env.AGENT_CA_SEALING_SECRET ??
  Buffer.from(
    crypto.hkdfSync('sha256', env.JWT_ACCESS_SECRET, 'serverhub', 'agent-ca-v1', 32),
  ).toString('base64url');

await app.register(cookie);
await app.register(
  import('@fastify/cors').then((module) => module.default),
  {
    origin: corsOrigins,
    credentials: true,
    methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-CSRF-Token'],
  },
);
registerProductionHttpHardening(app, {
  isProduction: env.NODE_ENV === 'production',
  corsOrigins,
  csrfEnabled: env.CSRF_ENABLED ?? env.NODE_ENV === 'production',
  csrfSecret,
  globalIpAllowlist: env.GLOBAL_IP_ALLOWLIST.split(','),
  adminIpAllowlist: env.ADMIN_IP_ALLOWLIST.split(','),
  rateLimitWindowMs: env.RATE_LIMIT_WINDOW_MS,
  rateLimitMaxRequests: env.RATE_LIMIT_MAX_REQUESTS,
  authRateLimitMax: env.AUTH_RATE_LIMIT_MAX,
  redis,
});
registerApiKeyAuthHook(app, pool);
registerTenantContextHook(app, pool);
if (enableControlPlane) {
  registerOpenApiRoutes(app);
  registerAuthRoutes(app, pool, redis);
  registerManagementRoutes(app, pool);
}
registerAuditInterceptor(app, pool);

const kms = new VaultTransitKms(env.VAULT_ADDR, env.VAULT_TOKEN, env.VAULT_TRANSIT_KEY);
await kms.ensureKey().catch(() => undefined);
const credentials = new CredentialsService(pool, kms);
if (enableControlPlane) {
  registerCredentialRoutes(app, pool, credentials);
}
const stopCredentialRotation = enableWorkers
  ? startCredentialRotationJob(credentials)
  : () => undefined;
const sshGateway = new PooledSshGateway(env.SSH_CONNECTION_TIMEOUT_MS);
if (enableControlPlane) {
  registerServerRoutes(app, pool, sshGateway, credentials);
  registerOrganizationRoutes(app, pool);
  registerServerImportRoutes(app, pool, credentials);
}

const prometheusClient = new PrometheusClient(env.PROMETHEUS_URL);
const alertBus = new AlertStreamBus();
const channelEncryption = new ChannelEncryptionService(kms);
const alertEngine = new AlertEngine(pool, channelEncryption, alertBus, redis);
const agentRouteOptions: AgentRouteOptions = {
  agentMtlsPort: env.AGENT_MTLS_PORT,
  publicHost: env.AGENT_PUBLIC_HOST,
  certTtlDays: env.AGENT_CERT_TTL_DAYS,
  enrollTtlMinutes: env.AGENT_ENROLL_TTL_MINUTES,
  pushIntervalSeconds: env.AGENT_PUSH_INTERVAL_SECONDS,
  prometheus: prometheusClient,
  redis,
  onSampleIngested: async (tenantId, serverId, sample) => {
    await alertEngine.evaluateAgentSample(tenantId, serverId, sample);
  },
};
const agentPki = new AgentPkiService(pool, agentCaSealingSecret, env.AGENT_PUBLIC_HOST);
const caBundle = await agentPki.ensureInitialized();
if (enableControlPlane) {
  registerAgentControlPlaneRoutes(app, pool, agentPki, agentRouteOptions);
}
const wsGateway = enableRealtime
  ? registerMetricsWebSocketGateway(app, pool, redisSubscriber)
  : { close: async () => undefined };
const terminalGateway = enableSshGateway
  ? registerTerminalRoutes(app, pool, credentials, {
      idleTimeoutMs: env.TERMINAL_IDLE_TIMEOUT_SECONDS * 1000,
      maxSessionMs: env.TERMINAL_MAX_SESSION_SECONDS * 1000,
    })
  : { close: async () => undefined };
const transferBus = new TransferProgressBus();
if (enableControlPlane || enableSshGateway) {
  await registerFileRoutes(app, pool, credentials, {
    maxUploadBytes: env.FILES_MAX_UPLOAD_BYTES,
    maxEditBytes: env.FILES_MAX_EDIT_BYTES,
    transferBus,
  });
}
const transfersWsGateway =
  enableRealtime || enableSshGateway
    ? registerTransfersWebSocketGateway(app, pool, transferBus)
    : { close: async () => undefined };
const jobBus = new JobStreamBus();
if (enableControlPlane) {
  registerSystemRoutes(app, pool, credentials);
  registerContainerRoutes(app, pool, credentials);
  registerEndpointRoutes(app, pool, credentials);
  registerWebsiteRoutes(app, pool, credentials);
  registerPackageRoutes(app, pool, credentials, { jobBus, redis });
  registerNetworkAndFirewallRoutes(app, pool, credentials);
  registerSecurityRoutes(app, pool, credentials, {
    onScanCompleted: async (tenantId, serverId, analysis) => {
      await alertEngine.evaluateSecurityScan(tenantId, serverId, analysis);
    },
  });
}
const jobsWsGateway = enableRealtime
  ? registerJobsWebSocketGateway(app, pool, jobBus)
  : { close: async () => undefined };
const stopSecurityScheduler = enableWorkers
  ? startSecurityScanScheduler(pool, createSshCommandRunner(credentials))
  : () => undefined;
const stopAgentOfflineMonitor = enableWorkers
  ? startAgentOfflineMonitor(pool, redis, {
      pushIntervalSeconds: env.AGENT_PUSH_INTERVAL_SECONDS,
      missedIntervals: env.AGENT_OFFLINE_MISSED_INTERVALS,
      onEvent: (event) => {
        void alertEngine
          .evaluateMetrics(event.tenantId, event.serverId, { server_offline: 1 })
          .catch(() => undefined);
      },
    })
  : () => undefined;
const stopAlertScheduler = enableWorkers ? startAlertScheduler(alertEngine) : () => undefined;
const alertsWsGateway = enableRealtime
  ? registerAlertsWebSocketGateway(app, pool, alertBus)
  : { close: async () => undefined };
if (enableControlPlane) {
  registerAlertRoutes(app, pool, alertEngine);
  registerScriptRoutes(app, pool, credentials);
}
const stopExecutionScheduler = enableWorkers
  ? startExecutionScheduler(pool, createSshCommandRunner(credentials))
  : () => undefined;
const bulkBus = new BulkStreamBus();
const bulkModule =
  enableControlPlane || enableWorkers
    ? registerBulkRoutes(app, pool, credentials, {
        bus: bulkBus,
        redisConnection:
          redis.status === 'ready' || env.NODE_ENV === 'production'
            ? { host: env.REDIS_HOST, port: env.REDIS_PORT }
            : undefined,
      })
    : { engine: { close: async () => undefined } };
const bulkWsGateway = enableRealtime
  ? registerBulkWebSocketGateway(app, pool, bulkBus)
  : { close: async () => undefined };
const ansibleBus = new AnsibleStreamBus();
if (enableControlPlane) {
  registerAnsibleRoutes(app, pool, credentials, { bus: ansibleBus });
  registerApiKeyRoutes(app, pool);
  registerReportRoutes(app, pool);
  registerTenantAndPlatformRoutes(app, pool);
}
const ansibleWsGateway = enableRealtime
  ? registerAnsibleWebSocketGateway(app, pool, ansibleBus)
  : { close: async () => undefined };
const stopReportScheduler = enableWorkers ? startReportScheduler(pool) : () => undefined;

const agentApp = Fastify({
  logger: true,
  trustProxy: env.TRUST_PROXY,
  https: {
    key: caBundle.serverKeyPem,
    cert: caBundle.serverCertPem,
    ca: caBundle.caCertPem,
    requestCert: true,
    rejectUnauthorized: false,
  },
});
if (enableIngest) {
  registerSecurityHeadersHook(agentApp, { isProduction: env.NODE_ENV === 'production' });
  registerRateLimiter(agentApp, {
    windowMs: env.RATE_LIMIT_WINDOW_MS,
    maxRequests: Math.max(env.RATE_LIMIT_MAX_REQUESTS * 20, 6000),
    authMaxRequests: env.AUTH_RATE_LIMIT_MAX,
    redis,
  });
  registerAgentIngestRoutes(agentApp, pool, agentPki, agentRouteOptions);
}

app.get('/health', async () => ({
  status: 'ok',
  service: `serverhub-${role}`,
  timestamp: new Date().toISOString(),
}));
app.get('/ready', async (_request, reply) => {
  const checks: Record<string, 'ok' | 'error'> = { postgres: 'error', redis: 'error' };
  try {
    await pool.query('SELECT 1');
    checks.postgres = 'ok';
  } catch (error) {
    app.log.warn(error);
  }
  try {
    await redis.connect().catch(() => undefined);
    await redis.ping();
    checks.redis = 'ok';
  } catch (error) {
    app.log.warn(error);
  }
  const ready = checks.postgres === 'ok' && checks.redis === 'ok';
  return reply.status(ready ? 200 : 503).send({ status: ready ? 'ok' : 'not_ready', checks });
});

const close = async () => {
  stopReportScheduler();
  stopExecutionScheduler();
  stopAlertScheduler();
  stopSecurityScheduler();
  stopAgentOfflineMonitor();
  stopCredentialRotation();
  await ansibleWsGateway.close();
  await bulkWsGateway.close();
  await bulkModule.engine.close();
  await alertsWsGateway.close();
  await jobsWsGateway.close();
  await transfersWsGateway.close();
  await terminalGateway.close();
  await wsGateway.close();
  await agentApp.close();
  await app.close();
  await redis.quit().catch(() => undefined);
  await pool.end();
  await sshGateway.close();
};
process.once('SIGTERM', () => void close().then(() => process.exit(0)));
process.once('SIGINT', () => void close().then(() => process.exit(0)));

await app.listen({ host: '0.0.0.0', port: env.PORT });
if (enableIngest) {
  await agentApp.listen({ host: '0.0.0.0', port: env.AGENT_MTLS_PORT });
}
