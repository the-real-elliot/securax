import Fastify, { type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import { ZodError } from 'zod';
import type { DetectionFinding, NormalizedSecurityEvent } from '@aegis/shared';
import { loadConfig, type AegisConfig } from './config.js';
import { openDatabase, type AegisDatabase } from './db/database.js';
import { isAllowedFrontendOrigin } from './lib/origin.js';
import { DistributedRateLimiter } from './lib/rate-limiter.js';
import { registerCustomerRoutes } from './routes/customer.js';
import { registerGatewayAndTelemetryRoutes } from './routes/gateway-telemetry.js';
import { registerPlatformRoutes } from './routes/platform.js';
import { AiProviderService } from './services/ai-providers.js';
import { CentralAiSecurityAnalyst } from './services/analyst.js';
import { AuditService } from './services/audit.js';
import { AuthService } from './services/auth.js';
import { DetectionEngine } from './services/detection.js';
import { SecurityGatewayService } from './services/gateway.js';
import { PolicyAndProtectionService } from './services/policy.js';
import { BackgroundJobQueue } from './services/queue.js';
import { ReportingAndNotificationService } from './services/reporting.js';
import { VulnerabilityScannerService } from './services/scanner.js';
import { AutomationSchedulerService } from './services/scheduler.js';
import { RiskScoringService } from './services/scoring.js';
import { TelemetryService } from './services/telemetry.js';

export interface AegisServices {
  config: AegisConfig;
  db: AegisDatabase;
  audit: AuditService;
  auth: AuthService;
  detection: DetectionEngine;
  scoring: RiskScoringService;
  policy: PolicyAndProtectionService;
  aiProviders: AiProviderService;
  analyst: CentralAiSecurityAnalyst;
  queue: BackgroundJobQueue;
  telemetry: TelemetryService;
  gateway: SecurityGatewayService;
  reporting: ReportingAndNotificationService;
  scanner: VulnerabilityScannerService;
  scheduler: AutomationSchedulerService;
}

export async function buildApp(
  configOverrides: Partial<AegisConfig> = {}
): Promise<{ app: FastifyInstance; services: AegisServices }> {
  const config = loadConfig(configOverrides);
  const db = await openDatabase({
    databaseUrl: config.databaseUrl,
    pgDataDir: config.pgDataDir,
  });

  const audit = new AuditService(db);
  const auth = new AuthService(db, config, audit);
  await auth.seedPlatformOwnerIfMissing();

  const rateLimiter = new DistributedRateLimiter(config.redisUrl);
  const detection = new DetectionEngine(db);
  const scoring = new RiskScoringService(db);
  const policy = new PolicyAndProtectionService(db, audit, scoring, rateLimiter);
  const aiProviders = new AiProviderService(db, config);
  await aiProviders.getCatalogWithSeed();
  const analyst = new CentralAiSecurityAnalyst(db, config, policy, scoring, aiProviders);
  const queue = new BackgroundJobQueue(db);

  queue.register('investigate_event', async (payload) => {
    await analyst.investigateFindings({
      event: payload.event as NormalizedSecurityEvent,
      findings: (payload.findings as DetectionFinding[]) ?? [],
    });
  });

  const telemetry = new TelemetryService(db, detection, analyst, queue);
  const gateway = new SecurityGatewayService(db, config, detection, policy, analyst, queue);
  const reporting = new ReportingAndNotificationService(db, config, scoring, aiProviders);
  const scanner = new VulnerabilityScannerService(db, config, telemetry);
  const scheduler = new AutomationSchedulerService(db, scanner, analyst, policy, reporting);

  if (config.nodeEnv !== 'test') {
    scheduler.start(60_000);
  }

  const services: AegisServices = {
    config,
    db,
    audit,
    auth,
    detection,
    scoring,
    policy,
    aiProviders,
    analyst,
    queue,
    telemetry,
    gateway,
    reporting,
    scanner,
    scheduler,
  };

  const app = Fastify({
    logger: config.nodeEnv !== 'test',
    bodyLimit: 2 * 1024 * 1024, // 2 MB limit
  });

  // Security headers on every API response (skip forcing default-src 'none' CSP on reverse-proxied /gateway web traffic)
  app.addHook('onSend', async (req, reply, payload) => {
    const isProxiedGateway = req.url.startsWith('/gateway/');
    reply.header('X-Content-Type-Options', 'nosniff');
    if (!reply.hasHeader('x-frame-options')) {
      reply.header('X-Frame-Options', 'DENY');
    }
    if (!reply.hasHeader('referrer-policy')) {
      reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    }
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (!isProxiedGateway && !reply.hasHeader('content-security-policy')) {
      reply.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    }
    if (!isProxiedGateway) {
      reply.header('Cross-Origin-Resource-Policy', 'same-site');
    }
    if (config.nodeEnv === 'production') {
      reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    if (
      req.url.startsWith('/api/v1/auth') ||
      req.url.startsWith('/api/v1/keys') ||
      req.url.includes('/ai-providers')
    ) {
      reply.header('Cache-Control', 'no-store');
    }
    return payload;
  });

  // Preserve exact raw JSON body for HMAC request signature verification
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body, done) => {
    (req as unknown as { rawBody?: string }).rawBody = body as string;
    if (!body || (body as string).trim() === '') {
      done(null, {});
      return;
    }
    try {
      done(null, JSON.parse(body as string));
    } catch (err) {
      done(Object.assign(err as Error, { statusCode: 400 }), undefined);
    }
  });

  await app.register(cookie);
  await app.register(cors, {
    origin: (origin, cb) => {
      if (isAllowedFrontendOrigin(origin, config)) {
        return cb(null, true);
      }
      cb(null, false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  });

  app.get('/health', async () => ({
    status: 'ok',
    service: 'securax-central-security-api',
    version: '2.0.0',
    database: {
      engine: db.engine,
      timescaledbEnabled: db.timescaledbEnabled,
      timescaleVersion: db.timescaleVersion,
      hypertables: db.hypertables,
    },
    enterpriseControls: {
      distributedRateLimiter: policy.rateLimitBackend,
      ssrfDnsPinning: true,
      auditHashChain: true,
      maxResponseInspectBytes: 2 * 1024 * 1024,
    },
    timestamp: new Date().toISOString(),
  }));

  registerCustomerRoutes(app, services);
  registerGatewayAndTelemetryRoutes(app, services);
  registerPlatformRoutes(app, services);

  app.setErrorHandler((err, _req, reply) => {
    if (err instanceof ZodError) {
      return reply.code(400).send({
        error: 'Validation failed',
        issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
    }
    const statusCode = (err as { statusCode?: number }).statusCode ?? 500;
    if (statusCode >= 500 && config.nodeEnv !== 'test') {
      app.log.error(err);
    }
    return reply.code(statusCode).send({
      error: statusCode >= 500 && config.nodeEnv === 'production'
        ? 'Internal server error'
        : (err as Error).message,
    });
  });

  app.addHook('onClose', async () => {
    scheduler.stop();
    await db.close();
  });

  return { app, services };
}
