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
import { CyberPoliceGuard, inspectJsonSafety } from './services/cyberpolice.js';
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
  cyberpolice: CyberPoliceGuard;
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
  const cyberpolice = new CyberPoliceGuard(db, audit, policy);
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
  const scheduler = new AutomationSchedulerService(db, scanner, analyst, policy, reporting, cyberpolice);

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
    cyberpolice,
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

  // Global CyberPolice 24/7 Runtime Guard — intercepts attacks & exceptions before route execution
  app.addHook('onRequest', async (req, reply) => {
    const method = (req.method || 'GET').toUpperCase();
    const rawUrl = req.url || '/';

    // 1. Block XST / tunnel HTTP methods globally
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(method)) {
      await cyberpolice.recordException({
        type: 'forbidden_http_method',
        severity: 'high',
        sourceIp: req.ip,
        method,
        path: rawUrl,
        detail: `Blocked disallowed HTTP method: ${method}`,
      });
      return reply.code(405).send({ error: `HTTP method ${method} is not permitted` });
    }

    // 2. Block header bombs (> 100 headers or > 16 KB total header size)
    const rawHeaderNames = Object.keys(req.headers);
    let approxHeaderBytes = 0;
    for (const [k, v] of Object.entries(req.headers)) {
      approxHeaderBytes += k.length + (Array.isArray(v) ? v.join(',').length : String(v ?? '').length);
    }
    if (rawHeaderNames.length > 100 || approxHeaderBytes > 16 * 1024) {
      await cyberpolice.recordException({
        type: 'header_bomb',
        severity: 'high',
        sourceIp: req.ip,
        method,
        path: rawUrl,
        detail: `Oversized header payload (${rawHeaderNames.length} headers, ${approxHeaderBytes} bytes)`,
      });
      return reply.code(431).send({ error: 'Request headers exceed security threshold' });
    }

    // 2b. Block HTTP request smuggling (ambiguous Transfer-Encoding + Content-Length) everywhere
    if (req.headers['transfer-encoding'] && req.headers['content-length']) {
      await cyberpolice.recordException({
        type: 'request_smuggling',
        severity: 'critical',
        sourceIp: req.ip,
        method,
        path: rawUrl,
        detail: 'Ambiguous Transfer-Encoding and Content-Length headers rejected (TE.CL/CL.TE smuggling)',
      });
      return reply.code(400).send({
        error: 'Ambiguous HTTP Transfer-Encoding/Content-Length rejected (CyberPolice Smuggling Guard)',
      });
    }

    // 3. Block HTTP Parameter Pollution flooding (> 60 query params)
    const qIdx = rawUrl.indexOf('?');
    if (qIdx >= 0) {
      const paramCount = rawUrl.slice(qIdx + 1).split('&').filter(Boolean).length;
      if (paramCount > 60) {
        await cyberpolice.recordException({
          type: 'hpp_flood',
          severity: 'high',
          sourceIp: req.ip,
          method,
          path: rawUrl,
          detail: `Excessive query parameter count (${paramCount})`,
        });
        return reply.code(400).send({ error: 'Query parameter count exceeds security limit' });
      }
    }

    const isControlPlaneApi =
      rawUrl.startsWith('/api/v1/') &&
      !rawUrl.startsWith('/api/v1/gateway/inspect') &&
      !rawUrl.startsWith('/api/v1/telemetry/ingest');

    // 4. Protect SECURAX's own control-plane API against CVE-2025-29927 & URL smuggling
    if (isControlPlaneApi) {
      const bypassHdr =
        req.headers['x-middleware-subrequest'] ??
        req.headers['x-middleware-prefetch'] ??
        req.headers['x-middleware-override-headers'] ??
        req.headers['x-invoke-path'];
      if (bypassHdr) {
        await cyberpolice.recordException({
          type: 'middleware_bypass_header',
          severity: 'critical',
          sourceIp: req.ip,
          method,
          path: rawUrl,
          detail: 'Spoofed middleware bypass header rejected on control-plane API',
        });
        return reply.code(403).send({ error: 'Middleware bypass header rejected' });
      }
      if (/(?:\u0000|%00|\r|\n|%0d|%0a)/i.test(rawUrl)) {
        await cyberpolice.recordException({
          type: 'malformed_url_evasion',
          severity: 'critical',
          sourceIp: req.ip,
          method,
          path: rawUrl,
          detail: 'Null-byte or CRLF control character rejected in API URL',
        });
        return reply.code(400).send({ error: 'Malformed control character rejected in URL' });
      }
    }

    // 5. O(1) instant edge drop for IPs banned by CyberPolice (leave /health & admin recovery endpoints accessible)
    const isExemptFromEdgeBan =
      rawUrl === '/health' ||
      rawUrl.startsWith('/api/v1/cyberpolice') ||
      rawUrl.startsWith('/api/v1/restrictions') ||
      rawUrl.startsWith('/api/v1/platform');
    if (!isExemptFromEdgeBan) {
      const activeBan = cyberpolice.isIpBanned(req.ip, null);
      if (activeBan) {
        cyberpolice.incrementBlocked();
        return reply.code(403).send({
          error: 'Blocked by SECURAX CyberPolice autonomous defense',
          reason: activeBan.reason,
          expiresAt: new Date(activeBan.expiresAtMs).toISOString(),
        });
      }
    }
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

  // Preserve exact raw JSON body for HMAC request signature verification & guard control-plane JSON safety
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body, done) => {
    const rawStr = body as string;
    (req as unknown as { rawBody?: string }).rawBody = rawStr;
    if (!rawStr || rawStr.trim() === '') {
      done(null, {});
      return;
    }
    const url = req.url || '';
    const isScannerPayloadEndpoint =
      url.startsWith('/api/v1/gateway/inspect') ||
      url.startsWith('/api/v1/telemetry/ingest') ||
      url.startsWith('/api/v1/telemetry/otlp');

    if (!isScannerPayloadEndpoint) {
      const safety = inspectJsonSafety(rawStr, 24);
      if (!safety.safe) {
        void cyberpolice.recordException({
          type: safety.reason ?? 'json_prototype_pollution',
          severity: 'critical',
          sourceIp: req.ip,
          method: req.method,
          path: url,
          detail: safety.detail ?? 'Blocked unsafe JSON payload',
        });
        done(
          Object.assign(new Error(safety.detail ?? 'Unsafe JSON payload rejected'), {
            statusCode: 400,
          }),
          undefined
        );
        return;
      }
    }

    try {
      done(null, JSON.parse(rawStr));
    } catch (err) {
      void cyberpolice.recordException({
        type: 'malformed_json_payload',
        severity: 'medium',
        sourceIp: req.ip,
        method: req.method,
        path: url,
        detail: 'Malformed JSON body rejected at ingress parser',
      });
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
    timestamp: new Date().toISOString(),
  }));

  registerCustomerRoutes(app, services);
  registerGatewayAndTelemetryRoutes(app, services);
  registerPlatformRoutes(app, services);

  app.setErrorHandler((err, req, reply) => {
    if (err instanceof ZodError) {
      return reply.code(400).send({
        error: 'Validation failed',
        issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
    }
    const statusCode = (err as { statusCode?: number }).statusCode ?? 500;
    if (statusCode >= 500) {
      void cyberpolice.recordException({
        type: 'unhandled_server_exception',
        severity: 'high',
        sourceIp: req.ip,
        method: req.method,
        path: req.url,
        detail: (err as Error).message.slice(0, 180),
        countStrike: false,
        rejected: false,
      });
      if (config.nodeEnv !== 'test') {
        app.log.error(err);
      }
    } else if (statusCode === 401 || statusCode === 403 || statusCode === 429) {
      void cyberpolice.recordException({
        type: 'auth_abuse_exception',
        severity: statusCode === 429 ? 'high' : 'medium',
        sourceIp: req.ip,
        method: req.method,
        path: req.url,
        detail: `HTTP ${statusCode}: ${(err as Error).message.slice(0, 140)}`,
        countStrike: statusCode === 429,
      });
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
