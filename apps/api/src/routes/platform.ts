import type { FastifyInstance } from 'fastify';
import {
  CreateAiProviderKeySchema,
  UpdateAiProviderKeySchema,
  UpdatePlatformOrgSchema,
} from '@aegis/shared';
import type { AegisServices } from '../app.js';
import { securityEventBus } from '../lib/events-bus.js';
import { isAllowedFrontendOrigin } from '../lib/origin.js';

export function registerPlatformRoutes(app: FastifyInstance, services: AegisServices): void {
  const { db, auth, audit, queue, reporting, aiProviders, cyberpolice } = services;

  app.get('/api/v1/platform/overview', async (req) => {
    await auth.requirePlatformOwner(req);

    const orgStats = (await db.get<Record<string, number | null>>(
      `SELECT COUNT(*)::int as total,
              COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0)::int as active,
              COALESCE(SUM(CASE WHEN status = 'suspended' THEN 1 ELSE 0 END), 0)::int as suspended
       FROM organizations`
    )) ?? { total: 0, active: 0, suspended: 0 };

    const gwStats = (await db.get<Record<string, number | null>>(
      `SELECT COUNT(*)::int as "totalRequests",
              COALESCE(AVG(latency_ms), 0)::double precision as "avgLatencyMs",
              COALESCE(SUM(CASE WHEN decision != 'ALLOW' THEN 1 ELSE 0 END), 0)::int as "enforcedCount"
       FROM gateway_requests`
    )) ?? { totalRequests: 0, avgLatencyMs: 0, enforcedCount: 0 };

    const eventStats = (await db.get<{ totalEvents: number }>(
      `SELECT COUNT(*)::int as "totalEvents" FROM security_events`
    )) ?? { totalEvents: 0 };

    const incidentStats = (await db.get<Record<string, number | null>>(
      `SELECT COUNT(*)::int as "totalIncidents",
              COALESCE(SUM(CASE WHEN severity = 'critical' AND status NOT IN ('verified', 'false_positive') THEN 1 ELSE 0 END), 0)::int as "activeCritical"
       FROM incidents`
    )) ?? { totalIncidents: 0, activeCritical: 0 };

    const deliveryStats = await db.all<{ status: string; cnt: number }>(
      `SELECT status, COUNT(*)::int as cnt FROM notification_deliveries GROUP BY status`
    );

    const jobs = await queue.getMetrics();
    const providers = await reporting.getIntegrationProvidersStatus();

    return {
      gatewayHealth: {
        status: 'operational',
        totalRequests: Number(gwStats.totalRequests ?? 0),
        enforcedCount: Number(gwStats.enforcedCount ?? 0),
        avgLatencyMs: Math.round(Number(gwStats.avgLatencyMs ?? 0) * 100) / 100,
      },
      organizations: {
        total: Number(orgStats.total ?? 0),
        active: Number(orgStats.active ?? 0),
        suspended: Number(orgStats.suspended ?? 0),
      },
      ingestion: {
        totalEvents: Number(eventStats.totalEvents ?? 0),
      },
      incidents: {
        total: Number(incidentStats.totalIncidents ?? 0),
        activeCritical: Number(incidentStats.activeCritical ?? 0),
      },
      jobs: jobs.counts,
      deliveries: deliveryStats,
      providers,
    };
  });

  app.get('/api/v1/platform/organizations', async (req) => {
    await auth.requirePlatformOwner(req);
    const orgs = await db.all<Record<string, unknown>>(
      `SELECT o.*,
              (SELECT COUNT(*)::int FROM projects p WHERE p.org_id = o.id) as project_count,
              (SELECT COUNT(*)::int FROM incidents i WHERE i.org_id = o.id AND i.status NOT IN ('verified','false_positive')) as open_incidents,
              (SELECT overall_score FROM security_scores s WHERE s.org_id = o.id AND s.project_id IS NULL ORDER BY s.calculated_at DESC LIMIT 1) as overall_score,
              (SELECT COUNT(*)::int FROM gateway_requests g WHERE g.org_id = o.id) as gateway_requests
       FROM organizations o ORDER BY o.created_at DESC`
    );
    return { organizations: orgs };
  });

  app.patch('/api/v1/platform/organizations/:orgId', async (req, reply) => {
    const ctx = await auth.requirePlatformOwner(req);
    const { orgId } = req.params as { orgId: string };
    const body = UpdatePlatformOrgSchema.parse(req.body ?? {});

    const existing = await db.get<Record<string, unknown>>(
      `SELECT * FROM organizations WHERE id = $1`,
      [orgId]
    );
    if (!existing) return reply.code(404).send({ error: 'Organization not found' });

    const nextStatus = String(body.status ?? existing.status);
    const nextShutdown =
      body.emergencyShutdown !== undefined
        ? body.emergencyShutdown
          ? 1
          : 0
        : Number(existing.emergency_shutdown);

    await db.run(
      `UPDATE organizations SET status = $1, emergency_shutdown = $2 WHERE id = $3`,
      [nextStatus, nextShutdown, orgId]
    );

    await audit.record({
      orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'platform',
      action: 'platform.organization_updated',
      targetType: 'organization',
      targetId: orgId,
      metadata: body,
      sourceIp: req.ip,
    });

    const updated = await db.get<Record<string, unknown>>(
      `SELECT * FROM organizations WHERE id = $1`,
      [orgId]
    );
    return { organization: updated };
  });

  app.get('/api/v1/platform/incidents', async (req) => {
    await auth.requirePlatformOwner(req);
    const incidents = await db.all<Record<string, unknown>>(
      `SELECT i.*, o.name as org_name
       FROM incidents i
       JOIN organizations o ON o.id = i.org_id
       ORDER BY i.updated_at DESC LIMIT 100`
    );
    return { incidents };
  });

  app.get('/api/v1/platform/jobs', async (req) => {
    await auth.requirePlatformOwner(req);
    return queue.getMetrics();
  });

  app.get('/api/v1/platform/deliveries', async (req) => {
    await auth.requirePlatformOwner(req);
    const deliveries = await db.all<Record<string, unknown>>(
      `SELECT d.*, o.name as org_name
       FROM notification_deliveries d
       JOIN organizations o ON o.id = d.org_id
       ORDER BY d.created_at DESC LIMIT 100`
    );
    return { deliveries };
  });

  app.get('/api/v1/platform/audit-logs', async (req) => {
    await auth.requirePlatformOwner(req);
    return { logs: await audit.listPlatform(200) };
  });

  app.get('/api/v1/platform/audit-logs/verify', async (req) => {
    await auth.requirePlatformOwner(req);
    return audit.verifyChain(null);
  });

  app.get('/api/v1/platform/cyberpolice', async (req) => {
    await auth.requirePlatformOwner(req);
    return cyberpolice.getStatus(null);
  });

  app.post('/api/v1/platform/cyberpolice/sweep', async (req) => {
    await auth.requirePlatformOwner(req);
    await cyberpolice.runWatchdogSweepAll();
    return cyberpolice.getStatus(null);
  });

  // --- PLATFORM-WIDE AI PROVIDER API KEYS (BYOK: OpenAI, Claude, Gemini, Groq, Custom) ---
  app.get('/api/v1/platform/ai-providers', async (req) => {
    await auth.requirePlatformOwner(req);
    return {
      keys: await aiProviders.listKeys({ scope: 'platform' }),
      catalog: aiProviders.getCatalog(),
      summary: await aiProviders.getActiveSummary(null),
    };
  });

  app.post('/api/v1/platform/ai-providers', async (req, reply) => {
    const ctx = await auth.requirePlatformOwner(req);
    const body = CreateAiProviderKeySchema.parse(req.body);
    const created = await aiProviders.addKey({
      scope: 'platform',
      orgId: null,
      ...body,
    });
    await audit.record({
      orgId: null,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'platform',
      action: 'platform.ai_provider_key_added',
      targetType: 'ai_provider_key',
      targetId: created.id,
      metadata: { provider: created.provider, label: created.label, model: created.model },
      sourceIp: req.ip,
    });
    return reply.code(201).send({ key: created });
  });

  app.patch('/api/v1/platform/ai-providers/:id', async (req) => {
    const ctx = await auth.requirePlatformOwner(req);
    const { id } = req.params as { id: string };
    const body = UpdateAiProviderKeySchema.parse(req.body);
    const updated = await aiProviders.updateKey({
      id,
      scope: 'platform',
      orgId: null,
      patch: body,
    });
    await audit.record({
      orgId: null,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'platform',
      action: 'platform.ai_provider_key_updated',
      targetType: 'ai_provider_key',
      targetId: id,
      metadata: { enabled: updated.enabled, model: updated.model },
      sourceIp: req.ip,
    });
    return { key: updated };
  });

  app.post('/api/v1/platform/ai-providers/:id/test', async (req) => {
    const ctx = await auth.requirePlatformOwner(req);
    const { id } = req.params as { id: string };
    const result = await aiProviders.testKey({ id, scope: 'platform', orgId: null });
    await audit.record({
      orgId: null,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'platform',
      action: 'platform.ai_provider_key_tested',
      targetType: 'ai_provider_key',
      targetId: id,
      metadata: { ok: result.ok, provider: result.provider, status: result.status },
      sourceIp: req.ip,
    });
    return result;
  });

  app.delete('/api/v1/platform/ai-providers/:id', async (req) => {
    const ctx = await auth.requirePlatformOwner(req);
    const { id } = req.params as { id: string };
    await aiProviders.deleteKey({ id, scope: 'platform', orgId: null });
    await audit.record({
      orgId: null,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'platform',
      action: 'platform.ai_provider_key_deleted',
      targetType: 'ai_provider_key',
      targetId: id,
      sourceIp: req.ip,
    });
    return { ok: true };
  });

  app.get('/api/v1/platform/stream', async (req, reply) => {
    await auth.requirePlatformOwner(req);
    const origin = req.headers.origin;
    const allowedOrigin =
      origin && isAllowedFrontendOrigin(origin, services.config)
        ? origin
        : services.config.frontendUrl;

    reply.hijack();
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'Access-Control-Allow-Origin': allowedOrigin,
      'Access-Control-Allow-Credentials': 'true',
      Vary: 'Origin',
    });
    const writeEvent = (chunk: string) => {
      if (!reply.raw.destroyed && !reply.raw.writableEnded) {
        reply.raw.write(chunk);
      }
    };

    writeEvent(`event: connected\ndata: ${JSON.stringify({ scope: 'platform' })}\n\n`);

    const unsub = securityEventBus.subscribePlatform((evt) => {
      writeEvent(`event: ${evt.type}\ndata: ${JSON.stringify(evt)}\n\n`);
    });
    const timer = setInterval(() => {
      writeEvent(': keepalive\n\n');
    }, 15_000);

    req.raw.on('close', () => {
      clearInterval(timer);
      unsub();
    });
  });
}
