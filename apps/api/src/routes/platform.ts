import type { FastifyInstance } from 'fastify';
import { CreateAiProviderKeySchema, UpdateAiProviderKeySchema } from '@aegis/shared';
import type { AegisServices } from '../app.js';
import { securityEventBus } from '../lib/events-bus.js';
import { isAllowedFrontendOrigin } from '../lib/origin.js';

export function registerPlatformRoutes(app: FastifyInstance, services: AegisServices): void {
  const { db, auth, audit, queue, reporting, aiProviders } = services;

  app.get('/api/v1/platform/overview', async (req) => {
    auth.requirePlatformOwner(req);

    const orgStats = db
      .prepare(
        `SELECT COUNT(*) as total,
                SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) as active,
                SUM(CASE WHEN status = 'suspended' THEN 1 ELSE 0 END) as suspended
         FROM organizations`
      )
      .get() as Record<string, number | null>;

    const gwStats = db
      .prepare(
        `SELECT COUNT(*) as totalRequests,
                AVG(latency_ms) as avgLatencyMs,
                SUM(CASE WHEN decision != 'ALLOW' THEN 1 ELSE 0 END) as enforcedCount
         FROM gateway_requests`
      )
      .get() as Record<string, number | null>;

    const eventStats = db
      .prepare(`SELECT COUNT(*) as totalEvents FROM security_events`)
      .get() as { totalEvents: number };

    const incidentStats = db
      .prepare(
        `SELECT COUNT(*) as totalIncidents,
                SUM(CASE WHEN severity = 'critical' AND status NOT IN ('verified', 'false_positive') THEN 1 ELSE 0 END) as activeCritical
         FROM incidents`
      )
      .get() as Record<string, number | null>;

    const deliveryStats = db
      .prepare(
        `SELECT status, COUNT(*) as cnt FROM notification_deliveries GROUP BY status`
      )
      .all() as Array<{ status: string; cnt: number }>;

    const jobs = queue.getMetrics();
    const providers = reporting.getIntegrationProvidersStatus();

    return {
      gatewayHealth: {
        status: 'operational',
        totalRequests: gwStats.totalRequests ?? 0,
        enforcedCount: gwStats.enforcedCount ?? 0,
        avgLatencyMs: Math.round((gwStats.avgLatencyMs ?? 0) * 100) / 100,
      },
      organizations: {
        total: orgStats.total ?? 0,
        active: orgStats.active ?? 0,
        suspended: orgStats.suspended ?? 0,
      },
      ingestion: {
        totalEvents: eventStats.totalEvents,
      },
      incidents: {
        total: incidentStats.totalIncidents ?? 0,
        activeCritical: incidentStats.activeCritical ?? 0,
      },
      jobs: jobs.counts,
      deliveries: deliveryStats,
      providers,
    };
  });

  app.get('/api/v1/platform/organizations', async (req) => {
    auth.requirePlatformOwner(req);
    const orgs = db
      .prepare(
        `SELECT o.*,
                (SELECT COUNT(*) FROM projects p WHERE p.org_id = o.id) as project_count,
                (SELECT COUNT(*) FROM incidents i WHERE i.org_id = o.id AND i.status NOT IN ('verified','false_positive')) as open_incidents,
                (SELECT overall_score FROM security_scores s WHERE s.org_id = o.id AND s.project_id IS NULL ORDER BY s.calculated_at DESC LIMIT 1) as overall_score,
                (SELECT COUNT(*) FROM gateway_requests g WHERE g.org_id = o.id) as gateway_requests
         FROM organizations o ORDER BY o.created_at DESC`
      )
      .all();
    return { organizations: orgs };
  });

  app.patch('/api/v1/platform/organizations/:orgId', async (req, reply) => {
    const ctx = auth.requirePlatformOwner(req);
    const { orgId } = req.params as { orgId: string };
    const body = (req.body ?? {}) as { status?: 'active' | 'suspended'; emergencyShutdown?: boolean };

    const existing = db
      .prepare(`SELECT * FROM organizations WHERE id = ?`)
      .get(orgId) as Record<string, unknown> | undefined;
    if (!existing) return reply.code(404).send({ error: 'Organization not found' });

    const nextStatus = String(body.status ?? existing.status);
    const nextShutdown =
      body.emergencyShutdown !== undefined
        ? body.emergencyShutdown
          ? 1
          : 0
        : Number(existing.emergency_shutdown);

    db.prepare(`UPDATE organizations SET status = ?, emergency_shutdown = ? WHERE id = ?`).run(
      nextStatus,
      nextShutdown,
      orgId
    );

    audit.record({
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

    const updated = db.prepare(`SELECT * FROM organizations WHERE id = ?`).get(orgId);
    return { organization: updated };
  });

  app.get('/api/v1/platform/incidents', async (req) => {
    auth.requirePlatformOwner(req);
    const incidents = db
      .prepare(
        `SELECT i.*, o.name as org_name
         FROM incidents i
         JOIN organizations o ON o.id = i.org_id
         ORDER BY i.updated_at DESC LIMIT 100`
      )
      .all();
    return { incidents };
  });

  app.get('/api/v1/platform/jobs', async (req) => {
    auth.requirePlatformOwner(req);
    return queue.getMetrics();
  });

  app.get('/api/v1/platform/deliveries', async (req) => {
    auth.requirePlatformOwner(req);
    const deliveries = db
      .prepare(
        `SELECT d.*, o.name as org_name
         FROM notification_deliveries d
         JOIN organizations o ON o.id = d.org_id
         ORDER BY d.created_at DESC LIMIT 100`
      )
      .all();
    return { deliveries };
  });

  app.get('/api/v1/platform/audit-logs', async (req) => {
    auth.requirePlatformOwner(req);
    return { logs: audit.listPlatform(200) };
  });

  // --- PLATFORM-WIDE AI PROVIDER API KEYS (BYOK: OpenAI, Claude, Gemini, Groq, Custom) ---
  app.get('/api/v1/platform/ai-providers', async (req) => {
    auth.requirePlatformOwner(req);
    return {
      keys: aiProviders.listKeys({ scope: 'platform' }),
      catalog: aiProviders.getCatalog(),
      summary: aiProviders.getActiveSummary(null),
    };
  });

  app.post('/api/v1/platform/ai-providers', async (req, reply) => {
    const ctx = auth.requirePlatformOwner(req);
    const body = CreateAiProviderKeySchema.parse(req.body);
    const created = await aiProviders.addKey({
      scope: 'platform',
      orgId: null,
      ...body,
    });
    audit.record({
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
    const ctx = auth.requirePlatformOwner(req);
    const { id } = req.params as { id: string };
    const body = UpdateAiProviderKeySchema.parse(req.body);
    const updated = await aiProviders.updateKey({
      id,
      scope: 'platform',
      orgId: null,
      patch: body,
    });
    audit.record({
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
    const ctx = auth.requirePlatformOwner(req);
    const { id } = req.params as { id: string };
    const result = await aiProviders.testKey({ id, scope: 'platform', orgId: null });
    audit.record({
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
    const ctx = auth.requirePlatformOwner(req);
    const { id } = req.params as { id: string };
    aiProviders.deleteKey({ id, scope: 'platform', orgId: null });
    audit.record({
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
    auth.requirePlatformOwner(req);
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
