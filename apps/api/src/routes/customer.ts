import type { FastifyInstance } from 'fastify';
import {
  CreateAiProviderKeySchema,
  CreateApiKeySchema,
  CreateAssetSchema,
  CreatePolicyRuleSchema,
  CreateProjectSchema,
  CreateTeamMemberSchema,
  GenerateReportSchema,
  LoginSchema,
  NotificationChannelConfigSchema,
  RegisterOrgSchema,
  TriggerVulnerabilityScanSchema,
  UpdateAiProviderKeySchema,
  UpdateAutomationSettingsSchema,
  UpdateIncidentStatusSchema,
  UpdateOrgSecuritySettingsSchema,
  UpdatePolicyRuleSchema,
  UpdateProjectSchema,
} from '@aegis/shared';
import type { AegisServices } from '../app.js';
import { generateId, hashPassword, slugify } from '../lib/crypto.js';
import { getInternalDocs } from '../services/internal-docs.js';
import { securityEventBus } from '../lib/events-bus.js';
import { isAllowedFrontendOrigin } from '../lib/origin.js';
import { validateOutboundUrl } from '../lib/ssrf.js';

export function registerCustomerRoutes(app: FastifyInstance, services: AegisServices): void {
  const { db, config, auth, audit, analyst, policy, cyberpolice, scoring, reporting, scanner, scheduler, aiProviders } =
    services;

  // --- AUTHENTICATION & ORG REGISTRATION ---
  app.post('/api/v1/auth/register', async (req, reply) => {
    const regRate = await policy.evaluateRateLimit({
      orgId: 'platform',
      projectId: 'auth_register',
      key: req.ip,
      limitPerMinute: 25,
      windowMs: 60_000,
    });
    if (regRate.exceeded) {
      return reply.code(429).send({ error: 'Registration rate limit exceeded. Try again later.' });
    }
    const body = RegisterOrgSchema.parse(req.body);
    if (body.upstreamUrl) {
      const ssrf = await validateOutboundUrl(body.upstreamUrl, {
        allowLocalLoopback: config.allowLocalUpstreams,
      });
      if (!ssrf.safe) {
        return reply.code(400).send({ error: `Invalid upstreamUrl: ${ssrf.reason}` });
      }
    }

    const result = await auth.registerOrganization({
      organizationName: body.organizationName,
      ownerEmail: body.ownerEmail,
      ownerName: body.ownerName,
      password: body.password,
      projectName: body.projectName,
      upstreamUrl: body.upstreamUrl ?? null,
      sourceIp: req.ip,
    });

    auth.setSessionCookie(reply, result.token);
    return reply.code(201).send(result);
  });

  app.post('/api/v1/auth/login', async (req, reply) => {
    const body = LoginSchema.parse(req.body);
    const result = await auth.login(body.email, body.password, req.ip);
    auth.setSessionCookie(reply, result.token);
    return reply.send(result);
  });

  app.post('/api/v1/auth/logout', async (req, reply) => {
    await auth.revokeSessionFromRequest(req);
    auth.clearSessionCookie(reply);
    return reply.send({ ok: true });
  });

  app.get('/api/v1/auth/me', async (req) => {
    const ctx = await auth.authenticateRequest(req, {
      allowPlatformOwner: true,
      requireOrg: false,
    });
    const userRow = ctx.userId
      ? await db.get<Record<string, unknown>>(
          `SELECT id, org_id, email, name, role, status, created_at FROM users WHERE id = $1`,
          [ctx.userId]
        )
      : null;
    const orgRow = ctx.orgId
      ? await db.get<Record<string, unknown>>(`SELECT * FROM organizations WHERE id = $1`, [ctx.orgId])
      : null;
    return { auth: ctx, user: userRow ?? null, organization: orgRow ?? null };
  });

  // --- ORGANIZATION & SECURITY SETTINGS ---
  app.get('/api/v1/org', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    const org = await db.get<Record<string, unknown>>(`SELECT * FROM organizations WHERE id = $1`, [
      ctx.orgId,
    ]);
    return { organization: org ?? null };
  });

  app.patch('/api/v1/org/security-settings', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = UpdateOrgSecuritySettingsSchema.parse(req.body);

    const existing = (await db.get<Record<string, unknown>>(
      `SELECT * FROM organizations WHERE id = $1`,
      [ctx.orgId]
    ))!;

    const nextMode = String(body.operatingMode ?? existing.operating_mode);
    const nextFail = String(body.failMode ?? existing.fail_mode);
    const nextShutdown =
      body.emergencyShutdown !== undefined
        ? body.emergencyShutdown
          ? 1
          : 0
        : Number(existing.emergency_shutdown);

    await db.run(
      `UPDATE organizations SET operating_mode = $1, fail_mode = $2, emergency_shutdown = $3 WHERE id = $4`,
      [nextMode, nextFail, nextShutdown, ctx.orgId]
    );

    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'organization.security_settings_updated',
      targetType: 'organization',
      targetId: ctx.orgId,
      metadata: body,
      sourceIp: req.ip,
    });

    const updated = await db.get<Record<string, unknown>>(
      `SELECT * FROM organizations WHERE id = $1`,
      [ctx.orgId]
    );
    return { organization: updated };
  });

  // --- TEAM & RBAC ---
  app.get('/api/v1/team', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    const members = await db.all<Record<string, unknown>>(
      `SELECT id, org_id, email, name, role, status, created_at FROM users WHERE org_id = $1 ORDER BY created_at ASC`,
      [ctx.orgId]
    );
    return { members };
  });

  app.post('/api/v1/team', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = CreateTeamMemberSchema.parse(req.body);
    const email = body.email.trim().toLowerCase();

    const exists = await db.get<{ id: string }>(`SELECT id FROM users WHERE email = $1`, [email]);
    if (exists) {
      return reply.code(409).send({ error: 'User with this email already exists' });
    }

    const id = generateId('usr');
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, 'active', $7)`,
      [id, ctx.orgId, email, body.name.trim(), hashPassword(body.password), body.role, now]
    );

    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'team.member_added',
      targetType: 'user',
      targetId: id,
      metadata: { email, role: body.role },
      sourceIp: req.ip,
    });

    return reply.code(201).send({
      member: {
        id,
        orgId: ctx.orgId,
        email,
        name: body.name.trim(),
        role: body.role,
        status: 'active',
        createdAt: now,
      },
    });
  });

  // --- PROJECTS ---
  app.get('/api/v1/projects', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    const rows = await db.all<Record<string, unknown>>(
      `SELECT * FROM projects WHERE org_id = $1 ORDER BY created_at ASC`,
      [ctx.orgId]
    );
    return {
      projects: rows.map((p) => ({
        ...p,
        inspectResponses: Number(p.inspect_responses) === 1,
        registeredRoutes: JSON.parse(String(p.registered_routes_json ?? '[]')),
        trustedProxyCidrs: JSON.parse(String(p.trusted_proxy_cidrs_json ?? '[]')),
      })),
    };
  });

  app.post('/api/v1/projects', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = CreateProjectSchema.parse(req.body);

    if (body.upstreamUrl) {
      const ssrf = await validateOutboundUrl(body.upstreamUrl, {
        allowLocalLoopback: config.allowLocalUpstreams,
      });
      if (!ssrf.safe) {
        return reply.code(400).send({ error: `Upstream URL rejected: ${ssrf.reason}` });
      }
    }

    const id = generateId('prj');
    const slug = slugify(body.name);
    const now = new Date().toISOString();

    await db.run(
      `INSERT INTO projects (
        id, org_id, name, slug, environment, upstream_url, inspect_responses,
        operating_mode, fail_mode, registered_routes_json, trusted_proxy_cidrs_json, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        id,
        ctx.orgId,
        body.name,
        slug,
        body.environment,
        body.upstreamUrl ?? null,
        body.inspectResponses ? 1 : 0,
        body.operatingMode ?? null,
        body.failMode ?? null,
        JSON.stringify(body.registeredRoutes),
        JSON.stringify(body.trustedProxyCidrs),
        now,
      ]
    );

    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'project.created',
      targetType: 'project',
      targetId: id,
      metadata: { name: body.name, slug, environment: body.environment },
      sourceIp: req.ip,
    });

    const created = await db.get<Record<string, unknown>>(
      `SELECT * FROM projects WHERE id = $1`,
      [id]
    );
    return reply.code(201).send({ project: created });
  });

  app.patch('/api/v1/projects/:id', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    const body = UpdateProjectSchema.parse(req.body);

    const existing = await db.get<Record<string, unknown>>(
      `SELECT * FROM projects WHERE id = $1 AND org_id = $2`,
      [id, ctx.orgId]
    );
    if (!existing) {
      return reply.code(404).send({ error: 'Project not found' });
    }

    if (body.upstreamUrl) {
      const ssrf = await validateOutboundUrl(body.upstreamUrl, {
        allowLocalLoopback: config.allowLocalUpstreams,
      });
      if (!ssrf.safe) {
        return reply.code(400).send({ error: `Upstream URL rejected: ${ssrf.reason}` });
      }
    }

    await db.run(
      `UPDATE projects SET
         name = $1, environment = $2, upstream_url = $3, inspect_responses = $4,
         operating_mode = $5, fail_mode = $6, registered_routes_json = $7, trusted_proxy_cidrs_json = $8
       WHERE id = $9 AND org_id = $10`,
      [
        String(body.name ?? existing.name),
        String(body.environment ?? existing.environment),
        body.upstreamUrl !== undefined ? body.upstreamUrl : (existing.upstream_url as string | null),
        body.inspectResponses !== undefined
          ? body.inspectResponses
            ? 1
            : 0
          : Number(existing.inspect_responses),
        body.operatingMode !== undefined
          ? body.operatingMode
          : (existing.operating_mode as string | null),
        body.failMode !== undefined ? body.failMode : (existing.fail_mode as string | null),
        body.registeredRoutes
          ? JSON.stringify(body.registeredRoutes)
          : String(existing.registered_routes_json),
        body.trustedProxyCidrs
          ? JSON.stringify(body.trustedProxyCidrs)
          : String(existing.trusted_proxy_cidrs_json),
        id,
        ctx.orgId,
      ]
    );

    const updated = await db.get<Record<string, unknown>>(
      `SELECT * FROM projects WHERE id = $1`,
      [id]
    );
    return reply.send({ project: updated });
  });

  // --- ASSETS ---
  app.get('/api/v1/assets', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    const rows = await db.all<Record<string, unknown>>(
      `SELECT * FROM assets WHERE org_id = $1 ORDER BY created_at DESC`,
      [ctx.orgId]
    );
    return {
      assets: rows.map((a) => ({
        ...a,
        metadata: JSON.parse(String(a.metadata_json ?? '{}')),
      })),
    };
  });

  app.post('/api/v1/assets', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = CreateAssetSchema.parse(req.body);

    const proj = await db.get<{ id: string }>(
      `SELECT id FROM projects WHERE id = $1 AND org_id = $2`,
      [body.projectId, ctx.orgId]
    );
    if (!proj) {
      return reply.code(404).send({ error: 'Project not found in organization' });
    }

    const id = generateId('ast');
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO assets (
        id, org_id, project_id, name, domain, asset_type, identifier,
        endpoint_or_host, metadata_json, status, last_seen_at, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'healthy', $10, $11)`,
      [
        id,
        ctx.orgId,
        body.projectId,
        body.name,
        body.domain,
        body.assetType,
        body.identifier,
        body.endpointOrHost ?? null,
        JSON.stringify(body.metadata),
        now,
        now,
      ]
    );

    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'asset.registered',
      targetType: 'asset',
      targetId: id,
      metadata: { domain: body.domain, assetType: body.assetType, identifier: body.identifier },
      sourceIp: req.ip,
    });

    const created = await db.get<Record<string, unknown>>(
      `SELECT * FROM assets WHERE id = $1`,
      [id]
    );
    return reply.code(201).send({ asset: created });
  });

  // --- API KEYS ---
  app.get('/api/v1/keys', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    const rows = await db.all<Record<string, unknown>>(
      `SELECT id, org_id, project_id, name, key_prefix, scopes_json, status, expires_at, last_used_at, created_at
       FROM api_keys WHERE org_id = $1 ORDER BY created_at DESC`,
      [ctx.orgId]
    );
    return {
      keys: rows.map((k) => ({
        ...k,
        scopes: JSON.parse(String(k.scopes_json ?? '[]')),
      })),
    };
  });

  app.post('/api/v1/keys', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = CreateApiKeySchema.parse(req.body);
    if (body.projectId) {
      const ownedProj = await db.get<{ id: string }>(
        `SELECT id FROM projects WHERE id = $1 AND org_id = $2`,
        [body.projectId, ctx.orgId]
      );
      if (!ownedProj) {
        return reply.code(404).send({ error: 'Project not found in organization' });
      }
    }

    const created = await auth.createApiKey({
      orgId: ctx.orgId!,
      projectId: body.projectId ?? null,
      name: body.name,
      scopes: body.scopes,
      expiresInDays: body.expiresInDays ?? null,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      sourceIp: req.ip,
    });

    return reply.code(201).send({ key: created });
  });

  app.delete('/api/v1/keys/:id', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    const res = await db.run(
      `UPDATE api_keys SET status = 'revoked' WHERE id = $1 AND org_id = $2`,
      [id, ctx.orgId]
    );
    if (res.changes === 0) {
      return reply.code(404).send({ error: 'API key not found' });
    }
    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'api_key.revoked',
      targetType: 'api_key',
      targetId: id,
      sourceIp: req.ip,
    });
    return reply.send({ ok: true });
  });

  app.post('/api/v1/keys/:id/rotate', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    const rotated = await auth.rotateApiKey({
      orgId: ctx.orgId!,
      keyId: id,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      sourceIp: req.ip,
    });
    return reply.code(201).send(rotated);
  });

  // --- INCIDENTS & AI SECURITY ANALYST ---
  app.get('/api/v1/incidents', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:read' });
    const list = await analyst.listIncidents(ctx.orgId!);
    return {
      incidents: ctx.projectId ? list.filter((i) => i.projectId === ctx.projectId) : list,
    };
  });

  app.get('/api/v1/incidents/:id', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:read' });
    const { id } = req.params as { id: string };
    const incident = await analyst.getIncident(ctx.orgId!, id);
    if (!incident || (ctx.projectId && incident.projectId !== ctx.projectId)) {
      return reply.code(404).send({ error: 'Incident not found' });
    }
    const remediations = await db.all<Record<string, unknown>>(
      `SELECT * FROM remediations WHERE incident_id = $1 AND org_id = $2`,
      [id, ctx.orgId]
    );
    return { incident, remediations };
  });

  app.post('/api/v1/incidents/:id/verify', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const updated = await analyst.verifyIncidentResolution(
      ctx.orgId!,
      id,
      ctx.email ?? ctx.apiKeyId ?? 'operator'
    );
    return { incident: updated };
  });

  app.patch('/api/v1/incidents/:id/status', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const { status } = UpdateIncidentStatusSchema.parse(req.body ?? {});
    const now = new Date().toISOString();
    const res = await db.run(
      `UPDATE incidents SET status = $1, updated_at = $2 WHERE id = $3 AND org_id = $4`,
      [status, now, id, ctx.orgId]
    );
    if (res.changes === 0) return reply.code(404).send({ error: 'Incident not found' });

    await scoring.recomputeForOrg(ctx.orgId!, {
      reason: `Incident ${id} status updated to ${status}`,
      incidentId: id,
    });

    return { incident: await analyst.getIncident(ctx.orgId!, id) };
  });

  // --- POLICIES, REMEDIATIONS, ACTIVE RESTRICTIONS ---
  app.get('/api/v1/policies', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'policies:read' });
    return { policies: await policy.listPolicies(ctx.orgId!) };
  });

  app.post('/api/v1/policies', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'policies:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = CreatePolicyRuleSchema.parse(req.body);
    if (body.projectId) {
      const ownedProj = await db.get<{ id: string }>(
        `SELECT id FROM projects WHERE id = $1 AND org_id = $2`,
        [body.projectId, ctx.orgId]
      );
      if (!ownedProj) {
        return reply.code(404).send({ error: 'Project not found in organization' });
      }
    }
    const id = generateId('pol');
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO security_policies (
        id, org_id, project_id, name, description, enabled, domain, priority,
        condition_type, condition_config_json, decision, auto_action, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
      [
        id,
        ctx.orgId,
        body.projectId ?? null,
        body.name,
        body.description,
        body.enabled ? 1 : 0,
        body.domain,
        body.priority,
        body.conditionType,
        JSON.stringify(body.conditionConfig),
        body.decision,
        body.autoAction ?? null,
        now,
      ]
    );

    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'policy.created',
      targetType: 'security_policy',
      targetId: id,
      metadata: { name: body.name, decision: body.decision },
      sourceIp: req.ip,
    });

    const policies = await policy.listPolicies(ctx.orgId!);
    return reply.code(201).send({ policy: policies.find((p) => p.id === id) });
  });

  app.patch('/api/v1/policies/:id', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'policies:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const body = UpdatePolicyRuleSchema.parse(req.body ?? {});
    const existing = await db.get<Record<string, unknown>>(
      `SELECT * FROM security_policies WHERE id = $1 AND org_id = $2`,
      [id, ctx.orgId]
    );
    if (!existing) return reply.code(404).send({ error: 'Policy not found' });

    await db.run(
      `UPDATE security_policies SET enabled = $1, decision = $2, priority = $3, name = $4 WHERE id = $5 AND org_id = $6`,
      [
        body.enabled !== undefined ? (body.enabled ? 1 : 0) : Number(existing.enabled),
        String(body.decision ?? existing.decision),
        body.priority ?? Number(existing.priority),
        body.name ?? String(existing.name),
        id,
        ctx.orgId,
      ]
    );
    const policies = await policy.listPolicies(ctx.orgId!);
    return { policy: policies.find((p) => p.id === id) };
  });

  app.get('/api/v1/remediations', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:read' });
    return { remediations: await policy.listRemediations(ctx.orgId!) };
  });

  app.post('/api/v1/remediations/:id/approve', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const updated = await policy.approveAndExecuteRemediation(
      ctx.orgId!,
      id,
      ctx.email ?? ctx.apiKeyId ?? 'operator',
      req.ip
    );
    return { remediation: updated };
  });

  app.post('/api/v1/remediations/:id/rollback', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const updated = await policy.rollbackRemediation(
      ctx.orgId!,
      id,
      ctx.email ?? ctx.apiKeyId ?? 'operator',
      req.ip
    );
    return { remediation: updated };
  });

  app.get('/api/v1/restrictions', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'policies:read' });
    return { restrictions: await policy.listActiveRestrictions(ctx.orgId!) };
  });

  app.delete('/api/v1/restrictions/:id', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'policies:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const existing = await db.get<{ target: string }>(
      `SELECT target FROM active_restrictions WHERE id = $1 AND org_id = $2`,
      [id, ctx.orgId]
    );
    await policy.releaseRestriction(ctx.orgId!, id, ctx.email ?? 'operator', req.ip);
    if (existing?.target) {
      cyberpolice.unbanTarget(ctx.orgId!, existing.target);
    }
    return { ok: true };
  });

  // --- CYBERPOLICE 24/7 RUNTIME WATCHDOG ---
  app.get('/api/v1/cyberpolice/status', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return cyberpolice.getStatus(ctx.orgId!);
  });

  app.post('/api/v1/cyberpolice/sweep', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const sweep = await cyberpolice.runWatchdogSweep(ctx.orgId!);
    return { sweep, status: cyberpolice.getStatus(ctx.orgId!) };
  });

  // --- SCORES ---
  app.get('/api/v1/scores', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return {
      current: await scoring.getLatestScores(ctx.orgId!),
      history: await scoring.getScoreHistory(ctx.orgId!),
      changes: await scoring.getScoreChanges(ctx.orgId!),
    };
  });

  // --- REPORTS & NOTIFICATIONS ---
  app.get('/api/v1/reports', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    return { reports: await reporting.listReports(ctx.orgId!) };
  });

  app.post('/api/v1/reports', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'reports:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = GenerateReportSchema.parse(req.body);
    if (body.projectId) {
      const ownedProj = await db.get<{ id: string }>(
        `SELECT id FROM projects WHERE id = $1 AND org_id = $2`,
        [body.projectId, ctx.orgId]
      );
      if (!ownedProj) {
        return reply.code(404).send({ error: 'Project not found in organization' });
      }
    }
    const report = await reporting.generateReport({
      orgId: ctx.orgId!,
      projectId: body.projectId ?? null,
      reportType: body.reportType,
      createdBy: ctx.email ?? ctx.apiKeyId ?? 'system',
      deliverToChannels: body.deliverToChannels,
    });
    return reply.code(201).send({ report });
  });

  app.get('/api/v1/reports/incidents.csv', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    const csv = await reporting.exportIncidentsCsv(ctx.orgId!);
    reply.header('content-type', 'text/csv; charset=utf-8');
    reply.header('content-disposition', 'attachment; filename="securax-incidents.csv"');
    return reply.send(csv);
  });

  app.get('/api/v1/reports/workbook.xlsx', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    const xlsxBuf = await reporting.exportWorkbookXlsx(ctx.orgId!);
    reply.header(
      'content-type',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    );
    reply.header('content-disposition', 'attachment; filename="securax-security-report.xlsx"');
    return reply.send(xlsxBuf);
  });

  app.get('/api/v1/reports/summary.md', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    const md = await reporting.exportSecuritySummaryMarkdown(ctx.orgId!);
    reply.header('content-type', 'text/markdown; charset=utf-8');
    reply.header('content-disposition', 'attachment; filename="securax-security-report.md"');
    return reply.send(md);
  });

  // --- ACTIVE & INFRASTRUCTURE VULNERABILITY SCANNER ---
  app.get('/api/v1/scanner/scans', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return { scans: await scanner.listScans(ctx.orgId!) };
  });

  app.post('/api/v1/scanner/run', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = TriggerVulnerabilityScanSchema.parse(req.body ?? {});
    const resolvedProjectId = await services.telemetry.resolveProjectId(
      ctx.orgId!,
      body.projectId ?? null,
      ctx.projectId
    );
    if (body.targetUrl) {
      const ssrf = await validateOutboundUrl(body.targetUrl, {
        allowLocalLoopback: config.allowLocalUpstreams,
      });
      if (!ssrf.safe) {
        return reply.code(400).send({ error: `Target URL rejected: ${ssrf.reason}` });
      }
    }
    const scan = await scanner.runScan({
      orgId: ctx.orgId!,
      projectId: resolvedProjectId,
      targetUrl: body.targetUrl ?? undefined,
      scanMode: 'manual_full_sweep',
      includeActiveHttpChecks: body.includeActiveHttpChecks,
      includeInfraAndLogAudit: body.includeInfraAndLogAudit,
    });
    return reply.code(201).send({ scan });
  });

  // --- 24/7 AUTONOMOUS AUTOMATION & OWNER ESCALATION ---
  app.get('/api/v1/automation/settings', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return {
      settings: await scheduler.getSettings(ctx.orgId!),
      runs: await scheduler.listRuns(ctx.orgId!),
    };
  });

  app.patch('/api/v1/automation/settings', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = UpdateAutomationSettingsSchema.parse(req.body ?? {});
    const updated = await scheduler.updateSettings(ctx.orgId!, body);
    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'automation.settings_updated',
      targetType: 'automation_settings',
      targetId: ctx.orgId,
      metadata: body,
      sourceIp: req.ip,
    });
    return { settings: updated };
  });

  app.post('/api/v1/automation/run-now', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const run = await scheduler.runOrgSweepNow(ctx.orgId!, 'manual_sweep');
    return { run };
  });

  app.post('/api/v1/incidents/:id/escalate', async (req) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const deliveries = await scheduler.escalateIncidentToOwner(ctx.orgId!, id);
    return { deliveries };
  });

  app.get('/api/v1/reports/:id/download', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    const { id } = req.params as { id: string };
    const { format } = req.query as { format?: string };
    const report = (await reporting.getReport(ctx.orgId!, id)) as Record<string, unknown> | null;
    if (!report) return reply.code(404).send({ error: 'Report not found' });

    if (format === 'json') {
      reply.header('content-type', 'application/json');
      reply.header('content-disposition', `attachment; filename="${id}.json"`);
      return reply.send(JSON.stringify(report.content, null, 2));
    }
    reply.header('content-type', 'text/markdown; charset=utf-8');
    reply.header('content-disposition', `attachment; filename="${id}.md"`);
    return reply.send(String(report.markdown_content));
  });

  app.get('/api/v1/integrations/status', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return { providers: await reporting.getIntegrationProvidersStatus(ctx.orgId) };
  });

  // --- ORGANIZATION AI PROVIDER API KEYS (BYOK: OpenAI, Claude, Gemini, Groq, Custom) ---
  app.get('/api/v1/ai-providers', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return {
      keys: await aiProviders.listKeys({ scope: 'organization', orgId: ctx.orgId }),
      catalog: aiProviders.getCatalog(),
      summary: await aiProviders.getActiveSummary(ctx.orgId),
    };
  });

  app.post('/api/v1/ai-providers', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = CreateAiProviderKeySchema.parse(req.body);
    const created = await aiProviders.addKey({
      scope: 'organization',
      orgId: ctx.orgId!,
      ...body,
    });
    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'org.ai_provider_key_added',
      targetType: 'ai_provider_key',
      targetId: created.id,
      metadata: { provider: created.provider, label: created.label, model: created.model },
      sourceIp: req.ip,
    });
    return reply.code(201).send({ key: created });
  });

  app.patch('/api/v1/ai-providers/:id', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    const body = UpdateAiProviderKeySchema.parse(req.body);
    const updated = await aiProviders.updateKey({
      id,
      scope: 'organization',
      orgId: ctx.orgId!,
      patch: body,
    });
    return { key: updated };
  });

  app.post('/api/v1/ai-providers/:id/test', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    return aiProviders.testKey({ id, scope: 'organization', orgId: ctx.orgId! });
  });

  app.delete('/api/v1/ai-providers/:id', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    await aiProviders.deleteKey({ id, scope: 'organization', orgId: ctx.orgId! });
    await audit.record({
      orgId: ctx.orgId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      scope: 'org',
      action: 'org.ai_provider_key_deleted',
      targetType: 'ai_provider_key',
      targetId: id,
      sourceIp: req.ip,
    });
    return { ok: true };
  });

  app.get('/api/v1/notifications/channels', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return { channels: await reporting.listChannels(ctx.orgId!) };
  });

  app.post('/api/v1/notifications/channels', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = NotificationChannelConfigSchema.parse(req.body);
    if (
      (body.channelType === 'webhook' ||
        body.channelType === 'slack' ||
        body.channelType === 'teams') &&
      typeof body.config.url === 'string' &&
      body.config.url.length > 0
    ) {
      const ssrf = await validateOutboundUrl(body.config.url, {
        allowLocalLoopback: config.allowLocalUpstreams,
      });
      if (!ssrf.safe) {
        return reply.code(400).send({ error: `Channel URL rejected: ${ssrf.reason}` });
      }
    }
    const channel = await reporting.configureChannel({
      orgId: ctx.orgId!,
      ...body,
    });
    return reply.code(201).send({ channel });
  });

  app.post('/api/v1/notifications/channels/:id/test', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const delivery = await reporting.testChannel(ctx.orgId!, id);
    return { delivery };
  });

  app.get('/api/v1/notifications/deliveries', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return { deliveries: await reporting.listDeliveries(ctx.orgId!) };
  });

  // --- AUDIT LOGS ---
  app.get('/api/v1/audit-logs', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return { logs: await audit.listForOrg(ctx.orgId!) };
  });

  app.get('/api/v1/audit-logs/verify', async (req) => {
    const ctx = await auth.authenticateRequest(req);
    return audit.verifyChain(ctx.orgId!);
  });

  // --- RESTRICTED INTERNAL DOCUMENTATION (Authenticated Only) ---
  app.get('/api/v1/docs/internal', async (req) => {
    await auth.authenticateRequest(req, { allowPlatformOwner: true, requireOrg: false });
    return { docs: getInternalDocs() };
  });

  // --- REAL-TIME SSE STREAM ---
  app.get('/api/v1/stream', async (req, reply) => {
    const ctx = await auth.authenticateRequest(req);
    const origin = req.headers.origin;
    const allowedOrigin =
      origin && isAllowedFrontendOrigin(origin, config) ? origin : config.frontendUrl;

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

    writeEvent(`event: connected\ndata: ${JSON.stringify({ orgId: ctx.orgId })}\n\n`);

    const unsubscribe = securityEventBus.subscribeOrg(ctx.orgId!, (evt) => {
      writeEvent(`event: ${evt.type}\ndata: ${JSON.stringify(evt)}\n\n`);
    });

    const keepalive = setInterval(() => {
      writeEvent(': keepalive\n\n');
    }, 15_000);

    req.raw.on('close', () => {
      clearInterval(keepalive);
      unsubscribe();
    });
  });
}
