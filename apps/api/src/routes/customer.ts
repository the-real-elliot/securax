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
  UpdateOrgSecuritySettingsSchema,
  UpdateProjectSchema,
} from '@aegis/shared';
import type { AegisServices } from '../app.js';
import { generateId, hashPassword, slugify } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import { isAllowedFrontendOrigin } from '../lib/origin.js';
import { validateOutboundUrl } from '../lib/ssrf.js';

export function registerCustomerRoutes(app: FastifyInstance, services: AegisServices): void {
  const { db, config, auth, audit, analyst, policy, scoring, reporting, scanner, scheduler, aiProviders } =
    services;

  // --- AUTHENTICATION & ORG REGISTRATION ---
  app.post('/api/v1/auth/register', async (req, reply) => {
    const body = RegisterOrgSchema.parse(req.body);
    if (body.upstreamUrl) {
      const ssrf = await validateOutboundUrl(body.upstreamUrl, {
        allowLocalLoopback: config.allowLocalUpstreams,
      });
      if (!ssrf.safe) {
        return reply.code(400).send({ error: `Invalid upstreamUrl: ${ssrf.reason}` });
      }
    }

    const result = auth.registerOrganization({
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
    const result = auth.login(body.email, body.password, req.ip);
    auth.setSessionCookie(reply, result.token);
    return reply.send(result);
  });

  app.post('/api/v1/auth/logout', async (_req, reply) => {
    auth.clearSessionCookie(reply);
    return reply.send({ ok: true });
  });

  app.get('/api/v1/auth/me', async (req) => {
    const ctx = auth.authenticateRequest(req, {
      allowPlatformOwner: true,
      requireOrg: false,
    });
    const userRow = ctx.userId
      ? db
          .prepare(`SELECT id, org_id, email, name, role, status, created_at FROM users WHERE id = ?`)
          .get(ctx.userId)
      : null;
    const orgRow = ctx.orgId
      ? db.prepare(`SELECT * FROM organizations WHERE id = ?`).get(ctx.orgId)
      : null;
    return { auth: ctx, user: userRow, organization: orgRow };
  });

  // --- ORGANIZATION & SECURITY SETTINGS ---
  app.get('/api/v1/org', async (req) => {
    const ctx = auth.authenticateRequest(req);
    const org = db.prepare(`SELECT * FROM organizations WHERE id = ?`).get(ctx.orgId);
    return { organization: org };
  });

  app.patch('/api/v1/org/security-settings', async (req) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = UpdateOrgSecuritySettingsSchema.parse(req.body);

    const existing = db
      .prepare(`SELECT * FROM organizations WHERE id = ?`)
      .get(ctx.orgId) as Record<string, unknown>;

    const nextMode = String(body.operatingMode ?? existing.operating_mode);
    const nextFail = String(body.failMode ?? existing.fail_mode);
    const nextShutdown =
      body.emergencyShutdown !== undefined
        ? body.emergencyShutdown
          ? 1
          : 0
        : Number(existing.emergency_shutdown);

    db.prepare(
      `UPDATE organizations SET operating_mode = ?, fail_mode = ?, emergency_shutdown = ? WHERE id = ?`
    ).run(nextMode, nextFail, nextShutdown, ctx.orgId);

    audit.record({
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

    const updated = db.prepare(`SELECT * FROM organizations WHERE id = ?`).get(ctx.orgId);
    return { organization: updated };
  });

  // --- TEAM & RBAC ---
  app.get('/api/v1/team', async (req) => {
    const ctx = auth.authenticateRequest(req);
    const members = db
      .prepare(
        `SELECT id, org_id, email, name, role, status, created_at FROM users WHERE org_id = ? ORDER BY created_at ASC`
      )
      .all(ctx.orgId);
    return { members };
  });

  app.post('/api/v1/team', async (req, reply) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = CreateTeamMemberSchema.parse(req.body);
    const email = body.email.trim().toLowerCase();

    const exists = db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
    if (exists) {
      return reply.code(409).send({ error: 'User with this email already exists' });
    }

    const id = generateId('usr');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`
    ).run(id, ctx.orgId, email, body.name.trim(), hashPassword(body.password), body.role, now);

    audit.record({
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
      member: { id, orgId: ctx.orgId, email, name: body.name.trim(), role: body.role, status: 'active', createdAt: now },
    });
  });

  // --- PROJECTS ---
  app.get('/api/v1/projects', async (req) => {
    const ctx = auth.authenticateRequest(req);
    const rows = db
      .prepare(`SELECT * FROM projects WHERE org_id = ? ORDER BY created_at ASC`)
      .all(ctx.orgId) as Array<Record<string, unknown>>;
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
    const ctx = auth.authenticateRequest(req);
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

    db.prepare(
      `INSERT INTO projects (
        id, org_id, name, slug, environment, upstream_url, inspect_responses,
        operating_mode, fail_mode, registered_routes_json, trusted_proxy_cidrs_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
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
      now
    );

    audit.record({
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

    const created = db.prepare(`SELECT * FROM projects WHERE id = ?`).get(id);
    return reply.code(201).send({ project: created });
  });

  app.patch('/api/v1/projects/:id', async (req, reply) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    const body = UpdateProjectSchema.parse(req.body);

    const existing = db
      .prepare(`SELECT * FROM projects WHERE id = ? AND org_id = ?`)
      .get(id, ctx.orgId) as Record<string, unknown> | undefined;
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

    db.prepare(
      `UPDATE projects SET
         name = ?, environment = ?, upstream_url = ?, inspect_responses = ?,
         operating_mode = ?, fail_mode = ?, registered_routes_json = ?, trusted_proxy_cidrs_json = ?
       WHERE id = ? AND org_id = ?`
    ).run(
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
      ctx.orgId
    );

    const updated = db.prepare(`SELECT * FROM projects WHERE id = ?`).get(id);
    return reply.send({ project: updated });
  });

  // --- ASSETS ---
  app.get('/api/v1/assets', async (req) => {
    const ctx = auth.authenticateRequest(req);
    const rows = db
      .prepare(`SELECT * FROM assets WHERE org_id = ? ORDER BY created_at DESC`)
      .all(ctx.orgId) as Array<Record<string, unknown>>;
    return {
      assets: rows.map((a) => ({
        ...a,
        metadata: JSON.parse(String(a.metadata_json ?? '{}')),
      })),
    };
  });

  app.post('/api/v1/assets', async (req, reply) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = CreateAssetSchema.parse(req.body);

    const proj = db
      .prepare(`SELECT id FROM projects WHERE id = ? AND org_id = ?`)
      .get(body.projectId, ctx.orgId);
    if (!proj) {
      return reply.code(404).send({ error: 'Project not found in organization' });
    }

    const id = generateId('ast');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO assets (
        id, org_id, project_id, name, domain, asset_type, identifier,
        endpoint_or_host, metadata_json, status, last_seen_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'healthy', ?, ?)`
    ).run(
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
      now
    );

    audit.record({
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

    const created = db.prepare(`SELECT * FROM assets WHERE id = ?`).get(id);
    return reply.code(201).send({ asset: created });
  });

  // --- API KEYS ---
  app.get('/api/v1/keys', async (req) => {
    const ctx = auth.authenticateRequest(req);
    const rows = db
      .prepare(
        `SELECT id, org_id, project_id, name, key_prefix, scopes_json, status, expires_at, last_used_at, created_at
         FROM api_keys WHERE org_id = ? ORDER BY created_at DESC`
      )
      .all(ctx.orgId) as Array<Record<string, unknown>>;
    return {
      keys: rows.map((k) => ({
        ...k,
        scopes: JSON.parse(String(k.scopes_json ?? '[]')),
      })),
    };
  });

  app.post('/api/v1/keys', async (req, reply) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = CreateApiKeySchema.parse(req.body);

    const created = auth.createApiKey({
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
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    const res = db
      .prepare(`UPDATE api_keys SET status = 'revoked' WHERE id = ? AND org_id = ?`)
      .run(id, ctx.orgId);
    if (res.changes === 0) {
      return reply.code(404).send({ error: 'API key not found' });
    }
    audit.record({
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

  // --- INCIDENTS & AI SECURITY ANALYST ---
  app.get('/api/v1/incidents', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:read' });
    return { incidents: analyst.listIncidents(ctx.orgId!) };
  });

  app.get('/api/v1/incidents/:id', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:read' });
    const { id } = req.params as { id: string };
    const incident = analyst.getIncident(ctx.orgId!, id);
    if (!incident) return reply.code(404).send({ error: 'Incident not found' });
    const remediations = db
      .prepare(`SELECT * FROM remediations WHERE incident_id = ? AND org_id = ?`)
      .all(id, ctx.orgId);
    return { incident, remediations };
  });

  app.post('/api/v1/incidents/:id/verify', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const updated = analyst.verifyIncidentResolution(
      ctx.orgId!,
      id,
      ctx.email ?? ctx.apiKeyId ?? 'operator'
    );
    return { incident: updated };
  });

  app.patch('/api/v1/incidents/:id/status', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const { status } = (req.body ?? {}) as { status?: string };
    const allowed = ['open', 'investigating', 'mitigated', 'resolved', 'false_positive'];
    if (!status || !allowed.includes(status)) {
      return reply.code(400).send({ error: 'Invalid status' });
    }
    const now = new Date().toISOString();
    const res = db
      .prepare(`UPDATE incidents SET status = ?, updated_at = ? WHERE id = ? AND org_id = ?`)
      .run(status, now, id, ctx.orgId);
    if (res.changes === 0) return reply.code(404).send({ error: 'Incident not found' });

    scoring.recomputeForOrg(ctx.orgId!, {
      reason: `Incident ${id} status updated to ${status}`,
      incidentId: id,
    });

    return { incident: analyst.getIncident(ctx.orgId!, id) };
  });

  // --- POLICIES, REMEDIATIONS, ACTIVE RESTRICTIONS ---
  app.get('/api/v1/policies', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'policies:read' });
    return { policies: policy.listPolicies(ctx.orgId!) };
  });

  app.post('/api/v1/policies', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'policies:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = CreatePolicyRuleSchema.parse(req.body);
    const id = generateId('pol');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO security_policies (
        id, org_id, project_id, name, description, enabled, domain, priority,
        condition_type, condition_config_json, decision, auto_action, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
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
      now
    );

    audit.record({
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

    return reply.code(201).send({ policy: policy.listPolicies(ctx.orgId!).find((p) => p.id === id) });
  });

  app.patch('/api/v1/policies/:id', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'policies:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { enabled?: boolean; decision?: string };
    const existing = db
      .prepare(`SELECT * FROM security_policies WHERE id = ? AND org_id = ?`)
      .get(id, ctx.orgId) as Record<string, unknown> | undefined;
    if (!existing) return reply.code(404).send({ error: 'Policy not found' });

    db.prepare(`UPDATE security_policies SET enabled = ?, decision = ? WHERE id = ? AND org_id = ?`).run(
      body.enabled !== undefined ? (body.enabled ? 1 : 0) : Number(existing.enabled),
      String(body.decision ?? existing.decision),
      id,
      ctx.orgId
    );
    return { policy: policy.listPolicies(ctx.orgId!).find((p) => p.id === id) };
  });

  app.get('/api/v1/remediations', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:read' });
    return { remediations: policy.listRemediations(ctx.orgId!) };
  });

  app.post('/api/v1/remediations/:id/approve', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const updated = policy.approveAndExecuteRemediation(
      ctx.orgId!,
      id,
      ctx.email ?? ctx.apiKeyId ?? 'operator',
      req.ip
    );
    return { remediation: updated };
  });

  app.post('/api/v1/remediations/:id/rollback', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const updated = policy.rollbackRemediation(
      ctx.orgId!,
      id,
      ctx.email ?? ctx.apiKeyId ?? 'operator',
      req.ip
    );
    return { remediation: updated };
  });

  app.get('/api/v1/restrictions', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'policies:read' });
    return { restrictions: policy.listActiveRestrictions(ctx.orgId!) };
  });

  app.delete('/api/v1/restrictions/:id', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'policies:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    policy.releaseRestriction(ctx.orgId!, id, ctx.email ?? 'operator', req.ip);
    return { ok: true };
  });

  // --- SCORES ---
  app.get('/api/v1/scores', async (req) => {
    const ctx = auth.authenticateRequest(req);
    return {
      current: scoring.getLatestScores(ctx.orgId!),
      history: scoring.getScoreHistory(ctx.orgId!),
      changes: scoring.getScoreChanges(ctx.orgId!),
    };
  });

  // --- REPORTS & NOTIFICATIONS ---
  app.get('/api/v1/reports', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    return { reports: reporting.listReports(ctx.orgId!) };
  });

  app.post('/api/v1/reports', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'reports:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = GenerateReportSchema.parse(req.body);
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
    const ctx = auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    const csv = reporting.exportIncidentsCsv(ctx.orgId!);
    reply.header('content-type', 'text/csv; charset=utf-8');
    reply.header('content-disposition', 'attachment; filename="securax-incidents.csv"');
    return reply.send(csv);
  });

  app.get('/api/v1/reports/workbook.xlsx', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    const xlsxBuf = reporting.exportWorkbookXlsx(ctx.orgId!);
    reply.header(
      'content-type',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    );
    reply.header('content-disposition', 'attachment; filename="securax-security-report.xlsx"');
    return reply.send(xlsxBuf);
  });

  // --- ACTIVE & INFRASTRUCTURE VULNERABILITY SCANNER ---
  app.get('/api/v1/scanner/scans', async (req) => {
    const ctx = auth.authenticateRequest(req);
    return { scans: scanner.listScans(ctx.orgId!) };
  });

  app.post('/api/v1/scanner/run', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const body = TriggerVulnerabilityScanSchema.parse(req.body ?? {});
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
      projectId: body.projectId,
      targetUrl: body.targetUrl ?? undefined,
      scanMode: 'manual_full_sweep',
      includeActiveHttpChecks: body.includeActiveHttpChecks,
      includeInfraAndLogAudit: body.includeInfraAndLogAudit,
    });
    return reply.code(201).send({ scan });
  });

  // --- 24/7 AUTONOMOUS AUTOMATION & OWNER ESCALATION ---
  app.get('/api/v1/automation/settings', async (req) => {
    const ctx = auth.authenticateRequest(req);
    return {
      settings: scheduler.getSettings(ctx.orgId!),
      runs: scheduler.listRuns(ctx.orgId!),
    };
  });

  app.patch('/api/v1/automation/settings', async (req) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = UpdateAutomationSettingsSchema.parse(req.body ?? {});
    const updated = scheduler.updateSettings(ctx.orgId!, body);
    audit.record({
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
    const ctx = auth.authenticateRequest(req);
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const run = await scheduler.runOrgSweepNow(ctx.orgId!, 'manual_sweep');
    return { run };
  });

  app.post('/api/v1/incidents/:id/escalate', async (req) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'incidents:write' });
    if (ctx.kind === 'user') auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const deliveries = await scheduler.escalateIncidentToOwner(ctx.orgId!, id);
    return { deliveries };
  });

  app.get('/api/v1/reports/:id/download', async (req, reply) => {
    const ctx = auth.authenticateRequest(req, { requiredScope: 'reports:read' });
    const { id } = req.params as { id: string };
    const { format } = req.query as { format?: string };
    const report = reporting.getReport(ctx.orgId!, id) as Record<string, unknown> | null;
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
    const ctx = auth.authenticateRequest(req);
    return { providers: reporting.getIntegrationProvidersStatus(ctx.orgId) };
  });

  // --- ORGANIZATION AI PROVIDER API KEYS (BYOK: OpenAI, Claude, Gemini, Groq, Custom) ---
  app.get('/api/v1/ai-providers', async (req) => {
    const ctx = auth.authenticateRequest(req);
    return {
      keys: aiProviders.listKeys({ scope: 'organization', orgId: ctx.orgId }),
      catalog: aiProviders.getCatalog(),
      summary: aiProviders.getActiveSummary(ctx.orgId),
    };
  });

  app.post('/api/v1/ai-providers', async (req, reply) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const body = CreateAiProviderKeySchema.parse(req.body);
    const created = await aiProviders.addKey({
      scope: 'organization',
      orgId: ctx.orgId!,
      ...body,
    });
    audit.record({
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
    const ctx = auth.authenticateRequest(req);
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
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    return aiProviders.testKey({ id, scope: 'organization', orgId: ctx.orgId! });
  });

  app.delete('/api/v1/ai-providers/:id', async (req) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin']);
    const { id } = req.params as { id: string };
    aiProviders.deleteKey({ id, scope: 'organization', orgId: ctx.orgId! });
    audit.record({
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
    const ctx = auth.authenticateRequest(req);
    return { channels: reporting.listChannels(ctx.orgId!) };
  });

  app.post('/api/v1/notifications/channels', async (req, reply) => {
    const ctx = auth.authenticateRequest(req);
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
    const channel = reporting.configureChannel({
      orgId: ctx.orgId!,
      ...body,
    });
    return reply.code(201).send({ channel });
  });

  app.post('/api/v1/notifications/channels/:id/test', async (req) => {
    const ctx = auth.authenticateRequest(req);
    auth.requireRole(ctx, ['owner', 'admin', 'analyst']);
    const { id } = req.params as { id: string };
    const delivery = await reporting.testChannel(ctx.orgId!, id);
    return { delivery };
  });

  app.get('/api/v1/notifications/deliveries', async (req) => {
    const ctx = auth.authenticateRequest(req);
    return { deliveries: reporting.listDeliveries(ctx.orgId!) };
  });

  // --- AUDIT LOGS ---
  app.get('/api/v1/audit-logs', async (req) => {
    const ctx = auth.authenticateRequest(req);
    return { logs: audit.listForOrg(ctx.orgId!) };
  });

  // --- REAL-TIME SSE STREAM ---
  app.get('/api/v1/stream', async (req, reply) => {
    const ctx = auth.authenticateRequest(req);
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
