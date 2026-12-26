import type { FastifyReply, FastifyRequest } from 'fastify';
import type { ApiKeyScope, Role } from '@aegis/shared';
import type { AegisConfig } from '../config.js';
import type { AegisDatabase } from '../db/database.js';
import { isAllowedFrontendOrigin } from '../lib/origin.js';
import {
  decryptSecret,
  encryptSecret,
  generateApiKey,
  generateId,
  hashPassword,
  hmacSha256Hex,
  safeCompareHex,
  sha256Hex,
  signSessionToken,
  slugify,
  verifyPassword,
  verifySessionToken,
} from '../lib/crypto.js';
import type { AuditService } from './audit.js';

export interface AuthContext {
  kind: 'user' | 'api_key';
  orgId: string | null;
  projectId: string | null;
  userId: string | null;
  email: string | null;
  role: Role | 'api_key';
  scopes: ApiKeyScope[];
  apiKeyId?: string;
}

export class AuthService {
  private readonly loginFailures = new Map<string, number[]>();

  constructor(
    private readonly db: AegisDatabase,
    private readonly config: AegisConfig,
    private readonly audit: AuditService
  ) {}

  async seedPlatformOwnerIfMissing(): Promise<void> {
    const targetEmail = this.config.platformOwnerEmail.trim().toLowerCase();
    const targetHash = hashPassword(this.config.platformOwnerPassword);

    const byTarget = await this.db.get<{ id: string; role: string }>(
      `SELECT id, role FROM users WHERE email = $1`,
      [targetEmail]
    );

    if (byTarget && byTarget.role === 'platform_owner') {
      await this.db.run(
        `UPDATE users SET password_hash = $1, status = 'active' WHERE id = $2`,
        [targetHash, byTarget.id]
      );
      if (targetEmail !== 'platform-admin@aegis.local') {
        await this.db.run(
          `DELETE FROM users WHERE email = 'platform-admin@aegis.local' AND role = 'platform_owner'`
        );
      }
      return;
    }

    if (byTarget) return;

    const legacyOwner = await this.db.get<{ id: string }>(
      `SELECT id FROM users WHERE email = 'platform-admin@aegis.local' AND role = 'platform_owner'`
    );

    if (legacyOwner) {
      await this.db.run(
        `UPDATE users SET email = $1, name = $2, password_hash = $3, status = 'active' WHERE id = $4`,
        [targetEmail, 'SECURAX Platform Owner', targetHash, legacyOwner.id]
      );
      return;
    }

    const now = new Date().toISOString();
    await this.db.run(
      `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at)
       VALUES ($1, NULL, $2, $3, $4, 'platform_owner', 'active', $5)`,
      [generateId('usr'), targetEmail, 'SECURAX Platform Owner', targetHash, now]
    );
  }

  async registerOrganization(params: {
    organizationName: string;
    ownerEmail: string;
    ownerName: string;
    password: string;
    projectName?: string;
    upstreamUrl?: string | null;
    sourceIp?: string;
  }) {
    const email = params.ownerEmail.trim().toLowerCase();
    const existing = await this.db.get<{ id: string }>(
      `SELECT id FROM users WHERE email = $1`,
      [email]
    );
    if (existing) {
      throw Object.assign(new Error('An account with this email already exists'), {
        statusCode: 409,
      });
    }

    const now = new Date().toISOString();
    const orgId = generateId('org');
    const orgSlug = slugify(params.organizationName);
    const userId = generateId('usr');
    const projectId = generateId('prj');
    const projName = params.projectName?.trim() || 'Primary Application';
    const projSlug = slugify(projName);

    const defaultPolicies = [
      {
        name: 'Block Critical Website & API Injection Payloads',
        description:
          'Blocks critical SQLi, XSS, Command Injection, Path Traversal, and SSRF attempts.',
        domain: 'all',
        priority: 10,
        conditionType: 'threat_severity',
        conditionConfig: { minSeverity: 'critical' },
        decision: 'BLOCK',
        autoAction: 'block_ip',
      },
      {
        name: 'Restrict Dangerous AI Agent Tool Abuse',
        description: 'Blocks prompt injection and unauthorized high-risk AI tool execution.',
        domain: 'ai_agent',
        priority: 20,
        conditionType: 'ai_tool_restriction',
        conditionConfig: { minSeverity: 'high' },
        decision: 'BLOCK',
        autoAction: 'restrict_agent_tool',
      },
      {
        name: 'Throttle High-Velocity API Abuse',
        description: 'Applies adaptive throttling to suspicious high-rate callers.',
        domain: 'api',
        priority: 30,
        conditionType: 'rate_limit',
        conditionConfig: { requestsPerMinute: 120 },
        decision: 'THROTTLE',
        autoAction: 'throttle_actor',
      },
    ];

    await this.db.transaction(async (tx) => {
      await tx.run(
        `INSERT INTO organizations (id, name, slug, plan_tier, operating_mode, fail_mode, emergency_shutdown, status, created_at)
         VALUES ($1, $2, $3, 'enterprise', 'AUTONOMOUS', 'fail_closed', 0, 'active', $4)`,
        [orgId, params.organizationName.trim(), orgSlug, now]
      );

      await tx.run(
        `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at)
         VALUES ($1, $2, $3, $4, $5, 'owner', 'active', $6)`,
        [userId, orgId, email, params.ownerName.trim(), hashPassword(params.password), now]
      );

      await tx.run(
        `INSERT INTO projects (
          id, org_id, name, slug, environment, upstream_url, inspect_responses,
          operating_mode, fail_mode, registered_routes_json, trusted_proxy_cidrs_json, created_at
        ) VALUES ($1, $2, $3, $4, 'production', $5, 1, NULL, NULL, '[]', '["127.0.0.1","::1"]', $6)`,
        [projectId, orgId, projName, projSlug, params.upstreamUrl ?? null, now]
      );

      await tx.run(
        `INSERT INTO security_scores (
          id, org_id, project_id, overall_score, website_score, api_score,
          backend_score, database_score, ai_score, cloud_score, cdn_score, calculated_at
        ) VALUES ($1, $2, NULL, 100, 100, 100, 100, 100, 100, 100, 100, $3)`,
        [generateId('scr'), orgId, now]
      );

      await tx.run(
        `INSERT INTO automation_settings (
          org_id, monitor_24x7_enabled, scan_interval_minutes, auto_fix_virtual_patches,
          auto_verify_logs, auto_report_enabled, auto_report_frequency, auto_escalate_critical,
          owner_alert_email, owner_alert_phone, google_spreadsheet_id, last_sweep_at, last_report_at
        ) VALUES ($1, 1, 15, 1, 1, 1, 'daily', 1, $2, NULL, NULL, NULL, NULL)`,
        [orgId, email]
      );

      for (const pol of defaultPolicies) {
        await tx.run(
          `INSERT INTO security_policies (
            id, org_id, project_id, name, description, enabled, domain, priority,
            condition_type, condition_config_json, decision, auto_action, created_at
          ) VALUES ($1, $2, NULL, $3, $4, 1, $5, $6, $7, $8, $9, $10, $11)`,
          [
            generateId('pol'),
            orgId,
            pol.name,
            pol.description,
            pol.domain,
            pol.priority,
            pol.conditionType,
            JSON.stringify(pol.conditionConfig),
            pol.decision,
            pol.autoAction,
            now,
          ]
        );
      }
    });

    const keyCreated = await this.createApiKey({
      orgId,
      projectId,
      name: 'Default Central Security Key',
      scopes: [
        'gateway:proxy',
        'gateway:inspect',
        'telemetry:ingest',
        'incidents:read',
        'incidents:write',
        'policies:read',
        'policies:write',
        'reports:read',
        'reports:write',
      ],
      actorUserId: userId,
      actorEmail: email,
      actorRole: 'owner',
      sourceIp: params.sourceIp,
    });

    await this.audit.record({
      orgId,
      actorUserId: userId,
      actorEmail: email,
      actorRole: 'owner',
      scope: 'org',
      action: 'organization.registered',
      targetType: 'organization',
      targetId: orgId,
      metadata: { projectId, projectSlug: projSlug },
      sourceIp: params.sourceIp,
    });

    const token = signSessionToken(
      { userId, orgId, email, role: 'owner' },
      this.config.jwtSecret
    );

    return {
      token,
      user: { id: userId, orgId, email, name: params.ownerName.trim(), role: 'owner' as Role },
      organization: { id: orgId, name: params.organizationName.trim(), slug: orgSlug },
      project: { id: projectId, name: projName, slug: projSlug },
      initialApiKey: keyCreated,
    };
  }

  async login(emailInput: string, password: string, sourceIp?: string) {
    const email = emailInput.trim().toLowerCase();
    const rateKey = `${sourceIp ?? 'unknown'}:${email}`;
    const nowMs = Date.now();
    const windowMs = 5 * 60_000;
    const recentFailures = (this.loginFailures.get(rateKey) ?? []).filter(
      (t) => nowMs - t < windowMs
    );
    if (recentFailures.length >= 10) {
      await this.audit.record({
        orgId: null,
        actorEmail: email,
        scope: 'platform',
        action: 'user.login_rate_limited',
        targetType: 'user',
        targetId: email,
        metadata: { attempts5m: recentFailures.length },
        sourceIp,
      });
      throw Object.assign(new Error('Too many failed login attempts. Try again later.'), {
        statusCode: 429,
      });
    }

    const user = await this.db.get<{
      id: string;
      org_id: string | null;
      email: string;
      name: string;
      password_hash: string;
      role: Role;
      status: string;
    }>(`SELECT * FROM users WHERE email = $1`, [email]);

    if (!user || !verifyPassword(password, user.password_hash)) {
      recentFailures.push(nowMs);
      if (this.loginFailures.size > 5000) {
        this.loginFailures.clear();
      }
      this.loginFailures.set(rateKey, recentFailures);
      await this.audit.record({
        orgId: user?.org_id ?? null,
        actorUserId: user?.id ?? null,
        actorEmail: email,
        scope: user?.role === 'platform_owner' ? 'platform' : 'org',
        action: 'user.login_failed',
        targetType: 'user',
        targetId: user?.id ?? email,
        sourceIp,
      });
      throw Object.assign(new Error('Invalid email or password'), { statusCode: 401 });
    }
    this.loginFailures.delete(rateKey);
    if (user.status !== 'active') {
      throw Object.assign(new Error('User account is suspended'), { statusCode: 403 });
    }

    if (user.org_id) {
      const org = await this.db.get<{ status: string }>(
        `SELECT status FROM organizations WHERE id = $1`,
        [user.org_id]
      );
      if (!org || org.status !== 'active') {
        throw Object.assign(new Error('Organization is suspended'), { statusCode: 403 });
      }
    }

    const token = signSessionToken(
      {
        userId: user.id,
        orgId: user.org_id,
        email: user.email,
        role: user.role,
      },
      this.config.jwtSecret
    );

    await this.audit.record({
      orgId: user.org_id,
      actorUserId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      scope: user.role === 'platform_owner' ? 'platform' : 'org',
      action: 'user.login',
      targetType: 'user',
      targetId: user.id,
      sourceIp,
    });

    return {
      token,
      user: {
        id: user.id,
        orgId: user.org_id,
        email: user.email,
        name: user.name,
        role: user.role,
      },
    };
  }

  async createApiKey(params: {
    orgId: string;
    projectId?: string | null;
    name: string;
    scopes: ApiKeyScope[];
    expiresInDays?: number | null;
    actorUserId?: string | null;
    actorEmail?: string | null;
    actorRole?: string | null;
    sourceIp?: string;
  }) {
    const id = generateId('key');
    const now = new Date().toISOString();
    const expiresAt = params.expiresInDays
      ? new Date(Date.now() + params.expiresInDays * 86_400_000).toISOString()
      : null;

    const generated = generateApiKey();
    await this.db.run(
      `INSERT INTO api_keys (
        id, org_id, project_id, name, key_prefix, key_hash, signing_secret_enc,
        scopes_json, status, expires_at, last_used_at, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', $9, NULL, $10)`,
      [
        id,
        params.orgId,
        params.projectId ?? null,
        params.name,
        generated.keyPrefix,
        generated.keyHash,
        encryptSecret(generated.signingSecret, this.config.masterSecret),
        JSON.stringify(params.scopes),
        expiresAt,
        now,
      ]
    );

    await this.audit.record({
      orgId: params.orgId,
      actorUserId: params.actorUserId ?? null,
      actorEmail: params.actorEmail ?? null,
      actorRole: params.actorRole ?? null,
      scope: 'org',
      action: 'api_key.created',
      targetType: 'api_key',
      targetId: id,
      metadata: { name: params.name, keyPrefix: generated.keyPrefix, scopes: params.scopes },
      sourceIp: params.sourceIp,
    });

    return {
      id,
      name: params.name,
      keyPrefix: generated.keyPrefix,
      apiKey: generated.rawKey,
      signingSecret: generated.signingSecret,
      scopes: params.scopes,
      expiresAt,
      createdAt: now,
    };
  }

  async rotateApiKey(params: {
    orgId: string;
    keyId: string;
    actorUserId?: string | null;
    actorEmail?: string | null;
    actorRole?: string | null;
    sourceIp?: string;
  }) {
    const existing = await this.db.get<{
      id: string;
      org_id: string;
      project_id: string | null;
      name: string;
      scopes_json: string;
      status: string;
      expires_at: string | null;
    }>(`SELECT * FROM api_keys WHERE id = $1 AND org_id = $2`, [params.keyId, params.orgId]);

    if (!existing || existing.status !== 'active') {
      throw Object.assign(new Error('Active API key not found'), { statusCode: 404 });
    }

    const scopes = JSON.parse(existing.scopes_json) as ApiKeyScope[];
    const created = await this.createApiKey({
      orgId: params.orgId,
      projectId: existing.project_id,
      name: existing.name,
      scopes,
      actorUserId: params.actorUserId,
      actorEmail: params.actorEmail,
      actorRole: params.actorRole,
      sourceIp: params.sourceIp,
    });

    await this.db.run(
      `UPDATE api_keys SET status = 'revoked' WHERE id = $1 AND org_id = $2`,
      [existing.id, params.orgId]
    );

    await this.audit.record({
      orgId: params.orgId,
      actorUserId: params.actorUserId ?? null,
      actorEmail: params.actorEmail ?? null,
      actorRole: params.actorRole ?? null,
      scope: 'org',
      action: 'api_key.rotated',
      targetType: 'api_key',
      targetId: created.id,
      metadata: {
        replacedKeyId: existing.id,
        newKeyPrefix: created.keyPrefix,
        scopes,
      },
      sourceIp: params.sourceIp,
    });

    return {
      rotatedFromId: existing.id,
      key: created,
    };
  }

  async authenticateRequest(
    req: FastifyRequest,
    options: { requiredScope?: ApiKeyScope; allowPlatformOwner?: boolean; requireOrg?: boolean } = {}
  ): Promise<AuthContext> {
    const headerKey =
      typeof req.headers['x-aegis-key'] === 'string' ? req.headers['x-aegis-key'].trim() : '';
    const authHeader =
      typeof req.headers['authorization'] === 'string' ? req.headers['authorization'].trim() : '';
    const bearerToken = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : '';

    const rawApiKey = headerKey || (bearerToken.startsWith('ag_') ? bearerToken : '');

    if (rawApiKey) {
      return this.authenticateApiKey(req, rawApiKey, options.requiredScope);
    }

    const cookieToken = req.cookies?.aegis_session ?? '';
    const sessionToken = bearerToken || cookieToken;
    if (!sessionToken) {
      throw Object.assign(new Error('Authentication required'), { statusCode: 401 });
    }

    if (!bearerToken && cookieToken && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const origin = req.headers.origin;
      const referer = typeof req.headers.referer === 'string' ? req.headers.referer : '';
      let refererOrigin: string | undefined;
      if (referer) {
        try {
          refererOrigin = new URL(referer).origin;
        } catch {
          throw Object.assign(new Error('CSRF referer validation failed'), { statusCode: 403 });
        }
      }
      const effectiveOrigin = origin ?? refererOrigin;
      const requestedWith = req.headers['x-aegis-csrf'];
      if (effectiveOrigin && !isAllowedFrontendOrigin(effectiveOrigin, this.config)) {
        throw Object.assign(new Error('CSRF origin validation failed'), { statusCode: 403 });
      }
      if (!effectiveOrigin && !requestedWith && this.config.nodeEnv !== 'test') {
        throw Object.assign(new Error('Missing CSRF verification header'), { statusCode: 403 });
      }
    }

    const payload = verifySessionToken(sessionToken, this.config.jwtSecret);
    if (!payload || typeof payload.userId !== 'string' || typeof payload.role !== 'string') {
      throw Object.assign(new Error('Invalid or expired session'), { statusCode: 401 });
    }

    if (typeof payload.jti === 'string') {
      const revoked = await this.db.get<{ jti: string }>(
        `SELECT jti FROM revoked_sessions WHERE jti = $1`,
        [payload.jti]
      );
      if (revoked) {
        throw Object.assign(new Error('Session has been revoked'), { statusCode: 401 });
      }
    }

    const user = await this.db.get<{
      id: string;
      org_id: string | null;
      email: string;
      role: Role;
      status: string;
    }>(`SELECT id, org_id, email, role, status FROM users WHERE id = $1`, [payload.userId]);

    if (!user || user.status !== 'active') {
      throw Object.assign(new Error('Account unavailable'), { statusCode: 401 });
    }

    if (user.org_id) {
      const org = await this.db.get<{ status: string }>(
        `SELECT status FROM organizations WHERE id = $1`,
        [user.org_id]
      );
      if (!org || org.status !== 'active') {
        throw Object.assign(new Error('Organization is suspended'), { statusCode: 403 });
      }
    }

    if (user.role === 'platform_owner' && !options.allowPlatformOwner && options.requireOrg !== false) {
      throw Object.assign(
        new Error('Platform owner accounts must use the platform administration namespace'),
        { statusCode: 403 }
      );
    }

    if (options.requireOrg !== false && !user.org_id) {
      throw Object.assign(new Error('Organization scope required'), { statusCode: 403 });
    }

    return {
      kind: 'user',
      orgId: user.org_id,
      projectId: null,
      userId: user.id,
      email: user.email,
      role: user.role,
      scopes: this.scopesForRole(user.role),
    };
  }

  private async authenticateApiKey(
    req: FastifyRequest,
    rawApiKey: string,
    requiredScope?: ApiKeyScope
  ): Promise<AuthContext> {
    const keyHash = sha256Hex(rawApiKey);
    const keyRow = await this.db.get<{
      id: string;
      org_id: string;
      project_id: string | null;
      signing_secret_enc: string;
      scopes_json: string;
      status: string;
      expires_at: string | null;
      org_status: string;
    }>(
      `SELECT k.*, o.status as org_status
       FROM api_keys k
       JOIN organizations o ON o.id = k.org_id
       WHERE k.key_hash = $1`,
      [keyHash]
    );

    if (!keyRow || keyRow.status !== 'active' || keyRow.org_status !== 'active') {
      throw Object.assign(new Error('Invalid, revoked, or suspended API key'), { statusCode: 401 });
    }

    if (keyRow.expires_at && Date.parse(keyRow.expires_at) < Date.now()) {
      throw Object.assign(new Error('API key expired'), { statusCode: 401 });
    }

    const sigHeader = req.headers['x-aegis-signature'];
    const tsHeader = req.headers['x-aegis-timestamp'];
    const nonceHeader = req.headers['x-aegis-nonce'];
    if (sigHeader || tsHeader || nonceHeader) {
      if (
        typeof sigHeader !== 'string' ||
        typeof tsHeader !== 'string' ||
        typeof nonceHeader !== 'string'
      ) {
        throw Object.assign(new Error('Incomplete HMAC request signing headers'), { statusCode: 401 });
      }
      const tsMs = Number(tsHeader);
      if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > 300_000) {
        throw Object.assign(new Error('Request signature timestamp expired (replay protection)'), {
          statusCode: 401,
        });
      }

      const nonceKey = `${keyRow.id}:${nonceHeader}`;
      const existingNonce = await this.db.get<{ nonce_key: string }>(
        `SELECT nonce_key FROM replay_nonces WHERE nonce_key = $1`,
        [nonceKey]
      );
      if (existingNonce) {
        throw Object.assign(new Error('Replayed request nonce detected'), { statusCode: 401 });
      }

      const signingSecret = decryptSecret(keyRow.signing_secret_enc, this.config.masterSecret);
      const rawBody =
        typeof (req as unknown as { rawBody?: string }).rawBody === 'string'
          ? (req as unknown as { rawBody: string }).rawBody
          : req.body !== undefined
            ? JSON.stringify(req.body)
            : '';
      const pathOnly = req.url.split('?')[0];
      const canonical = `${tsHeader}.${nonceHeader}.${req.method.toUpperCase()}.${pathOnly}.${rawBody}`;
      const expectedSig = hmacSha256Hex(signingSecret, canonical);

      if (!safeCompareHex(sigHeader, expectedSig)) {
        throw Object.assign(new Error('Invalid HMAC request signature'), { statusCode: 401 });
      }

      await this.db.run(
        `INSERT INTO replay_nonces (nonce_key, expires_at) VALUES ($1, $2) ON CONFLICT (nonce_key) DO NOTHING`,
        [nonceKey, Date.now() + 360_000]
      );
      await this.db.run(`DELETE FROM replay_nonces WHERE expires_at < $1`, [Date.now()]);
    }

    const scopes = JSON.parse(keyRow.scopes_json) as ApiKeyScope[];
    if (requiredScope && !scopes.includes(requiredScope) && !scopes.includes('admin:org')) {
      throw Object.assign(new Error(`API key missing required scope: ${requiredScope}`), {
        statusCode: 403,
      });
    }

    await this.db.run(`UPDATE api_keys SET last_used_at = $1 WHERE id = $2`, [
      new Date().toISOString(),
      keyRow.id,
    ]);

    return {
      kind: 'api_key',
      orgId: keyRow.org_id,
      projectId: keyRow.project_id,
      userId: null,
      email: null,
      role: 'api_key',
      scopes,
      apiKeyId: keyRow.id,
    };
  }

  requireRole(auth: AuthContext, allowed: Role[]): void {
    if (auth.kind === 'api_key') {
      throw Object.assign(new Error('User session role required for this action'), {
        statusCode: 403,
      });
    }
    if (!allowed.includes(auth.role as Role)) {
      throw Object.assign(new Error(`Insufficient permissions for role ${auth.role}`), {
        statusCode: 403,
      });
    }
  }

  requireScope(auth: AuthContext, scope: ApiKeyScope): void {
    if (auth.scopes.includes(scope) || auth.scopes.includes('admin:org')) return;
    throw Object.assign(new Error(`Missing required scope: ${scope}`), { statusCode: 403 });
  }

  async requirePlatformOwner(req: FastifyRequest): Promise<AuthContext> {
    const auth = await this.authenticateRequest(req, {
      allowPlatformOwner: true,
      requireOrg: false,
    });
    if (auth.kind !== 'user' || auth.role !== 'platform_owner') {
      throw Object.assign(new Error('Platform Owner privilege required'), { statusCode: 403 });
    }
    return auth;
  }

  async revokeSessionFromRequest(req: FastifyRequest): Promise<void> {
    const authHeader =
      typeof req.headers['authorization'] === 'string' ? req.headers['authorization'].trim() : '';
    const bearerToken = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : '';
    const cookieToken = req.cookies?.aegis_session ?? '';
    const token = bearerToken || cookieToken;
    if (!token || token.startsWith('ag_')) return;

    const payload = verifySessionToken(token, this.config.jwtSecret);
    if (!payload || typeof payload.jti !== 'string') return;
    const expMs = typeof payload.exp === 'number' ? payload.exp * 1000 : Date.now() + 86_400_000;

    await this.db.run(
      `INSERT INTO revoked_sessions (jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO NOTHING`,
      [payload.jti, expMs]
    );
    await this.db.run(`DELETE FROM revoked_sessions WHERE expires_at < $1`, [Date.now()]);
  }

  setSessionCookie(reply: FastifyReply, token: string): void {
    reply.setCookie('aegis_session', token, {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: this.config.cookieSecure,
      maxAge: 60 * 60 * 12,
    });
  }

  clearSessionCookie(reply: FastifyReply): void {
    reply.clearCookie('aegis_session', {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: this.config.cookieSecure,
    });
  }

  private scopesForRole(role: Role): ApiKeyScope[] {
    switch (role) {
      case 'owner':
      case 'admin':
        return [
          'gateway:proxy',
          'gateway:inspect',
          'telemetry:ingest',
          'incidents:read',
          'incidents:write',
          'policies:read',
          'policies:write',
          'reports:read',
          'reports:write',
          'admin:org',
        ];
      case 'analyst':
        return [
          'gateway:inspect',
          'telemetry:ingest',
          'incidents:read',
          'incidents:write',
          'policies:read',
          'policies:write',
          'reports:read',
          'reports:write',
        ];
      case 'viewer':
        return ['incidents:read', 'policies:read', 'reports:read'];
      case 'platform_owner':
        return [];
    }
  }
}
