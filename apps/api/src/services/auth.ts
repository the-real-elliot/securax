import type { DatabaseSync } from 'node:sqlite';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { ApiKeyScope, Role } from '@aegis/shared';
import type { AegisConfig } from '../config.js';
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
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AegisConfig,
    private readonly audit: AuditService
  ) {}

  seedPlatformOwnerIfMissing(): void {
    const targetEmail = this.config.platformOwnerEmail.trim().toLowerCase();
    const targetHash = hashPassword(this.config.platformOwnerPassword);

    const byTarget = this.db
      .prepare(`SELECT id, role FROM users WHERE email = ?`)
      .get(targetEmail) as { id: string; role: string } | undefined;

    if (byTarget && byTarget.role === 'platform_owner') {
      this.db
        .prepare(`UPDATE users SET password_hash = ?, status = 'active' WHERE id = ?`)
        .run(targetHash, byTarget.id);
      if (targetEmail !== 'platform-admin@aegis.local') {
        this.db
          .prepare(
            `DELETE FROM users WHERE email = 'platform-admin@aegis.local' AND role = 'platform_owner'`
          )
          .run();
      }
      return;
    }

    if (byTarget) return;

    const legacyOwner = this.db
      .prepare(
        `SELECT id FROM users WHERE email = 'platform-admin@aegis.local' AND role = 'platform_owner'`
      )
      .get() as { id: string } | undefined;

    if (legacyOwner) {
      this.db
        .prepare(
          `UPDATE users SET email = ?, name = ?, password_hash = ?, status = 'active' WHERE id = ?`
        )
        .run(targetEmail, 'SECURAX Platform Owner', targetHash, legacyOwner.id);
      return;
    }

    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at)
         VALUES (?, NULL, ?, ?, ?, 'platform_owner', 'active', ?)`
      )
      .run(generateId('usr'), targetEmail, 'SECURAX Platform Owner', targetHash, now);
  }

  registerOrganization(params: {
    organizationName: string;
    ownerEmail: string;
    ownerName: string;
    password: string;
    projectName?: string;
    upstreamUrl?: string | null;
    sourceIp?: string;
  }) {
    const email = params.ownerEmail.trim().toLowerCase();
    const existing = this.db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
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

    const insertTx = () => {
      this.db
        .prepare(
          `INSERT INTO organizations (id, name, slug, plan_tier, operating_mode, fail_mode, emergency_shutdown, status, created_at)
           VALUES (?, ?, ?, 'enterprise', 'ASSIST', 'fail_closed', 0, 'active', ?)`
        )
        .run(orgId, params.organizationName.trim(), orgSlug, now);

      this.db
        .prepare(
          `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at)
           VALUES (?, ?, ?, ?, ?, 'owner', 'active', ?)`
        )
        .run(userId, orgId, email, params.ownerName.trim(), hashPassword(params.password), now);

      this.db
        .prepare(
          `INSERT INTO projects (
            id, org_id, name, slug, environment, upstream_url, inspect_responses,
            operating_mode, fail_mode, registered_routes_json, trusted_proxy_cidrs_json, created_at
          ) VALUES (?, ?, ?, ?, 'production', ?, 1, NULL, NULL, '[]', '["127.0.0.1","::1"]', ?)`
        )
        .run(projectId, orgId, projName, projSlug, params.upstreamUrl ?? null, now);

      // Initialize initial 100/100 healthy posture row (no fabricated threats)
      this.db
        .prepare(
          `INSERT INTO security_scores (
            id, org_id, project_id, overall_score, website_score, api_score,
            backend_score, database_score, ai_score, cloud_score, cdn_score, calculated_at
          ) VALUES (?, ?, NULL, 100, 100, 100, 100, 100, 100, 100, 100, ?)`
        )
        .run(generateId('scr'), orgId, now);

      this.db
        .prepare(
          `INSERT INTO automation_settings (
            org_id, monitor_24x7_enabled, scan_interval_minutes, auto_fix_virtual_patches,
            auto_verify_logs, auto_report_enabled, auto_report_frequency, auto_escalate_critical,
            owner_alert_email, owner_alert_phone, google_spreadsheet_id, last_sweep_at, last_report_at
          ) VALUES (?, 1, 15, 1, 1, 1, 'daily', 1, ?, NULL, NULL, NULL, NULL)`
        )
        .run(orgId, email);

      // Default baseline security policy rules
      const defaultPolicies = [
        {
          name: 'Block Critical Website & API Injection Payloads',
          description: 'Blocks critical SQLi, XSS, Command Injection, Path Traversal, and SSRF attempts.',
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

      for (const pol of defaultPolicies) {
        this.db
          .prepare(
            `INSERT INTO security_policies (
              id, org_id, project_id, name, description, enabled, domain, priority,
              condition_type, condition_config_json, decision, auto_action, created_at
            ) VALUES (?, ?, NULL, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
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
            now
          );
      }
    };

    this.db.exec('BEGIN');
    try {
      insertTx();
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    const keyCreated = this.createApiKey({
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

    this.audit.record({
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

  login(emailInput: string, password: string, sourceIp?: string) {
    const email = emailInput.trim().toLowerCase();
    const user = this.db
      .prepare(`SELECT * FROM users WHERE email = ?`)
      .get(email) as
      | {
          id: string;
          org_id: string | null;
          email: string;
          name: string;
          password_hash: string;
          role: Role;
          status: string;
        }
      | undefined;

    if (!user || !verifyPassword(password, user.password_hash)) {
      throw Object.assign(new Error('Invalid email or password'), { statusCode: 401 });
    }
    if (user.status !== 'active') {
      throw Object.assign(new Error('User account is suspended'), { statusCode: 403 });
    }

    if (user.org_id) {
      const org = this.db
        .prepare(`SELECT status FROM organizations WHERE id = ?`)
        .get(user.org_id) as { status: string } | undefined;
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

    this.audit.record({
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

  createApiKey(params: {
    orgId: string;
    projectId?: string | null;
    name: string;
    scopes: ApiKeyScope[];
    expiresInDays?: number | null;
    actorUserId?: string | null;
    actorEmail?: string | null;
    actorRole?: string | null;
    sourceIp?: string | null;
  }) {
    if (params.projectId) {
      const proj = this.db
        .prepare(`SELECT id FROM projects WHERE id = ? AND org_id = ?`)
        .get(params.projectId, params.orgId);
      if (!proj) {
        throw Object.assign(new Error('Project not found in organization'), { statusCode: 404 });
      }
    }

    const generated = generateApiKey();
    const id = generateId('key');
    const now = new Date().toISOString();
    const expiresAt = params.expiresInDays
      ? new Date(Date.now() + params.expiresInDays * 86_400_000).toISOString()
      : null;

    this.db
      .prepare(
        `INSERT INTO api_keys (
          id, org_id, project_id, name, key_prefix, key_hash, signing_secret_enc,
          scopes_json, status, expires_at, last_used_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, NULL, ?)`
      )
      .run(
        id,
        params.orgId,
        params.projectId ?? null,
        params.name,
        generated.keyPrefix,
        generated.keyHash,
        encryptSecret(generated.signingSecret, this.config.masterSecret),
        JSON.stringify(params.scopes),
        expiresAt,
        now
      );

    this.audit.record({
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

  authenticateRequest(
    req: FastifyRequest,
    options: { requiredScope?: ApiKeyScope; allowPlatformOwner?: boolean; requireOrg?: boolean } = {}
  ): AuthContext {
    // 1. Check API Key first (`x-aegis-key` or `authorization: Bearer ag_live_...`)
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

    // 2. Check User Session (Bearer JWT/HMAC or signed HttpOnly Cookie)
    const cookieToken = req.cookies?.aegis_session ?? '';
    const sessionToken = bearerToken || cookieToken;
    if (!sessionToken) {
      throw Object.assign(new Error('Authentication required'), { statusCode: 401 });
    }

    // Basic CSRF origin enforcement for cookie-authenticated state-changing calls
    if (!bearerToken && cookieToken && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const origin = req.headers.origin;
      const requestedWith = req.headers['x-aegis-csrf'];
      if (origin && !isAllowedFrontendOrigin(origin, this.config)) {
        throw Object.assign(new Error('CSRF origin validation failed'), { statusCode: 403 });
      }
      if (!origin && !requestedWith && this.config.nodeEnv === 'production') {
        throw Object.assign(new Error('Missing CSRF verification header'), { statusCode: 403 });
      }
    }

    const payload = verifySessionToken(sessionToken, this.config.jwtSecret);
    if (!payload || typeof payload.userId !== 'string' || typeof payload.role !== 'string') {
      throw Object.assign(new Error('Invalid or expired session'), { statusCode: 401 });
    }

    const user = this.db
      .prepare(`SELECT id, org_id, email, role, status FROM users WHERE id = ?`)
      .get(payload.userId) as
      | { id: string; org_id: string | null; email: string; role: Role; status: string }
      | undefined;

    if (!user || user.status !== 'active') {
      throw Object.assign(new Error('Account unavailable'), { statusCode: 401 });
    }

    if (user.org_id) {
      const org = this.db
        .prepare(`SELECT status FROM organizations WHERE id = ?`)
        .get(user.org_id) as { status: string } | undefined;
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

  private authenticateApiKey(
    req: FastifyRequest,
    rawApiKey: string,
    requiredScope?: ApiKeyScope
  ): AuthContext {
    const keyHash = sha256Hex(rawApiKey);
    const keyRow = this.db
      .prepare(
        `SELECT k.*, o.status as org_status
         FROM api_keys k
         JOIN organizations o ON o.id = k.org_id
         WHERE k.key_hash = ?`
      )
      .get(keyHash) as
      | {
          id: string;
          org_id: string;
          project_id: string | null;
          signing_secret_enc: string;
          scopes_json: string;
          status: string;
          expires_at: string | null;
          org_status: string;
        }
      | undefined;

    if (!keyRow || keyRow.status !== 'active' || keyRow.org_status !== 'active') {
      throw Object.assign(new Error('Invalid, revoked, or suspended API key'), { statusCode: 401 });
    }

    if (keyRow.expires_at && Date.parse(keyRow.expires_at) < Date.now()) {
      throw Object.assign(new Error('API key expired'), { statusCode: 401 });
    }

    // Optional / enforced HMAC request signing + replay protection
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
      const existingNonce = this.db
        .prepare(`SELECT nonce_key FROM replay_nonces WHERE nonce_key = ?`)
        .get(nonceKey);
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

      this.db
        .prepare(`INSERT INTO replay_nonces (nonce_key, expires_at) VALUES (?, ?)`)
        .run(nonceKey, Date.now() + 360_000);
      // Opportunistic cleanup of expired nonces
      this.db.prepare(`DELETE FROM replay_nonces WHERE expires_at < ?`).run(Date.now());
    }

    const scopes = JSON.parse(keyRow.scopes_json) as ApiKeyScope[];
    if (requiredScope && !scopes.includes(requiredScope) && !scopes.includes('admin:org')) {
      throw Object.assign(new Error(`API key missing required scope: ${requiredScope}`), {
        statusCode: 403,
      });
    }

    this.db
      .prepare(`UPDATE api_keys SET last_used_at = ? WHERE id = ?`)
      .run(new Date().toISOString(), keyRow.id);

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

  requirePlatformOwner(req: FastifyRequest): AuthContext {
    const auth = this.authenticateRequest(req, {
      allowPlatformOwner: true,
      requireOrg: false,
    });
    if (auth.kind !== 'user' || auth.role !== 'platform_owner') {
      throw Object.assign(new Error('Platform Owner privilege required'), { statusCode: 403 });
    }
    return auth;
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
