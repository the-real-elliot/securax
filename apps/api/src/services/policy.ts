import type {
  DetectionFinding,
  FixPatchSuggestion,
  OperatingMode,
  PolicyDecision,
  RemediationActionType,
  RemediationTask,
  SecurityPolicyRule,
  Severity,
} from '@aegis/shared';
import type { AegisDatabase } from '../db/database.js';
import { generateId } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import type { AuditService } from './audit.js';
import type { RiskScoringService } from './scoring.js';

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const DECISION_PRIORITY: Record<PolicyDecision, number> = {
  ALLOW: 0,
  CHALLENGE: 1,
  THROTTLE: 2,
  REQUIRE_APPROVAL: 3,
  BLOCK: 4,
};

interface RateBucket {
  timestamps: number[];
}

export class PolicyAndProtectionService {
  private readonly rateBuckets = new Map<string, RateBucket>();

  constructor(
    private readonly db: AegisDatabase,
    private readonly audit: AuditService,
    private readonly scoring: RiskScoringService
  ) {}

  async getEffectiveSettings(
    orgId: string,
    projectId?: string | null
  ): Promise<{
    operatingMode: OperatingMode;
    failMode: 'fail_open' | 'fail_closed';
    emergencyShutdown: boolean;
  }> {
    const org = await this.db.get<{
      operating_mode: OperatingMode;
      fail_mode: 'fail_open' | 'fail_closed';
      emergency_shutdown: number;
    }>(
      `SELECT operating_mode, fail_mode, emergency_shutdown FROM organizations WHERE id = $1`,
      [orgId]
    );
    if (!org) {
      throw Object.assign(new Error('Organization not found'), { statusCode: 404 });
    }

    let operatingMode = org.operating_mode;
    let failMode = org.fail_mode;

    if (projectId) {
      const proj = await this.db.get<{
        operating_mode: OperatingMode | null;
        fail_mode: 'fail_open' | 'fail_closed' | null;
      }>(`SELECT operating_mode, fail_mode FROM projects WHERE id = $1 AND org_id = $2`, [
        projectId,
        orgId,
      ]);
      if (proj?.operating_mode) operatingMode = proj.operating_mode;
      if (proj?.fail_mode) failMode = proj.fail_mode;
    }

    return {
      operatingMode,
      failMode,
      emergencyShutdown: Number(org.emergency_shutdown) === 1,
    };
  }

  async listPolicies(orgId: string): Promise<SecurityPolicyRule[]> {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM security_policies WHERE org_id = $1 ORDER BY priority ASC, created_at DESC`,
      [orgId]
    );
    return rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      projectId: r.project_id ? String(r.project_id) : null,
      name: String(r.name),
      description: String(r.description),
      enabled: Number(r.enabled) === 1,
      domain: r.domain as SecurityPolicyRule['domain'],
      priority: Number(r.priority),
      conditionType: r.condition_type as SecurityPolicyRule['conditionType'],
      conditionConfig: JSON.parse(String(r.condition_config_json ?? '{}')),
      decision: r.decision as PolicyDecision,
      autoAction: (r.auto_action as RemediationActionType | null) ?? null,
      createdAt: String(r.created_at),
    }));
  }

  async checkActiveRestrictions(params: {
    orgId: string;
    sourceIp?: string | null;
    actorId?: string | null;
    sessionId?: string | null;
    apiKeyId?: string | null;
    toolName?: string | null;
    path?: string | null;
  }): Promise<{ restricted: boolean; decision: PolicyDecision; reason: string } | null> {
    const nowIso = new Date().toISOString();
    const active = await this.db.all<{
      id: string;
      restriction_type: string;
      target: string;
      reason: string;
    }>(
      `SELECT * FROM active_restrictions
       WHERE org_id = $1 AND active = 1 AND (expires_at IS NULL OR expires_at > $2)`,
      [params.orgId, nowIso]
    );

    for (const r of active) {
      if (r.restriction_type === 'block_ip' && params.sourceIp && r.target === params.sourceIp) {
        return { restricted: true, decision: 'BLOCK', reason: `Active IP block (${r.reason})` };
      }
      if (
        r.restriction_type === 'suspend_session' &&
        params.sessionId &&
        r.target === params.sessionId
      ) {
        return { restricted: true, decision: 'BLOCK', reason: `Suspended session (${r.reason})` };
      }
      if (
        r.restriction_type === 'restrict_api_key' &&
        params.apiKeyId &&
        r.target === params.apiKeyId
      ) {
        return { restricted: true, decision: 'BLOCK', reason: `Restricted API key (${r.reason})` };
      }
      if (
        r.restriction_type === 'restrict_agent_tool' &&
        params.toolName &&
        r.target.toLowerCase() === params.toolName.toLowerCase()
      ) {
        return {
          restricted: true,
          decision: 'BLOCK',
          reason: `AI Agent tool '${params.toolName}' restricted (${r.reason})`,
        };
      }
      if (
        r.restriction_type === 'throttle_actor' &&
        ((params.actorId && r.target === params.actorId) ||
          (params.sourceIp && r.target === params.sourceIp))
      ) {
        return {
          restricted: true,
          decision: 'THROTTLE',
          reason: `Adaptive actor throttle (${r.reason})`,
        };
      }
      if (
        (r.restriction_type === 'block_route_pattern' ||
          r.restriction_type === 'block_exposed_path') &&
        params.path &&
        params.path.startsWith(r.target)
      ) {
        return {
          restricted: true,
          decision: 'BLOCK',
          reason: `Path blocked by virtual patch (${r.reason})`,
        };
      }
    }

    return null;
  }

  async getActiveVirtualPatches(orgId: string): Promise<{
    enforceSecurityHeaders: boolean;
    sanitizeCors: boolean;
    enforceCdnOriginLock: boolean;
  }> {
    const nowIso = new Date().toISOString();
    const rows = await this.db.all<{ restriction_type: string }>(
      `SELECT restriction_type FROM active_restrictions
       WHERE org_id = $1 AND active = 1 AND (expires_at IS NULL OR expires_at > $2)
         AND restriction_type IN ('enforce_security_headers', 'sanitize_cors', 'enforce_cdn_origin_lock')`,
      [orgId, nowIso]
    );

    const set = new Set(rows.map((r) => r.restriction_type));
    return {
      enforceSecurityHeaders: set.has('enforce_security_headers'),
      sanitizeCors: set.has('sanitize_cors'),
      enforceCdnOriginLock: set.has('enforce_cdn_origin_lock'),
    };
  }

  evaluateRateLimit(params: {
    orgId: string;
    projectId: string;
    key: string;
    limitPerMinute: number;
    windowMs?: number;
  }): { exceeded: boolean; remaining: number; resetMs: number } {
    const now = Date.now();
    const windowMs = params.windowMs ?? 60_000;
    const bucketKey = `${params.orgId}:${params.projectId}:${params.key}`;

    // Memory DoS safeguard: prune expired buckets if map grows large under distributed flood
    if (this.rateBuckets.size > 5000) {
      for (const [k, b] of this.rateBuckets.entries()) {
        if (b.timestamps.every((t) => now - t >= windowMs)) {
          this.rateBuckets.delete(k);
        }
      }
    }

    const bucket = this.rateBuckets.get(bucketKey) ?? { timestamps: [] };
    bucket.timestamps = bucket.timestamps.filter((t) => now - t < windowMs);
    bucket.timestamps.push(now);
    this.rateBuckets.set(bucketKey, bucket);

    if (bucket.timestamps.length > params.limitPerMinute) {
      const oldest = bucket.timestamps[0] ?? now;
      return {
        exceeded: true,
        remaining: 0,
        resetMs: Math.max(1000, windowMs - (now - oldest)),
      };
    }

    return {
      exceeded: false,
      remaining: Math.max(0, params.limitPerMinute - bucket.timestamps.length),
      resetMs: windowMs,
    };
  }

  async evaluateGatewayDecision(params: {
    orgId: string;
    projectId: string;
    findings: DetectionFinding[];
    sourceIp: string;
    actorId?: string | null;
    sessionId?: string | null;
    apiKeyId?: string | null;
    toolName?: string | null;
    path: string;
  }): Promise<{
    decision: PolicyDecision;
    simulatedDecision: PolicyDecision;
    operatingMode: OperatingMode;
    reasons: string[];
    rateLimitRemaining: number;
    rateLimitResetMs: number;
  }> {
    const settings = await this.getEffectiveSettings(params.orgId, params.projectId);
    const reasons: string[] = [];

    if (settings.emergencyShutdown) {
      return {
        decision: 'BLOCK',
        simulatedDecision: 'BLOCK',
        operatingMode: settings.operatingMode,
        reasons: ['Organization emergency shutdown lockdown is active'],
        rateLimitRemaining: 0,
        rateLimitResetMs: 60_000,
      };
    }

    let simulatedDecision: PolicyDecision = 'ALLOW';
    const elevate = (candidate: PolicyDecision, reason: string) => {
      reasons.push(reason);
      if (DECISION_PRIORITY[candidate] > DECISION_PRIORITY[simulatedDecision]) {
        simulatedDecision = candidate;
      }
    };

    const activeHit = await this.checkActiveRestrictions({
      orgId: params.orgId,
      sourceIp: params.sourceIp,
      actorId: params.actorId,
      sessionId: params.sessionId,
      apiKeyId: params.apiKeyId,
      toolName: params.toolName,
      path: params.path,
    });
    if (activeHit) {
      elevate(activeHit.decision, activeHit.reason);
    }

    const policies = (await this.listPolicies(params.orgId)).filter(
      (p) => p.enabled && (!p.projectId || p.projectId === params.projectId)
    );
    const ratePolicy = policies.find((p) => p.conditionType === 'rate_limit');
    const baseLimit = Number(ratePolicy?.conditionConfig?.requestsPerMinute ?? 120);
    const effectiveLimit = params.findings.length > 0 ? Math.min(baseLimit, 15) : baseLimit;
    const rateResult = this.evaluateRateLimit({
      orgId: params.orgId,
      projectId: params.projectId,
      key: params.actorId ?? params.sourceIp,
      limitPerMinute: effectiveLimit,
    });
    if (rateResult.exceeded) {
      elevate(
        ratePolicy?.decision ?? 'THROTTLE',
        `Rate limit exceeded (${effectiveLimit} req/min window)`
      );
    }

    for (const f of params.findings) {
      const matchingPolicies = policies.filter(
        (p) => p.domain === 'all' || p.domain === f.domain
      );

      let matchedPolicyDecision: PolicyDecision | null = null;
      for (const p of matchingPolicies) {
        if (p.conditionType === 'threat_severity') {
          const minSev = String(p.conditionConfig.minSeverity ?? 'high') as Severity;
          if (SEVERITY_RANK[f.severity] >= SEVERITY_RANK[minSev]) {
            matchedPolicyDecision = p.decision;
            break;
          }
        }
        if (p.conditionType === 'ai_tool_restriction' && f.domain === 'ai_agent') {
          const minSev = String(p.conditionConfig.minSeverity ?? 'high') as Severity;
          if (SEVERITY_RANK[f.severity] >= SEVERITY_RANK[minSev]) {
            matchedPolicyDecision = p.decision;
            break;
          }
        }
        if (p.conditionType === 'threat_category' && p.conditionConfig.category === f.category) {
          matchedPolicyDecision = p.decision;
          break;
        }
      }

      const finalForFinding = matchedPolicyDecision ?? f.recommendedDecision;
      elevate(finalForFinding, `${f.title} [${f.severity.toUpperCase()}]`);
    }

    const simDecision = simulatedDecision as PolicyDecision;
    let actualDecision: PolicyDecision = simDecision;
    if (settings.operatingMode === 'OBSERVE') {
      actualDecision = 'ALLOW';
    } else if (settings.operatingMode === 'ASSIST' && !activeHit) {
      if (simDecision === 'BLOCK' || simDecision === 'THROTTLE') {
        const hasCritical = params.findings.some((f) => f.severity === 'critical');
        actualDecision = hasCritical ? 'BLOCK' : 'REQUIRE_APPROVAL';
      }
    }

    return {
      decision: actualDecision,
      simulatedDecision: simDecision,
      operatingMode: settings.operatingMode,
      reasons,
      rateLimitRemaining: rateResult.remaining,
      rateLimitResetMs: rateResult.resetMs,
    };
  }

  async executeOrQueueRemediation(params: {
    orgId: string;
    projectId: string;
    incidentId: string;
    title: string;
    description: string;
    domain: RemediationTask['domain'];
    actionType: RemediationActionType;
    target: string;
    targetParams?: Record<string, unknown>;
    fixPatch?: FixPatchSuggestion | null;
    actorEmail?: string | null;
  }): Promise<RemediationTask> {
    const settings = await this.getEffectiveSettings(params.orgId, params.projectId);
    const now = new Date().toISOString();
    const id = generateId('rem');

    const isReversibleAutomated =
      params.actionType !== 'manual_patch' &&
      !settings.emergencyShutdown &&
      settings.operatingMode === 'AUTONOMOUS';

    const status: RemediationTask['status'] = isReversibleAutomated
      ? 'executed'
      : params.actionType === 'manual_patch'
        ? 'proposed'
        : 'awaiting_approval';

    const requiresApproval = !isReversibleAutomated;

    await this.db.run(
      `INSERT INTO remediations (
        id, org_id, project_id, incident_id, title, description, domain, action_type,
        target, target_params_json, fix_patch_json, status, requires_approval, approved_by,
        executed_at, rolled_back_at, verified_at, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NULL, NULL, $16)`,
      [
        id,
        params.orgId,
        params.projectId,
        params.incidentId,
        params.title,
        params.description,
        params.domain,
        params.actionType,
        params.target,
        JSON.stringify(params.targetParams ?? {}),
        params.fixPatch ? JSON.stringify(params.fixPatch) : null,
        status,
        requiresApproval ? 1 : 0,
        isReversibleAutomated ? 'autonomous-engine' : null,
        isReversibleAutomated ? now : null,
        now,
      ]
    );

    if (isReversibleAutomated) {
      await this.activateRestriction({
        orgId: params.orgId,
        projectId: params.projectId,
        remediationId: id,
        restrictionType: params.actionType,
        target: params.target,
        reason: params.title,
        ttlMinutes: 60,
      });

      await this.db.run(
        `UPDATE incidents SET status = 'mitigated', updated_at = $1 WHERE id = $2 AND org_id = $3`,
        [now, params.incidentId, params.orgId]
      );

      await this.audit.record({
        orgId: params.orgId,
        actorEmail: 'autonomous-engine',
        actorRole: 'system',
        scope: 'org',
        action: `remediation.auto_executed:${params.actionType}`,
        targetType: 'remediation',
        targetId: id,
        metadata: { target: params.target, incidentId: params.incidentId },
      });
    } else if (settings.operatingMode === 'ASSIST' && params.actionType !== 'manual_patch') {
      await this.db.run(
        `UPDATE incidents SET status = 'awaiting_approval', updated_at = $1 WHERE id = $2 AND org_id = $3`,
        [now, params.incidentId, params.orgId]
      );
    }

    const task = (await this.getRemediation(params.orgId, id))!;
    securityEventBus.publish({
      type: 'remediation_updated',
      orgId: params.orgId,
      projectId: params.projectId,
      timestamp: now,
      data: task,
    });
    return task;
  }

  async approveAndExecuteRemediation(
    orgId: string,
    remediationId: string,
    approverEmail: string,
    sourceIp?: string
  ): Promise<RemediationTask> {
    const existing = await this.getRemediation(orgId, remediationId);
    if (!existing) {
      throw Object.assign(new Error('Remediation task not found'), { statusCode: 404 });
    }
    if (existing.status === 'executed' || existing.status === 'verified') {
      return existing;
    }

    const now = new Date().toISOString();
    if (existing.actionType !== 'manual_patch') {
      await this.activateRestriction({
        orgId,
        projectId: existing.projectId,
        remediationId,
        restrictionType: existing.actionType,
        target: existing.target,
        reason: existing.title,
        ttlMinutes: 120,
      });
    }

    await this.db.run(
      `UPDATE remediations
       SET status = 'executed', approved_by = $1, executed_at = $2
       WHERE id = $3 AND org_id = $4`,
      [approverEmail, now, remediationId, orgId]
    );

    await this.db.run(
      `UPDATE incidents SET status = 'mitigated', updated_at = $1 WHERE id = $2 AND org_id = $3`,
      [now, existing.incidentId, orgId]
    );

    await this.audit.record({
      orgId,
      actorEmail: approverEmail,
      scope: 'org',
      action: 'remediation.approved_and_executed',
      targetType: 'remediation',
      targetId: remediationId,
      metadata: { actionType: existing.actionType, target: existing.target },
      sourceIp,
    });

    await this.scoring.recomputeForOrg(orgId, {
      reason: `Mitigation executed for incident ${existing.incidentId}: ${existing.title}`,
      incidentId: existing.incidentId,
      remediationId,
      projectId: existing.projectId,
    });

    const updated = (await this.getRemediation(orgId, remediationId))!;
    securityEventBus.publish({
      type: 'remediation_updated',
      orgId,
      projectId: existing.projectId,
      timestamp: now,
      data: updated,
    });
    return updated;
  }

  async rollbackRemediation(
    orgId: string,
    remediationId: string,
    actorEmail: string,
    sourceIp?: string
  ): Promise<RemediationTask> {
    const existing = await this.getRemediation(orgId, remediationId);
    if (!existing) {
      throw Object.assign(new Error('Remediation task not found'), { statusCode: 404 });
    }

    const now = new Date().toISOString();
    await this.db.run(
      `UPDATE active_restrictions SET active = 0, released_at = $1
       WHERE remediation_id = $2 AND org_id = $3 AND active = 1`,
      [now, remediationId, orgId]
    );

    await this.db.run(
      `UPDATE remediations SET status = 'rolled_back', rolled_back_at = $1
       WHERE id = $2 AND org_id = $3`,
      [now, remediationId, orgId]
    );

    await this.db.run(
      `UPDATE incidents SET status = 'open', updated_at = $1 WHERE id = $2 AND org_id = $3`,
      [now, existing.incidentId, orgId]
    );

    await this.audit.record({
      orgId,
      actorEmail,
      scope: 'org',
      action: 'remediation.rolled_back',
      targetType: 'remediation',
      targetId: remediationId,
      metadata: { target: existing.target, incidentId: existing.incidentId },
      sourceIp,
    });

    await this.scoring.recomputeForOrg(orgId, {
      reason: `Mitigation rolled back for incident ${existing.incidentId}; exposure reopened`,
      incidentId: existing.incidentId,
      remediationId,
      projectId: existing.projectId,
    });

    const updated = (await this.getRemediation(orgId, remediationId))!;
    securityEventBus.publish({
      type: 'remediation_updated',
      orgId,
      projectId: existing.projectId,
      timestamp: now,
      data: updated,
    });
    return updated;
  }

  async getRemediation(orgId: string, id: string): Promise<RemediationTask | null> {
    const r = await this.db.get<Record<string, unknown>>(
      `SELECT * FROM remediations WHERE id = $1 AND org_id = $2`,
      [id, orgId]
    );
    if (!r) return null;
    return this.mapRemediationRow(r);
  }

  async listRemediations(orgId: string, limit = 100): Promise<RemediationTask[]> {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM remediations WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [orgId, limit]
    );
    return rows.map((r) => this.mapRemediationRow(r));
  }

  async listActiveRestrictions(orgId: string) {
    return this.db.all<Record<string, unknown>>(
      `SELECT * FROM active_restrictions WHERE org_id = $1 AND active = 1 ORDER BY created_at DESC`,
      [orgId]
    );
  }

  async releaseRestriction(
    orgId: string,
    restrictionId: string,
    actorEmail: string,
    sourceIp?: string
  ): Promise<void> {
    const now = new Date().toISOString();
    const res = await this.db.run(
      `UPDATE active_restrictions SET active = 0, released_at = $1 WHERE id = $2 AND org_id = $3`,
      [now, restrictionId, orgId]
    );
    if (res.changes === 0) {
      throw Object.assign(new Error('Active restriction not found'), { statusCode: 404 });
    }
    await this.audit.record({
      orgId,
      actorEmail,
      scope: 'org',
      action: 'restriction.released',
      targetType: 'active_restriction',
      targetId: restrictionId,
      sourceIp,
    });
  }

  private async activateRestriction(params: {
    orgId: string;
    projectId: string;
    remediationId: string;
    restrictionType: RemediationActionType;
    target: string;
    reason: string;
    ttlMinutes: number;
  }): Promise<void> {
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + params.ttlMinutes * 60_000).toISOString();
    await this.db.run(
      `INSERT INTO active_restrictions (
        id, org_id, project_id, remediation_id, restriction_type, target, reason,
        active, expires_at, created_at, released_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9, NULL)`,
      [
        generateId('rst'),
        params.orgId,
        params.projectId,
        params.remediationId,
        params.restrictionType,
        params.target,
        params.reason,
        expiresAt,
        now,
      ]
    );
  }

  private mapRemediationRow(r: Record<string, unknown>): RemediationTask {
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      projectId: String(r.project_id),
      incidentId: String(r.incident_id),
      title: String(r.title),
      description: String(r.description),
      domain: r.domain as RemediationTask['domain'],
      actionType: r.action_type as RemediationActionType,
      target: String(r.target),
      targetParams: JSON.parse(String(r.target_params_json ?? '{}')),
      fixPatch: r.fix_patch_json ? JSON.parse(String(r.fix_patch_json)) : null,
      status: r.status as RemediationTask['status'],
      requiresApproval: Number(r.requires_approval) === 1,
      approvedBy: r.approved_by ? String(r.approved_by) : null,
      executedAt: r.executed_at ? String(r.executed_at) : null,
      rolledBackAt: r.rolled_back_at ? String(r.rolled_back_at) : null,
      verifiedAt: r.verified_at ? String(r.verified_at) : null,
      createdAt: String(r.created_at),
    };
  }
}
