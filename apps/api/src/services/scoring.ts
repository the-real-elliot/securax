import type { DatabaseSync } from 'node:sqlite';
import type { DomainScoreBreakdown, SecurityDomain } from '@aegis/shared';
import { generateId } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';

const DOMAIN_PENALTY_BY_SEVERITY: Record<string, number> = {
  critical: 18,
  high: 10,
  medium: 5,
  low: 2,
  info: 0,
};

export class RiskScoringService {
  constructor(private readonly db: DatabaseSync) {}

  getLatestScores(orgId: string): DomainScoreBreakdown {
    const row = this.db
      .prepare(
        `SELECT * FROM security_scores WHERE org_id = ? AND project_id IS NULL
         ORDER BY calculated_at DESC LIMIT 1`
      )
      .get(orgId) as
      | {
          overall_score: number;
          website_score: number;
          api_score: number;
          backend_score: number;
          database_score: number;
          ai_score: number;
          cloud_score: number;
          cdn_score?: number;
          calculated_at: string;
        }
      | undefined;

    if (!row) {
      return {
        overallScore: 100,
        websiteScore: 100,
        apiScore: 100,
        backendScore: 100,
        databaseScore: 100,
        aiScore: 100,
        cloudScore: 100,
        cdnScore: 100,
        calculatedAt: new Date().toISOString(),
      };
    }

    return {
      overallScore: row.overall_score,
      websiteScore: row.website_score,
      apiScore: row.api_score,
      backendScore: row.backend_score,
      databaseScore: row.database_score,
      aiScore: row.ai_score,
      cloudScore: row.cloud_score,
      cdnScore: row.cdn_score ?? 100,
      calculatedAt: row.calculated_at,
    };
  }

  getScoreChanges(orgId: string, limit = 60) {
    return this.db
      .prepare(`SELECT * FROM score_changes WHERE org_id = ? ORDER BY created_at DESC LIMIT ?`)
      .all(orgId, limit);
  }

  getScoreHistory(orgId: string, limit = 40) {
    const rows = this.db
      .prepare(
        `SELECT overall_score, website_score, api_score, backend_score, database_score, ai_score, cloud_score, cdn_score, calculated_at
         FROM security_scores WHERE org_id = ? AND project_id IS NULL
         ORDER BY calculated_at DESC LIMIT ?`
      )
      .all(orgId, limit) as Array<Record<string, unknown>>;
    return rows.reverse();
  }

  recomputeForOrg(
    orgId: string,
    context: {
      reason: string;
      incidentId?: string | null;
      remediationId?: string | null;
      evidenceRef?: string | null;
      projectId?: string | null;
    }
  ): DomainScoreBreakdown {
    const previous = this.getLatestScores(orgId);

    // Compute per-domain score grounded solely in confirmed/open incidents and mitigated controls
    const incidents = this.db
      .prepare(
        `SELECT id, domain, severity, confidence, status, verification_status
         FROM incidents WHERE org_id = ?`
      )
      .all(orgId) as Array<{
      id: string;
      domain: SecurityDomain;
      severity: string;
      confidence: number;
      status: string;
      verification_status: string;
    }>;

    // Also include response effectiveness: ratio of blocked attacks vs total threats
    const gwStats = this.db
      .prepare(
        `SELECT COUNT(*) as total,
                SUM(CASE WHEN decision IN ('BLOCK', 'THROTTLE', 'CHALLENGE', 'REQUIRE_APPROVAL') THEN 1 ELSE 0 END) as enforced
         FROM gateway_requests WHERE org_id = ? AND created_at >= ?`
      )
      .get(orgId, new Date(Date.now() - 24 * 3600_000).toISOString()) as {
      total: number;
      enforced: number | null;
    };

    const domainPenalties: Record<SecurityDomain, number> = {
      website: 0,
      api: 0,
      backend: 0,
      database: 0,
      ai_agent: 0,
      cloud: 0,
      cdn_edge: 0,
    };

    for (const inc of incidents) {
      if (inc.status === 'false_positive' || inc.status === 'verified') {
        continue;
      }
      // Do not treat low-confidence uncertain indicators (<0.55) as full confirmed penalties
      const confidenceFactor = inc.confidence < 0.55 ? 0.25 : inc.confidence;
      const basePenalty = DOMAIN_PENALTY_BY_SEVERITY[inc.severity] ?? 0;

      let statusMultiplier = 1.0;
      if (inc.status === 'mitigated') statusMultiplier = 0.35;
      else if (inc.status === 'resolved') statusMultiplier = 0.15;
      else if (inc.status === 'awaiting_approval') statusMultiplier = 0.8;

      domainPenalties[inc.domain] =
        (domainPenalties[inc.domain] ?? 0) + basePenalty * confidenceFactor * statusMultiplier;
    }

    // Active restrictions bonus (capped) reflecting containment effectiveness
    const activeBlocks = (
      this.db
        .prepare(`SELECT COUNT(*) as cnt FROM active_restrictions WHERE org_id = ? AND active = 1`)
        .get(orgId) as { cnt: number }
    ).cnt;
    const containmentBonus = Math.min(4, activeBlocks > 0 || (gwStats.enforced ?? 0) > 0 ? 2 : 0);

    const clampScore = (raw: number) => Math.max(0, Math.min(100, Math.round(raw * 10) / 10));

    const websiteScore = clampScore(100 - domainPenalties.website + (domainPenalties.website > 0 ? containmentBonus * 0.5 : 0));
    const apiScore = clampScore(100 - domainPenalties.api + (domainPenalties.api > 0 ? containmentBonus * 0.5 : 0));
    const backendScore = clampScore(100 - domainPenalties.backend);
    const databaseScore = clampScore(100 - domainPenalties.database);
    const aiScore = clampScore(100 - domainPenalties.ai_agent);
    const cloudScore = clampScore(100 - domainPenalties.cloud);
    const cdnScore = clampScore(100 - domainPenalties.cdn_edge);

    const overallScore = clampScore(
      (websiteScore + apiScore + backendScore + databaseScore + aiScore + cloudScore + cdnScore) / 7
    );

    const now = new Date().toISOString();
    const updated: DomainScoreBreakdown = {
      overallScore,
      websiteScore,
      apiScore,
      backendScore,
      databaseScore,
      aiScore,
      cloudScore,
      cdnScore,
      calculatedAt: now,
    };

    const changedPairs: Array<{
      domain: SecurityDomain | 'overall';
      prev: number;
      next: number;
    }> = [
      { domain: 'overall', prev: previous.overallScore, next: updated.overallScore },
      { domain: 'website', prev: previous.websiteScore, next: updated.websiteScore },
      { domain: 'api', prev: previous.apiScore, next: updated.apiScore },
      { domain: 'backend', prev: previous.backendScore, next: updated.backendScore },
      { domain: 'database', prev: previous.databaseScore, next: updated.databaseScore },
      { domain: 'ai_agent', prev: previous.aiScore, next: updated.aiScore },
      { domain: 'cloud', prev: previous.cloudScore, next: updated.cloudScore },
      { domain: 'cdn_edge', prev: previous.cdnScore, next: updated.cdnScore },
    ];

    const hasAnyChange = changedPairs.some((p) => Math.abs(p.next - p.prev) >= 0.1);
    if (!hasAnyChange) {
      return previous;
    }

    this.db
      .prepare(
        `INSERT INTO security_scores (
          id, org_id, project_id, overall_score, website_score, api_score,
          backend_score, database_score, ai_score, cloud_score, cdn_score, calculated_at
        ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        generateId('scr'),
        orgId,
        updated.overallScore,
        updated.websiteScore,
        updated.apiScore,
        updated.backendScore,
        updated.databaseScore,
        updated.aiScore,
        updated.cloudScore,
        updated.cdnScore,
        now
      );

    const insertChange = this.db.prepare(
      `INSERT INTO score_changes (
        id, org_id, project_id, domain, previous_score, new_score, delta,
        reason, incident_id, remediation_id, evidence_ref, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    for (const pair of changedPairs) {
      const delta = Math.round((pair.next - pair.prev) * 10) / 10;
      if (Math.abs(delta) < 0.1) continue;
      insertChange.run(
        generateId('sch'),
        orgId,
        context.projectId ?? null,
        pair.domain,
        pair.prev,
        pair.next,
        delta,
        context.reason,
        context.incidentId ?? null,
        context.remediationId ?? null,
        context.evidenceRef ?? null,
        now
      );
    }

    securityEventBus.publish({
      type: 'score_updated',
      orgId,
      projectId: context.projectId ?? undefined,
      timestamp: now,
      data: updated,
    });

    return updated;
  }
}
