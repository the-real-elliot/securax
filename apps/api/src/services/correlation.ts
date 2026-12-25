import type { NormalizedSecurityEvent } from '@aegis/shared';
import type { AegisDatabase } from '../db/database.js';
import type { RuleMatch } from './detection.js';

const RECON_RULES = new Set([
  'API_BOT_SCANNER_001',
  'BEHAV_ENDPOINT_PROBING_001',
  'API_SHADOW_ENDPOINT',
  'BE_DEBUG_EXPOSURE_001',
]);

const EXPLOIT_RULES = new Set([
  'WEB_SQLI_001',
  'WEB_CMDI_001',
  'WEB_XSS_001',
  'WEB_SSRF_001',
  'WEB_TRAVERSAL_001',
  'WEB_XXE_001',
  'WEB_SSTI_001',
  'WEB_PROTO_DESER_001',
  'BE_JNDI_RCE_001',
]);

const CRED_ATTACK_RULES = new Set([
  'WEB_AUTH_BRUTEFORCE',
  'BEHAV_CREDENTIAL_STUFFING_001',
]);

const ACCOUNT_ABUSE_RULES = new Set([
  'WEB_SESSION_HIJACK_001',
  'BEHAV_SESSION_FINGERPRINT_SHIFT_001',
  'API_BOLA_OWNER_MISMATCH',
  'API_BOLA_ENUM_001',
  'API_BFLA_001',
  'API_AUTHZ_HEADER_SPOOF',
  'API_MASS_ASSIGNMENT_001',
  'BE_PRIVESC_001',
]);

const AI_HIJACK_RULES = new Set([
  'AI_PROMPT_INJ_001',
  'AI_INDIRECT_INJ_RAG_001',
  'AI_JAILBREAK_001',
  'AI_SYS_PROMPT_EXTRACT_001',
]);

const AI_OR_DATA_IMPACT_RULES = new Set([
  'AI_TOOL_MISUSE_001',
  'AI_UNSAFE_ACTION_001',
  'AI_CROSS_TENANT_LEAK_001',
  'DB_DATA_EXFIL_001',
  'BEHAV_DB_BASELINE_SPIKE_001',
  'BE_SECRET_LEAK_001',
]);

const BOUNDARY_PIVOT_RULES = new Set([
  'WEB_SSRF_001',
  'CDN_ORIGIN_BYPASS_001',
  'CDN_CACHE_POISON_001',
]);

const CLOUD_OR_EXFIL_RULES = new Set([
  'CLD_IAM_WILDCARD_001',
  'CLD_PUBLIC_STORAGE_001',
  'CLD_SUSPICIOUS_CONFIG_001',
  'CLD_IMDSV1_TRUST_001',
  'BE_SECRET_LEAK_001',
  'DB_DATA_EXFIL_001',
]);

export class MultiEventCorrelator {
  constructor(private readonly db: AegisDatabase) {}

  async correlate(event: NormalizedSecurityEvent, currentMatches: RuleMatch[]): Promise<void> {
    if (!event.sourceIp && !event.actorId && !event.sessionId && !event.traceId) {
      return;
    }

    const sinceIso = new Date(Date.now() - 15 * 60_000).toISOString();
    const priorRows = await this.db.all<{
      finding_id: string;
      rule_id: string;
      event_id: string;
      domain: string;
      detected_at: string;
    }>(
      `SELECT f.id as finding_id, f.rule_id, f.event_id, f.domain, f.detected_at
       FROM detection_findings f
       JOIN security_events e ON e.id = f.event_id
       WHERE f.org_id = $1 AND f.detected_at >= $2 AND f.event_id != $3
         AND (
           (e.source_ip IS NOT NULL AND e.source_ip = $4)
           OR (e.actor_id IS NOT NULL AND e.actor_id = $5)
           OR (e.session_id IS NOT NULL AND e.session_id = $6)
           OR (e.trace_id IS NOT NULL AND e.trace_id = $7)
         )
       ORDER BY f.detected_at DESC LIMIT 30`,
      [
        event.orgId,
        sinceIso,
        event.id,
        event.sourceIp ?? '__none__',
        event.actorId ?? '__none__',
        event.sessionId ?? '__none__',
        event.traceId ?? '__none__',
      ]
    );

    const priorRuleIds = new Set(priorRows.map((r) => r.rule_id));
    const currentRuleIds = new Set(currentMatches.map((m) => m.ruleId));

    const matchStagePair = (stageA: Set<string>, stageB: Set<string>): boolean => {
      const currentInB = Array.from(currentRuleIds).some((r) => stageB.has(r));
      const priorInA = Array.from(priorRuleIds).some((r) => stageA.has(r));
      const currentInA = Array.from(currentRuleIds).some((r) => stageA.has(r));
      const priorInB = Array.from(priorRuleIds).some((r) => stageB.has(r));
      return (currentInB && priorInA) || (currentInA && priorInB);
    };

    const correlatedEventIds = Array.from(new Set(priorRows.map((r) => r.event_id))).slice(0, 12);

    // 1. Reconnaissance -> Active Exploitation Kill Chain
    if (matchStagePair(RECON_RULES, EXPLOIT_RULES)) {
      currentMatches.push({
        ruleId: 'CORR_RECON_TO_EXPLOIT_001',
        domain: 'api',
        category: 'correlated_kill_chain',
        title: 'Multi-Stage Threat: Reconnaissance Probing escalated to Active Exploitation',
        severity: 'critical',
        confidence: 0.97,
        mitreTactic: 'Multi-Stage Kill Chain: Reconnaissance (TA0043) -> Initial Access / Execution (TA0001/TA0002)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: {
          killChainStages: ['Reconnaissance/Probing', 'Active Exploit Attempt'],
          priorRuleIds: Array.from(priorRuleIds).filter((r) => RECON_RULES.has(r) || EXPLOIT_RULES.has(r)),
          currentRuleIds: Array.from(currentRuleIds),
          correlatedEventIds,
          sourceIp: event.sourceIp,
          actorId: event.actorId,
        },
      });
    }

    // 2. Credential Brute-Force / Stuffing -> Account Takeover / BOLA / Privilege Escalation
    if (matchStagePair(CRED_ATTACK_RULES, ACCOUNT_ABUSE_RULES)) {
      currentMatches.push({
        ruleId: 'CORR_CRED_TO_TAKEOVER_001',
        domain: 'website',
        category: 'correlated_account_takeover',
        title: 'Multi-Stage Threat: Brute-Force / Stuffing followed by Session Hijack or AuthZ Bypass',
        severity: 'critical',
        confidence: 0.97,
        mitreTactic: 'Multi-Stage Kill Chain: Credential Access (TA0006) -> Privilege Escalation (TA0004)',
        owaspCategory: 'OWASP A07:2021 Identification and Authentication Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: {
          killChainStages: ['Credential Attack', 'Session Hijack / Access Bypass'],
          priorRuleIds: Array.from(priorRuleIds),
          currentRuleIds: Array.from(currentRuleIds),
          correlatedEventIds,
        },
      });
    }

    // 3. AI Prompt Injection / RAG Poisoning -> Unauthorized Tool Call / Data Exfiltration (across turns OR single trace)
    const sameTurnAiChain =
      Array.from(currentRuleIds).some((r) => AI_HIJACK_RULES.has(r)) &&
      Array.from(currentRuleIds).some((r) => AI_OR_DATA_IMPACT_RULES.has(r));
    if (sameTurnAiChain || matchStagePair(AI_HIJACK_RULES, AI_OR_DATA_IMPACT_RULES)) {
      currentMatches.push({
        ruleId: 'CORR_AI_HIJACK_TO_EXFIL_001',
        domain: 'ai_agent',
        category: 'correlated_ai_compromise',
        title: 'Multi-Stage Threat: AI Prompt Injection / RAG Poisoning chained to Tool or Data Exfiltration',
        severity: 'critical',
        confidence: 0.98,
        mitreTactic: 'Multi-Stage AI Kill Chain: AML.T0051 Prompt Injection -> AML.T0048 Exfiltration',
        owaspCategory: 'OWASP LLM01:2025 + LLM06:2025 Excessive Agency',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_agent_tool',
        evidence: {
          killChainStages: ['Prompt Injection / RAG Poisoning', 'Dangerous Tool / Bulk Data Access'],
          priorRuleIds: Array.from(priorRuleIds),
          currentRuleIds: Array.from(currentRuleIds),
          correlatedEventIds,
          traceId: event.traceId,
        },
      });
    }

    // 4. SSRF / CDN Bypass -> Cloud / Secret / Database Pivot
    if (matchStagePair(BOUNDARY_PIVOT_RULES, CLOUD_OR_EXFIL_RULES)) {
      currentMatches.push({
        ruleId: 'CORR_SSRF_TO_CLOUD_EXFIL_001',
        domain: 'cloud',
        category: 'correlated_cloud_pivot',
        title: 'Multi-Stage Threat: Boundary SSRF/CDN Bypass correlated with Cloud or Secret Exposure',
        severity: 'critical',
        confidence: 0.96,
        mitreTactic: 'Multi-Stage Cloud Pivot: Initial Access (TA0001) -> Credential Access / Exfiltration (TA0006/TA0010)',
        owaspCategory: 'OWASP A10:2021 SSRF',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: {
          killChainStages: ['Perimeter SSRF / Edge Bypass', 'Cloud IAM / Secret / Bulk Read Impact'],
          priorRuleIds: Array.from(priorRuleIds),
          currentRuleIds: Array.from(currentRuleIds),
          correlatedEventIds,
          traceId: event.traceId,
        },
      });
    }
  }
}
