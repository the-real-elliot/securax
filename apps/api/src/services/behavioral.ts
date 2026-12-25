import type { NormalizedSecurityEvent } from '@aegis/shared';
import type { AegisDatabase } from '../db/database.js';
import type { RuleMatch } from './detection.js';

function computeShannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function normalizeUserAgentFamily(ua: string): string {
  const lower = ua.toLowerCase();
  if (!lower) return 'unknown';
  if (lower.includes('python-requests') || lower.includes('httpx')) return 'python-http';
  if (lower.includes('curl/')) return 'curl';
  if (lower.includes('edg/')) return 'edge';
  if (lower.includes('chrome/')) return 'chrome';
  if (lower.includes('firefox/')) return 'firefox';
  if (lower.includes('safari/') && !lower.includes('chrome/')) return 'safari';
  if (lower.includes('node') || lower.includes('undici') || lower.includes('axios')) return 'node-http';
  return lower.slice(0, 24);
}

function collectCandidateStrings(val: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 4 || val === null || val === undefined) return out;
  if (typeof val === 'string') {
    out.push(val);
    return out;
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < Math.min(val.length, 25); i++) {
      collectCandidateStrings(val[i], depth + 1, out);
    }
    return out;
  }
  if (typeof val === 'object') {
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (/^(?:authorization|password|token|prompt|retrievedchunks)$/i.test(k)) continue;
      collectCandidateStrings(v, depth + 1, out);
    }
  }
  return out;
}

export class BehavioralAnalyzer {
  constructor(private readonly db: AegisDatabase) {}

  async analyze(event: NormalizedSecurityEvent, matches: RuleMatch[]): Promise<void> {
    await this.checkRateBaselineSpike(event, matches);
    await this.checkEndpointProbing(event, matches);
    await this.checkCredentialStuffing(event, matches);
    await this.checkSessionFingerprintShift(event, matches);
    await this.checkDatabaseBaselineSpike(event, matches);
    this.checkPayloadEntropyOrSizeAnomaly(event, matches);
  }

  private async checkRateBaselineSpike(
    event: NormalizedSecurityEvent,
    matches: RuleMatch[]
  ): Promise<void> {
    if (event.sourceType !== 'gateway_request' && event.domain !== 'api' && event.domain !== 'website') {
      return;
    }
    const keyVal = event.actorId ?? event.sourceIp;
    if (!keyVal) return;

    const nowMs = Date.now();
    const oneMinAgo = new Date(nowMs - 60_000).toISOString();
    const sixtyMinAgo = new Date(nowMs - 60 * 60_000).toISOString();

    const row1m = await this.db.get<{ cnt: number }>(
      `SELECT COUNT(*)::int as cnt FROM security_events
       WHERE org_id = $1 AND (actor_id = $2 OR source_ip = $2) AND timestamp >= $3`,
      [event.orgId, keyVal, oneMinAgo]
    );
    const count1m = (row1m?.cnt ?? 0) + 1;
    if (count1m < 12) return;

    const row60m = await this.db.get<{ cnt: number }>(
      `SELECT COUNT(*)::int as cnt FROM security_events
       WHERE org_id = $1 AND (actor_id = $2 OR source_ip = $2)
         AND timestamp >= $3 AND timestamp < $4`,
      [event.orgId, keyVal, sixtyMinAgo, oneMinAgo]
    );
    const priorTotal = row60m?.cnt ?? 0;
    const baselinePerMin = priorTotal / 59;

    const isSpike =
      (baselinePerMin <= 0.25 && count1m >= 18) ||
      (baselinePerMin > 0.25 && count1m >= baselinePerMin * 3.5);

    if (isSpike) {
      matches.push({
        ruleId: 'BEHAV_RATE_SPIKE_001',
        domain: 'api',
        category: 'behavioral_rate_anomaly',
        title: `Behavioral Anomaly: traffic spike (${count1m} req/min vs ${baselinePerMin.toFixed(2)} baseline/min)`,
        severity: 'high',
        confidence: 0.87,
        mitreTactic: 'Impact / Network Denial of Service (T1498)',
        owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
        recommendedDecision: 'THROTTLE',
        recommendedAction: 'throttle_actor',
        evidence: {
          actorOrIp: keyVal,
          requestsLast1m: count1m,
          baselinePerMin: Math.round(baselinePerMin * 100) / 100,
        },
      });
    }
  }

  private async checkEndpointProbing(
    event: NormalizedSecurityEvent,
    matches: RuleMatch[]
  ): Promise<void> {
    const isProbeFailure =
      event.outcome === 'failure' ||
      event.outcome === 'blocked' ||
      (event.statusCode !== null && [401, 403, 404, 405].includes(event.statusCode));
    if (!isProbeFailure || (!event.sourceIp && !event.actorId)) return;

    const since = new Date(Date.now() - 3 * 60_000).toISOString();
    const keyVal = event.sourceIp ?? event.actorId!;
    const rows = await this.db.all<{ path: string | null }>(
      `SELECT DISTINCT path FROM security_events
       WHERE org_id = $1 AND (source_ip = $2 OR actor_id = $2)
         AND timestamp >= $3
         AND (outcome IN ('failure', 'blocked') OR status_code IN (401, 403, 404, 405))`,
      [event.orgId, keyVal, since]
    );

    const distinctPaths = new Set(
      rows.map((r) => (r.path ?? '').split('?')[0]).filter(Boolean)
    );
    if (event.path) distinctPaths.add(event.path.split('?')[0]);

    if (distinctPaths.size >= 4) {
      matches.push({
        ruleId: 'BEHAV_ENDPOINT_PROBING_001',
        domain: 'api',
        category: 'behavioral_endpoint_probing',
        title: `Behavioral Anomaly: progressive endpoint probing (${distinctPaths.size} paths failing in 3m)`,
        severity: 'high',
        confidence: 0.89,
        mitreTactic: 'Reconnaissance / Wordlist Scanning (T1595.003)',
        owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
        recommendedDecision: 'CHALLENGE',
        recommendedAction: 'throttle_actor',
        evidence: {
          actorOrIp: keyVal,
          distinctProbedPaths: Array.from(distinctPaths).slice(0, 12),
          windowMinutes: 3,
        },
      });
    }
  }

  private async checkCredentialStuffing(
    event: NormalizedSecurityEvent,
    matches: RuleMatch[]
  ): Promise<void> {
    const isAuthFailure =
      (event.sourceType === 'auth_log' || /login|signin|auth/i.test(event.action)) &&
      event.outcome === 'failure' &&
      Boolean(event.sourceIp);
    if (!isAuthFailure || !event.sourceIp) return;

    const since = new Date(Date.now() - 5 * 60_000).toISOString();
    const rows = await this.db.all<{ actor_id: string | null }>(
      `SELECT DISTINCT actor_id FROM security_events
       WHERE org_id = $1 AND source_ip = $2 AND outcome = 'failure'
         AND actor_id IS NOT NULL AND timestamp >= $3`,
      [event.orgId, event.sourceIp, since]
    );

    const distinctAccounts = new Set(rows.map((r) => r.actor_id).filter(Boolean) as string[]);
    if (event.actorId) distinctAccounts.add(event.actorId);

    if (distinctAccounts.size >= 4) {
      matches.push({
        ruleId: 'BEHAV_CREDENTIAL_STUFFING_001',
        domain: 'website',
        category: 'behavioral_credential_stuffing',
        title: `Behavioral Anomaly: credential stuffing across ${distinctAccounts.size} accounts from ${event.sourceIp}`,
        severity: 'critical',
        confidence: 0.92,
        mitreTactic: 'Credential Access / Credential Stuffing (T1110.004)',
        owaspCategory: 'OWASP A07:2021 Identification and Authentication Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: {
          sourceIp: event.sourceIp,
          distinctTargetAccounts: distinctAccounts.size,
        },
      });
    }
  }

  private async checkSessionFingerprintShift(
    event: NormalizedSecurityEvent,
    matches: RuleMatch[]
  ): Promise<void> {
    if (!event.sessionId) return;
    const currentUa = String(event.attributes.userAgent ?? '');
    if (!currentUa && !event.sourceIp) return;

    const since = new Date(Date.now() - 15 * 60_000).toISOString();
    const rows = await this.db.all<{ source_ip: string | null; attributes_json: string }>(
      `SELECT source_ip, attributes_json FROM security_events
       WHERE org_id = $1 AND session_id = $2 AND timestamp >= $3 AND id != $4
       ORDER BY timestamp DESC LIMIT 15`,
      [event.orgId, event.sessionId, since, event.id]
    );

    const currentFamily = normalizeUserAgentFamily(currentUa);
    for (const row of rows) {
      let prevUa = '';
      try {
        const parsed = JSON.parse(row.attributes_json || '{}') as { userAgent?: unknown };
        prevUa = typeof parsed.userAgent === 'string' ? parsed.userAgent : '';
      } catch {
        // ignore invalid JSON
      }
      const prevFamily = normalizeUserAgentFamily(prevUa);
      const ipChanged = Boolean(event.sourceIp && row.source_ip && row.source_ip !== event.sourceIp);
      const uaChanged =
        prevFamily !== 'unknown' && currentFamily !== 'unknown' && prevFamily !== currentFamily;

      if (ipChanged && uaChanged) {
        matches.push({
          ruleId: 'BEHAV_SESSION_FINGERPRINT_SHIFT_001',
          domain: 'website',
          category: 'behavioral_session_anomaly',
          title: `Behavioral Anomaly: session IP & User-Agent fingerprint changed (${prevFamily} -> ${currentFamily})`,
          severity: 'critical',
          confidence: 0.93,
          mitreTactic: 'Credential Access / Steal Web Session Cookie (T1539)',
          owaspCategory: 'OWASP A07:2021 Identification and Authentication Failures',
          recommendedDecision: 'BLOCK',
          recommendedAction: 'suspend_session',
          evidence: {
            sessionId: event.sessionId,
            previousIp: row.source_ip,
            currentIp: event.sourceIp,
            previousUaFamily: prevFamily,
            currentUaFamily: currentFamily,
          },
        });
        break;
      }
    }
  }

  private async checkDatabaseBaselineSpike(
    event: NormalizedSecurityEvent,
    matches: RuleMatch[]
  ): Promise<void> {
    if (event.domain !== 'database' && event.sourceType !== 'database_audit') return;
    const rowsRead = Number(event.attributes.rowsRead ?? event.attributes.rowCount ?? 0);
    // >= 5000 is already captured deterministically by DB_DATA_EXFIL_001; behavioral catches sudden spikes < 5000 too
    if (!Number.isFinite(rowsRead) || rowsRead < 500) return;

    const actorKey = event.actorId ?? event.serviceName;
    const since = new Date(Date.now() - 24 * 3600_000).toISOString();
    const priorRows = await this.db.all<{ attributes_json: string }>(
      `SELECT attributes_json FROM security_events
       WHERE org_id = $1 AND domain = 'database'
         AND (actor_id = $2 OR service_name = $2)
         AND id != $3 AND timestamp >= $4
       ORDER BY timestamp DESC LIMIT 40`,
      [event.orgId, actorKey, event.id, since]
    );

    const priorCounts: number[] = [];
    for (const r of priorRows) {
      try {
        const parsed = JSON.parse(r.attributes_json || '{}') as Record<string, unknown>;
        const n = Number(parsed.rowsRead ?? parsed.rowCount ?? 0);
        if (Number.isFinite(n) && n > 0) priorCounts.push(n);
      } catch {
        // ignore
      }
    }

    if (priorCounts.length >= 2) {
      const avg = priorCounts.reduce((a, b) => a + b, 0) / priorCounts.length;
      if (avg > 0 && rowsRead >= avg * 5) {
        matches.push({
          ruleId: 'BEHAV_DB_BASELINE_SPIKE_001',
          domain: 'database',
          category: 'behavioral_db_anomaly',
          title: `Behavioral Anomaly: DB read volume (${rowsRead} rows) is ${(rowsRead / avg).toFixed(1)}x historical baseline`,
          severity: 'high',
          confidence: 0.88,
          mitreTactic: 'Collection / Automated Collection (T1005)',
          owaspCategory: 'OWASP A01:2021 Broken Access Control',
          recommendedDecision: 'REQUIRE_APPROVAL',
          recommendedAction: 'restrict_api_key',
          evidence: {
            actorKey,
            rowsRead,
            baselineAverage: Math.round(avg * 10) / 10,
            sampleSize: priorCounts.length,
          },
        });
      }
    }
  }

  private checkPayloadEntropyOrSizeAnomaly(
    event: NormalizedSecurityEvent,
    matches: RuleMatch[]
  ): void {
    if (event.sourceType !== 'gateway_request') return;
    const bodyText =
      event.attributes.body !== undefined ? JSON.stringify(event.attributes.body) : '';
    if (bodyText.length >= 65_536) {
      matches.push({
        ruleId: 'BEHAV_PAYLOAD_ENTROPY_001',
        domain: 'api',
        category: 'behavioral_payload_anomaly',
        title: `Behavioral Anomaly: oversized payload spike (${bodyText.length} bytes)`,
        severity: 'medium',
        confidence: 0.83,
        mitreTactic: 'Defense Evasion / Obfuscated Files (T1027)',
        owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
        recommendedDecision: 'CHALLENGE',
        recommendedAction: 'throttle_actor',
        evidence: { bodyBytes: bodyText.length, path: event.path },
      });
      return;
    }

    const candidates = [
      ...collectCandidateStrings(event.attributes.body),
      ...(event.path?.includes('?') ? event.path.split('?')[1].split('&') : []),
    ];

    for (const raw of candidates) {
      const val = raw.includes('=') ? raw.split('=').slice(1).join('=') : raw;
      if (val.length < 140) continue;
      // Exclude normal whitespace-heavy natural English prose or valid hex hashes <= 128 chars
      if (/\s{1,}/.test(val) && (val.match(/\s/g)?.length ?? 0) >= val.length / 10) continue;
      const entropy = computeShannonEntropy(val);
      if (entropy >= 4.75) {
        matches.push({
          ruleId: 'BEHAV_PAYLOAD_ENTROPY_001',
          domain: 'api',
          category: 'behavioral_payload_anomaly',
          title: `Behavioral Anomaly: high-entropy opaque payload token (${entropy.toFixed(2)} bits/char)`,
          severity: 'medium',
          confidence: 0.81,
          mitreTactic: 'Defense Evasion / Obfuscated Files (T1027)',
          owaspCategory: 'OWASP A03:2021 Injection',
          recommendedDecision: 'CHALLENGE',
          recommendedAction: 'throttle_actor',
          evidence: {
            entropy: Math.round(entropy * 100) / 100,
            sampleLength: val.length,
            path: event.path,
          },
        });
        break;
      }
    }
  }
}
