import type {
  DetectionFinding,
  EventSourceType,
  NormalizedSecurityEvent,
  SecurityDomain,
} from '@aegis/shared';
import type { AegisDatabase } from '../db/database.js';
import { generateId } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import type { CentralAiSecurityAnalyst } from './analyst.js';
import { detectPromptInjectionMarkers, DetectionEngine } from './detection.js';
import type { BackgroundJobQueue } from './queue.js';

function inferDomain(sourceType: EventSourceType, explicit?: SecurityDomain): SecurityDomain {
  if (explicit) return explicit;
  switch (sourceType) {
    case 'website_log':
    case 'gateway_request':
    case 'gateway_response':
      return 'website';
    case 'api_gateway_log':
      return 'api';
    case 'backend_log':
    case 'auth_log':
    case 'opentelemetry':
    case 'vulnerability_scan':
      return 'backend';
    case 'database_audit':
      return 'database';
    case 'ai_agent_log':
      return 'ai_agent';
    case 'cdn_edge_log':
    case 'dns_tls_audit':
      return 'cdn_edge';
    case 'cloud_audit':
    case 'network_telemetry':
    case 'infra_config':
      return 'cloud';
  }
}

export interface IngestTelemetryItemInput {
  projectId?: string;
  assetId?: string | null;
  sourceType: EventSourceType;
  domain?: SecurityDomain;
  serviceName?: string;
  actorId?: string | null;
  actorType?: NormalizedSecurityEvent['actorType'];
  sessionId?: string | null;
  sourceIp?: string | null;
  resourceId?: string | null;
  traceId?: string | null;
  method?: string | null;
  path?: string | null;
  statusCode?: number | null;
  action: string;
  outcome?: NormalizedSecurityEvent['outcome'];
  rawSummary?: string;
  attributes?: Record<string, unknown>;
  timestamp?: string;
}

export class TelemetryService {
  constructor(
    private readonly db: AegisDatabase,
    private readonly detection: DetectionEngine,
    private readonly analyst: CentralAiSecurityAnalyst,
    private readonly queue: BackgroundJobQueue
  ) {}

  async resolveProjectId(
    orgId: string,
    explicitProjectId?: string | null,
    scopedProjectId?: string | null
  ): Promise<string> {
    if (scopedProjectId && explicitProjectId && explicitProjectId !== scopedProjectId) {
      throw Object.assign(
        new Error('API key is restricted to a single project and cannot access another project'),
        { statusCode: 403 }
      );
    }
    const targetProjectId = scopedProjectId ?? explicitProjectId;
    if (targetProjectId) {
      const proj = await this.db.get<{ id: string }>(
        `SELECT id FROM projects WHERE id = $1 AND org_id = $2`,
        [targetProjectId, orgId]
      );
      if (!proj) {
        throw Object.assign(new Error('Project not found in organization'), { statusCode: 404 });
      }
      return proj.id;
    }

    const first = await this.db.get<{ id: string }>(
      `SELECT id FROM projects WHERE org_id = $1 ORDER BY created_at ASC LIMIT 1`,
      [orgId]
    );
    if (!first) {
      throw Object.assign(new Error('No project registered for organization'), { statusCode: 404 });
    }
    return first.id;
  }

  async ingestEvents(
    orgId: string,
    defaultProjectId: string | undefined,
    items: IngestTelemetryItemInput[],
    options: { syncAnalyze?: boolean } = {}
  ): Promise<{
    accepted: number;
    eventIds: string[];
    findings: DetectionFinding[];
  }> {
    const now = new Date().toISOString();
    const eventIds: string[] = [];
    const allFindings: DetectionFinding[] = [];

    for (const item of items) {
      const projectId = await this.resolveProjectId(orgId, item.projectId ?? defaultProjectId);
      const domain = inferDomain(item.sourceType, item.domain);
      const serviceName = item.serviceName || 'unknown-service';

      let assetId = item.assetId ?? null;
      if (!assetId) {
        const matchedAsset = await this.db.get<{ id: string }>(
          `SELECT id FROM assets WHERE org_id = $1 AND project_id = $2 AND (identifier = $3 OR name = $4) LIMIT 1`,
          [orgId, projectId, serviceName, serviceName]
        );
        assetId = matchedAsset?.id ?? null;
      }
      if (assetId) {
        await this.db.run(
          `UPDATE assets SET last_seen_at = $1 WHERE id = $2 AND org_id = $3`,
          [now, assetId, orgId]
        );
      }

      const rawCombined = `${item.rawSummary ?? ''} ${JSON.stringify(item.attributes ?? {})}`;
      const promptInjectionSanitized = detectPromptInjectionMarkers(rawCombined);

      const event: NormalizedSecurityEvent = {
        id: generateId('evt'),
        orgId,
        projectId,
        assetId,
        sourceType: item.sourceType,
        domain,
        serviceName,
        actorId: item.actorId ?? null,
        actorType: item.actorType ?? 'service',
        sessionId: item.sessionId ?? null,
        sourceIp: item.sourceIp ?? null,
        resourceId: item.resourceId ?? null,
        traceId: item.traceId ?? null,
        method: item.method ?? null,
        path: item.path ?? null,
        statusCode: item.statusCode ?? null,
        action: item.action,
        outcome: item.outcome ?? 'unknown',
        rawSummary: item.rawSummary ?? item.action,
        attributes: item.attributes ?? {},
        promptInjectionSanitized,
        timestamp: item.timestamp ?? now,
        ingestedAt: now,
      };

      await this.db.run(
        `INSERT INTO security_events (
          id, org_id, project_id, asset_id, source_type, domain, service_name,
          actor_id, actor_type, session_id, source_ip, resource_id, trace_id,
          method, path, status_code, action, outcome, raw_summary, attributes_json,
          prompt_injection_sanitized, timestamp, ingested_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)`,
        [
          event.id,
          event.orgId,
          event.projectId,
          event.assetId,
          event.sourceType,
          event.domain,
          event.serviceName,
          event.actorId,
          event.actorType,
          event.sessionId,
          event.sourceIp,
          event.resourceId,
          event.traceId,
          event.method,
          event.path,
          event.statusCode,
          event.action,
          event.outcome,
          event.rawSummary,
          JSON.stringify(event.attributes),
          event.promptInjectionSanitized ? 1 : 0,
          event.timestamp,
          event.ingestedAt,
        ]
      );

      eventIds.push(event.id);
      securityEventBus.publish({
        type: 'telemetry_event',
        orgId,
        projectId,
        timestamp: now,
        data: event,
      });

      const projRow = await this.db.get<{ registered_routes_json: string }>(
        `SELECT registered_routes_json FROM projects WHERE id = $1 AND org_id = $2`,
        [projectId, orgId]
      );
      const registeredRoutes = projRow
        ? (JSON.parse(projRow.registered_routes_json) as string[])
        : [];

      const findings = await this.detection.analyzeEvent(event, { registeredRoutes });
      allFindings.push(...findings);

      for (const f of findings) {
        securityEventBus.publish({
          type: 'detection_finding',
          orgId,
          projectId,
          timestamp: now,
          data: f,
        });
      }

      if (findings.length > 0 && assetId) {
        const hasCritical = findings.some((f) => f.severity === 'critical');
        await this.db.run(
          `UPDATE assets SET status = $1 WHERE id = $2 AND org_id = $3`,
          [hasCritical ? 'critical' : 'at_risk', assetId, orgId]
        );
      }

      if (options.syncAnalyze) {
        await this.analyst.investigateFindings({ event, findings });
      } else {
        await this.queue.enqueue(orgId, 'investigate_event', {
          event,
          findings,
        });
      }
    }

    return {
      accepted: eventIds.length,
      eventIds,
      findings: allFindings,
    };
  }

  normalizeOtelPayload(payload: Record<string, unknown>): IngestTelemetryItemInput[] {
    const out: IngestTelemetryItemInput[] = [];

    const resourceSpans = (payload.resourceSpans as Array<Record<string, unknown>>) ?? [];
    for (const rs of resourceSpans) {
      const resourceAttrs = this.otelAttrsToMap(
        ((rs.resource as Record<string, unknown>)?.attributes as Array<Record<string, unknown>>) ?? []
      );
      const serviceName = String(resourceAttrs['service.name'] ?? 'otel-service');
      const scopeSpans = (rs.scopeSpans as Array<Record<string, unknown>>) ?? [];
      for (const ss of scopeSpans) {
        const spans = (ss.spans as Array<Record<string, unknown>>) ?? [];
        for (const span of spans) {
          const attrs = {
            ...resourceAttrs,
            ...this.otelAttrsToMap((span.attributes as Array<Record<string, unknown>>) ?? []),
          };
          const status = span.status as Record<string, unknown> | undefined;
          const isError = status?.code === 2 || status?.code === 'STATUS_CODE_ERROR';
          out.push({
            sourceType: 'opentelemetry',
            domain: attrs['gen_ai.system'] ? 'ai_agent' : attrs['db.system'] ? 'database' : 'backend',
            serviceName,
            traceId: typeof span.traceId === 'string' ? span.traceId : null,
            actorId: typeof attrs['enduser.id'] === 'string' ? attrs['enduser.id'] : null,
            sourceIp: typeof attrs['net.peer.ip'] === 'string' ? attrs['net.peer.ip'] : null,
            method: typeof attrs['http.method'] === 'string' ? attrs['http.method'] : null,
            path: typeof attrs['http.target'] === 'string' ? attrs['http.target'] : null,
            statusCode:
              typeof attrs['http.status_code'] === 'number' ? attrs['http.status_code'] : null,
            action: String(span.name ?? 'otel.span'),
            outcome: isError ? 'failure' : 'success',
            rawSummary: `${serviceName} span ${String(span.name ?? '')} ${JSON.stringify(attrs).slice(0, 400)}`,
            attributes: attrs,
          });
        }
      }
    }

    const resourceLogs = (payload.resourceLogs as Array<Record<string, unknown>>) ?? [];
    for (const rl of resourceLogs) {
      const resourceAttrs = this.otelAttrsToMap(
        ((rl.resource as Record<string, unknown>)?.attributes as Array<Record<string, unknown>>) ?? []
      );
      const serviceName = String(resourceAttrs['service.name'] ?? 'otel-logger');
      const scopeLogs = (rl.scopeLogs as Array<Record<string, unknown>>) ?? [];
      for (const sl of scopeLogs) {
        const records = (sl.logRecords as Array<Record<string, unknown>>) ?? [];
        for (const rec of records) {
          const attrs = {
            ...resourceAttrs,
            ...this.otelAttrsToMap((rec.attributes as Array<Record<string, unknown>>) ?? []),
          };
          const bodyVal =
            (rec.body as Record<string, unknown>)?.stringValue ?? JSON.stringify(rec.body ?? '');
          out.push({
            sourceType: 'opentelemetry',
            domain: 'backend',
            serviceName,
            traceId: typeof rec.traceId === 'string' ? rec.traceId : null,
            action: String(rec.severityText ?? 'otel.log'),
            outcome: /ERR|FATAL|CRITICAL/i.test(String(rec.severityText ?? ''))
              ? 'failure'
              : 'unknown',
            rawSummary: String(bodyVal),
            attributes: attrs,
          });
        }
      }
    }

    return out;
  }

  private otelAttrsToMap(attrs: Array<Record<string, unknown>>): Record<string, unknown> {
    const map: Record<string, unknown> = {};
    for (const a of attrs) {
      const key = String(a.key ?? '');
      const v = (a.value ?? {}) as Record<string, unknown>;
      if (!key) continue;
      map[key] =
        v.stringValue ?? v.intValue ?? v.doubleValue ?? v.boolValue ?? v.arrayValue ?? null;
    }
    return map;
  }

  async listEvents(orgId: string, filters: { domain?: string; limit?: number } = {}) {
    const limit = Math.min(200, filters.limit ?? 80);
    const rows = filters.domain
      ? await this.db.all<Record<string, unknown>>(
          `SELECT * FROM security_events WHERE org_id = $1 AND domain = $2 ORDER BY timestamp DESC LIMIT $3`,
          [orgId, filters.domain, limit]
        )
      : await this.db.all<Record<string, unknown>>(
          `SELECT * FROM security_events WHERE org_id = $1 ORDER BY timestamp DESC LIMIT $2`,
          [orgId, limit]
        );
    return rows.map((r) => ({
      ...r,
      attributes: JSON.parse(String(r.attributes_json ?? '{}')),
      promptInjectionSanitized: Number(r.prompt_injection_sanitized) === 1,
    }));
  }

  async listFindings(orgId: string, limit = 100) {
    const safeLimit = Math.min(500, Math.max(1, Math.floor(limit)));
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM detection_findings WHERE org_id = $1 ORDER BY detected_at DESC LIMIT $2`,
      [orgId, safeLimit]
    );
    return rows.map((r) => ({
      ...r,
      ruleId: String(r.rule_id),
      orgId: String(r.org_id),
      projectId: String(r.project_id),
      eventId: String(r.event_id),
      detectedAt: String(r.detected_at),
      evidence: JSON.parse(String(r.evidence_json ?? '{}')),
    }));
  }

  async getTimeSeriesMetrics(orgId: string, bucketMinutes = 60, hours = 24) {
    const safeMinutes = Math.max(1, Math.min(1440, Math.floor(bucketMinutes)));
    const safeHours = Math.max(1, Math.min(720, Math.floor(hours)));
    const sinceIso = new Date(Date.now() - safeHours * 3600_000).toISOString();

    const bucketExprEvents = this.db.timescaledbEnabled
      ? `time_bucket('${safeMinutes} minutes', timestamp)`
      : `date_trunc('hour', timestamp)`;
    const bucketExprGw = this.db.timescaledbEnabled
      ? `time_bucket('${safeMinutes} minutes', created_at)`
      : `date_trunc('hour', created_at)`;

    const eventBuckets = await this.db.all<{
      bucket: string;
      total_events: number;
      blocked_or_failed: number;
    }>(
      `SELECT ${bucketExprEvents} as bucket,
              COUNT(*)::int as total_events,
              COALESCE(SUM(CASE WHEN outcome IN ('blocked', 'failure', 'throttled') THEN 1 ELSE 0 END), 0)::int as blocked_or_failed
       FROM security_events
       WHERE org_id = $1 AND timestamp >= $2
       GROUP BY bucket
       ORDER BY bucket DESC`,
      [orgId, sinceIso]
    );

    const gatewayBuckets = await this.db.all<{
      bucket: string;
      total_requests: number;
      enforced_requests: number;
      avg_latency_ms: number;
    }>(
      `SELECT ${bucketExprGw} as bucket,
              COUNT(*)::int as total_requests,
              COALESCE(SUM(CASE WHEN decision != 'ALLOW' THEN 1 ELSE 0 END), 0)::int as enforced_requests,
              COALESCE(ROUND(AVG(latency_ms)::numeric, 2), 0)::double precision as avg_latency_ms
       FROM gateway_requests
       WHERE org_id = $1 AND created_at >= $2
       GROUP BY bucket
       ORDER BY bucket DESC`,
      [orgId, sinceIso]
    );

    return {
      eventBuckets,
      gatewayBuckets,
    };
  }
}
