import type { SecurityDomain, Severity, VulnerabilityScanRecord } from '@aegis/shared';
import type { AegisConfig } from '../config.js';
import type { AegisDatabase } from '../db/database.js';
import { generateId } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import { validateOutboundUrl, ssrfSafeFetch } from '../lib/ssrf.js';
import type { IngestTelemetryItemInput, TelemetryService } from './telemetry.js';

export class VulnerabilityScannerService {
  constructor(
    private readonly db: AegisDatabase,
    private readonly config: AegisConfig,
    private readonly telemetry: TelemetryService
  ) {}

  async runScan(params: {
    orgId: string;
    projectId?: string;
    targetUrl?: string | null;
    scanMode: VulnerabilityScanRecord['scanMode'];
    includeActiveHttpChecks?: boolean;
    includeInfraAndLogAudit?: boolean;
  }): Promise<VulnerabilityScanRecord> {
    const startedAt = new Date().toISOString();
    const projectId = await this.telemetry.resolveProjectId(params.orgId, params.projectId);
    const project = (await this.db.get<{
      id: string;
      name: string;
      slug: string;
      upstream_url: string | null;
    }>(`SELECT id, name, slug, upstream_url FROM projects WHERE id = $1 AND org_id = $2`, [
      projectId,
      params.orgId,
    ]))!;

    const effectiveUrl = params.targetUrl ?? project.upstream_url;
    const eventsToIngest: IngestTelemetryItemInput[] = [];
    let checksExecuted = 0;

    // 1. Active HTTP / TLS / CDN / Exposed Path Vulnerability Checks (SSRF-guarded)
    if ((params.includeActiveHttpChecks ?? true) && effectiveUrl) {
      const ssrf = await validateOutboundUrl(effectiveUrl, {
        allowLocalLoopback: this.config.allowLocalUpstreams,
      });

      if (ssrf.safe && ssrf.resolvedUrl) {
        const base = effectiveUrl.replace(/\/+$/, '');
        // Check 1A: Root HTTP security headers, TLS/HTTPS, cookies, server banner
        checksExecuted += 4;
        try {
          const res = await ssrfSafeFetch(
            base,
            { method: 'GET', signal: AbortSignal.timeout(4500) },
            {
              allowLocalLoopback: this.config.allowLocalUpstreams,
              passThroughRedirects: true,
              timeoutMs: 4500,
            }
          );
          const hdrs: Record<string, string> = {};
          res.headers.forEach((v, k) => {
            hdrs[k.toLowerCase()] = v;
          });

          const missingHeaders: string[] = [];
          if (!hdrs['strict-transport-security'] && base.startsWith('https://')) {
            missingHeaders.push('Strict-Transport-Security');
          }
          if (!hdrs['content-security-policy']) missingHeaders.push('Content-Security-Policy');
          if (!hdrs['x-frame-options']) missingHeaders.push('X-Frame-Options');
          if (!hdrs['x-content-type-options']) missingHeaders.push('X-Content-Type-Options');

          if (missingHeaders.length > 0) {
            eventsToIngest.push({
              projectId,
              sourceType: 'vulnerability_scan',
              domain: 'website',
              serviceName: project.name,
              resourceId: base,
              path: '/',
              statusCode: res.status,
              action: 'active_scan.missing_security_headers',
              outcome: 'failure',
              rawSummary: `Active HTTP scan detected missing security headers on ${base}: ${missingHeaders.join(', ')}`,
              attributes: { missingHeaders, headers: hdrs },
            });
          }

          if (hdrs['x-powered-by'] || (hdrs.server && /\d+\.\d+/.test(hdrs.server))) {
            eventsToIngest.push({
              projectId,
              sourceType: 'vulnerability_scan',
              domain: 'backend',
              serviceName: project.name,
              resourceId: base,
              action: 'active_scan.server_banner_exposure',
              outcome: 'success',
              rawSummary: `Server fingerprint banner exposed (${hdrs.server ?? ''} ${hdrs['x-powered-by'] ?? ''})`,
              attributes: { server: hdrs.server, xPoweredBy: hdrs['x-powered-by'] },
            });
          }

          // Check CDN & Edge presence / cache posture
          if (hdrs['cf-ray'] || hdrs['x-amz-cf-id'] || hdrs['x-cache'] || hdrs['via']) {
            checksExecuted += 1;
          }
        } catch {
          // Target unreachable during passive-safe check; do not invent findings
        }

        // Check 1B: CORS Arbitrary Origin Reflection Probe
        checksExecuted += 1;
        try {
          const corsRes = await ssrfSafeFetch(
            base,
            {
              method: 'GET',
              headers: { Origin: 'https://untrusted-probe.invalid' },
              signal: AbortSignal.timeout(3500),
            },
            {
              allowLocalLoopback: this.config.allowLocalUpstreams,
              passThroughRedirects: true,
              timeoutMs: 3500,
            }
          );
          const acao = corsRes.headers.get('access-control-allow-origin') ?? '';
          const acac = corsRes.headers.get('access-control-allow-credentials') ?? '';
          if (
            (acao === 'https://untrusted-probe.invalid' || acao === '*') &&
            acac.toLowerCase() === 'true'
          ) {
            eventsToIngest.push({
              projectId,
              sourceType: 'vulnerability_scan',
              domain: 'api',
              serviceName: project.name,
              resourceId: base,
              action: 'active_scan.permissive_cors',
              outcome: 'failure',
              rawSummary: `Permissive CORS policy allows arbitrary origin (${acao}) with Allow-Credentials: true`,
              attributes: { acao, acac },
            });
          }
        } catch {
          // ignore
        }

        // Check 1C: CDN Cache Poisoning X-Forwarded-Host Reflection Probe
        checksExecuted += 1;
        try {
          const poisonRes = await ssrfSafeFetch(
            base,
            {
              method: 'GET',
              headers: { 'X-Forwarded-Host': 'securax-cache-probe.invalid' },
              signal: AbortSignal.timeout(3500),
            },
            {
              allowLocalLoopback: this.config.allowLocalUpstreams,
              passThroughRedirects: true,
              timeoutMs: 3500,
            }
          );
          const bodyPreview = (await poisonRes.text()).slice(0, 4000);
          if (bodyPreview.includes('securax-cache-probe.invalid')) {
            eventsToIngest.push({
              projectId,
              sourceType: 'cdn_edge_log',
              domain: 'cdn_edge',
              serviceName: project.name,
              resourceId: base,
              action: 'active_scan.cache_poisoning_reflection',
              outcome: 'failure',
              rawSummary: `X-Forwarded-Host reflected into response body at ${base} (CDN cache poisoning risk)`,
              attributes: {
                headers: {
                  host: ssrf.resolvedUrl.host,
                  'x-forwarded-host': 'securax-cache-probe.invalid',
                },
              },
            });
          }
        } catch {
          // ignore
        }

        // Check 1D: Sensitive Path Exposure (/.env, /.git/config, /actuator/env, /debug/pprof)
        const sensitivePaths = ['/.env', '/.git/config', '/actuator/env', '/debug/pprof', '/swagger.json'];
        for (const sp of sensitivePaths) {
          checksExecuted += 1;
          try {
            const pRes = await ssrfSafeFetch(
              `${base}${sp}`,
              { method: 'GET', signal: AbortSignal.timeout(2500) },
              {
                allowLocalLoopback: this.config.allowLocalUpstreams,
                passThroughRedirects: true,
                timeoutMs: 2500,
              }
            );
            if (pRes.status === 200) {
              const snippet = (await pRes.text()).slice(0, 500);
              const looksReal =
                (sp === '/.env' && /=/.test(snippet) && !/<html/i.test(snippet)) ||
                (sp === '/.git/config' && /\[core\]/i.test(snippet)) ||
                (sp !== '/.env' && sp !== '/.git/config' && !/<html/i.test(snippet));
              if (looksReal) {
                eventsToIngest.push({
                  projectId,
                  sourceType: 'vulnerability_scan',
                  domain: 'backend',
                  serviceName: project.name,
                  resourceId: `${base}${sp}`,
                  path: sp,
                  statusCode: 200,
                  action: 'active_scan.exposed_sensitive_endpoint',
                  outcome: 'failure',
                  rawSummary: `Sensitive configuration/debug endpoint exposed publicly at ${base}${sp}`,
                  attributes: { path: sp, statusCode: 200 },
                });
              }
            }
          } catch {
            // ignore
          }
        }
      }
    }

    // 2. Infrastructure Asset & Metadata Configuration Audit (Database, Cloud, CDN, AI Agents)
    if (params.includeInfraAndLogAudit ?? true) {
      const assets = await this.db.all<{
        id: string;
        name: string;
        domain: SecurityDomain;
        asset_type: string;
        identifier: string;
        metadata_json: string;
      }>(`SELECT * FROM assets WHERE org_id = $1 AND project_id = $2`, [params.orgId, projectId]);

      for (const asset of assets) {
        checksExecuted += 1;
        const meta = JSON.parse(asset.metadata_json || '{}') as Record<string, unknown>;
        if (asset.domain === 'database' && (meta.tlsEnabled === false || meta.publiclyBound === true || meta.snapshotPublic === true)) {
          eventsToIngest.push({
            projectId,
            assetId: asset.id,
            sourceType: 'database_audit',
            domain: 'database',
            serviceName: asset.identifier,
            resourceId: asset.identifier,
            action: 'infra_audit.database_misconfig',
            outcome: 'failure',
            rawSummary: `Database asset ${asset.name} flagged for TLS/public/snapshot misconfiguration`,
            attributes: meta,
          });
        }
        if (
          asset.domain === 'cloud' &&
          (meta.publicAccess === true || meta.wildcardIam === true || meta.privileged === true || meta.encrypted === false || meta.imdsv1Enabled === true)
        ) {
          eventsToIngest.push({
            projectId,
            assetId: asset.id,
            sourceType: 'cloud_audit',
            domain: 'cloud',
            serviceName: asset.identifier,
            resourceId: asset.identifier,
            action: 'infra_audit.cloud_posture_gap',
            outcome: 'failure',
            rawSummary: `Cloud/K8s asset ${asset.name} has insecure posture attributes`,
            attributes: meta,
          });
        }
        if (
          asset.domain === 'cdn_edge' &&
          (meta.originBypassDetected === true || meta.danglingCname === true || meta.tlsVersion)
        ) {
          eventsToIngest.push({
            projectId,
            assetId: asset.id,
            sourceType: 'dns_tls_audit',
            domain: 'cdn_edge',
            serviceName: asset.identifier,
            resourceId: asset.identifier,
            action: 'infra_audit.cdn_edge_gap',
            outcome: 'failure',
            rawSummary: `CDN/Edge asset ${asset.name} reported origin/DNS/TLS vulnerability indicators`,
            attributes: meta,
          });
        }
      }
    }

    let vulnerabilitiesFound = 0;
    const findingsSummary: VulnerabilityScanRecord['findingsSummary'] = [];
    if (eventsToIngest.length > 0) {
      const ingestRes = await this.telemetry.ingestEvents(params.orgId, projectId, eventsToIngest, {
        syncAnalyze: true,
      });
      vulnerabilitiesFound = ingestRes.findings.length;
      for (const f of ingestRes.findings) {
        findingsSummary.push({
          ruleId: f.ruleId,
          domain: f.domain,
          severity: f.severity as Severity,
          title: f.title,
          autoFixed: false,
        });
      }
    }

    const completedAt = new Date().toISOString();
    const scanId = generateId('scn');

    await this.db.run(
      `INSERT INTO vulnerability_scans (
        id, org_id, project_id, target_url, scan_mode, checks_executed,
        vulnerabilities_found, auto_fixed_count, findings_summary_json,
        status, started_at, completed_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, 'completed', $9, $10)`,
      [
        scanId,
        params.orgId,
        projectId,
        effectiveUrl ?? null,
        params.scanMode,
        checksExecuted,
        vulnerabilitiesFound,
        JSON.stringify(findingsSummary),
        startedAt,
        completedAt,
      ]
    );

    const record: VulnerabilityScanRecord = {
      id: scanId,
      orgId: params.orgId,
      projectId,
      targetUrl: effectiveUrl ?? null,
      scanMode: params.scanMode,
      checksExecuted,
      vulnerabilitiesFound,
      autoFixedCount: 0,
      findingsSummary,
      status: 'completed',
      startedAt,
      completedAt,
    };

    securityEventBus.publish({
      type: 'scan_completed',
      orgId: params.orgId,
      projectId,
      timestamp: completedAt,
      data: record,
    });

    return record;
  }

  async listScans(orgId: string, limit = 40): Promise<VulnerabilityScanRecord[]> {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM vulnerability_scans WHERE org_id = $1 ORDER BY completed_at DESC LIMIT $2`,
      [orgId, limit]
    );
    return rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      projectId: String(r.project_id),
      targetUrl: r.target_url ? String(r.target_url) : null,
      scanMode: r.scan_mode as VulnerabilityScanRecord['scanMode'],
      checksExecuted: Number(r.checks_executed),
      vulnerabilitiesFound: Number(r.vulnerabilities_found),
      autoFixedCount: Number(r.auto_fixed_count),
      findingsSummary: JSON.parse(String(r.findings_summary_json ?? '[]')),
      status: r.status as VulnerabilityScanRecord['status'],
      startedAt: String(r.started_at),
      completedAt: String(r.completed_at),
    }));
  }
}
