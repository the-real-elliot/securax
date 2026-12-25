import type { DatabaseSync } from 'node:sqlite';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type {
  GatewayInspectionResult,
  NormalizedSecurityEvent,
  PolicyDecision,
} from '@aegis/shared';
import type { AegisConfig } from '../config.js';
import { generateId, hmacSha256Hex } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import { validateOutboundUrl } from '../lib/ssrf.js';
import type { CentralAiSecurityAnalyst } from './analyst.js';
import { DetectionEngine, redactSecrets } from './detection.js';
import type { PolicyAndProtectionService } from './policy.js';
import type { BackgroundJobQueue } from './queue.js';

const UNTRUSTED_FORWARDING_HEADERS = [
  'x-forwarded-for',
  'x-real-ip',
  'forwarded',
  'x-original-url',
  'x-rewrite-url',
  'x-forwarded-host',
  'x-user-id',
  'x-user-role',
  'x-admin',
  'x-aegis-context',
];

export interface InspectInput {
  orgId: string;
  projectId: string;
  apiKeyId?: string | null;
  method: string;
  path: string;
  query?: Record<string, string | string[]>;
  headers?: Record<string, string>;
  body?: unknown;
  sourceIp?: string;
  actorId?: string | null;
  actorRole?: string | null;
  sessionId?: string | null;
  userAgent?: string | null;
  traceId?: string | null;
  responsePayload?: unknown;
  responseStatusCode?: number;
  directSocketIp?: string;
}

export class SecurityGatewayService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly config: AegisConfig,
    private readonly detection: DetectionEngine,
    private readonly policy: PolicyAndProtectionService,
    private readonly analyst: CentralAiSecurityAnalyst,
    private readonly queue: BackgroundJobQueue
  ) {}

  resolveClientIp(
    directIp: string,
    headers: Record<string, string>,
    trustedProxyCidrs: string[]
  ): { sanitizedIp: string; spoofedHeadersStripped: string[] } {
    const lowerHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      lowerHeaders[k.toLowerCase()] = v;
    }

    const isTrustedProxy =
      this.config.trustedProxyIps.has(directIp) || trustedProxyCidrs.includes(directIp);

    const stripped: string[] = [];
    for (const h of UNTRUSTED_FORWARDING_HEADERS) {
      if (h in lowerHeaders) {
        if ((h === 'x-forwarded-for' || h === 'x-real-ip') && isTrustedProxy) {
          continue;
        }
        stripped.push(h);
      }
    }

    let sanitizedIp = directIp || '0.0.0.0';
    if (isTrustedProxy && lowerHeaders['x-forwarded-for']) {
      const firstHop = lowerHeaders['x-forwarded-for'].split(',')[0]?.trim();
      if (firstHop) sanitizedIp = firstHop;
    } else if (isTrustedProxy && lowerHeaders['x-real-ip']) {
      sanitizedIp = lowerHeaders['x-real-ip'].trim();
    }

    return { sanitizedIp, spoofedHeadersStripped: stripped };
  }

  async inspectRequest(
    input: InspectInput,
    options: { syncAnalyze?: boolean } = {}
  ): Promise<GatewayInspectionResult> {
    const start = performance.now();

    const project = this.db
      .prepare(`SELECT * FROM projects WHERE id = ? AND org_id = ?`)
      .get(input.projectId, input.orgId) as
      | {
          id: string;
          name: string;
          inspect_responses: number;
          registered_routes_json: string;
          trusted_proxy_cidrs_json: string;
        }
      | undefined;

    if (!project) {
      throw Object.assign(new Error('Project not found in organization'), { statusCode: 404 });
    }

    const trustedCidrs = JSON.parse(project.trusted_proxy_cidrs_json) as string[];
    const registeredRoutes = JSON.parse(project.registered_routes_json) as string[];

    const normalizedHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(input.headers ?? {})) {
      normalizedHeaders[k.toLowerCase()] = v;
    }

    const { sanitizedIp, spoofedHeadersStripped } = this.resolveClientIp(
      input.sourceIp ?? input.directSocketIp ?? '127.0.0.1',
      normalizedHeaders,
      trustedCidrs
    );

    const requestId = generateId('req');
    const now = new Date().toISOString();
    const queryStr =
      input.query && Object.keys(input.query).length > 0
        ? '?' +
          new URLSearchParams(
            Object.entries(input.query).map(
              ([k, v]) => [k, Array.isArray(v) ? v.join(',') : v] as [string, string]
            )
          ).toString()
        : '';
    const fullPath = input.path.includes('?') ? input.path : `${input.path}${queryStr}`;

    const bodyObj =
      typeof input.body === 'object' && input.body !== null
        ? (input.body as Record<string, unknown>)
        : null;
    const toolName = typeof bodyObj?.toolName === 'string' ? bodyObj.toolName : null;

    const event: NormalizedSecurityEvent = {
      id: generateId('evt'),
      orgId: input.orgId,
      projectId: input.projectId,
      assetId: null,
      sourceType: 'gateway_request',
      domain: fullPath.startsWith('/ai-agents') || toolName ? 'ai_agent' : fullPath.startsWith('/api') ? 'api' : 'website',
      serviceName: project.name,
      actorId: input.actorId ?? null,
      actorType: input.actorRole === 'ai_agent' ? 'ai_agent' : input.actorId ? 'user' : 'anonymous',
      sessionId: input.sessionId ?? null,
      sourceIp: sanitizedIp,
      resourceId: fullPath.split('?')[0],
      traceId: input.traceId ?? requestId,
      method: input.method.toUpperCase(),
      path: fullPath,
      statusCode: input.responseStatusCode ?? null,
      action: `${input.method.toUpperCase()} ${fullPath.split('?')[0]}`,
      outcome: 'unknown',
      rawSummary: `${input.method.toUpperCase()} ${fullPath}`,
      attributes: {
        headers: normalizedHeaders,
        body: input.body,
        userAgent: input.userAgent ?? normalizedHeaders['user-agent'] ?? null,
        actorRole: input.actorRole ?? null,
        spoofedHeadersStripped,
        toolName,
        toolArgs: bodyObj?.toolArgs,
        prompt: bodyObj?.prompt,
        retrievedChunks: bodyObj?.retrievedChunks,
        targetOwnerId: bodyObj?.targetOwnerId,
        targetTenantId: bodyObj?.targetTenantId,
        actorTenantId: bodyObj?.actorTenantId,
        toolAuthorized: bodyObj?.toolAuthorized,
      },
      promptInjectionSanitized: false,
      timestamp: now,
      ingestedAt: now,
    };

    const responseText =
      input.responsePayload !== undefined
        ? typeof input.responsePayload === 'string'
          ? input.responsePayload
          : JSON.stringify(input.responsePayload)
        : undefined;

    this.db
      .prepare(
        `INSERT INTO security_events (
          id, org_id, project_id, asset_id, source_type, domain, service_name,
          actor_id, actor_type, session_id, source_ip, resource_id, trace_id,
          method, path, status_code, action, outcome, raw_summary, attributes_json,
          prompt_injection_sanitized, timestamp, ingested_at
        ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
      )
      .run(
        event.id,
        event.orgId,
        event.projectId,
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
        event.timestamp,
        event.ingestedAt
      );

    const findings = this.detection.analyzeEvent(event, {
      registeredRoutes,
      inspectResponses: project.inspect_responses === 1,
      responseBodyText: responseText,
      responseStatusCode: input.responseStatusCode,
    });

    const evalResult = this.policy.evaluateGatewayDecision({
      orgId: input.orgId,
      projectId: input.projectId,
      findings,
      sourceIp: sanitizedIp,
      actorId: input.actorId,
      sessionId: input.sessionId,
      apiKeyId: input.apiKeyId,
      toolName,
      path: fullPath.split('?')[0],
    });

    const finalOutcome =
      evalResult.decision === 'ALLOW'
        ? 'success'
        : evalResult.decision === 'THROTTLE'
          ? 'throttled'
          : evalResult.decision === 'CHALLENGE'
            ? 'challenged'
            : 'blocked';

    this.db
      .prepare(`UPDATE security_events SET outcome = ? WHERE id = ?`)
      .run(finalOutcome, event.id);
    event.outcome = finalOutcome;

    const riskScore = Math.min(
      100,
      findings.reduce((acc, f) => {
        const weight =
          f.severity === 'critical' ? 45 : f.severity === 'high' ? 28 : f.severity === 'medium' ? 14 : 5;
        return acc + weight;
      }, evalResult.decision !== 'ALLOW' ? 20 : 0)
    );

    const latencyMs = Math.round((performance.now() - start) * 100) / 100;

    this.db
      .prepare(
        `INSERT INTO gateway_requests (
          id, org_id, project_id, method, path, source_ip, actor_id, session_id, user_agent,
          decision, simulated_decision, operating_mode, risk_score, reasons_json,
          spoofed_headers_json, response_status, response_redacted, latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
      )
      .run(
        requestId,
        input.orgId,
        input.projectId,
        event.method,
        event.path,
        sanitizedIp,
        input.actorId ?? null,
        input.sessionId ?? null,
        (event.attributes.userAgent as string | null) ?? null,
        evalResult.decision,
        evalResult.simulatedDecision,
        evalResult.operatingMode,
        riskScore,
        JSON.stringify(evalResult.reasons),
        JSON.stringify(spoofedHeadersStripped),
        input.responseStatusCode ?? null,
        latencyMs,
        now
      );

    // Build signed X-Aegis-Context so customer backend can verify proxy authenticity
    const contextPayload = {
      requestId,
      orgId: input.orgId,
      projectId: input.projectId,
      decision: evalResult.decision,
      clientIp: sanitizedIp,
      actorId: input.actorId ?? null,
      iat: Date.now(),
    };
    const encodedCtx = Buffer.from(JSON.stringify(contextPayload), 'utf8').toString('base64url');
    const sigCtx = hmacSha256Hex(this.config.gatewaySigningSecret, encodedCtx);
    const signedContextHeader = `${encodedCtx}.${sigCtx}`;

    securityEventBus.publish({
      type: 'gateway_decision',
      orgId: input.orgId,
      projectId: input.projectId,
      timestamp: now,
      data: {
        requestId,
        method: event.method,
        path: event.path,
        sourceIp: sanitizedIp,
        decision: evalResult.decision,
        simulatedDecision: evalResult.simulatedDecision,
        operatingMode: evalResult.operatingMode,
        riskScore,
        reasons: evalResult.reasons,
        latencyMs,
        createdAt: now,
      },
    });

    if (findings.length > 0) {
      if (options.syncAnalyze) {
        await this.analyst.investigateFindings({ event, findings });
      } else {
        this.queue.enqueue(input.orgId, 'investigate_event', { event, findings });
      }
    } else {
      this.queue.enqueue(input.orgId, 'investigate_event', { event, findings: [] });
    }

    return {
      requestId,
      decision: evalResult.decision,
      simulatedDecision: evalResult.simulatedDecision,
      operatingMode: evalResult.operatingMode,
      riskScore,
      reasons: evalResult.reasons,
      findings,
      sanitizedIp,
      spoofedHeadersStripped,
      rateLimitRemaining: evalResult.rateLimitRemaining,
      rateLimitResetMs: evalResult.rateLimitResetMs,
      signedContextHeader,
      latencyMs,
    };
  }

  async proxyHttpRequest(params: {
    projectSlug: string;
    upstreamPath: string;
    req: FastifyRequest;
    reply: FastifyReply;
    apiKeyOrgId?: string | null;
    apiKeyId?: string | null;
  }): Promise<void> {
    const project = this.db
      .prepare(`SELECT * FROM projects WHERE slug = ?`)
      .get(params.projectSlug) as
      | {
          id: string;
          org_id: string;
          name: string;
          slug: string;
          upstream_url: string | null;
          inspect_responses: number;
        }
      | undefined;

    if (!project) {
      params.reply.code(404).send({ error: 'Gateway project route not found' });
      return;
    }

    // If caller authenticated with API key, enforce tenant match!
    if (params.apiKeyOrgId && params.apiKeyOrgId !== project.org_id) {
      params.reply.code(403).send({ error: 'API key does not belong to target gateway project organization' });
      return;
    }

    if (!project.upstream_url) {
      params.reply.code(502).send({ error: 'Project upstreamUrl is not configured for reverse proxy' });
      return;
    }

    const settings = this.policy.getEffectiveSettings(project.org_id, project.id);

    // SSRF Validation on configured upstream URL
    const ssrfCheck = await validateOutboundUrl(project.upstream_url, {
      allowLocalLoopback: this.config.allowLocalUpstreams,
    });
    if (!ssrfCheck.safe || !ssrfCheck.resolvedUrl) {
      params.reply.code(502).send({
        error: 'Upstream URL rejected by Aegis SSRF Guard',
        reason: ssrfCheck.reason,
      });
      return;
    }

    const rawHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(params.req.headers)) {
      if (typeof v === 'string') rawHeaders[k] = v;
      else if (Array.isArray(v)) rawHeaders[k] = v.join(', ');
    }

    const queryIdx = params.req.url.indexOf('?');
    const querySuffix = queryIdx >= 0 ? params.req.url.slice(queryIdx) : '';
    const targetPath = `/${params.upstreamPath.replace(/^\/+/, '')}${querySuffix}`;

    let inspection: GatewayInspectionResult;
    try {
      inspection = await this.inspectRequest(
        {
          orgId: project.org_id,
          projectId: project.id,
          apiKeyId: params.apiKeyId ?? null,
          method: params.req.method,
          path: targetPath,
          headers: rawHeaders,
          body: params.req.body,
          directSocketIp: params.req.ip,
          actorId: rawHeaders['x-actor-id'] ?? null,
          actorRole: rawHeaders['x-actor-role'] ?? null,
          sessionId: rawHeaders['x-session-id'] ?? null,
          userAgent: rawHeaders['user-agent'] ?? null,
        },
        { syncAnalyze: true }
      );
    } catch (err) {
      if (settings.failMode === 'fail_open') {
        inspection = {
          requestId: generateId('req'),
          decision: 'ALLOW',
          simulatedDecision: 'ALLOW',
          operatingMode: settings.operatingMode,
          riskScore: 0,
          reasons: [`Fail-open fallback: ${(err as Error).message}`],
          findings: [],
          sanitizedIp: params.req.ip,
          spoofedHeadersStripped: [],
          rateLimitRemaining: -1,
          rateLimitResetMs: 0,
          signedContextHeader: '',
          latencyMs: 0,
        };
      } else {
        params.reply.code(503).send({
          error: 'Security gateway inspection failed (fail-closed)',
          detail: (err as Error).message,
        });
        return;
      }
    }

    params.reply.header('x-aegis-request-id', inspection.requestId);
    params.reply.header('x-aegis-decision', inspection.decision);

    if (inspection.decision !== 'ALLOW') {
      const statusMap: Record<Exclude<PolicyDecision, 'ALLOW'>, number> = {
        BLOCK: 403,
        THROTTLE: 429,
        CHALLENGE: 403,
        REQUIRE_APPROVAL: 403,
      };
      params.reply.code(statusMap[inspection.decision]).send({
        error: `Request ${inspection.decision} by Aegis Security Gateway`,
        requestId: inspection.requestId,
        decision: inspection.decision,
        operatingMode: inspection.operatingMode,
        reasons: inspection.reasons,
      });
      return;
    }

    // Forward sanitized request to upstream backend
    const upstreamBase = project.upstream_url.replace(/\/+$/, '');
    const upstreamFullUrl = `${upstreamBase}${targetPath}`;
    const forwardHeaders = new Headers();
    for (const [k, v] of Object.entries(rawHeaders)) {
      const lower = k.toLowerCase();
      if (
        lower === 'host' ||
        lower === 'content-length' ||
        UNTRUSTED_FORWARDING_HEADERS.includes(lower)
      ) {
        continue;
      }
      forwardHeaders.set(k, v);
    }
    forwardHeaders.set('x-forwarded-for', inspection.sanitizedIp);
    forwardHeaders.set('x-aegis-request-id', inspection.requestId);
    forwardHeaders.set('x-aegis-decision', inspection.decision);
    if (inspection.signedContextHeader) {
      forwardHeaders.set('x-aegis-context', inspection.signedContextHeader);
    }

    const hasBody = !['GET', 'HEAD'].includes(params.req.method.toUpperCase()) && params.req.body !== undefined;
    const bodyPayload = hasBody
      ? typeof params.req.body === 'string'
        ? params.req.body
        : JSON.stringify(params.req.body)
      : undefined;

    if (hasBody && !forwardHeaders.has('content-type')) {
      forwardHeaders.set('content-type', 'application/json');
    }

    try {
      const upstreamRes = await fetch(upstreamFullUrl, {
        method: params.req.method,
        headers: forwardHeaders,
        body: bodyPayload,
        redirect: 'manual',
        signal: AbortSignal.timeout(8000),
      });

      const rawText = await upstreamRes.text();
      let finalBody = rawText;
      let responseRedacted = false;

      if (project.inspect_responses === 1) {
        const secretCheck = redactSecrets(rawText);
        if (secretCheck.foundLabels.length > 0) {
          finalBody = secretCheck.redacted;
          responseRedacted = true;

          // Record response data-leakage finding asynchronously
          const respEvent: NormalizedSecurityEvent = {
            id: generateId('evt'),
            orgId: project.org_id,
            projectId: project.id,
            assetId: null,
            sourceType: 'gateway_response',
            domain: 'backend',
            serviceName: project.name,
            actorId: null,
            actorType: 'service',
            sessionId: null,
            sourceIp: inspection.sanitizedIp,
            resourceId: targetPath,
            traceId: inspection.requestId,
            method: params.req.method,
            path: targetPath,
            statusCode: upstreamRes.status,
            action: `RESPONSE ${targetPath}`,
            outcome: 'blocked',
            rawSummary: `Upstream response leaked secrets: ${secretCheck.foundLabels.join(', ')}`,
            attributes: { leakedSecretTypes: secretCheck.foundLabels },
            promptInjectionSanitized: false,
            timestamp: new Date().toISOString(),
            ingestedAt: new Date().toISOString(),
          };
          this.db
            .prepare(
              `INSERT INTO security_events (
                id, org_id, project_id, asset_id, source_type, domain, service_name,
                actor_id, actor_type, session_id, source_ip, resource_id, trace_id,
                method, path, status_code, action, outcome, raw_summary, attributes_json,
                prompt_injection_sanitized, timestamp, ingested_at
              ) VALUES (?, ?, ?, NULL, ?, ?, ?, NULL, 'service', NULL, ?, ?, ?, ?, ?, ?, ?, 'blocked', ?, ?, 0, ?, ?)`
            )
            .run(
              respEvent.id,
              respEvent.orgId,
              respEvent.projectId,
              respEvent.sourceType,
              respEvent.domain,
              respEvent.serviceName,
              respEvent.sourceIp,
              respEvent.resourceId,
              respEvent.traceId,
              respEvent.method,
              respEvent.path,
              respEvent.statusCode,
              respEvent.action,
              respEvent.rawSummary,
              JSON.stringify(respEvent.attributes),
              respEvent.timestamp,
              respEvent.ingestedAt
            );

          const respFindings = this.detection.analyzeEvent(respEvent, {
            inspectResponses: true,
            responseBodyText: rawText,
            responseStatusCode: upstreamRes.status,
          });
          await this.analyst.investigateFindings({ event: respEvent, findings: respFindings });
        }
      }

      this.db
        .prepare(`UPDATE gateway_requests SET response_status = ?, response_redacted = ? WHERE id = ?`)
        .run(upstreamRes.status, responseRedacted ? 1 : 0, inspection.requestId);

      // Apply active virtual patches (live inline security fixes!) on proxied HTTP responses
      const virtualPatches = this.policy.getActiveVirtualPatches(project.org_id);
      const upstreamHdrObj: Record<string, string> = {};
      upstreamRes.headers.forEach((v, k) => {
        upstreamHdrObj[k.toLowerCase()] = v;
      });

      if (virtualPatches.enforceSecurityHeaders) {
        if (!upstreamHdrObj['strict-transport-security']) {
          params.reply.header('strict-transport-security', 'max-age=31536000; includeSubDomains');
        }
        if (!upstreamHdrObj['content-security-policy']) {
          params.reply.header('content-security-policy', "default-src 'self'; frame-ancestors 'none';");
        }
        if (!upstreamHdrObj['x-frame-options']) {
          params.reply.header('x-frame-options', 'DENY');
        }
        if (!upstreamHdrObj['x-content-type-options']) {
          params.reply.header('x-content-type-options', 'nosniff');
        }
        if (!upstreamHdrObj['referrer-policy']) {
          params.reply.header('referrer-policy', 'strict-origin-when-cross-origin');
        }
        params.reply.header('x-securax-virtual-patched', 'headers-hardened');
      }

      if (
        virtualPatches.sanitizeCors &&
        upstreamHdrObj['access-control-allow-origin'] === '*' &&
        upstreamHdrObj['access-control-allow-credentials']?.toLowerCase() === 'true'
      ) {
        params.reply.header('access-control-allow-credentials', 'false');
        params.reply.header('x-securax-cors-sanitized', 'true');
      }

      const contentType = upstreamRes.headers.get('content-type') ?? 'application/json';
      params.reply.header('content-type', contentType);
      params.reply.header('x-aegis-response-redacted', responseRedacted ? 'true' : 'false');
      params.reply.code(upstreamRes.status).send(finalBody);
    } catch (err) {
      if (settings.failMode === 'fail_open') {
        params.reply.code(502).send({
          error: 'Upstream backend unreachable',
          requestId: inspection.requestId,
          detail: (err as Error).message,
        });
      } else {
        params.reply.code(502).send({
          error: 'Upstream backend failed security proxy forwarding (fail-closed)',
          requestId: inspection.requestId,
          detail: (err as Error).message,
        });
      }
    }
  }

  listRequests(orgId: string, limit = 100) {
    const rows = this.db
      .prepare(`SELECT * FROM gateway_requests WHERE org_id = ? ORDER BY created_at DESC LIMIT ?`)
      .all(orgId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      ...r,
      reasons: JSON.parse(String(r.reasons_json ?? '[]')),
      spoofedHeadersStripped: JSON.parse(String(r.spoofed_headers_json ?? '[]')),
      responseRedacted: Number(r.response_redacted) === 1,
    }));
  }
}
