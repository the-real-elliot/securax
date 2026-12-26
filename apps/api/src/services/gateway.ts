import { isIP } from 'node:net';
import { posix as pathPosix } from 'node:path';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type {
  GatewayInspectionResult,
  NormalizedSecurityEvent,
  PolicyDecision,
} from '@aegis/shared';
import type { AegisConfig } from '../config.js';
import type { AegisDatabase } from '../db/database.js';
import { generateId, hmacSha256Hex } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import { validateOutboundUrl, ssrfSafeFetch } from '../lib/ssrf.js';
import type { CentralAiSecurityAnalyst } from './analyst.js';
import { DetectionEngine, redactSecrets } from './detection.js';
import type { PolicyAndProtectionService } from './policy.js';
import type { BackgroundJobQueue } from './queue.js';

const UNTRUSTED_FORWARDING_HEADERS = new Set([
  'x-forwarded-for',
  'x-real-ip',
  'forwarded',
  'x-client-ip',
  'cf-connecting-ip',
  'true-client-ip',
  'x-cluster-client-ip',
  'x-original-url',
  'x-rewrite-url',
  'x-forwarded-host',
  'x-host',
  'x-user-id',
  'x-user-role',
  'x-actor-id',
  'x-actor-role',
  'x-session-id',
  'x-admin',
  'x-aegis-context',
  'x-http-method-override',
  'x-method-override',
  'x-original-method',
  'x-middleware-subrequest',
  'x-middleware-prefetch',
  'x-middleware-override-headers',
  'x-invoke-path',
  'x-invoke-query',
  'x-forwarded-scheme',
  'x-original-host',
  'fastly-client-ip',
  'x-custom-ip-authorization',
  'x-proxyuser-ip',
  'x-appengine-user-ip',
  'proxy-authorization',
  'te',
  'trailer',
  'upgrade',
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'proxy-authenticate',
  'proxy-authorization',
]);

const MAX_RESPONSE_INSPECT_BYTES = 2 * 1024 * 1024;

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

export function isIpInCidr(ip: string, cidrOrIp: string): boolean {
  const cleanIp = ip.replace(/^::ffff:/i, '').trim();
  const entry = cidrOrIp.trim();
  if (!entry) return false;
  if (cleanIp === entry || ip === entry) return true;

  const slashIdx = entry.indexOf('/');
  if (slashIdx === -1) return false;

  const netStr = entry.slice(0, slashIdx).replace(/^::ffff:/i, '').trim();
  const bits = Number(entry.slice(slashIdx + 1));
  if (isIP(cleanIp) === 4 && isIP(netStr) === 4 && Number.isInteger(bits) && bits >= 0 && bits <= 32) {
    const ipInt = ipv4ToInt(cleanIp);
    const netInt = ipv4ToInt(netStr);
    if (ipInt === null || netInt === null) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipInt & mask) === (netInt & mask);
  }
  return false;
}

export function canonicalizeHttpPath(rawPathInput: string): {
  canonicalPath: string;
  canonicalWithQuery: string;
  hasNullByte: boolean;
  hasDoubleEncoding: boolean;
  hasPathTraversalPattern: boolean;
  hasCrlfInjection: boolean;
} {
  const hasNullByte = /\u0000|%00/i.test(rawPathInput);
  const hasDoubleEncoding = /%25(?:[0-9a-f]{2})/i.test(rawPathInput);
  const hasCrlfInjection = /(?:\r|\n|%0d|%0a)/i.test(rawPathInput);

  const qIdx = rawPathInput.indexOf('?');
  const rawPathname = qIdx >= 0 ? rawPathInput.slice(0, qIdx) : rawPathInput;
  const rawQuery = qIdx >= 0 ? rawPathInput.slice(qIdx) : '';

  const backslashNormalized = rawPathname.replace(/\\/g, '/');
  let decodedPath = backslashNormalized;
  for (let i = 0; i < 4; i++) {
    try {
      const next = decodeURIComponent(decodedPath);
      if (next === decodedPath) break;
      decodedPath = next;
    } catch {
      const partial = decodedPath.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
        String.fromCharCode(Number.parseInt(hex, 16))
      );
      if (partial === decodedPath) break;
      decodedPath = partial;
    }
  }
  decodedPath = decodedPath
    .replace(/[\u0000\u200B-\u200D\uFEFF\u2060]/g, '')
    .normalize('NFKC')
    .replace(/\\/g, '/');

  const hasPathTraversalPattern =
    /(?:^|\/)\.\.(?:\/|;|$)/.test(backslashNormalized) ||
    /(?:^|\/)\.\.(?:\/|;|$)/.test(decodedPath) ||
    /%2e%2e/i.test(rawPathname);

  // Strip matrix/semicolon parameters per segment (e.g. /..;/admin -> /../admin)
  const segments = decodedPath.split('/').map((seg) => {
    const semi = seg.indexOf(';');
    return semi >= 0 ? seg.slice(0, semi) : seg;
  });

  const rejoined = '/' + segments.filter((s) => s.length > 0).join('/');
  let normalized = pathPosix.normalize(rejoined);
  if (!normalized.startsWith('/')) normalized = `/${normalized}`;

  return {
    canonicalPath: normalized,
    canonicalWithQuery: `${normalized}${rawQuery}`,
    hasNullByte,
    hasDoubleEncoding,
    hasPathTraversalPattern,
    hasCrlfInjection,
  };
}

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
  responseHeaders?: Record<string, string>;
  directSocketIp?: string;
}

export class SecurityGatewayService {
  constructor(
    private readonly db: AegisDatabase,
    private readonly config: AegisConfig,
    private readonly detection: DetectionEngine,
    private readonly policy: PolicyAndProtectionService,
    private readonly analyst: CentralAiSecurityAnalyst,
    private readonly queue: BackgroundJobQueue
  ) {}

  private isTrustedProxy(directIp: string, trustedProxyCidrs: string[]): boolean {
    if (this.config.trustedProxyIps.has(directIp)) return true;
    for (const cidr of [...this.config.trustedProxyIps, ...trustedProxyCidrs]) {
      if (isIpInCidr(directIp, cidr)) return true;
    }
    return false;
  }

  resolveClientIp(
    directIp: string,
    headers: Record<string, string>,
    trustedProxyCidrs: string[]
  ): { sanitizedIp: string; spoofedHeadersStripped: string[] } {
    const lowerHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      lowerHeaders[k.toLowerCase()] = v;
    }

    const trustedProxy = this.isTrustedProxy(directIp, trustedProxyCidrs);

    const stripped: string[] = [];
    for (const h of UNTRUSTED_FORWARDING_HEADERS) {
      if (h in lowerHeaders) {
        if ((h === 'x-forwarded-for' || h === 'x-real-ip') && trustedProxy) {
          continue;
        }
        stripped.push(h);
      }
    }

    let sanitizedIp = directIp || '0.0.0.0';
    if (trustedProxy && lowerHeaders['x-forwarded-for']) {
      // Right-to-left traversal skipping known trusted proxies defeats client-side leftmost XFF spoofing!
      const hops = lowerHeaders['x-forwarded-for']
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      for (let i = hops.length - 1; i >= 0; i--) {
        if (!this.isTrustedProxy(hops[i], trustedProxyCidrs) || i === 0) {
          sanitizedIp = hops[i];
          break;
        }
      }
    } else if (trustedProxy && lowerHeaders['x-real-ip']) {
      sanitizedIp = lowerHeaders['x-real-ip'].trim();
    }

    return { sanitizedIp, spoofedHeadersStripped: stripped };
  }

  async inspectRequest(
    input: InspectInput,
    options: { syncAnalyze?: boolean } = {}
  ): Promise<GatewayInspectionResult> {
    const start = performance.now();

    const project = await this.db.get<{
      id: string;
      name: string;
      inspect_responses: number;
      registered_routes_json: string;
      trusted_proxy_cidrs_json: string;
    }>(`SELECT * FROM projects WHERE id = $1 AND org_id = $2`, [input.projectId, input.orgId]);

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
    const canon = canonicalizeHttpPath(fullPath);

    const rawMethod = input.method.toUpperCase();
    const overrideHeader =
      normalizedHeaders['x-http-method-override'] ??
      normalizedHeaders['x-method-override'] ??
      normalizedHeaders['x-original-method'];
    const effectiveMethod = overrideHeader ? overrideHeader.trim().toUpperCase() : rawMethod;

    const gatewayEvasionAttempt = canon.hasNullByte
      ? 'null_byte_path_evasion'
      : canon.hasCrlfInjection
        ? 'crlf_response_splitting_evasion'
        : canon.hasDoubleEncoding
          ? 'double_url_encoding_evasion'
          : overrideHeader && ['GET', 'HEAD'].includes(rawMethod)
            ? 'http_method_override_tunneling'
            : null;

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
      domain:
        canon.canonicalPath.startsWith('/ai-agents') || toolName
          ? 'ai_agent'
          : canon.canonicalPath.startsWith('/api')
            ? 'api'
            : 'website',
      serviceName: project.name,
      actorId: input.actorId ?? null,
      actorType: input.actorRole === 'ai_agent' ? 'ai_agent' : input.actorId ? 'user' : 'anonymous',
      sessionId: input.sessionId ?? null,
      sourceIp: sanitizedIp,
      resourceId: canon.canonicalPath,
      traceId: input.traceId ?? requestId,
      method: rawMethod,
      path: fullPath,
      statusCode: input.responseStatusCode ?? null,
      action: `${effectiveMethod} ${canon.canonicalPath}`,
      outcome: 'unknown',
      rawSummary: `${effectiveMethod} ${canon.canonicalWithQuery}`,
      attributes: {
        headers: normalizedHeaders,
        canonicalPath: canon.canonicalPath,
        effectiveMethod,
        gatewayEvasionAttempt,
        body: input.body,
        query: input.query,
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

    await this.db.run(
      `INSERT INTO security_events (
        id, org_id, project_id, asset_id, source_type, domain, service_name,
        actor_id, actor_type, session_id, source_ip, resource_id, trace_id,
        method, path, status_code, action, outcome, raw_summary, attributes_json,
        prompt_injection_sanitized, timestamp, ingested_at
      ) VALUES ($1, $2, $3, NULL, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, 0, $20, $21)`,
      [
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
        event.ingestedAt,
      ]
    );

    const findings = await this.detection.analyzeEvent(event, {
      registeredRoutes,
      inspectResponses: Number(project.inspect_responses) === 1,
      responseBodyText: responseText,
      responseStatusCode: input.responseStatusCode,
      responseHeaders: input.responseHeaders,
    });

    // Evaluate policy using canonicalized path so dot/slash/matrix tricks never bypass path restrictions
    const evalResult = await this.policy.evaluateGatewayDecision({
      orgId: input.orgId,
      projectId: input.projectId,
      findings,
      sourceIp: sanitizedIp,
      actorId: input.actorId,
      sessionId: input.sessionId,
      apiKeyId: input.apiKeyId,
      toolName,
      path: canon.canonicalPath,
    });

    const finalOutcome =
      evalResult.decision === 'ALLOW'
        ? 'success'
        : evalResult.decision === 'THROTTLE'
          ? 'throttled'
          : evalResult.decision === 'CHALLENGE'
            ? 'challenged'
            : 'blocked';

    await this.db.run(`UPDATE security_events SET outcome = $1 WHERE id = $2`, [
      finalOutcome,
      event.id,
    ]);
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

    await this.db.run(
      `INSERT INTO gateway_requests (
        id, org_id, project_id, method, path, source_ip, actor_id, session_id, user_agent,
        decision, simulated_decision, operating_mode, risk_score, reasons_json,
        spoofed_headers_json, response_status, response_redacted, latency_ms, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, 0, $17, $18)`,
      [
        requestId,
        input.orgId,
        input.projectId,
        effectiveMethod,
        canon.canonicalWithQuery,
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
        now,
      ]
    );

    // Build signed X-Aegis-Context so customer backend can verify proxy authenticity
    const contextPayload = {
      requestId,
      orgId: input.orgId,
      projectId: input.projectId,
      decision: evalResult.decision,
      clientIp: sanitizedIp,
      actorId: input.actorId ?? null,
      canonicalPath: canon.canonicalPath,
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
        method: effectiveMethod,
        path: canon.canonicalWithQuery,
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
        await this.queue.enqueue(input.orgId, 'investigate_event', { event, findings });
      }
    } else {
      await this.queue.enqueue(input.orgId, 'investigate_event', { event, findings: [] });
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
      canonicalPath: canon.canonicalPath,
      effectiveMethod,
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
    const project = await this.db.get<{
      id: string;
      org_id: string;
      name: string;
      slug: string;
      upstream_url: string | null;
      inspect_responses: number;
    }>(`SELECT * FROM projects WHERE slug = $1`, [params.projectSlug]);

    if (!project) {
      params.reply.code(404).send({ error: 'Gateway project route not found' });
      return;
    }

    if (params.apiKeyOrgId && params.apiKeyOrgId !== project.org_id) {
      params.reply.code(403).send({ error: 'API key does not belong to target gateway project organization' });
      return;
    }

    if (!project.upstream_url) {
      params.reply.code(502).send({ error: 'Project upstreamUrl is not configured for reverse proxy' });
      return;
    }

    const settings = await this.policy.getEffectiveSettings(project.org_id, project.id);

    const ssrfCheck = await validateOutboundUrl(project.upstream_url, {
      allowLocalLoopback: this.config.allowLocalUpstreams,
      forbiddenLocalPorts: [this.config.port],
    });
    if (!ssrfCheck.safe || !ssrfCheck.resolvedUrl) {
      params.reply.code(502).send({
        error: 'Upstream URL rejected by SECURAX SSRF Guard',
        reason: ssrfCheck.reason,
      });
      return;
    }

    const rawHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(params.req.headers)) {
      if (typeof v === 'string') rawHeaders[k] = v;
      else if (Array.isArray(v)) rawHeaders[k] = v.join(', ');
    }

    // Immediate smuggling & CRLF header injection guard on raw proxy requests
    if (
      (rawHeaders['transfer-encoding'] && rawHeaders['content-length']) ||
      Object.values(rawHeaders).some((v) => /[\r\n]/.test(v)) ||
      /[\r\n]|%0d%0a/i.test(params.req.url)
    ) {
      params.reply.code(400).send({
        error:
          'Ambiguous HTTP Transfer-Encoding/Content-Length or CRLF header injection rejected (Request Smuggling Guard)',
      });
      return;
    }

    const queryIdx = params.req.url.indexOf('?');
    const querySuffix = queryIdx >= 0 ? params.req.url.slice(queryIdx) : '';
    const targetPath = `/${params.upstreamPath.replace(/^\/+/, '')}${querySuffix}`;

    // Never trust unauthenticated external proxy headers claiming admin/actor identity!
    const isAuthenticatedHop = Boolean(params.apiKeyOrgId);
    const trustedActorId = isAuthenticatedHop ? (rawHeaders['x-actor-id'] ?? null) : null;
    const trustedActorRole = isAuthenticatedHop ? (rawHeaders['x-actor-role'] ?? null) : null;
    const trustedSessionId = isAuthenticatedHop ? (rawHeaders['x-session-id'] ?? null) : null;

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
          actorId: trustedActorId,
          actorRole: trustedActorRole,
          sessionId: trustedSessionId,
          userAgent: rawHeaders['user-agent'] ?? null,
        },
        { syncAnalyze: true }
      );
    } catch (err) {
      if (settings.failMode === 'fail_open' && !settings.emergencyShutdown) {
        inspection = {
          requestId: generateId('req'),
          decision: 'ALLOW',
          simulatedDecision: 'ALLOW',
          operatingMode: settings.operatingMode,
          riskScore: 0,
          reasons: [`Fail-open fallback activated: ${(err as Error).message}`],
          findings: [],
          sanitizedIp: params.req.ip,
          spoofedHeadersStripped: [],
          canonicalPath: canonicalizeHttpPath(targetPath).canonicalPath,
          effectiveMethod: params.req.method.toUpperCase(),
          rateLimitRemaining: -1,
          rateLimitResetMs: 0,
          signedContextHeader: '',
          latencyMs: 0,
        };
      } else {
        params.reply.code(503).send({
          error: 'Security gateway inspection failed (fail-closed)',
          requestId: generateId('req'),
          ...(this.config.nodeEnv !== 'production' ? { detail: (err as Error).message } : {}),
        });
        return;
      }
    }

    params.reply.header('x-aegis-request-id', inspection.requestId);
    params.reply.header('x-aegis-decision', inspection.decision);
    params.reply.header('x-securax-fail-mode', settings.failMode);

    if (inspection.decision !== 'ALLOW') {
      const statusMap: Record<Exclude<PolicyDecision, 'ALLOW'>, number> = {
        BLOCK: 403,
        THROTTLE: 429,
        CHALLENGE: 403,
        REQUIRE_APPROVAL: 403,
      };
      params.reply.code(statusMap[inspection.decision]).send({
        error: `Request ${inspection.decision} by SECURAX Security Gateway`,
        requestId: inspection.requestId,
        decision: inspection.decision,
        operatingMode: inspection.operatingMode,
        reasons: inspection.reasons,
      });
      return;
    }

    // Forward ONLY sanitized canonical path & stripped headers to upstream backend
    const safeForwardPath = `${inspection.canonicalPath ?? '/'}${querySuffix}`;
    const upstreamBase = project.upstream_url.replace(/\/+$/, '');
    const upstreamFullUrl = `${upstreamBase}${safeForwardPath}`;
    const forwardHeaders = new Headers();
    for (const [k, v] of Object.entries(rawHeaders)) {
      const lower = k.toLowerCase();
      if (
        lower === 'host' ||
        lower === 'content-length' ||
        lower === 'connection' ||
        lower === 'keep-alive' ||
        UNTRUSTED_FORWARDING_HEADERS.has(lower)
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
      const upstreamRes = await ssrfSafeFetch(
        upstreamFullUrl,
        {
          method: params.req.method,
          headers: forwardHeaders,
          body: bodyPayload,
          signal: AbortSignal.timeout(8000),
        },
        {
          allowLocalLoopback: this.config.allowLocalUpstreams,
          forbiddenLocalPorts: [this.config.port],
          passThroughRedirects: true,
          timeoutMs: 8000,
          maxResponseBytes: MAX_RESPONSE_INSPECT_BYTES,
        }
      );

      const rawText = (await upstreamRes.text()).slice(0, MAX_RESPONSE_INSPECT_BYTES);
      let finalBody = rawText;
      let responseRedacted = false;

      const upstreamHdrObj: Record<string, string> = {};
      upstreamRes.headers.forEach((v, k) => {
        const lk = k.toLowerCase();
        upstreamHdrObj[lk] = v;
        if (!HOP_BY_HOP_RESPONSE_HEADERS.has(lk)) {
          params.reply.header(lk, v);
        }
      });

      if (Number(project.inspect_responses) === 1) {
        const secretCheck = redactSecrets(rawText);
        if (secretCheck.foundLabels.length > 0) {
          finalBody = secretCheck.redacted;
          responseRedacted = true;
        }

        const hasStackTrace =
          /(?:SQLSTATE\[|pg_query\(\)|SyntaxError: Unexpected token|at\s+\w+\s+\(\/[^\n]+:\d+:\d+\))/i.test(
            rawText
          );
        const hasDangerousCors =
          upstreamHdrObj['access-control-allow-origin'] === '*' &&
          upstreamHdrObj['access-control-allow-credentials']?.toLowerCase() === 'true';

        if (secretCheck.foundLabels.length > 0 || hasStackTrace || hasDangerousCors) {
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
            resourceId: safeForwardPath,
            traceId: inspection.requestId,
            method: params.req.method,
            path: safeForwardPath,
            statusCode: upstreamRes.status,
            action: `RESPONSE ${safeForwardPath}`,
            outcome: responseRedacted ? 'blocked' : 'failure',
            rawSummary: responseRedacted
              ? `Upstream response leaked secrets: ${secretCheck.foundLabels.join(', ')}`
              : `Upstream response hygiene violation on ${safeForwardPath}`,
            attributes: { leakedSecretTypes: secretCheck.foundLabels },
            promptInjectionSanitized: false,
            timestamp: new Date().toISOString(),
            ingestedAt: new Date().toISOString(),
          };
          await this.db.run(
            `INSERT INTO security_events (
              id, org_id, project_id, asset_id, source_type, domain, service_name,
              actor_id, actor_type, session_id, source_ip, resource_id, trace_id,
              method, path, status_code, action, outcome, raw_summary, attributes_json,
              prompt_injection_sanitized, timestamp, ingested_at
            ) VALUES ($1, $2, $3, NULL, $4, $5, $6, NULL, 'service', NULL, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, 0, $17, $18)`,
            [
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
              respEvent.outcome,
              respEvent.rawSummary,
              JSON.stringify(respEvent.attributes),
              respEvent.timestamp,
              respEvent.ingestedAt,
            ]
          );

          const respFindings = await this.detection.analyzeEvent(respEvent, {
            inspectResponses: true,
            responseBodyText: rawText,
            responseStatusCode: upstreamRes.status,
            responseHeaders: upstreamHdrObj,
          });
          await this.analyst.investigateFindings({ event: respEvent, findings: respFindings });
        }
      }

      await this.db.run(
        `UPDATE gateway_requests SET response_status = $1, response_redacted = $2 WHERE id = $3`,
        [upstreamRes.status, responseRedacted ? 1 : 0, inspection.requestId]
      );

      // Apply active virtual patches (live inline security fixes!) on proxied HTTP responses
      const virtualPatches = await this.policy.getActiveVirtualPatches(project.org_id);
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
        if (!upstreamHdrObj['cross-origin-opener-policy']) {
          params.reply.header('cross-origin-opener-policy', 'same-origin');
        }
        if (!upstreamHdrObj['cross-origin-resource-policy']) {
          params.reply.header('cross-origin-resource-policy', 'same-origin');
        }
        if (!upstreamHdrObj['permissions-policy']) {
          params.reply.header('permissions-policy', 'camera=(), microphone=(), geolocation=()');
        }
        params.reply.header('x-securax-virtual-patched', 'headers-hardened');
      } else if (!upstreamHdrObj['x-content-type-options']) {
        // Baseline MIME-sniffing protection even before virtual patches are enabled
        params.reply.header('x-content-type-options', 'nosniff');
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
      params.reply.code(502).send({
        error:
          settings.failMode === 'fail_open'
            ? 'Upstream backend unreachable'
            : 'Upstream backend failed security proxy forwarding (fail-closed)',
        requestId: inspection.requestId,
        ...(this.config.nodeEnv !== 'production' ? { detail: (err as Error).message } : {}),
      });
    }
  }

  async listRequests(orgId: string, limit = 100) {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM gateway_requests WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [orgId, limit]
    );
    return rows.map((r) => ({
      ...r,
      reasons: JSON.parse(String(r.reasons_json ?? '[]')),
      spoofedHeadersStripped: JSON.parse(String(r.spoofed_headers_json ?? '[]')),
      responseRedacted: Number(r.response_redacted) === 1,
    }));
  }
}
