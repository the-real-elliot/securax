import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type {
  GatewayInspectionResult,
  PolicyDecision,
  SecurityDomain,
  EventSourceType,
} from '@aegis/shared';

export interface AegisClientOptions {
  baseUrl: string;
  apiKey: string;
  projectId?: string;
  signingSecret?: string;
  failMode?: 'fail_open' | 'fail_closed';
  timeoutMs?: number;
}

export interface InspectRequestInput {
  projectId?: string;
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
}

export interface TelemetryEventInput {
  projectId?: string;
  assetId?: string | null;
  sourceType: EventSourceType;
  domain?: SecurityDomain;
  serviceName: string;
  actorId?: string | null;
  actorType?: 'user' | 'api_key' | 'ai_agent' | 'service' | 'anonymous' | 'admin';
  sessionId?: string | null;
  sourceIp?: string | null;
  resourceId?: string | null;
  traceId?: string | null;
  method?: string | null;
  path?: string | null;
  statusCode?: number | null;
  action: string;
  outcome?: 'success' | 'failure' | 'blocked' | 'challenged' | 'throttled' | 'unknown';
  rawSummary?: string;
  attributes?: Record<string, unknown>;
  timestamp?: string;
}

export class AegisClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly projectId?: string;
  private readonly signingSecret?: string;
  private readonly failMode: 'fail_open' | 'fail_closed';
  private readonly timeoutMs: number;

  constructor(options: AegisClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.apiKey = options.apiKey;
    this.projectId = options.projectId;
    this.signingSecret = options.signingSecret;
    this.failMode = options.failMode ?? 'fail_closed';
    this.timeoutMs = options.timeoutMs ?? 4000;
  }

  private buildHeaders(
    method: string,
    path: string,
    bodyStr: string,
    hasBody: boolean
  ): Record<string, string> {
    const headers: Record<string, string> = {
      'x-aegis-key': this.apiKey,
    };
    if (hasBody) {
      headers['content-type'] = 'application/json';
    }

    if (this.signingSecret) {
      const timestamp = String(Date.now());
      const nonce = randomBytes(12).toString('hex');
      const pathOnly = path.split('?')[0];
      const payload = `${timestamp}.${nonce}.${method.toUpperCase()}.${pathOnly}.${bodyStr}`;
      const signature = createHmac('sha256', this.signingSecret).update(payload).digest('hex');
      headers['x-aegis-timestamp'] = timestamp;
      headers['x-aegis-nonce'] = nonce;
      headers['x-aegis-signature'] = signature;
    }

    return headers;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const hasBody = body !== undefined;
    const bodyStr = hasBody ? JSON.stringify(body) : '';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: this.buildHeaders(method, path, bodyStr, hasBody),
        body: hasBody ? bodyStr : undefined,
        signal: controller.signal,
      });

      const data = (await res.json()) as T & { error?: string };
      if (!res.ok) {
        throw new Error(data.error ?? `AEGIS API error ${res.status}`);
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  async inspectRequest(input: InspectRequestInput): Promise<GatewayInspectionResult> {
    try {
      return await this.request<GatewayInspectionResult>('POST', '/api/v1/gateway/inspect', {
        ...input,
        projectId: input.projectId ?? this.projectId,
      });
    } catch (err) {
      if (this.failMode === 'fail_open') {
        return {
          requestId: `failopen_${randomBytes(6).toString('hex')}`,
          decision: 'ALLOW',
          simulatedDecision: 'ALLOW',
          operatingMode: 'OBSERVE',
          riskScore: 0,
          reasons: [`Fail-open fallback triggered: ${(err as Error).message}`],
          findings: [],
          sanitizedIp: input.sourceIp ?? '0.0.0.0',
          spoofedHeadersStripped: [],
          rateLimitRemaining: -1,
          rateLimitResetMs: 0,
          signedContextHeader: '',
          latencyMs: 0,
        };
      }
      throw err;
    }
  }

  async ingestEvent(event: TelemetryEventInput): Promise<{ accepted: number; findingCount: number }> {
    return this.request('POST', '/api/v1/telemetry/ingest', {
      ...event,
      projectId: event.projectId ?? this.projectId,
    });
  }

  async ingestBatch(
    events: TelemetryEventInput[]
  ): Promise<{ accepted: number; findingCount: number }> {
    return this.request('POST', '/api/v1/telemetry/ingest', {
      projectId: this.projectId,
      events: events.map((e) => ({ ...e, projectId: e.projectId ?? this.projectId })),
    });
  }

  async guardAgentExecution(params: {
    agentId: string;
    prompt?: string;
    retrievedChunks?: string[];
    toolName?: string;
    toolArgs?: Record<string, unknown>;
    actorId?: string;
    sessionId?: string;
    sourceIp?: string;
  }): Promise<{
    allowed: boolean;
    decision: PolicyDecision;
    findings: unknown[];
    reason: string;
  }> {
    const inspection = await this.inspectRequest({
      method: 'POST',
      path: `/ai-agents/${encodeURIComponent(params.agentId)}/invoke`,
      sourceIp: params.sourceIp,
      actorId: params.actorId ?? params.agentId,
      actorRole: 'ai_agent',
      sessionId: params.sessionId,
      body: {
        agentId: params.agentId,
        prompt: params.prompt,
        retrievedChunks: params.retrievedChunks,
        toolName: params.toolName,
        toolArgs: params.toolArgs,
      },
    });

    await this.ingestEvent({
      sourceType: 'ai_agent_log',
      domain: 'ai_agent',
      serviceName: params.agentId,
      actorId: params.actorId ?? params.agentId,
      actorType: 'ai_agent',
      sessionId: params.sessionId,
      sourceIp: params.sourceIp,
      resourceId: params.toolName ?? params.agentId,
      action: params.toolName ? `tool_invoke:${params.toolName}` : 'agent_turn',
      outcome: inspection.decision === 'ALLOW' ? 'success' : 'blocked',
      rawSummary: `Agent ${params.agentId} ${params.toolName ? `tool ${params.toolName}` : 'turn'} -> ${inspection.decision}`,
      attributes: {
        prompt: params.prompt,
        retrievedChunks: params.retrievedChunks,
        toolName: params.toolName,
        toolArgs: params.toolArgs,
      },
    }).catch(() => undefined);

    return {
      allowed: inspection.decision === 'ALLOW',
      decision: inspection.decision,
      findings: inspection.findings,
      reason: inspection.reasons.join('; ') || 'Allowed by Aegis policy engine',
    };
  }

  async getScores(): Promise<Record<string, unknown>> {
    const query = this.projectId ? `?projectId=${encodeURIComponent(this.projectId)}` : '';
    return this.request('GET', `/api/v1/scores${query}`);
  }

  /**
   * Drop-in Node/Express-compatible inline security middleware.
   */
  expressMiddleware() {
    return async (
      req: {
        method: string;
        originalUrl?: string;
        url: string;
        headers: Record<string, string | string[] | undefined>;
        body?: unknown;
        ip?: string;
        aegisContext?: GatewayInspectionResult;
      },
      res: {
        status: (code: number) => { json: (body: unknown) => void };
        setHeader: (name: string, val: string) => void;
      },
      next: () => void
    ) => {
      const normalizedHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') normalizedHeaders[k] = v;
        else if (Array.isArray(v)) normalizedHeaders[k] = v.join(', ');
      }
      const rawUrl = req.originalUrl ?? req.url;
      const [pathOnly] = rawUrl.split('?');

      try {
        const result = await this.inspectRequest({
          method: req.method,
          path: pathOnly || '/',
          headers: normalizedHeaders,
          body: req.body,
          sourceIp: req.ip,
          userAgent: normalizedHeaders['user-agent'] ?? null,
        });
        req.aegisContext = result;
        res.setHeader('x-aegis-request-id', result.requestId);
        res.setHeader('x-aegis-decision', result.decision);

        if (result.decision === 'BLOCK') {
          res.status(403).json({
            error: 'Blocked by Aegis Security Gateway',
            requestId: result.requestId,
            decision: result.decision,
            reasons: result.reasons,
          });
          return;
        }
        if (result.decision === 'THROTTLE') {
          res.status(429).json({
            error: 'Rate limited by Aegis Security Gateway',
            requestId: result.requestId,
            decision: result.decision,
          });
          return;
        }
        if (result.decision === 'CHALLENGE') {
          res.status(403).json({
            error: 'Security challenge required',
            requestId: result.requestId,
            decision: result.decision,
          });
          return;
        }
        if (result.decision === 'REQUIRE_APPROVAL') {
          res.status(403).json({
            error: 'Action paused pending Aegis security approval',
            requestId: result.requestId,
            decision: result.decision,
          });
          return;
        }
        next();
      } catch (err) {
        if (this.failMode === 'fail_open') {
          next();
          return;
        }
        res.status(503).json({
          error: 'Aegis Security Gateway unavailable (fail-closed)',
          detail: (err as Error).message,
        });
      }
    };
  }

  /**
   * Cryptographically verifies X-Aegis-Context attached by the Aegis Reverse Proxy.
   */
  static verifyContextHeader(
    headerValue: string,
    gatewaySigningSecret: string,
    maxAgeMs = 60_000
  ): { valid: boolean; payload?: Record<string, unknown>; reason?: string } {
    const parts = headerValue.split('.');
    if (parts.length !== 2) {
      return { valid: false, reason: 'Malformed X-Aegis-Context format' };
    }
    const [encodedPayload, signature] = parts;
    const expectedSig = createHmac('sha256', gatewaySigningSecret)
      .update(encodedPayload)
      .digest('hex');

    const sigBuf = Buffer.from(signature, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
      return { valid: false, reason: 'Invalid X-Aegis-Context signature' };
    }

    try {
      const payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8')) as Record<
        string,
        unknown
      >;
      const issuedAt = Number(payload.iat ?? 0);
      if (!issuedAt || Math.abs(Date.now() - issuedAt) > maxAgeMs) {
        return { valid: false, reason: 'Expired X-Aegis-Context token' };
      }
      return { valid: true, payload };
    } catch {
      return { valid: false, reason: 'Corrupt X-Aegis-Context payload' };
    }
  }
}
