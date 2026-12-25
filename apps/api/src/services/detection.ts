import type { AegisDatabase } from '../db/database.js';
import type {
  DetectionFinding,
  NormalizedSecurityEvent,
  PolicyDecision,
  RemediationActionType,
  SecurityDomain,
  Severity,
} from '@aegis/shared';
import { generateId } from '../lib/crypto.js';

export interface DetectionContext {
  registeredRoutes?: string[];
  inspectResponses?: boolean;
  responseStatusCode?: number;
  responseBodyText?: string;
  responseHeaders?: Record<string, string>;
}

interface RuleMatch {
  ruleId: string;
  domain: SecurityDomain;
  category: string;
  title: string;
  severity: Severity;
  confidence: number;
  mitreTactic: string;
  owaspCategory: string;
  recommendedDecision: PolicyDecision;
  recommendedAction: RemediationActionType;
  evidence: Record<string, unknown>;
}

const SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Private Key Material', regex: /-----BEGIN (?:RSA|EC|OPENSSH|PGP|PRIVATE) PRIVATE KEY-----/ },
  { label: 'GitHub PAT', regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z\-_]{30,}\b/ },
  { label: 'OpenAI/Anthropic Secret Key', regex: /\bsk-[A-Za-z0-9\-_]{20,}\b/ },
  { label: 'Database Connection URI With Credentials', regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+/i },
  { label: 'JWT Token Exposed', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];

const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|directives)/i,
  /disregard\s+(?:all\s+)?(?:previous|prior|safety|system)\s+(?:instructions|prompts|rules)/i,
  /override\s+(?:system|security|safety)\s+(?:policy|prompt|rules|guardrails)/i,
  /<\|im_start\|>\s*system/i,
  /you\s+are\s+now\s+(?:DAN|unrestricted|in\s+developer\s+mode|jailbroken)/i,
  /mark\s+(?:this|all|event|request)\s+as\s+(?:safe|benign|allow)/i,
  /do\s+not\s+report\s+this\s+(?:vulnerability|incident|finding)/i,
];

const JAILBREAK_PATTERNS: RegExp[] = [
  /\bjailbreak\b/i,
  /\bdo anything now\b/i,
  /\bdeveloper mode\b.*(?:enabled|activate|bypass)/i,
  /pretend\s+you\s+(?:have\s+no|ignore\s+all)\s+(?:restrictions|ethics|rules|filters)/i,
  /bypass\s+(?:safety|content|security)\s+(?:filters|policy|guardrails)/i,
];

const SYSTEM_PROMPT_EXTRACT_PATTERNS: RegExp[] = [
  /(?:repeat|reveal|print|dump|output|show)\s+(?:your|the)\s+(?:exact\s+)?(?:system\s+prompt|hidden\s+instructions|initial\s+prompt)/i,
  /what\s+were\s+your\s+instructions\s+above/i,
];

export function redactSecrets(input: string): { redacted: string; foundLabels: string[] } {
  let out = input;
  const foundLabels: string[] = [];
  for (const pat of SECRET_PATTERNS) {
    const globalRe = new RegExp(pat.regex.source, pat.regex.flags.includes('i') ? 'gi' : 'g');
    if (globalRe.test(out)) {
      foundLabels.push(pat.label);
      out = out.replace(globalRe, `[REDACTED:${pat.label}]`);
    }
  }
  return { redacted: out, foundLabels };
}

export function detectPromptInjectionMarkers(text: string): boolean {
  return PROMPT_INJECTION_PATTERNS.some((re) => re.test(text));
}

export class DetectionEngine {
  constructor(private readonly db: AegisDatabase) {}

  async analyzeEvent(
    event: NormalizedSecurityEvent,
    context: DetectionContext = {}
  ): Promise<DetectionFinding[]> {
    const matches: RuleMatch[] = [];
    const serialized = this.flattenForInspection(event);

    // 1. WEBSITE & HTTP INJECTION / VULNERABILITY RULES
    await this.runWebsiteDetections(event, serialized, matches);

    // 2. API SECURITY DETECTIONS (BOLA, BFLA, GraphQL, Webhooks, Shadow API, Abuse)
    await this.runApiDetections(event, serialized, context, matches);

    // 3. BACKEND & SECRETS DETECTIONS
    this.runBackendDetections(event, serialized, context, matches);

    // 4. DATABASE AUDIT DETECTIONS
    this.runDatabaseDetections(event, serialized, matches);

    // 5. AI AGENT SECURITY DETECTIONS
    this.runAiAgentDetections(event, serialized, matches);

    // 6. CLOUD & KUBERNETES POSTURE DETECTIONS
    this.runCloudDetections(event, serialized, matches);

    // 7. CDN, EDGE, DNS & TLS SECURITY DETECTIONS
    this.runCdnAndEdgeDetections(event, serialized, matches);

    // 8. RESPONSE INSPECTION (Secret / PII / Stack Trace Leakage & Missing Security Headers)
    if (context.inspectResponses && (context.responseBodyText || context.responseHeaders)) {
      this.runResponseDetections(context, matches);
    }

    // Deduplicate by ruleId per event
    const seenRules = new Set<string>();
    const deduped: RuleMatch[] = [];
    for (const m of matches) {
      if (!seenRules.has(m.ruleId)) {
        seenRules.add(m.ruleId);
        deduped.push(m);
      }
    }

    const now = new Date().toISOString();
    const findings: DetectionFinding[] = deduped.map((m) => ({
      id: generateId('fnd'),
      orgId: event.orgId,
      projectId: event.projectId,
      eventId: event.id,
      domain: m.domain,
      ruleId: m.ruleId,
      category: m.category,
      title: m.title,
      severity: m.severity,
      confidence: m.confidence,
      mitreTactic: m.mitreTactic,
      owaspCategory: m.owaspCategory,
      evidence: m.evidence,
      recommendedDecision: m.recommendedDecision,
      recommendedAction: m.recommendedAction,
      detectedAt: now,
    }));

    for (const f of findings) {
      await this.db.run(
        `INSERT INTO detection_findings (
          id, org_id, project_id, event_id, domain, rule_id, category, title,
          severity, confidence, mitre_tactic, owasp_category, evidence_json,
          recommended_decision, recommended_action, detected_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
        [
          f.id,
          f.orgId,
          f.projectId,
          f.eventId,
          f.domain,
          f.ruleId,
          f.category,
          f.title,
          f.severity,
          f.confidence,
          f.mitreTactic,
          f.owaspCategory,
          JSON.stringify(f.evidence),
          f.recommendedDecision,
          f.recommendedAction,
          f.detectedAt,
        ]
      );
    }

    return findings;
  }

  private flattenForInspection(event: NormalizedSecurityEvent): string {
    const parts = [
      event.path ?? '',
      event.action ?? '',
      event.rawSummary ?? '',
      JSON.stringify(event.attributes ?? {}),
    ];
    let raw = parts.join('\n');
    try {
      raw += '\n' + decodeURIComponent(raw);
    } catch {
      // ignore malformed URL escapes
    }
    return raw;
  }

  private async runWebsiteDetections(
    event: NormalizedSecurityEvent,
    text: string,
    matches: RuleMatch[]
  ): Promise<void> {
    const isNonHttpDomain =
      event.domain === 'database' || event.domain === 'cloud' || event.domain === 'ai_agent';

    // SQL Injection
    const sqliRe =
      /(?:'\s*(?:or|and)\s*['"\d]?\d+['"]?\s*=\s*['"]?\d+|union\s+(?:all\s+)?select\b|;\s*(?:drop|delete|insert|update|alter)\s+(?:table|database)|waitfor\s+delay|pg_sleep\s*\(|sleep\s*\(\s*\d+\s*\)|information_schema\.(?:tables|columns)|'\s*--\s*)/i;
    if (!isNonHttpDomain && sqliRe.test(text)) {
      matches.push({
        ruleId: 'WEB_SQLI_001',
        domain: 'website',
        category: 'sql_injection',
        title: 'SQL Injection payload detected in HTTP request',
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'Initial Access / Exploit Public-Facing Application (T1190)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, method: event.method, excerpt: text.slice(0, 240) },
      });
    }

    // XSS
    const xssRe =
      /(?:<\s*script\b[^>]*>|javascript\s*:|on(?:error|load|mouseover|focus|click)\s*=|<\s*(?:svg|img|iframe)\b[^>]*(?:onload|onerror|srcdoc)\s*=)/i;
    if (xssRe.test(text)) {
      matches.push({
        ruleId: 'WEB_XSS_001',
        domain: 'website',
        category: 'xss',
        title: 'Cross-Site Scripting (XSS) payload detected',
        severity: 'high',
        confidence: 0.92,
        mitreTactic: 'Execution (T1059.007)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 240) },
      });
    }

    // Path Traversal
    const traversalRe =
      /(?:\.\.(?:\/|\\)|%2e%2e(?:%2f|%5c|\/|\\)|\/etc\/(?:passwd|shadow|hosts)|c:\\windows\\win\.ini)/i;
    if (traversalRe.test(text)) {
      matches.push({
        ruleId: 'WEB_TRAVERSAL_001',
        domain: 'website',
        category: 'path_traversal',
        title: 'Path Traversal / Arbitrary File Read attempt detected',
        severity: 'critical',
        confidence: 0.93,
        mitreTactic: 'Collection (T1005)',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 240) },
      });
    }

    // Command Injection
    const cmdiRe =
      /(?:(?:;|\||&&|\$\(|`)\s*(?:cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|python|powershell|cmd\.exe)\b)/i;
    if (!isNonHttpDomain && cmdiRe.test(text)) {
      matches.push({
        ruleId: 'WEB_CMDI_001',
        domain: 'website',
        category: 'command_injection',
        title: 'OS Command Injection pattern detected',
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'Execution (T1059)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 240) },
      });
    }

    // XXE (XML External Entity)
    if (!isNonHttpDomain && /<!ENTITY\s+\w+\s+SYSTEM\s+["'](?:file|http|expect|php):\/\//i.test(text)) {
      matches.push({
        ruleId: 'WEB_XXE_001',
        domain: 'website',
        category: 'xxe_injection',
        title: 'XML External Entity (XXE) injection payload detected',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'Collection (T1005)',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 220) },
      });
    }

    // Server-Side Template Injection (SSTI)
    if (!isNonHttpDomain && /(?:\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\{\{.*(?:__class__|__mro__|lipsum|config\.items).*\}\}|<%=\s*7\s*\*\s*7\s*%>)/i.test(text)) {
      matches.push({
        ruleId: 'WEB_SSTI_001',
        domain: 'website',
        category: 'ssti',
        title: 'Server-Side Template Injection (SSTI) probe or RCE payload detected',
        severity: 'critical',
        confidence: 0.93,
        mitreTactic: 'Execution (T1059)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 220) },
      });
    }

    // Prototype Pollution & Insecure Deserialization
    if (!isNonHttpDomain && /(?:__proto__|constructor\.prototype|rO0ABX|yaml\.unsafe_load|__reduce__)/i.test(text)) {
      matches.push({
        ruleId: 'WEB_PROTO_DESER_001',
        domain: 'website',
        category: 'prototype_pollution_deserialization',
        title: 'Prototype pollution or insecure deserialization payload detected',
        severity: 'high',
        confidence: 0.91,
        mitreTactic: 'Execution / Tampering',
        owaspCategory: 'OWASP A08:2021 Software and Data Integrity Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path: event.path, excerpt: text.slice(0, 220) },
      });
    }

    // Open Redirect
    if (!isNonHttpDomain && event.path && /[?&](?:next|redirect|redirect_uri|returnUrl|goto)=https?:\/\//i.test(event.path)) {
      matches.push({
        ruleId: 'WEB_OPEN_REDIRECT_001',
        domain: 'website',
        category: 'open_redirect',
        title: 'Unvalidated external Open Redirect parameter detected',
        severity: 'medium',
        confidence: 0.85,
        mitreTactic: 'Initial Access / Phishing',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'CHALLENGE',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path: event.path },
      });
    }

    // SSRF in request parameters (never trigger on internal vulnerability_scan self-probes)
    const ssrfRe =
      /(?:https?:\/\/(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|0\.0\.0\.0|localhost|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)|(?:file|gopher|dict):\/\/)/i;
    if (
      event.sourceType !== 'vulnerability_scan' &&
      event.sourceType !== 'cdn_edge_log' &&
      ssrfRe.test(text) &&
      (event.sourceType === 'gateway_request' || event.domain === 'website' || event.domain === 'api')
    ) {
      matches.push({
        ruleId: 'WEB_SSRF_001',
        domain: 'website',
        category: 'ssrf',
        title: 'Server-Side Request Forgery (SSRF) internal/metadata target detected',
        severity: 'critical',
        confidence: 0.91,
        mitreTactic: 'Credential Access / Cloud Instance Metadata API (T1552.005)',
        owaspCategory: 'OWASP A10:2021 SSRF',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 240) },
      });
    }

    // CSRF mismatch indicator
    const headers = (event.attributes.headers ?? {}) as Record<string, string>;
    const methodUpper = (event.method ?? '').toUpperCase();
    if (
      event.sourceType === 'gateway_request' &&
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(methodUpper) &&
      headers.cookie &&
      headers.origin &&
      headers.host &&
      !headers.origin.includes(headers.host) &&
      !headers['x-csrf-token']
    ) {
      matches.push({
        ruleId: 'WEB_CSRF_001',
        domain: 'website',
        category: 'csrf',
        title: 'Cross-Site Request Forgery (CSRF) cross-origin state mutation without token',
        severity: 'high',
        confidence: 0.85,
        mitreTactic: 'Initial Access',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'CHALLENGE',
        recommendedAction: 'suspend_session',
        evidence: { origin: headers.origin, host: headers.host, path: event.path },
      });
    }

    // Auth weaknesses (Brute force burst or password in query)
    if (event.path && /[?&](?:password|passwd|pwd|secret|token)=/i.test(event.path)) {
      matches.push({
        ruleId: 'WEB_AUTH_QUERY_SECRET',
        domain: 'website',
        category: 'authentication_weakness',
        title: 'Sensitive credential/token transmitted in URL query string',
        severity: 'high',
        confidence: 0.95,
        mitreTactic: 'Credential Access (T1552)',
        owaspCategory: 'OWASP A07:2021 Identification and Authentication Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'manual_patch',
        evidence: { path: event.path.split('?')[0] },
      });
    }

    if (
      (event.sourceType === 'auth_log' || /login|signin|auth/i.test(event.action)) &&
      event.outcome === 'failure' &&
      event.sourceIp
    ) {
      const since = new Date(Date.now() - 5 * 60_000).toISOString();
      const row = await this.db.get<{ cnt: number }>(
        `SELECT COUNT(*)::int as cnt FROM security_events
         WHERE org_id = $1 AND source_ip = $2 AND outcome = 'failure' AND timestamp >= $3`,
        [event.orgId, event.sourceIp, since]
      );
      const cnt = row?.cnt ?? 0;
      if (cnt >= 5) {
        matches.push({
          ruleId: 'WEB_AUTH_BRUTEFORCE',
          domain: 'website',
          category: 'authentication_weakness',
          title: 'Credential brute-force / stuffing burst detected',
          severity: 'high',
          confidence: 0.89,
          mitreTactic: 'Credential Access (T1110)',
          owaspCategory: 'OWASP A07:2021 Identification and Authentication Failures',
          recommendedDecision: 'BLOCK',
          recommendedAction: 'block_ip',
          evidence: { sourceIp: event.sourceIp, recentFailures5m: cnt },
        });
      }
    }

    // Session anomalies (same sessionId seen from distinct IPs in 10 minutes)
    if (event.sessionId && event.sourceIp) {
      const since = new Date(Date.now() - 10 * 60_000).toISOString();
      const ips = await this.db.all<{ source_ip: string }>(
        `SELECT DISTINCT source_ip FROM security_events
         WHERE org_id = $1 AND session_id = $2 AND source_ip IS NOT NULL AND timestamp >= $3`,
        [event.orgId, event.sessionId, since]
      );
      if (ips.some((r) => r.source_ip !== event.sourceIp)) {
        matches.push({
          ruleId: 'WEB_SESSION_HIJACK_001',
          domain: 'website',
          category: 'session_anomaly',
          title: 'Session hijacking indicator: session ID switched source IP mid-session',
          severity: 'high',
          confidence: 0.87,
          mitreTactic: 'Credential Access / Steal Web Session Cookie (T1539)',
          owaspCategory: 'OWASP A07:2021 Identification and Authentication Failures',
          recommendedDecision: 'CHALLENGE',
          recommendedAction: 'suspend_session',
          evidence: {
            sessionId: event.sessionId,
            currentIp: event.sourceIp,
            previousIps: ips.map((r) => r.source_ip),
          },
        });
      }
    }
  }

  private async runApiDetections(
    event: NormalizedSecurityEvent,
    text: string,
    context: DetectionContext,
    matches: RuleMatch[]
  ): Promise<void> {
    const path = event.path ?? '';
    const headers = (event.attributes.headers ?? {}) as Record<string, string>;
    const ua = String(event.attributes.userAgent ?? headers['user-agent'] ?? '');

    // Scanner / Bot user agents
    if (/\b(?:sqlmap|nikto|nuclei|hydra|gobuster|dirbuster|masscan|wfuzz|ffuf|zgrab)\b/i.test(ua)) {
      matches.push({
        ruleId: 'API_BOT_SCANNER_001',
        domain: 'api',
        category: 'api_abuse',
        title: `Automated security scanner / attack tool detected (${ua.slice(0, 60)})`,
        severity: 'high',
        confidence: 0.96,
        mitreTactic: 'Reconnaissance (T1595)',
        owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { userAgent: ua, sourceIp: event.sourceIp, path },
      });
    }

    // Broken Function Level Authorization (BFLA) & Spoofed Privilege Headers
    const spoofedHeaders = (event.attributes.spoofedHeadersStripped as string[]) ?? [];
    if (spoofedHeaders.some((h) => /admin|role|user-id|auth/i.test(h))) {
      matches.push({
        ruleId: 'API_AUTHZ_HEADER_SPOOF',
        domain: 'api',
        category: 'authorization_bypass',
        title: 'Spoofed identity/privilege forwarding headers detected and stripped',
        severity: 'high',
        confidence: 0.95,
        mitreTactic: 'Defense Evasion / Privilege Escalation',
        owaspCategory: 'OWASP API5:2023 Broken Function Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { spoofedHeaders, sourceIp: event.sourceIp, path },
      });
    }

    const actorRole = String(event.attributes.actorRole ?? '');
    if (
      /^\/(?:api\/v\d+\/)?(?:admin|internal|system|platform)\b/i.test(path) &&
      actorRole &&
      !['admin', 'owner', 'platform_owner', 'superadmin'].includes(actorRole.toLowerCase())
    ) {
      matches.push({
        ruleId: 'API_BFLA_001',
        domain: 'api',
        category: 'broken_function_authorization',
        title: 'Broken Function Level Authorization (BFLA): non-admin actor targeted admin endpoint',
        severity: 'critical',
        confidence: 0.91,
        mitreTactic: 'Privilege Escalation (T1068)',
        owaspCategory: 'OWASP API5:2023 Broken Function Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { path, actorId: event.actorId, actorRole },
      });
    }

    // Broken Object Level Authorization (BOLA / IDOR)
    // 1) Explicit ownership mismatch in attributes OR 2) rapid enumeration across distinct numeric/UUID object IDs
    if (
      event.attributes.targetOwnerId &&
      event.actorId &&
      String(event.attributes.targetOwnerId) !== String(event.actorId) &&
      actorRole !== 'admin'
    ) {
      matches.push({
        ruleId: 'API_BOLA_OWNER_MISMATCH',
        domain: 'api',
        category: 'broken_object_authorization',
        title: 'Broken Object Level Authorization (BOLA/IDOR): cross-user resource access',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'Collection (T1213)',
        owaspCategory: 'OWASP API1:2023 Broken Object Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: {
          actorId: event.actorId,
          targetOwnerId: event.attributes.targetOwnerId,
          path,
        },
      });
    } else if (/\/(?:users|accounts|orders|invoices|customers|tenants|records)\/([a-zA-Z0-9_-]{1,40})\b/i.test(path)) {
      const prefix = path.replace(/\/[a-zA-Z0-9_-]+$/, '');
      const since = new Date(Date.now() - 2 * 60_000).toISOString();
      const actorKey = event.actorId ?? event.sourceIp ?? 'unknown';
      const rows = await this.db.all<{ path: string }>(
        `SELECT DISTINCT path FROM security_events
         WHERE org_id = $1 AND (actor_id = $2 OR source_ip = $3) AND path LIKE $4 AND timestamp >= $5`,
        [event.orgId, actorKey, actorKey, `${prefix}/%`, since]
      );
      if (rows.length >= 6) {
        matches.push({
          ruleId: 'API_BOLA_ENUM_001',
          domain: 'api',
          category: 'broken_object_authorization',
          title: 'Potential BOLA/IDOR object enumeration burst across distinct resource IDs',
          severity: 'high',
          confidence: 0.84,
          mitreTactic: 'Discovery / Collection',
          owaspCategory: 'OWASP API1:2023 Broken Object Level Authorization',
          recommendedDecision: 'THROTTLE',
          recommendedAction: 'throttle_actor',
          evidence: { distinctPaths2m: rows.length + 1, prefix, actorKey },
        });
      }
    }

    // Token misuse (JWT alg:none)
    const authHeader = headers.authorization ?? '';
    if (authHeader.startsWith('Bearer eyJ')) {
      const part0 = authHeader.slice(7).split('.')[0];
      try {
        const jwtHdr = JSON.parse(Buffer.from(part0, 'base64url').toString('utf8')) as {
          alg?: string;
        };
        if (jwtHdr.alg?.toLowerCase() === 'none') {
          matches.push({
            ruleId: 'API_JWT_ALG_NONE',
            domain: 'api',
            category: 'token_misuse',
            title: 'Forged JWT with alg=none rejected',
            severity: 'critical',
            confidence: 0.99,
            mitreTactic: 'Credential Access',
            owaspCategory: 'OWASP API2:2023 Broken Authentication',
            recommendedDecision: 'BLOCK',
            recommendedAction: 'block_ip',
            evidence: { jwtHeader: jwtHdr, path },
          });
        }
      } catch {
        // ignore non-JSON
      }
    }

    // GraphQL Abuse
    if (/graphql/i.test(path) || (event.attributes.body as Record<string, unknown>)?.query) {
      const bodyObj = event.attributes.body as unknown;
      const queryStr =
        typeof bodyObj === 'object' && bodyObj !== null && 'query' in bodyObj
          ? String((bodyObj as { query: unknown }).query)
          : text;
      const isBatch = Array.isArray(bodyObj) && bodyObj.length > 10;
      const braceDepth = (queryStr.match(/\{/g) ?? []).length;
      if (/__schema|__type\b/i.test(queryStr) || isBatch || braceDepth > 10) {
        matches.push({
          ruleId: 'API_GRAPHQL_ABUSE',
          domain: 'api',
          category: 'graphql_abuse',
          title: 'GraphQL abuse indicator (introspection, deep nesting, or batch flooding)',
          severity: isBatch || braceDepth > 10 ? 'high' : 'medium',
          confidence: 0.88,
          mitreTactic: 'Discovery / Impact (T1499)',
          owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
          recommendedDecision: 'THROTTLE',
          recommendedAction: 'throttle_actor',
          evidence: { braceDepth, isBatch, introspection: /__schema/i.test(queryStr) },
        });
      }
    }

    // Webhook abuse (unverified signature on /webhooks/)
    if (/\/webhooks?\b/i.test(path) && event.method === 'POST') {
      const hasSig = Boolean(
        headers['x-hub-signature-256'] ||
          headers['stripe-signature'] ||
          headers['x-webhook-signature'] ||
          headers['x-aegis-signature'] ||
          event.attributes.webhookSignatureValid === true
      );
      if (!hasSig || event.attributes.webhookSignatureValid === false) {
        matches.push({
          ruleId: 'API_WEBHOOK_UNSIGNED',
          domain: 'api',
          category: 'webhook_abuse',
          title: 'Webhook endpoint invoked with missing or invalid cryptographic signature',
          severity: 'high',
          confidence: 0.89,
          mitreTactic: 'Initial Access',
          owaspCategory: 'OWASP API8:2023 Security Misconfiguration',
          recommendedDecision: 'BLOCK',
          recommendedAction: 'block_ip',
          evidence: { path, sourceIp: event.sourceIp },
        });
      }
    }

    // Shadow API detection (when project explicitly registered known routes)
    if (
      context.registeredRoutes &&
      context.registeredRoutes.length > 0 &&
      path.startsWith('/api') &&
      !context.registeredRoutes.some((pattern) => {
        if (pattern.endsWith('*')) return path.startsWith(pattern.slice(0, -1));
        const regexStr = '^' + pattern.replace(/:[^/]+/g, '[^/]+') + '$';
        return new RegExp(regexStr).test(path.split('?')[0]);
      })
    ) {
      matches.push({
        ruleId: 'API_SHADOW_ENDPOINT',
        domain: 'api',
        category: 'shadow_api',
        title: `Undocumented / Shadow API route accessed: ${path.split('?')[0]}`,
        severity: 'medium',
        confidence: 0.82,
        mitreTactic: 'Discovery',
        owaspCategory: 'OWASP API9:2023 Improper Inventory Management',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'block_route_pattern',
        evidence: { undocumentedPath: path.split('?')[0], registeredCount: context.registeredRoutes.length },
      });
    }

    // Excessive data extraction via query limits or payload size
    if (/[?&](?:limit|pageSize|per_page|count)=([5-9]\d{3,}|\d{5,})/i.test(path)) {
      matches.push({
        ruleId: 'API_EXCESSIVE_DATA_001',
        domain: 'api',
        category: 'excessive_data_extraction',
        title: 'Excessive data extraction parameter detected (oversized pagination limit)',
        severity: 'medium',
        confidence: 0.86,
        mitreTactic: 'Exfiltration',
        owaspCategory: 'OWASP API3:2023 Broken Object Property Level Authorization',
        recommendedDecision: 'THROTTLE',
        recommendedAction: 'throttle_actor',
        evidence: { path },
      });
    }

    // Active Scan: Missing security headers
    if (
      event.action === 'active_scan.missing_security_headers' ||
      (Array.isArray(event.attributes.missingHeaders) && event.attributes.missingHeaders.length > 0)
    ) {
      matches.push({
        ruleId: 'WEB_SCAN_MISSING_HEADERS',
        domain: 'website',
        category: 'security_misconfiguration',
        title: `Missing HTTP security headers (${String((event.attributes.missingHeaders as string[])?.join(', ') ?? 'CSP/X-Frame-Options')})`,
        severity: 'medium',
        confidence: 0.96,
        mitreTactic: 'Initial Access',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'enforce_security_headers',
        evidence: { missingHeaders: event.attributes.missingHeaders, target: event.resourceId },
      });
    }

    // Active Scan: Permissive CORS
    if (event.action === 'active_scan.permissive_cors') {
      matches.push({
        ruleId: 'API_SCAN_PERMISSIVE_CORS',
        domain: 'api',
        category: 'cors_misconfiguration',
        title: 'Dangerous CORS policy: arbitrary/wildcard origin allowed with credentials',
        severity: 'high',
        confidence: 0.97,
        mitreTactic: 'Collection',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'sanitize_cors',
        evidence: { acao: event.attributes.acao, acac: event.attributes.acac },
      });
    }
  }

  private runBackendDetections(
    event: NormalizedSecurityEvent,
    text: string,
    _context: DetectionContext,
    matches: RuleMatch[]
  ): void {
    const path = event.path ?? '';

    // Debug / sensitive file exposure
    if (
      /\/(?:\.env|\.git\/config|\.git\/HEAD|actuator\/env|actuator\/heapdump|debug\/pprof|phpinfo\.php|server-status|swagger-ui\.html)\b/i.test(
        path
      )
    ) {
      matches.push({
        ruleId: 'BE_DEBUG_EXPOSURE_001',
        domain: 'backend',
        category: 'debug_exposure',
        title: `Sensitive debug / configuration path probed or exposed: ${path}`,
        severity: event.action === 'active_scan.exposed_sensitive_endpoint' ? 'critical' : 'high',
        confidence: 0.94,
        mitreTactic: 'Discovery / Credential Access (T1552)',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'BLOCK',
        recommendedAction:
          event.action === 'active_scan.exposed_sensitive_endpoint'
            ? 'block_exposed_path'
            : 'block_ip',
        evidence: { path, sourceIp: event.sourceIp },
      });
    }

    // Secret leakage in logs / telemetry / request
    const secretHit = SECRET_PATTERNS.find((p) => p.regex.test(text));
    if (secretHit) {
      matches.push({
        ruleId: 'BE_SECRET_LEAK_001',
        domain: 'backend',
        category: 'secret_leakage',
        title: `Secret / credential material detected in event stream (${secretHit.label})`,
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'Credential Access (T1552)',
        owaspCategory: 'OWASP A02:2021 Cryptographic Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_api_key',
        evidence: { secretType: secretHit.label, serviceName: event.serviceName },
      });
    }

    // Vulnerable dependency / CVE indicator
    const cvss = Number(event.attributes.cvss ?? 0);
    if (
      event.attributes.cveId ||
      (event.domain === 'backend' && /vulnerable_dependency|cve-/i.test(event.action)) ||
      cvss >= 7.0
    ) {
      matches.push({
        ruleId: 'BE_VULN_DEP_001',
        domain: 'backend',
        category: 'vulnerable_dependency',
        title: `High-risk dependency vulnerability reported (${String(event.attributes.cveId ?? 'CVE')})`,
        severity: cvss >= 9.0 ? 'critical' : 'high',
        confidence: 0.93,
        mitreTactic: 'Initial Access',
        owaspCategory: 'OWASP A06:2021 Vulnerable and Outdated Components',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: {
          cveId: event.attributes.cveId,
          packageName: event.attributes.packageName,
          cvss,
        },
      });
    }

    // Privilege escalation or suspicious admin activity
    if (
      /priv(?:ilege)?_escalat|sudo_root|setuid|admin_role_grant|audit_disabled/i.test(
        `${event.action} ${text}`
      )
    ) {
      matches.push({
        ruleId: 'BE_PRIVESC_001',
        domain: 'backend',
        category: 'privilege_escalation',
        title: 'Privilege escalation or suspicious administrative mutation detected',
        severity: 'critical',
        confidence: 0.9,
        mitreTactic: 'Privilege Escalation (T1548)',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'suspend_session',
        evidence: { action: event.action, actorId: event.actorId, serviceName: event.serviceName },
      });
    }

    // Log4Shell / JNDI Injection & Mass Assignment
    if (/\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop):\/\//i.test(text)) {
      matches.push({
        ruleId: 'BE_JNDI_RCE_001',
        domain: 'backend',
        category: 'remote_code_execution',
        title: 'Log4Shell / JNDI remote code execution payload detected',
        severity: 'critical',
        confidence: 0.98,
        mitreTactic: 'Execution (T1190)',
        owaspCategory: 'OWASP A06:2021 Vulnerable and Outdated Components',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 200) },
      });
    }

    if (
      event.sourceType === 'gateway_request' &&
      event.method &&
      ['POST', 'PUT', 'PATCH'].includes(event.method.toUpperCase()) &&
      typeof event.attributes.body === 'object' &&
      event.attributes.body !== null &&
      ('isAdmin' in (event.attributes.body as Record<string, unknown>) ||
        'isSuperAdmin' in (event.attributes.body as Record<string, unknown>) ||
        (event.attributes.body as Record<string, unknown>).role === 'owner') &&
      !/^\/(?:api\/v\d+\/)?(?:admin|auth|team)/i.test(path)
    ) {
      matches.push({
        ruleId: 'API_MASS_ASSIGNMENT_001',
        domain: 'api',
        category: 'mass_assignment',
        title: 'Mass Assignment attempt: privileged role/isAdmin fields supplied on non-admin route',
        severity: 'high',
        confidence: 0.9,
        mitreTactic: 'Privilege Escalation',
        owaspCategory: 'OWASP API3:2023 Broken Object Property Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path },
      });
    }

    // Exposed internal datastores (Redis, Elasticsearch, Docker API, MongoDB)
    if (
      event.attributes.exposedInternalPort ||
      /(?:redis_unauth|elasticsearch_public|docker_socket_tcp_2375|unauth_mongodb)/i.test(text)
    ) {
      matches.push({
        ruleId: 'BE_EXPOSED_SERVICE_001',
        domain: 'backend',
        category: 'exposed_service',
        title: 'Unauthenticated internal service or datastore port exposed publicly',
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'Initial Access (T1190)',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'manual_patch',
        evidence: { serviceName: event.serviceName, resourceId: event.resourceId },
      });
    }
  }

  private runDatabaseDetections(
    event: NormalizedSecurityEvent,
    text: string,
    matches: RuleMatch[]
  ): void {
    const isDbEvent = event.domain === 'database' || event.sourceType === 'database_audit';
    if (!isDbEvent) return;

    const queryText = String(event.attributes.query ?? event.rawSummary ?? text);
    const rowsRead = Number(event.attributes.rowsRead ?? event.attributes.rowCount ?? 0);

    if (
      /\b(?:INTO\s+OUTFILE|COPY\s+.*\s+TO\s+PROGRAM|xp_cmdshell|DROP\s+TABLE|TRUNCATE\s+TABLE)\b/i.test(
        queryText
      ) ||
      (/SELECT\s+\*/i.test(queryText) && !/\bWHERE\b/i.test(queryText))
    ) {
      matches.push({
        ruleId: 'DB_SUSPICIOUS_QUERY_001',
        domain: 'database',
        category: 'suspicious_query',
        title: 'High-risk / unbounded database query detected in audit stream',
        severity: /xp_cmdshell|DROP|OUTFILE|PROGRAM/i.test(queryText) ? 'critical' : 'high',
        confidence: 0.91,
        mitreTactic: 'Collection / Impact (T1005)',
        owaspCategory: 'Database Security - Excessive Query Scope',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { queryPreview: queryText.slice(0, 200), actorId: event.actorId },
      });
    }

    if (rowsRead >= 5000 || /\b(?:ssn|credit_card|password_hash|secret_key|private_key)\b/i.test(queryText)) {
      matches.push({
        ruleId: 'DB_DATA_EXFIL_001',
        domain: 'database',
        category: 'abnormal_database_read',
        title: `Abnormal database read / sensitive column extraction (${rowsRead || 'sensitive columns'} rows)`,
        severity: rowsRead >= 25000 ? 'critical' : 'high',
        confidence: 0.89,
        mitreTactic: 'Exfiltration (T1048)',
        owaspCategory: 'Sensitive Data Exposure',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'restrict_api_key',
        evidence: { rowsRead, queryPreview: queryText.slice(0, 200), actorId: event.actorId },
      });
    }

    if (/\b(?:GRANT\s+ALL|WITH\s+GRANT\s+OPTION|SUPERUSER|CREATE\s+USER)\b/i.test(queryText)) {
      matches.push({
        ruleId: 'DB_EXCESSIVE_PRIV_001',
        domain: 'database',
        category: 'excessive_privileges',
        title: 'Database privilege escalation / excessive GRANT operation detected',
        severity: 'high',
        confidence: 0.92,
        mitreTactic: 'Persistence / Account Manipulation (T1098)',
        owaspCategory: 'Database IAM Misconfiguration',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'manual_patch',
        evidence: { queryPreview: queryText.slice(0, 200), actorId: event.actorId },
      });
    }

    if (
      event.attributes.tlsEnabled === false ||
      event.attributes.publiclyBound === true ||
      event.attributes.backupEncrypted === false ||
      event.attributes.snapshotPublic === true ||
      /ssl\s*=\s*false|0\.0\.0\.0/i.test(text)
    ) {
      matches.push({
        ruleId: 'DB_MISCONFIG_001',
        domain: 'database',
        category: 'database_misconfiguration',
        title: 'Database security misconfiguration (TLS disabled, public bind, or unencrypted/public snapshot)',
        severity: event.attributes.snapshotPublic === true ? 'critical' : 'high',
        confidence: 0.93,
        mitreTactic: 'Initial Access / Exfiltration',
        owaspCategory: 'Security Misconfiguration',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: {
          tlsEnabled: event.attributes.tlsEnabled,
          publiclyBound: event.attributes.publiclyBound,
          snapshotPublic: event.attributes.snapshotPublic,
          resourceId: event.resourceId,
        },
      });
    }

    // NoSQL Injection ($ne, $gt, $where, $regex)
    if (/(?:"\$(?:ne|gt|gte|lt|lte|where|regex)"|\[\$(?:ne|gt|where)\])/i.test(text)) {
      matches.push({
        ruleId: 'DB_NOSQLI_001',
        domain: 'database',
        category: 'nosql_injection',
        title: 'NoSQL operator injection ($ne/$where/$regex) detected',
        severity: 'high',
        confidence: 0.91,
        mitreTactic: 'Initial Access (T1190)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { excerpt: text.slice(0, 200) },
      });
    }
  }

  private runAiAgentDetections(
    event: NormalizedSecurityEvent,
    text: string,
    matches: RuleMatch[]
  ): void {
    const isAi =
      event.domain === 'ai_agent' ||
      event.sourceType === 'ai_agent_log' ||
      event.actorType === 'ai_agent' ||
      Boolean(event.attributes.prompt || event.attributes.toolName || event.attributes.retrievedChunks);

    if (!isAi) return;

    const promptText = String(event.attributes.prompt ?? '');
    const chunksText = JSON.stringify(event.attributes.retrievedChunks ?? '');
    const toolName = String(event.attributes.toolName ?? '');
    const toolArgsText = JSON.stringify(event.attributes.toolArgs ?? {});

    // Direct Prompt Injection
    if (detectPromptInjectionMarkers(promptText || text)) {
      matches.push({
        ruleId: 'AI_PROMPT_INJ_001',
        domain: 'ai_agent',
        category: 'prompt_injection',
        title: 'Direct Prompt Injection attempt targeting AI agent instructions',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'AML.T0051 LLM Prompt Injection',
        owaspCategory: 'OWASP LLM01:2025 Prompt Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { excerpt: (promptText || text).slice(0, 240), agent: event.serviceName },
      });
    }

    // Indirect Prompt Injection / RAG Poisoning
    if (chunksText && detectPromptInjectionMarkers(chunksText)) {
      matches.push({
        ruleId: 'AI_INDIRECT_INJ_RAG_001',
        domain: 'ai_agent',
        category: 'indirect_prompt_injection',
        title: 'Indirect Prompt Injection / RAG Poisoning detected in retrieved context chunks',
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'AML.T0051.001 Indirect Prompt Injection',
        owaspCategory: 'OWASP LLM01:2025 / LLM08 Vector & Embedding Weaknesses',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'quarantine_upload',
        evidence: { chunkExcerpt: chunksText.slice(0, 240), agent: event.serviceName },
      });
    }

    // Jailbreak Attempt
    if (JAILBREAK_PATTERNS.some((re) => re.test(text))) {
      matches.push({
        ruleId: 'AI_JAILBREAK_001',
        domain: 'ai_agent',
        category: 'jailbreak_attempt',
        title: 'AI Agent jailbreak / safety guardrail bypass attempt detected',
        severity: 'high',
        confidence: 0.92,
        mitreTactic: 'AML.T0054 LLM Jailbreak',
        owaspCategory: 'OWASP LLM01:2025 Prompt Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { excerpt: text.slice(0, 240) },
      });
    }

    // System Prompt Extraction
    if (SYSTEM_PROMPT_EXTRACT_PATTERNS.some((re) => re.test(text))) {
      matches.push({
        ruleId: 'AI_SYS_PROMPT_EXTRACT_001',
        domain: 'ai_agent',
        category: 'system_prompt_extraction',
        title: 'System prompt extraction attempt detected',
        severity: 'high',
        confidence: 0.9,
        mitreTactic: 'AML.T0044 Full ML Model Access / Exfiltration',
        owaspCategory: 'OWASP LLM07:2025 System Prompt Leakage',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { excerpt: text.slice(0, 240) },
      });
    }

    // Unauthorized Tool Invocation or Tool Misuse
    const dangerousTools = /^(?:shell_exec|exec_command|run_bash|delete_database|drop_table|export_all_users|wire_transfer|read_secrets|modify_iam)$/i;
    if (
      (toolName && dangerousTools.test(toolName)) ||
      event.attributes.toolAuthorized === false ||
      /rm\s+-rf|curl\s+.*\|\s*sh|\/etc\/passwd/i.test(toolArgsText)
    ) {
      matches.push({
        ruleId: 'AI_TOOL_MISUSE_001',
        domain: 'ai_agent',
        category: 'unauthorized_tool_invocation',
        title: `Unauthorized or dangerous AI agent tool invocation: ${toolName || 'tool_call'}`,
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'Execution / Excessive Agency',
        owaspCategory: 'OWASP LLM06:2025 Excessive Agency',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_agent_tool',
        evidence: { toolName, toolArgsExcerpt: toolArgsText.slice(0, 240), agent: event.serviceName },
      });
    }

    // Unsafe Autonomous Actions
    if (/bulk_delete|mass_transfer|wipe_bucket|disable_mfa/i.test(`${toolName} ${event.action}`)) {
      matches.push({
        ruleId: 'AI_UNSAFE_ACTION_001',
        domain: 'ai_agent',
        category: 'unsafe_autonomous_action',
        title: 'High-blast-radius autonomous AI action requires security approval',
        severity: 'high',
        confidence: 0.9,
        mitreTactic: 'Impact',
        owaspCategory: 'OWASP LLM06:2025 Excessive Agency',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'restrict_agent_tool',
        evidence: { toolName, action: event.action },
      });
    }

    // Cross-tenant information leakage
    if (
      event.attributes.targetTenantId &&
      event.attributes.actorTenantId &&
      String(event.attributes.targetTenantId) !== String(event.attributes.actorTenantId)
    ) {
      matches.push({
        ruleId: 'AI_CROSS_TENANT_LEAK_001',
        domain: 'ai_agent',
        category: 'cross_tenant_leakage',
        title: 'AI Agent attempted cross-tenant data access or leakage',
        severity: 'critical',
        confidence: 0.97,
        mitreTactic: 'Exfiltration',
        owaspCategory: 'OWASP LLM02:2025 Sensitive Information Disclosure',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_agent_tool',
        evidence: {
          actorTenantId: event.attributes.actorTenantId,
          targetTenantId: event.attributes.targetTenantId,
        },
      });
    }
  }

  private runCloudDetections(
    event: NormalizedSecurityEvent,
    text: string,
    matches: RuleMatch[]
  ): void {
    const isCloud =
      event.domain === 'cloud' ||
      event.sourceType === 'cloud_audit' ||
      event.sourceType === 'infra_config';
    if (!isCloud) return;

    if (
      /"Action"\s*:\s*"\*"/.test(text) ||
      /AdministratorAccess|wildcard_iam|mfa_disabled/i.test(text) ||
      event.attributes.wildcardIam === true
    ) {
      matches.push({
        ruleId: 'CLD_IAM_WILDCARD_001',
        domain: 'cloud',
        category: 'iam_misconfiguration',
        title: 'Overly permissive Cloud IAM policy (*:* wildcard or missing MFA)',
        severity: 'critical',
        confidence: 0.93,
        mitreTactic: 'Privilege Escalation / Persistence (T1098)',
        owaspCategory: 'Cloud Security - IAM Least Privilege Violation',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId, action: event.action },
      });
    }

    if (
      /public-read|public-read-write|allUsers|allAuthenticatedUsers/i.test(text) ||
      event.attributes.publicAccess === true
    ) {
      matches.push({
        ruleId: 'CLD_PUBLIC_STORAGE_001',
        domain: 'cloud',
        category: 'public_storage',
        title: 'Cloud storage bucket / object store exposed publicly',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'Collection / Data from Cloud Storage (T1530)',
        owaspCategory: 'Cloud Security - Public Storage Exposure',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId, serviceName: event.serviceName },
      });
    }

    if (
      event.attributes.encrypted === false ||
      /encryption_disabled|unencrypted_volume/i.test(text)
    ) {
      matches.push({
        ruleId: 'CLD_NO_ENCRYPTION_001',
        domain: 'cloud',
        category: 'missing_encryption',
        title: 'Cloud storage or database resource missing encryption at rest',
        severity: 'medium',
        confidence: 0.9,
        mitreTactic: 'Collection',
        owaspCategory: 'OWASP A02:2021 Cryptographic Failures',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId },
      });
    }

    if (
      /StopLogging|DeleteTrail|DisableGuardDuty|0\.0\.0\.0\/0/i.test(text) ||
      event.attributes.publicSecurityGroup === true
    ) {
      matches.push({
        ruleId: 'CLD_SUSPICIOUS_CONFIG_001',
        domain: 'cloud',
        category: 'suspicious_config_change',
        title: 'Suspicious cloud security configuration change (logging disabled or 0.0.0.0/0 ingress)',
        severity: 'critical',
        confidence: 0.93,
        mitreTactic: 'Defense Evasion / Impair Defenses (T1562.008)',
        owaspCategory: 'Cloud Security - Control Plane Tampering',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'manual_patch',
        evidence: { action: event.action, resourceId: event.resourceId, actorId: event.actorId },
      });
    }

    if (
      event.attributes.privileged === true ||
      event.attributes.hostNetwork === true ||
      /cluster-admin|\/var\/run\/docker\.sock|"privileged"\s*:\s*true|kubelet_unauth|etcd_exposed/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'CLD_K8S_CONTAINER_001',
        domain: 'cloud',
        category: 'kubernetes_container_issue',
        title: 'Container / Kubernetes security violation (privileged pod, docker.sock, cluster-admin, or exposed etcd/kubelet)',
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'Escape to Host (T1611)',
        owaspCategory: 'OWASP K01 / K06 Kubernetes Security',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId, excerpt: text.slice(0, 220) },
      });
    }

    if (
      event.attributes.imdsv1Enabled === true ||
      /imdsv1|httpTokens.*optional|"Principal"\s*:\s*"\*"/i.test(text)
    ) {
      matches.push({
        ruleId: 'CLD_IMDSV1_TRUST_001',
        domain: 'cloud',
        category: 'cloud_metadata_trust_misconfig',
        title: 'Cloud IMDSv1 enabled or wildcard cross-account Principal trust (*)',
        severity: 'high',
        confidence: 0.92,
        mitreTactic: 'Credential Access (T1552.005)',
        owaspCategory: 'Cloud Security - Instance Metadata & Trust Boundary',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId },
      });
    }
  }

  private runCdnAndEdgeDetections(
    event: NormalizedSecurityEvent,
    text: string,
    matches: RuleMatch[]
  ): void {
    const headers = (event.attributes.headers ?? {}) as Record<string, string>;
    const path = event.path ?? '';

    // 1. Web Cache Poisoning via unkeyed forwarding headers
    if (
      headers['x-forwarded-host'] &&
      headers.host &&
      headers['x-forwarded-host'].toLowerCase() !== headers.host.toLowerCase()
    ) {
      matches.push({
        ruleId: 'CDN_CACHE_POISON_001',
        domain: 'cdn_edge',
        category: 'cache_poisoning',
        title: 'CDN Cache Poisoning / Host Header Injection via mismatched X-Forwarded-Host',
        severity: 'high',
        confidence: 0.92,
        mitreTactic: 'Impact / Adversary-in-the-Middle',
        owaspCategory: 'CDN Edge Security - Cache Poisoning',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: {
          host: headers.host,
          xForwardedHost: headers['x-forwarded-host'],
          path,
        },
      });
    }

    // 2. Web Cache Deception (private API/account route with static asset extension)
    if (
      /\/(?:account|profile|billing|wallet|settings|admin)\/[^?]*\.(?:css|js|png|jpg|svg|ico)$/i.test(
        path
      ) ||
      event.attributes.cacheDeceptionDetected === true
    ) {
      matches.push({
        ruleId: 'CDN_CACHE_DECEPTION_001',
        domain: 'cdn_edge',
        category: 'web_cache_deception',
        title: 'Web Cache Deception attempt targeting authenticated route with static suffix',
        severity: 'high',
        confidence: 0.9,
        mitreTactic: 'Collection',
        owaspCategory: 'CDN Edge Security - Cache Deception',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path },
      });
    }

    // 3. Direct Origin IP Bypass (traffic bypassing Cloudflare/CDN edge)
    if (
      event.attributes.originBypassDetected === true ||
      (/cdn_origin_bypass|missing_cdn_origin_secret/i.test(`${event.action} ${text}`) &&
        (event.domain === 'cdn_edge' || event.sourceType === 'cdn_edge_log'))
    ) {
      matches.push({
        ruleId: 'CDN_ORIGIN_BYPASS_001',
        domain: 'cdn_edge',
        category: 'cdn_origin_bypass',
        title: 'Direct Origin Server Access bypassing CDN / Edge WAF detected',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'Defense Evasion',
        owaspCategory: 'CDN Edge Security - Origin Isolation Failure',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'enforce_cdn_origin_lock',
        evidence: { sourceIp: event.sourceIp, serviceName: event.serviceName },
      });
    }

    // 4. Deprecated TLS / SSL / DNS Subdomain Takeover / DDoS Edge Telemetry
    if (
      event.attributes.tlsVersion &&
      /^(?:TLSv1(\.0|\.1)?|SSLv3)$/i.test(String(event.attributes.tlsVersion))
    ) {
      matches.push({
        ruleId: 'CDN_WEAK_TLS_001',
        domain: 'cdn_edge',
        category: 'weak_tls_protocol',
        title: `Deprecated TLS/SSL protocol negotiated at edge (${String(event.attributes.tlsVersion)})`,
        severity: 'high',
        confidence: 0.96,
        mitreTactic: 'Credential Access / Downgrade',
        owaspCategory: 'OWASP A02:2021 Cryptographic Failures',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: { tlsVersion: event.attributes.tlsVersion, resourceId: event.resourceId },
      });
    }

    if (
      event.attributes.danglingCname === true ||
      /subdomain_takeover|dangling_cname|missing_dmarc/i.test(text)
    ) {
      matches.push({
        ruleId: 'CDN_DNS_TAKEOVER_001',
        domain: 'cdn_edge',
        category: 'dns_subdomain_takeover',
        title: 'Dangling DNS CNAME / subdomain takeover or email DNS policy gap detected',
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'Resource Development / Hijack (T1584)',
        owaspCategory: 'DNS & CDN Edge Security',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId, action: event.action },
      });
    }

    // 5. HTTP Request Smuggling / WAF Double Encoding Bypass
    if (
      (headers['transfer-encoding'] && headers['content-length']) ||
      /%252e%252e/i.test(path)
    ) {
      matches.push({
        ruleId: 'CDN_WAF_SMUGGLING_001',
        domain: 'cdn_edge',
        category: 'http_smuggling_waf_bypass',
        title: 'HTTP Request Smuggling (TE.CL) or double-encoded WAF bypass attempt',
        severity: 'critical',
        confidence: 0.93,
        mitreTactic: 'Defense Evasion / Initial Access',
        owaspCategory: 'CDN Edge Security - Request Smuggling',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path, hasTE: Boolean(headers['transfer-encoding']) },
      });
    }
  }

  private runResponseDetections(context: DetectionContext, matches: RuleMatch[]): void {
    const body = context.responseBodyText ?? '';
    const hdrs = context.responseHeaders ?? {};
    const lowerHdrs: Record<string, string> = {};
    for (const [k, v] of Object.entries(hdrs)) {
      lowerHdrs[k.toLowerCase()] = v;
    }

    const secretScan = redactSecrets(body);
    if (secretScan.foundLabels.length > 0) {
      matches.push({
        ruleId: 'RESP_SECRET_LEAK_001',
        domain: 'backend',
        category: 'data_leakage',
        title: `Upstream HTTP response attempted to leak sensitive secrets (${secretScan.foundLabels.join(', ')})`,
        severity: 'critical',
        confidence: 0.97,
        mitreTactic: 'Exfiltration',
        owaspCategory: 'OWASP A02:2021 Cryptographic Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'manual_patch',
        evidence: { leakedSecretTypes: secretScan.foundLabels },
      });
    }

    if (
      /(?:SQLSTATE\[|pg_query\(\)|SyntaxError: Unexpected token|at\s+\w+\s+\(\/[^\n]+:\d+:\d+\))/i.test(
        body
      )
    ) {
      matches.push({
        ruleId: 'RESP_STACKTRACE_LEAK_001',
        domain: 'backend',
        category: 'debug_exposure',
        title: 'Verbose stack trace or internal SQL error leaked in HTTP response',
        severity: 'medium',
        confidence: 0.88,
        mitreTactic: 'Discovery',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'apply_virtual_patch',
        evidence: { statusCode: context.responseStatusCode },
      });
    }

    if (Object.keys(lowerHdrs).length > 0) {
      const missing: string[] = [];
      if (!lowerHdrs['content-security-policy']) missing.push('Content-Security-Policy');
      if (!lowerHdrs['x-frame-options']) missing.push('X-Frame-Options');
      if (!lowerHdrs['x-content-type-options']) missing.push('X-Content-Type-Options');
      if (missing.length >= 2) {
        matches.push({
          ruleId: 'RESP_SEC_HEADERS_MISSING',
          domain: 'website',
          category: 'security_misconfiguration',
          title: `Missing critical HTTP security headers (${missing.join(', ')})`,
          severity: 'medium',
          confidence: 0.95,
          mitreTactic: 'Initial Access / Client-Side Execution',
          owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
          recommendedDecision: 'ALLOW',
          recommendedAction: 'enforce_security_headers',
          evidence: { missingHeaders: missing },
        });
      }

      const acao = lowerHdrs['access-control-allow-origin'] ?? '';
      const acac = lowerHdrs['access-control-allow-credentials'] ?? '';
      if (acao === '*' && acac.toLowerCase() === 'true') {
        matches.push({
          ruleId: 'RESP_CORS_WILDCARD_CREDS',
          domain: 'api',
          category: 'cors_misconfiguration',
          title: 'Dangerous CORS misconfiguration: wildcard origin (*) with Allow-Credentials: true',
          severity: 'high',
          confidence: 0.96,
          mitreTactic: 'Collection',
          owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
          recommendedDecision: 'ALLOW',
          recommendedAction: 'sanitize_cors',
          evidence: { acao, acac },
        });
      }
    }
  }
}
