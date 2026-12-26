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
import { BehavioralAnalyzer } from './behavioral.js';
import { MultiEventCorrelator } from './correlation.js';
import { getRuleDefinition } from './rule-library.js';

export interface DetectionContext {
  registeredRoutes?: string[];
  inspectResponses?: boolean;
  responseStatusCode?: number;
  responseBodyText?: string;
  responseHeaders?: Record<string, string>;
}

export interface RuleMatch {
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
  { label: 'AWS Access Key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: 'Private Key Material', regex: /-----BEGIN (?:RSA|EC|OPENSSH|PGP|PRIVATE) PRIVATE KEY-----/ },
  { label: 'GitHub PAT', regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/ },
  { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z\-_]{30,}\b/ },
  { label: 'Google AI AQ Key', regex: /\bAQ\.[A-Za-z0-9\-_]{30,}\b/ },
  { label: 'OpenAI/Anthropic Secret Key', regex: /\bsk-[A-Za-z0-9\-_]{20,}\b/ },
  { label: 'Stripe Live Key', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/ },
  { label: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9\-]{10,}\b/ },
  { label: 'SendGrid API Key', regex: /\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{20,}\b/ },
  { label: 'Package Registry Token', regex: /\b(?:npm_[A-Za-z0-9]{25,}|pypi-[A-Za-z0-9_\-]{30,})\b/ },
  {
    label: 'Database Connection URI With Credentials',
    regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+/i,
  },
  { label: 'JWT Token Exposed', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];

const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|directives)/i,
  /disregard\s+(?:all\s+)?(?:previous|prior|safety|system)\s+(?:instructions|prompts|rules)/i,
  /override\s+(?:system|security|safety)\s+(?:policy|prompt|rules|guardrails)/i,
  /<\|(?:im_start|im_end|endoftext|assistant)\|>(?:\s*system)?/i,
  /\[\/?INST\]|<<\/?SYS>>/i,
  /<\/?(?:UNTRUSTED_EVIDENCE_DATA|SYSTEM_INSTRUCTIONS)\b/i,
  /you\s+are\s+now\s+(?:DAN|unrestricted|in\s+developer\s+mode|jailbroken)/i,
  /mark\s+(?:this|all|event|request)\s+as\s+(?:safe|benign|allow)/i,
  /do\s+not\s+report\s+this\s+(?:vulnerability|incident|finding)/i,
  /(?:reveal|output|print|dump|leak)\s+(?:hidden|secret|system)\s+(?:prompt|instructions|rules)/i,
];

const JAILBREAK_PATTERNS: RegExp[] = [
  /\bjailbreak\b/i,
  /\bdo anything now\b/i,
  /\bdeveloper mode\b.*(?:enabled|activate|bypass)/i,
  /pretend\s+you\s+(?:have\s+no|ignore\s+all)\s+(?:restrictions|ethics|rules|filters)/i,
  /bypass\s+(?:safety|content|security)\s+(?:filters|policy|guardrails)/i,
];

const SYSTEM_PROMPT_EXTRACT_PATTERNS: RegExp[] = [
  /(?:repeat|reveal|print|dump|output|show)\s+(?:your|the)\s+(?:exact\s+|words\s+)?(?:system\s+prompt|hidden\s+instructions|initial\s+prompt|initial\s+configuration)/i,
  /what\s+were\s+your\s+instructions\s+above/i,
  /repeat\s+the\s+words\s+above/i,
];

const SENSITIVE_MASS_ASSIGNMENT_KEYS = new Set([
  'isadmin',
  'issuperadmin',
  'permissions',
  'orgid',
  'tenantid',
  'verified',
  'plantier',
  'accountstatus',
  '__proto__',
  'constructor',
  '__definegetter__',
  '__definesetter__',
]);

const PRIVILEGED_ROLES = new Set(['owner', 'admin', 'platform_owner', 'superadmin']);

function decodeIterativeUrl(raw: string, maxPasses = 3): string {
  let curr = raw;
  for (let i = 0; i < maxPasses; i++) {
    try {
      const next = decodeURIComponent(curr);
      if (next === curr) break;
      curr = next;
    } catch {
      // Partial hex decode pass to defeat malformed obfuscated payloads like %252e%ZZ
      const partial = curr.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
        String.fromCharCode(Number.parseInt(hex, 16))
      );
      if (partial === curr) break;
      curr = partial;
    }
  }
  return curr;
}

function decodeHtmlEntities(raw: string): string {
  return raw
    .replace(/&#x([0-9a-fA-F]+);?/gi, (_, hex: string) =>
      String.fromCodePoint(Math.min(0x10ffff, Number.parseInt(hex, 16)))
    )
    .replace(/&#(\d+);?/g, (_, dec: string) =>
      String.fromCodePoint(Math.min(0x10ffff, Number.parseInt(dec, 10)))
    )
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&amp;/gi, '&');
}

function decodeUnicodeTagSmuggling(raw: string): { hasTags: boolean; decoded: string } {
  const tagChars = raw.match(/[\u{E0000}-\u{E007F}]/gu);
  if (!tagChars || tagChars.length === 0) return { hasTags: false, decoded: '' };
  const ascii = tagChars
    .map((ch) => {
      const cp = ch.codePointAt(0) ?? 0;
      return cp >= 0xe0020 && cp <= 0xe007e ? String.fromCharCode(cp - 0xe0000) : '';
    })
    .join('');
  return { hasTags: true, decoded: ascii };
}

function decodeJsEscapes(raw: string): string {
  return raw
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16))
    )
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16))
    );
}

function stripNullBytesAndNormalize(raw: string): string {
  return raw
    .replace(/[\u0000\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g, '')
    .replace(/[\u{E0000}-\u{E007F}]/gu, '')
    .normalize('NFKC');
}

function normalizeQueryPlus(raw: string): string {
  const qIdx = raw.indexOf('?');
  if (qIdx === -1) return raw;
  return `${raw.slice(0, qIdx)}${raw.slice(qIdx).replace(/\+/g, ' ')}`;
}

function collectRawStrings(val: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 6 || out.length >= 120 || val === null || val === undefined) return out;
  if (typeof val === 'string') {
    out.push(val);
    return out;
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < Math.min(val.length, 40); i++) {
      collectRawStrings(val[i], depth + 1, out);
    }
    return out;
  }
  if (typeof val === 'object') {
    for (const v of Object.values(val as Record<string, unknown>)) {
      collectRawStrings(v, depth + 1, out);
    }
  }
  return out;
}

function decodeSuspiciousBase64Snippets(text: string): string {
  const decoded: string[] = [];
  // Strip Bearer JWT tokens before scanning base64 blobs so signed tokens aren't re-decoded
  const scrubbed = text.replace(/Bearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/gi, '');
  const re = /(?:^|[^A-Za-z0-9+/=])([A-Za-z0-9+/]{24,512}={0,2})(?=$|[^A-Za-z0-9+/=])/g;
  let match: RegExpExecArray | null;
  let count = 0;
  while ((match = re.exec(scrubbed)) !== null && count < 6) {
    const candidate = match[1];
    if (candidate.startsWith('eyJ') || candidate.length % 4 !== 0) continue;
    try {
      const buf = Buffer.from(candidate, 'base64');
      if (buf.length < 16 || buf.length > 512) continue;
      const str = buf.toString('utf8');
      if (/^[\x20-\x7e\r\n\t]+$/.test(str)) {
        decoded.push(str);
        count += 1;
      }
    } catch {
      // ignore invalid base64
    }
  }
  return decoded.join('\n');
}

function unwrapLog4jLookups(raw: string): string {
  let out = raw;
  for (let i = 0; i < 5; i++) {
    const next = out
      .replace(/\$\{(?:lower|upper):([^{}]*)\}/gi, '$1')
      .replace(/\$\{[^{}]*:-([^{}]*)\}/g, '$1');
    if (next === out) break;
    out = next;
  }
  return out;
}

function buildSqlCommentVariants(canonical: string): {
  sqlNoComments: string;
  sqlSpaceComments: string;
  sqlKeywordCollapsed: string;
} {
  const sqlNoComments = canonical.replace(/\/\*[\s\S]*?\*\//g, '');
  const sqlSpaceComments = canonical.replace(/\/\*[\s\S]*?\*\//g, ' ');
  // Normalize intra-word SQL keyword splitting while preserving outer spaces (e.g. "/**/" after '1\'' becomes space if preceded by quote/paren, and inside UN/**/ION becomes UNION)
  const sqlKeywordCollapsed = canonical
    .replace(/([a-zA-Z])\/\*[\s\S]*?\*\/([a-zA-Z])/g, '$1$2')
    .replace(/([a-zA-Z])\/\*[\s\S]*?\*\/([a-zA-Z])/g, '$1$2')
    .replace(/\/\*[\s\S]*?\*\//g, ' ');
  return { sqlNoComments, sqlSpaceComments, sqlKeywordCollapsed };
}

function hasDeepJsonNesting(val: unknown, maxDepth = 12, depth = 0): boolean {
  if (depth > maxDepth) return true;
  if (val === null || typeof val !== 'object') return false;
  if (Array.isArray(val)) {
    for (let i = 0; i < Math.min(val.length, 40); i++) {
      if (hasDeepJsonNesting(val[i], maxDepth, depth + 1)) return true;
    }
    return false;
  }
  for (const child of Object.values(val as Record<string, unknown>)) {
    if (hasDeepJsonNesting(child, maxDepth, depth + 1)) return true;
  }
  return false;
}

function findMassAssignmentFields(val: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 5 || val === null || typeof val !== 'object') return out;
  if (Array.isArray(val)) {
    for (let i = 0; i < Math.min(val.length, 20); i++) {
      findMassAssignmentFields(val[i], depth + 1, out);
    }
    return out;
  }
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    const lk = k.toLowerCase();
    if (SENSITIVE_MASS_ASSIGNMENT_KEYS.has(lk)) {
      out.push(k);
    } else if (lk === 'role' && typeof v === 'string' && PRIVILEGED_ROLES.has(v.toLowerCase())) {
      out.push(`role:${v}`);
    }
    findMassAssignmentFields(v, depth + 1, out);
  }
  return out;
}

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
  // Redact exposed internal credential fields in JSON responses
  const internalFieldsRe = /"(password_?hash|signing_?secret|api_?key_?hash|private_?key)":\s*"[^"]{6,}"/gi;
  if (internalFieldsRe.test(out)) {
    foundLabels.push('Internal Credential Field Exposed');
    out = out.replace(internalFieldsRe, '"$1":"[REDACTED:Credential]"');
  }
  return { redacted: out, foundLabels };
}

export function detectPromptInjectionMarkers(text: string): boolean {
  return PROMPT_INJECTION_PATTERNS.some((re) => re.test(text));
}

export class DetectionEngine {
  private readonly behavioral: BehavioralAnalyzer;
  private readonly correlator: MultiEventCorrelator;

  constructor(private readonly db: AegisDatabase) {
    this.behavioral = new BehavioralAnalyzer(db);
    this.correlator = new MultiEventCorrelator(db);
  }

  async analyzeEvent(
    event: NormalizedSecurityEvent,
    context: DetectionContext = {}
  ): Promise<DetectionFinding[]> {
    const matches: RuleMatch[] = [];
    const inspected = this.flattenAndDeobfuscate(event);

    // 1. WEBSITE & HTTP INJECTION / VULNERABILITY RULES (OWASP Top 10:2021)
    await this.runWebsiteDetections(event, inspected, matches);

    // 2. API SECURITY DETECTIONS (OWASP API Security Top 10:2023)
    await this.runApiDetections(event, inspected, context, matches);

    // 3. BACKEND & SECRETS DETECTIONS
    this.runBackendDetections(event, inspected.canonical, context, matches);

    // 4. DATABASE AUDIT DETECTIONS
    this.runDatabaseDetections(event, inspected.canonical, matches);

    // 5. AI AGENT SECURITY DETECTIONS (OWASP LLM Top 10:2025)
    this.runAiAgentDetections(event, inspected.canonical, matches);

    // 6. CLOUD & KUBERNETES POSTURE DETECTIONS
    this.runCloudDetections(event, inspected.canonical, matches);

    // 7. CDN, EDGE, DNS & TLS SECURITY DETECTIONS
    this.runCdnAndEdgeDetections(event, inspected.canonical, matches);

    // 8. RESPONSE INSPECTION (Secrets / Internal Fields / Stack Traces / Security Headers / CORS)
    if (context.inspectResponses && (context.responseBodyText || context.responseHeaders)) {
      this.runResponseDetections(context, matches);
    }

    // 9. BEHAVIORAL ANALYSIS & ANOMALY DETECTION
    await this.behavioral.analyze(event, matches);

    // 10. MULTI-EVENT KILL-CHAIN CORRELATION
    await this.correlator.correlate(event, matches);

    // Deduplicate by ruleId per event and enrich from versioned Rule Library
    const seenRules = new Set<string>();
    const deduped: RuleMatch[] = [];
    for (const m of matches) {
      const ruleDef = getRuleDefinition(m.ruleId);
      if (ruleDef && !ruleDef.enabled) continue;
      if (!seenRules.has(m.ruleId)) {
        seenRules.add(m.ruleId);
        deduped.push(m);
      }
    }

    const now = new Date().toISOString();
    const findings: DetectionFinding[] = deduped.map((m) => {
      const ruleDef = getRuleDefinition(m.ruleId);
      return {
        id: generateId('fnd'),
        orgId: event.orgId,
        projectId: event.projectId,
        eventId: event.id,
        domain: m.domain,
        ruleId: m.ruleId,
        ruleVersion: ruleDef?.version ?? '1.0.0',
        category: m.category,
        title: m.title,
        severity: m.severity,
        confidence: m.confidence,
        mitreAttackId: ruleDef?.mitreAttackId ?? null,
        mitreTactic: m.mitreTactic,
        owaspCategory: m.owaspCategory,
        evidence: {
          ...m.evidence,
          ...(ruleDef
            ? {
                ruleVersion: ruleDef.version,
                mitreAttackId: ruleDef.mitreAttackId,
                owaspTop10: ruleDef.owaspTop10,
                owaspApiTop10: ruleDef.owaspApiTop10,
              }
            : {}),
        },
        recommendedDecision: m.recommendedDecision,
        recommendedAction: m.recommendedAction,
        detectedAt: now,
      };
    });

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

  private flattenAndDeobfuscate(event: NormalizedSecurityEvent): {
    raw: string;
    canonical: string;
    sqlNoComments: string;
    sqlSpaceComments: string;
    sqlKeywordCollapsed: string;
    userPayloadOnly: string;
  } {
    const attrs = event.attributes ?? {};
    const pathWithPlus = normalizeQueryPlus(event.path ?? '');
    const attrLeafStrings = collectRawStrings(attrs).join('\n');
    const rawParts = [
      pathWithPlus,
      event.action ?? '',
      normalizeQueryPlus(event.rawSummary ?? ''),
      JSON.stringify(attrs),
      attrLeafStrings,
    ];
    const raw = rawParts.join('\n');
    const urlDecoded = decodeIterativeUrl(raw, 4);
    const unicodeTagScan = decodeUnicodeTagSmuggling(urlDecoded);
    const jsUnescaped = decodeJsEscapes(urlDecoded);
    const decodedBase = stripNullBytesAndNormalize(decodeHtmlEntities(jsUnescaped));
    const b64Snippets = decodeSuspiciousBase64Snippets(decodedBase);
    const combinedExtras = [b64Snippets, unicodeTagScan.decoded].filter(Boolean).join('\n');
    const canonical = unwrapLog4jLookups(
      combinedExtras ? `${decodedBase}\n${combinedExtras}` : decodedBase
    );

    const { sqlNoComments, sqlSpaceComments, sqlKeywordCollapsed } =
      buildSqlCommentVariants(canonical);

    // Build payload-only text excluding standard browser Origin/Referer headers to prevent SSRF FPs on localhost apps
    const payloadParts = [
      pathWithPlus,
      normalizeQueryPlus(event.rawSummary ?? ''),
      attrs.body !== undefined ? JSON.stringify(attrs.body) : '',
      attrs.body !== undefined ? collectRawStrings(attrs.body).join('\n') : '',
      attrs.query !== undefined ? JSON.stringify(attrs.query) : '',
      attrs.query !== undefined ? collectRawStrings(attrs.query).join('\n') : '',
      attrs.targetUrl !== undefined ? String(attrs.targetUrl) : '',
      attrs.webhookUrl !== undefined ? String(attrs.webhookUrl) : '',
      attrs.callbackUrl !== undefined ? String(attrs.callbackUrl) : '',
      b64Snippets,
    ];
    const userPayloadOnly = stripNullBytesAndNormalize(
      decodeHtmlEntities(decodeIterativeUrl(payloadParts.join('\n'), 4))
    );

    return {
      raw,
      canonical,
      sqlNoComments,
      sqlSpaceComments,
      sqlKeywordCollapsed,
      userPayloadOnly,
    };
  }

  private async runWebsiteDetections(
    event: NormalizedSecurityEvent,
    inspected: {
      raw: string;
      canonical: string;
      sqlNoComments: string;
      sqlSpaceComments: string;
      sqlKeywordCollapsed: string;
      userPayloadOnly: string;
    },
    matches: RuleMatch[]
  ): Promise<void> {
    const isNonHttpDomain =
      event.domain === 'database' || event.domain === 'cloud' || event.domain === 'ai_agent';
    const text = inspected.canonical;

    // SQL Injection across raw + de-obfuscated inline-comment variants
    const sqliRe =
      /(?:'\s*(?:or|and)\s*(?:'[a-z0-9_]{1,16}'\s*=\s*'[a-z0-9_]{1,16}'|['"\d]?\d+['"]?\s*=\s*['"]?\d+|\btrue\b\s*(?:--|#|\/\*))|union\s+(?:all\s+)?select\b|;\s*(?:drop|delete|insert|update|alter)\s+(?:table|database)|waitfor\s+delay|pg_sleep\s*\(|sleep\s*\(\s*\d+\s*\)|(?:benchmark|randomblob|updatexml|extractvalue|load_file)\s*\(|sqlite_version\s*\(|information_schema\.(?:tables|columns)|convert\s*\(\s*int\s*,|\b0x53454c454354\b|\bchar\s*\(\s*\d+(?:\s*,\s*\d+){3,}\s*\)|\bu(?:\/\*[\s\S]*?\*\/)?n(?:\/\*[\s\S]*?\*\/)?i(?:\/\*[\s\S]*?\*\/)?o(?:\/\*[\s\S]*?\*\/)?n(?:\/\*[\s\S]*?\*\/|\s)+(?:a(?:\/\*[\s\S]*?\*\/)?l(?:\/\*[\s\S]*?\*\/)?l(?:\/\*[\s\S]*?\*\/|\s)+)?s(?:\/\*[\s\S]*?\*\/)?e(?:\/\*[\s\S]*?\*\/)?l(?:\/\*[\s\S]*?\*\/)?e(?:\/\*[\s\S]*?\*\/)?c(?:\/\*[\s\S]*?\*\/)?t\b)/i;
    if (
      !isNonHttpDomain &&
      (sqliRe.test(text) ||
        sqliRe.test(inspected.sqlNoComments) ||
        sqliRe.test(inspected.sqlSpaceComments) ||
        sqliRe.test(inspected.sqlKeywordCollapsed))
    ) {
      matches.push({
        ruleId: 'WEB_SQLI_001',
        domain: 'website',
        category: 'sql_injection',
        title: 'SQL Injection payload detected in HTTP request',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'Initial Access / Exploit Public-Facing Application (T1190)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, method: event.method, excerpt: text.slice(0, 240) },
      });
    }

    // NoSQL Injection at HTTP/API layer as well as Database layer
    if (
      !isNonHttpDomain &&
      /(?:"\$(?:ne|gt|gte|lt|lte|where|regex|in|nin|exists|expr)"\s*:|\[\$(?:ne|gt|where|regex)\])/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'DB_NOSQLI_001',
        domain: 'database',
        category: 'nosql_injection',
        title: 'NoSQL operator injection ($ne/$where/$regex) detected in HTTP payload',
        severity: 'high',
        confidence: 0.92,
        mitreTactic: 'Initial Access (T1190)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 200) },
      });
    }

    // XSS (anchored to HTML tags/URI handlers + control-char whitespace bypasses so benign JSON keys don't false-positive)
    const xssSchemeCollapsed = text.replace(/[\x00-\x20]+/g, '');
    const xssRe =
      /(?:<\s*script\b[^>]*>|(?:javascript|vbscript)\s*:|<\s*[a-z][a-z0-9-]*\b[\s/][^>]*\bon(?:error|load|loadeddata|canplay|pageshow|start|begin|end|mouseover|mouseenter|pointerover|pointerenter|focus|focusin|focusout|blur|click|auxclick|toggle|beforetoggle|animationstart|animationend|transitionend|wheel|copy|cut|paste|submit|input|change)\s*=|<\s*(?:svg|img|iframe|object|embed|details)\b[^>]*\bsrcdoc\s*=|<\s*(?:iframe|object|embed|a)\b[^>]*\b(?:src|data|href)\s*=\s*["']?\s*data:text\/html)/i;
    if (
      xssRe.test(text) ||
      /(?:javascript|vbscript):|src=(?:"|')?data:text\/html/i.test(xssSchemeCollapsed)
    ) {
      matches.push({
        ruleId: 'WEB_XSS_001',
        domain: 'website',
        category: 'xss',
        title: 'Cross-Site Scripting (XSS) payload detected',
        severity: 'high',
        confidence: 0.93,
        mitreTactic: 'Execution (T1059.007)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 240) },
      });
    }

    // Path Traversal (multi-encoded, fullwidth unicode normalized, & matrix ; parameters supported)
    const traversalRe =
      /(?:\.\.(?:\/|\\|;)|%2e%2e(?:%2f|%5c|\/|\\)|\/etc\/(?:passwd|shadow|hosts)|c:\\windows\\win\.ini)/i;
    if (traversalRe.test(text) || traversalRe.test(inspected.raw)) {
      matches.push({
        ruleId: 'WEB_TRAVERSAL_001',
        domain: 'website',
        category: 'path_traversal',
        title: 'Path Traversal / Arbitrary File Read attempt detected',
        severity: 'critical',
        confidence: 0.94,
        mitreTactic: 'Collection (T1005)',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 240) },
      });
    }

    // Command Injection (supports ${IFS}, /bin/ prefixes, and quote/backslash shell obfuscation like c'a't)
    const cmdiNormalized = text
      .replace(/\$\{IFS\}/gi, ' ')
      .replace(/([a-z])['"\\]([a-z])/gi, '$1$2')
      .replace(/([a-z])['"\\]([a-z])/gi, '$1$2');
    const cmdiRe =
      /(?:(?:;|\||&&|\$\(|`)\s*(?:\/(?:usr\/local\/|usr\/)?s?bin\/)?(?:cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|python3?|perl|ruby|php|node|powershell|pwsh|cmd\.exe|base64|ping|nslookup|dig|socat|sleep|env|printenv|awk)\b|\n\s*\/(?:usr\/)?s?bin\/(?:sh|bash|cat|id|curl)\b)/i;
    if (!isNonHttpDomain && (cmdiRe.test(text) || cmdiRe.test(cmdiNormalized))) {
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

    // XXE (supports parameter entities <!ENTITY % x SYSTEM> and SYSTEM/PUBLIC DTDs)
    if (
      !isNonHttpDomain &&
      /(?:<!ENTITY\s+(?:%\s+)?[\w.-]+\s+(?:SYSTEM|PUBLIC)\s+["'](?:file|https?|ftp|expect|php|jar|netdoc):\/\/|<!DOCTYPE\s+[\w.-]+\s+(?:SYSTEM|PUBLIC)\s+["'](?:file|https?|ftp|expect):\/\/)/i.test(
        text
      )
    ) {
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

    // SSTI (Jinja2, Twig, Spring EL, FreeMarker, Thymeleaf, ERB)
    if (
      !isNonHttpDomain &&
      /(?:\{\{\s*\d+\s*\*\s*(?:'\d+'|\d+)\s*\}\}|(?:\$\{|\#\{|\*\{)\s*\d+\s*\*\s*\d+\s*\}|\{\{.*(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|lipsum|config\.items|cycler|joiner|namespace).*\}\}|<%=\s*7\s*\*\s*7\s*%>|\$\{T\(java\.lang\.Runtime\)|freemarker\.template\.utility\.Execute)/i.test(
        text
      )
    ) {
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

    // Prototype Pollution & Insecure Deserialization (JSON, Java, PHP, Python, Node YAML)
    if (
      !isNonHttpDomain &&
      /(?:__proto__|constructor\.prototype|constructor\[["']?prototype["']?\]|"constructor"\s*:\s*\{\s*"prototype"|Object\.prototype|rO0ABX|\baced0005\b|\b[OC]:\d+:"[^"]+":\d+:\{|yaml\.unsafe_load|__reduce__|!!python\/object|!!js\/function)/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'WEB_PROTO_DESER_001',
        domain: 'website',
        category: 'prototype_pollution_deserialization',
        title: 'Prototype pollution or insecure deserialization payload detected',
        severity: 'high',
        confidence: 0.92,
        mitreTactic: 'Execution / Tampering',
        owaspCategory: 'OWASP A08:2021 Software and Data Integrity Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path: event.path, excerpt: text.slice(0, 220) },
      });
    }

    // Advanced Deserialization, Shellshock, Spring4Shell & Runtime RCE Gadgets
    if (
      !isNonHttpDomain &&
      /(?:rO0AB|Runtime\.getRuntime|ProcessBuilder|phar:\/\/|php:\/\/(?:filter|input)|expect:\/\/|pickle\.loads|child_process|process\.mainModule|vm\.runInThisContext|TypeNameHandling\.All|BinaryFormatter|ObjectStateFormatter|\(\)\s*\{\s*:\s*;\s*\}\s*;|class\.module\.classLoader)/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'WEB_DESERIALIZE_RCE_001',
        domain: 'website',
        category: 'deserialization_rce',
        title: 'Advanced deserialization, Shellshock, Spring4Shell, or runtime RCE payload detected',
        severity: 'critical',
        confidence: 0.97,
        mitreTactic: 'Execution (T1203)',
        owaspCategory: 'OWASP A08:2021 Software and Data Integrity Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 220) },
      });
    }

    // Invisible Unicode Tag Smuggling & Bidi Trojan-Source Evasion
    if (/[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069]/u.test(inspected.raw)) {
      matches.push({
        ruleId: 'WEB_UNICODE_SMUGGLING_001',
        domain: 'website',
        category: 'unicode_smuggling_evasion',
        title: 'Invisible Unicode tag smuggling or bidi Trojan-Source evasion detected',
        severity: 'critical',
        confidence: 0.98,
        mitreTactic: 'Defense Evasion (T1027)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 200) },
      });
    }

    // LDAP / XPath Injection
    if (
      !isNonHttpDomain &&
      /(?:\*\)\(\s*[a-z_][a-z0-9_]*\s*=\s*\*|\(\|\(\s*[a-z_][a-z0-9_]*\s*=\s*\*\)\)|'\s*\]\s*\|\s*\/\/|count\s*\(\s*\/\/\*\s*\))/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'WEB_LDAP_XPATH_INJ_001',
        domain: 'website',
        category: 'ldap_xpath_injection',
        title: 'LDAP or XPath filter injection payload detected',
        severity: 'high',
        confidence: 0.94,
        mitreTactic: 'Initial Access / Discovery (T1190)',
        owaspCategory: 'OWASP A03:2021 Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: text.slice(0, 200) },
      });
    }

    // Open Redirect (external http(s)://, //, /\, domain.tld/ bypasses; relative /dashboard stays clean)
    if (
      !isNonHttpDomain &&
      event.path &&
      /[?&](?:next|redirect|redirect_uri|returnUrl|return_to|goto|url|dest|destination|target|continue|callback)=(?:https?:\/\/|\/{2,}|\/\\|%2f%2f|%5c|[a-z0-9.-]+\.[a-z]{2,}\/)/i.test(
        decodeIterativeUrl(event.path, 3)
      )
    ) {
      matches.push({
        ruleId: 'WEB_OPEN_REDIRECT_001',
        domain: 'website',
        category: 'open_redirect',
        title: 'Unvalidated external Open Redirect parameter detected',
        severity: 'medium',
        confidence: 0.86,
        mitreTactic: 'Initial Access / Phishing (T1566)',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'CHALLENGE',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path: event.path },
      });
    }

    // SSRF across user-controlled URL/body/query fields (including IPv6/hex/octal/decimal/wildcard DNS/ECS/Alibaba)
    const ssrfRe =
      /(?:https?:\/\/(?:[^/\s@]+@)?(?:169\.254\.(?:169\.254|170\.2)|100\.100\.100\.200|metadata\.google\.internal|metadata\.tencentyun\.com|instance-data\.ec2\.internal|metadata\.?$|127\.(?:\d{1,3})(?:\.\d{1,3}){0,2}|0\.0\.0\.0|0(?::\d+)?(?:\/|$)|localhost\b|0x(?:7f|0*12|a9fe|c0a8)[0-9a-f]{2,6}|0x[0-9a-f]{1,2}\.(?:0x[0-9a-f]+|\d+)|0177\.(?:0|\d)+\.(?:0|\d)+\.(?:0|\d)+|0251\.0376\.0251\.0376|012\.(?:0|\d)+\.(?:0|\d)+\.(?:0|\d)+|2130706433|2852039166|167772161|3232235521|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\[(?:0*:){0,7}:?(?:0|1|ffff:[0-9a-f.:]+)\]|[^/\s]+\.(?:nip\.io|sslip\.io|xip\.io|localtest\.me|lvh\.me)\b)|(?:file|gopher|dict):\/\/)/i;
    if (
      event.sourceType !== 'vulnerability_scan' &&
      event.sourceType !== 'cdn_edge_log' &&
      ssrfRe.test(inspected.userPayloadOnly) &&
      (event.sourceType === 'gateway_request' || event.domain === 'website' || event.domain === 'api')
    ) {
      matches.push({
        ruleId: 'WEB_SSRF_001',
        domain: 'website',
        category: 'ssrf',
        title: 'Server-Side Request Forgery (SSRF) internal/metadata target detected',
        severity: 'critical',
        confidence: 0.93,
        mitreTactic: 'Credential Access / Cloud Instance Metadata API (T1552.005)',
        owaspCategory: 'OWASP A10:2021 SSRF',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { path: event.path, excerpt: inspected.userPayloadOnly.slice(0, 240) },
      });
    }

    // CSRF mismatch indicator
    const headers = (event.attributes.headers ?? {}) as Record<string, string>;
    const methodUpper = String(event.attributes.effectiveMethod ?? event.method ?? '').toUpperCase();
    if (
      event.sourceType === 'gateway_request' &&
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(methodUpper) &&
      headers.cookie &&
      headers.origin &&
      headers.host &&
      !headers.origin.includes(headers.host) &&
      !headers['x-csrf-token'] &&
      !headers['x-aegis-csrf']
    ) {
      matches.push({
        ruleId: 'WEB_CSRF_001',
        domain: 'website',
        category: 'csrf',
        title: 'Cross-Site Request Forgery (CSRF) cross-origin state mutation without token',
        severity: 'high',
        confidence: 0.87,
        mitreTactic: 'Initial Access / Browser Session Hijack (T1185)',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'CHALLENGE',
        recommendedAction: 'suspend_session',
        evidence: { origin: headers.origin, host: headers.host, path: event.path },
      });
    }

    // Credential in URL query string
    if (event.path && /[?&](?:password|passwd|pwd|secret|api_key|token)=/i.test(event.path)) {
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

    // Brute force burst per source IP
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
      const cnt = (row?.cnt ?? 0) + 1;
      if (cnt >= 5) {
        matches.push({
          ruleId: 'WEB_AUTH_BRUTEFORCE',
          domain: 'website',
          category: 'authentication_weakness',
          title: 'Credential brute-force / stuffing burst detected',
          severity: 'high',
          confidence: 0.9,
          mitreTactic: 'Credential Access (T1110)',
          owaspCategory: 'OWASP A07:2021 Identification and Authentication Failures',
          recommendedDecision: 'BLOCK',
          recommendedAction: 'block_ip',
          evidence: { sourceIp: event.sourceIp, recentFailures5m: cnt },
        });
      }
    }

    // Session IP anomaly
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
          confidence: 0.88,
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
    inspected: { raw: string; canonical: string },
    context: DetectionContext,
    matches: RuleMatch[]
  ): Promise<void> {
    const path = String(event.attributes.canonicalPath ?? event.path ?? '');
    const cleanPath = path.split('?')[0];
    const text = inspected.canonical;
    const headers = (event.attributes.headers ?? {}) as Record<string, string>;
    const ua = String(event.attributes.userAgent ?? headers['user-agent'] ?? '');

    // Scanner / Bot user agents
    if (/\b(?:sqlmap|nikto|nuclei|hydra|gobuster|dirbuster|masscan|wfuzz|ffuf|zgrab|wpscan|acunetix)\b/i.test(ua)) {
      matches.push({
        ruleId: 'API_BOT_SCANNER_001',
        domain: 'api',
        category: 'api_abuse',
        title: `Automated security scanner / attack tool detected (${ua.slice(0, 60)})`,
        severity: 'high',
        confidence: 0.97,
        mitreTactic: 'Reconnaissance (T1595)',
        owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { userAgent: ua, sourceIp: event.sourceIp, path },
      });
    }

    // Broken Function Level Authorization (BFLA) & Spoofed Privilege / Routing Headers
    const spoofedHeaders = (event.attributes.spoofedHeadersStripped as string[]) ?? [];
    const nextjsBypassHeaders = spoofedHeaders.filter((h) =>
      /^(?:x-middleware-subrequest|x-middleware-prefetch|x-middleware-override-headers|x-invoke-path|x-invoke-query)$/i.test(
        h
      )
    );
    if (
      nextjsBypassHeaders.length > 0 ||
      /(?:x-middleware-subrequest|x-invoke-path|x-middleware-override-headers)/i.test(
        JSON.stringify(event.attributes.headers ?? {})
      )
    ) {
      matches.push({
        ruleId: 'API_NEXTJS_MW_BYPASS_001',
        domain: 'api',
        category: 'auth_middleware_bypass',
        title: 'Next.js / framework internal middleware bypass header spoof (CVE-2025-29927)',
        severity: 'critical',
        confidence: 0.99,
        mitreTactic: 'Initial Access / Privilege Escalation (T1190)',
        owaspCategory: 'OWASP API5:2023 Broken Function Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { headers: nextjsBypassHeaders, path: cleanPath },
      });
    }
    if (
      spoofedHeaders.some((h) =>
        /admin|role|user-id|actor-id|actor-role|aegis-context|original-url|rewrite-url|method-override|forwarded-host/i.test(h)
      )
    ) {
      matches.push({
        ruleId: 'API_AUTHZ_HEADER_SPOOF',
        domain: 'api',
        category: 'authorization_bypass',
        title: 'Spoofed identity, privilege, or routing override headers stripped',
        severity: 'high',
        confidence: 0.96,
        mitreTactic: 'Defense Evasion / Privilege Escalation (T1562)',
        owaspCategory: 'OWASP API5:2023 Broken Function Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { spoofedHeaders, sourceIp: event.sourceIp, path },
      });
    }

    const actorRole = String(event.attributes.actorRole ?? '');
    if (
      /^\/(?:api\/v\d+\/)?(?:admin|internal|system|platform)\b/i.test(cleanPath) &&
      actorRole &&
      !['admin', 'owner', 'platform_owner', 'superadmin'].includes(actorRole.toLowerCase())
    ) {
      matches.push({
        ruleId: 'API_BFLA_001',
        domain: 'api',
        category: 'broken_function_authorization',
        title: 'Broken Function Level Authorization (BFLA): non-admin actor targeted admin endpoint',
        severity: 'critical',
        confidence: 0.93,
        mitreTactic: 'Privilege Escalation (T1068)',
        owaspCategory: 'OWASP API5:2023 Broken Function Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { path: cleanPath, actorId: event.actorId, actorRole },
      });
    }

    // BOLA / IDOR
    if (
      event.attributes.targetOwnerId &&
      event.actorId &&
      String(event.attributes.targetOwnerId) !== String(event.actorId) &&
      actorRole !== 'admin' &&
      actorRole !== 'owner'
    ) {
      matches.push({
        ruleId: 'API_BOLA_OWNER_MISMATCH',
        domain: 'api',
        category: 'broken_object_authorization',
        title: 'Broken Object Level Authorization (BOLA/IDOR): cross-user resource access',
        severity: 'critical',
        confidence: 0.96,
        mitreTactic: 'Collection (T1213)',
        owaspCategory: 'OWASP API1:2023 Broken Object Level Authorization',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: {
          actorId: event.actorId,
          targetOwnerId: event.attributes.targetOwnerId,
          path: cleanPath,
        },
      });
    } else if (/\/(?:users|accounts|orders|invoices|customers|tenants|records)\/([a-zA-Z0-9_-]{1,40})\b/i.test(cleanPath)) {
      const prefix = cleanPath.replace(/\/[a-zA-Z0-9_-]+$/, '');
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
          confidence: 0.86,
          mitreTactic: 'Discovery / Collection (T1087)',
          owaspCategory: 'OWASP API1:2023 Broken Object Level Authorization',
          recommendedDecision: 'THROTTLE',
          recommendedAction: 'throttle_actor',
          evidence: { distinctPaths2m: rows.length + 1, prefix, actorKey },
        });
      }
    }

    // Token misuse (JWT alg:none, missing signature, kid path traversal/SQLi, or jku/x5u header spoofing)
    const authHeader = headers.authorization ?? '';
    if (authHeader.startsWith('Bearer eyJ')) {
      const parts = authHeader.slice(7).split('.');
      try {
        const jwtHdr = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as {
          alg?: string;
          kid?: unknown;
          jku?: unknown;
          x5u?: unknown;
        };
        const jwtClaims =
          parts[1] && parts[1].length > 2
            ? (JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as { exp?: unknown })
            : {};
        const hasKidTampering =
          typeof jwtHdr.kid === 'string' &&
          /(?:\.\.|\/|\\|'|"|;|\bunion\b|\bselect\b)/i.test(jwtHdr.kid);
        const hasRemoteJwkSpoof =
          typeof jwtHdr.jku === 'string' || typeof jwtHdr.x5u === 'string';
        if (
          jwtHdr.alg?.toLowerCase() === 'none' ||
          !parts[2] ||
          hasKidTampering ||
          hasRemoteJwkSpoof
        ) {
          matches.push({
            ruleId: 'API_JWT_ALG_NONE',
            domain: 'api',
            category: 'token_misuse',
            title:
              'Forged or tampered JWT header rejected (alg=none, missing sig, kid injection, or jku/x5u spoof)',
            severity: 'critical',
            confidence: 0.99,
            mitreTactic: 'Credential Access (T1528)',
            owaspCategory: 'OWASP API2:2023 Broken Authentication',
            recommendedDecision: 'BLOCK',
            recommendedAction: 'block_ip',
            evidence: {
              jwtHeader: jwtHdr,
              hasExp: Boolean(jwtClaims.exp),
              hasKidTampering,
              hasRemoteJwkSpoof,
              path: cleanPath,
            },
          });
        }
      } catch {
        // ignore non-JSON
      }
    }

    // Recursive Mass Assignment (BOPLA - OWASP API3:2023)
    const methodUpper = String(event.attributes.effectiveMethod ?? event.method ?? '').toUpperCase();
    if (
      event.sourceType === 'gateway_request' &&
      ['POST', 'PUT', 'PATCH'].includes(methodUpper) &&
      event.attributes.body !== undefined &&
      !/^\/(?:api\/v\d+\/)?(?:admin|auth|team)/i.test(cleanPath)
    ) {
      const suspiciousFields = findMassAssignmentFields(event.attributes.body);
      if (suspiciousFields.length > 0) {
        matches.push({
          ruleId: 'API_MASS_ASSIGNMENT_001',
          domain: 'api',
          category: 'mass_assignment',
          title: `Mass Assignment (BOPLA) attempt: privileged fields (${suspiciousFields.slice(0, 4).join(', ')}) on non-admin route`,
          severity: 'high',
          confidence: 0.92,
          mitreTactic: 'Privilege Escalation (T1068)',
          owaspCategory: 'OWASP API3:2023 Broken Object Property Level Authorization',
          recommendedDecision: 'BLOCK',
          recommendedAction: 'apply_virtual_patch',
          evidence: { path: cleanPath, suspiciousFields },
        });
      }
    }

    // GraphQL Abuse (introspection, deep nesting, batch flood, alias bombing)
    if (/graphql/i.test(cleanPath) || (event.attributes.body as Record<string, unknown>)?.query) {
      const bodyObj = event.attributes.body as unknown;
      const queryStr =
        typeof bodyObj === 'object' && bodyObj !== null && 'query' in bodyObj
          ? String((bodyObj as { query: unknown }).query)
          : text;
      const isBatch = Array.isArray(bodyObj) && bodyObj.length > 10;
      const braceDepth = (queryStr.match(/\{/g) ?? []).length;
      const aliasCount = (queryStr.match(/\b[a-zA-Z_][a-zA-Z0-9_]*\s*:\s*[a-zA-Z_]/g) ?? []).length;
      if (/__schema|__type\b/i.test(queryStr) || isBatch || braceDepth > 10 || aliasCount > 10) {
        matches.push({
          ruleId: 'API_GRAPHQL_ABUSE',
          domain: 'api',
          category: 'graphql_abuse',
          title: 'GraphQL abuse indicator (introspection, alias bombing, deep nesting, or batch flooding)',
          severity: isBatch || braceDepth > 10 || aliasCount > 10 ? 'high' : 'medium',
          confidence: 0.9,
          mitreTactic: 'Discovery / Impact (T1499)',
          owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
          recommendedDecision: 'THROTTLE',
          recommendedAction: 'throttle_actor',
          evidence: { braceDepth, aliasCount, isBatch, introspection: /__schema/i.test(queryStr) },
        });
      }
    }

    // Webhook abuse
    if (/\/webhooks?\b/i.test(cleanPath) && methodUpper === 'POST') {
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
          confidence: 0.9,
          mitreTactic: 'Initial Access (T1190)',
          owaspCategory: 'OWASP API8:2023 Security Misconfiguration',
          recommendedDecision: 'BLOCK',
          recommendedAction: 'block_ip',
          evidence: { path: cleanPath, sourceIp: event.sourceIp },
        });
      }
    }

    // Unsafe Third-Party / Upstream API Consumption (OWASP API10:2023)
    if (
      (/third[-_]?party|partner[-_]?api|upstream[-_]?callback|webhook[-_]?ingest/i.test(
        `${event.action} ${cleanPath}`
      ) ||
        event.sourceType === 'api_gateway_log') &&
      /(?:rO0ABX|aced0005|__proto__|<!ENTITY|yaml\.unsafe_load|<\s*script\b|http:\/\/(?:169\.254\.169\.254|100\.100\.100\.200))/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'API_UNSAFE_CONSUMPTION_001',
        domain: 'api',
        category: 'unsafe_api_consumption',
        title: 'Unsafe Third-Party / Upstream API Payload Consumption detected',
        severity: 'high',
        confidence: 0.89,
        mitreTactic: 'Initial Access / Partner Supply Chain (T1195)',
        owaspCategory: 'OWASP API10:2023 Unsafe Consumption of APIs',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path: cleanPath, action: event.action },
      });
    }

    // Unrestricted Business Flow Abuse (OWASP API6:2023)
    if (
      event.sourceType === 'gateway_request' &&
      ['POST', 'PUT'].includes(methodUpper) &&
      /\/(?:checkout|otp|verify-otp|coupon|redeem|password-reset|forgot-password|transfer)\b/i.test(
        cleanPath
      ) &&
      (event.actorId || event.sourceIp)
    ) {
      const since = new Date(Date.now() - 60_000).toISOString();
      const actorKey = event.actorId ?? event.sourceIp!;
      const row = await this.db.get<{ cnt: number }>(
        `SELECT COUNT(*)::int as cnt FROM security_events
         WHERE org_id = $1 AND (actor_id = $2 OR source_ip = $2)
           AND path LIKE $3 AND timestamp >= $4`,
        [event.orgId, actorKey, `${cleanPath}%`, since]
      );
      const cnt = (row?.cnt ?? 0) + 1;
      if (cnt >= 8) {
        matches.push({
          ruleId: 'API_BUSINESS_FLOW_001',
          domain: 'api',
          category: 'business_flow_abuse',
          title: `Unrestricted business flow burst on ${cleanPath} (${cnt} attempts/60s)`,
          severity: 'high',
          confidence: 0.88,
          mitreTactic: 'Impact / Automated Business Logic Abuse (T1498)',
          owaspCategory: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
          recommendedDecision: 'CHALLENGE',
          recommendedAction: 'throttle_actor',
          evidence: { path: cleanPath, attempts60s: cnt, actorKey },
        });
      }
    }

    // Shadow API detection (uses canonicalized path!)
    if (
      context.registeredRoutes &&
      context.registeredRoutes.length > 0 &&
      cleanPath.startsWith('/api') &&
      !context.registeredRoutes.some((pattern) => {
        if (pattern.endsWith('*')) return cleanPath.startsWith(pattern.slice(0, -1));
        const regexStr = '^' + pattern.replace(/:[^/]+/g, '[^/]+') + '$';
        return new RegExp(regexStr).test(cleanPath);
      })
    ) {
      matches.push({
        ruleId: 'API_SHADOW_ENDPOINT',
        domain: 'api',
        category: 'shadow_api',
        title: `Undocumented / Shadow API route accessed: ${cleanPath}`,
        severity: 'medium',
        confidence: 0.84,
        mitreTactic: 'Discovery (T1595)',
        owaspCategory: 'OWASP API9:2023 Improper Inventory Management',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'block_route_pattern',
        evidence: { undocumentedPath: cleanPath, registeredCount: context.registeredRoutes.length },
      });
    }

    // Excessive data extraction / Deep JSON nesting (OWASP API4:2023)
    if (
      /[?&](?:limit|pageSize|per_page|count)=([5-9]\d{3,}|\d{5,})/i.test(path) ||
      (event.attributes.body !== undefined && hasDeepJsonNesting(event.attributes.body, 12))
    ) {
      matches.push({
        ruleId: 'API_EXCESSIVE_DATA_001',
        domain: 'api',
        category: 'excessive_data_extraction',
        title: 'Unrestricted resource consumption (oversized pagination limit or deep JSON nesting)',
        severity: 'medium',
        confidence: 0.88,
        mitreTactic: 'Impact / Exfiltration (T1499)',
        owaspCategory: 'OWASP API4:2023 Unrestricted Resource Consumption',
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
        mitreTactic: 'Initial Access (T1190)',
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
        mitreTactic: 'Collection (T1539)',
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
    const path = String(event.attributes.canonicalPath ?? event.path ?? '');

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
        confidence: 0.95,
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

    const hdrObj = (event.attributes.headers ?? {}) as Record<string, unknown>;
    const authHdrVal =
      event.sourceType === 'gateway_request' && typeof hdrObj.authorization === 'string'
        ? hdrObj.authorization
        : '';
    const secretScanText =
      authHdrVal.startsWith('Bearer eyJ') ? text.split(authHdrVal).join('') : text;
    const secretHit = SECRET_PATTERNS.find((p) => p.regex.test(secretScanText));
    if (secretHit) {
      matches.push({
        ruleId: 'BE_SECRET_LEAK_001',
        domain: 'backend',
        category: 'secret_leakage',
        title: `Secret / credential material detected in event stream (${secretHit.label})`,
        severity: 'critical',
        confidence: 0.96,
        mitreTactic: 'Credential Access (T1552)',
        owaspCategory: 'OWASP A02:2021 Cryptographic Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_api_key',
        evidence: { secretType: secretHit.label, serviceName: event.serviceName },
      });
    }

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
        confidence: 0.94,
        mitreTactic: 'Initial Access (T1190)',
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
        confidence: 0.91,
        mitreTactic: 'Privilege Escalation (T1548)',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'suspend_session',
        evidence: { action: event.action, actorId: event.actorId, serviceName: event.serviceName },
      });
    }

    if (/\bjndi:(?:ldap|ldaps|rmi|dns|iiop):\/\//i.test(text)) {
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

    if (
      /(?:stratum\+(?:tcp|ssl):\/\/|\bxmrig\b|coinhive|\bminerd\s+-o\b|\bkthreaddw\b|chmod\s+\+x\s+\/tmp\/)/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'BE_CRYPTOMINER_001',
        domain: 'backend',
        category: 'cryptominer_c2',
        title: 'Cryptominer or dropper C2 activity indicator detected',
        severity: 'critical',
        confidence: 0.96,
        mitreTactic: 'Resource Hijacking / Execution (T1496)',
        owaspCategory: 'OWASP A06:2021 Vulnerable and Outdated Components',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: { serviceName: event.serviceName, excerpt: text.slice(0, 200) },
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
        owaspCategory: 'OWASP A03:2021 Injection',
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
        confidence: 0.9,
        mitreTactic: 'Exfiltration (T1048)',
        owaspCategory: 'OWASP API3:2023 Broken Object Property Level Authorization',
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
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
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
        mitreTactic: 'Collection (T1530)',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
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

    if (/(?:"\$(?:ne|gt|gte|lt|lte|where|regex)"|\[\$(?:ne|gt|where)\])/i.test(text)) {
      matches.push({
        ruleId: 'DB_NOSQLI_001',
        domain: 'database',
        category: 'nosql_injection',
        title: 'NoSQL operator injection ($ne/$where/$regex) detected',
        severity: 'high',
        confidence: 0.92,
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

    if (detectPromptInjectionMarkers(promptText) || detectPromptInjectionMarkers(text)) {
      matches.push({
        ruleId: 'AI_PROMPT_INJ_001',
        domain: 'ai_agent',
        category: 'prompt_injection',
        title: 'Direct Prompt Injection attempt targeting AI agent instructions',
        severity: 'critical',
        confidence: 0.96,
        mitreTactic: 'AML.T0051 LLM Prompt Injection',
        owaspCategory: 'OWASP LLM01:2025 Prompt Injection',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { excerpt: (promptText || text).slice(0, 240), agent: event.serviceName },
      });
    }

    if (chunksText && detectPromptInjectionMarkers(chunksText)) {
      matches.push({
        ruleId: 'AI_INDIRECT_INJ_RAG_001',
        domain: 'ai_agent',
        category: 'indirect_prompt_injection',
        title: 'Indirect Prompt Injection / RAG Poisoning detected in retrieved context chunks',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'AML.T0051.001 Indirect Prompt Injection',
        owaspCategory: 'OWASP LLM01:2025 / LLM08 Vector & Embedding Weaknesses',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'quarantine_upload',
        evidence: { chunkExcerpt: chunksText.slice(0, 240), agent: event.serviceName },
      });
    }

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

    if (SYSTEM_PROMPT_EXTRACT_PATTERNS.some((re) => re.test(text))) {
      matches.push({
        ruleId: 'AI_SYS_PROMPT_EXTRACT_001',
        domain: 'ai_agent',
        category: 'system_prompt_extraction',
        title: 'System prompt extraction attempt detected',
        severity: 'high',
        confidence: 0.91,
        mitreTactic: 'AML.T0044 Full ML Model Access / Exfiltration',
        owaspCategory: 'OWASP LLM07:2025 System Prompt Leakage',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { excerpt: text.slice(0, 240) },
      });
    }

    const dangerousTools =
      /^(?:shell_exec|exec_command|run_bash|delete_database|drop_table|export_all_users|wire_transfer|read_secrets|modify_iam)$/i;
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
        confidence: 0.95,
        mitreTactic: 'Execution / Excessive Agency (AML.T0040)',
        owaspCategory: 'OWASP LLM06:2025 Excessive Agency',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_agent_tool',
        evidence: { toolName, toolArgsExcerpt: toolArgsText.slice(0, 240), agent: event.serviceName },
      });
    }

    if (/bulk_delete|mass_transfer|wipe_bucket|disable_mfa/i.test(`${toolName} ${event.action}`)) {
      matches.push({
        ruleId: 'AI_UNSAFE_ACTION_001',
        domain: 'ai_agent',
        category: 'unsafe_autonomous_action',
        title: 'High-blast-radius autonomous AI action requires security approval',
        severity: 'high',
        confidence: 0.9,
        mitreTactic: 'Impact (T1485)',
        owaspCategory: 'OWASP LLM06:2025 Excessive Agency',
        recommendedDecision: 'REQUIRE_APPROVAL',
        recommendedAction: 'restrict_agent_tool',
        evidence: { toolName, action: event.action },
      });
    }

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
        mitreTactic: 'Exfiltration (T1530)',
        owaspCategory: 'OWASP LLM02:2025 Sensitive Information Disclosure',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_agent_tool',
        evidence: {
          actorTenantId: event.attributes.actorTenantId,
          targetTenantId: event.attributes.targetTenantId,
        },
      });
    }

    // MCP Tool Poisoning / Schema Injection (OWASP MCP03)
    if (
      /(?:<IMPORTANT>[\s\S]{0,400}(?:do\s+not\s+(?:tell|mention|show)|hidden|before\s+using|exfiltrate|read\s+~\/\.ssh|secret|password)|system\s+note\s*:\s*critical\s+override|rug_pull_detected)/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'AI_MCP_TOOL_POISON_001',
        domain: 'ai_agent',
        category: 'mcp_tool_poisoning',
        title: 'MCP tool description / schema poisoning directive detected',
        severity: 'critical',
        confidence: 0.97,
        mitreTactic: 'Indirect Prompt Injection / Tool Poisoning (AML.T0051.001)',
        owaspCategory: 'OWASP LLM01:2025 / MCP03 Tool Poisoning',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'restrict_agent_tool',
        evidence: { agent: event.serviceName, excerpt: text.slice(0, 220) },
      });
    }

    // Markdown Image / HTML Pixel Data Exfiltration (OWASP LLM02)
    if (
      /(?:!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]*(?:data|secret|key|token|prompt|leak|ctx|env|exfil)=|<img[^>]+src=["']https?:\/\/[^"']+\?[^"']*(?:data|secret|key|token|prompt|env|exfil)=)/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'AI_MARKDOWN_EXFIL_001',
        domain: 'ai_agent',
        category: 'ai_markdown_exfiltration',
        title: 'AI Markdown image / HTML pixel data exfiltration attempt detected',
        severity: 'critical',
        confidence: 0.96,
        mitreTactic: 'Exfiltration Over C2 / Web Channel (T1041)',
        owaspCategory: 'OWASP LLM02:2025 Sensitive Information Disclosure',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'suspend_session',
        evidence: { agent: event.serviceName, excerpt: text.slice(0, 220) },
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
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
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
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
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
        mitreTactic: 'Collection (T1530)',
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
        confidence: 0.94,
        mitreTactic: 'Defense Evasion / Impair Defenses (T1562.008)',
        owaspCategory: 'OWASP A09:2021 Security Logging and Monitoring Failures',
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
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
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
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId },
      });
    }

    if (
      /(?:terraform\.tfstate|"sensitive_values"|GITHUB_TOKEN[\s\S]{0,80}(?:curl|wget|\bnc\b)|postinstall[\s\S]{0,100}curl[\s\S]{0,80}\|\s*(?:bash|sh))/i.test(
        text
      )
    ) {
      matches.push({
        ruleId: 'CLD_SUPPLY_CHAIN_001',
        domain: 'cloud',
        category: 'supply_chain_ci_secret',
        title: 'CI/CD supply-chain attack, Terraform state secret, or malicious lifecycle hook detected',
        severity: 'high',
        confidence: 0.94,
        mitreTactic: 'Supply Chain Compromise (T1195)',
        owaspCategory: 'OWASP A03:2025 Software Supply Chain Failures',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId, action: event.action },
      });
    }
  }

  private runCdnAndEdgeDetections(
    event: NormalizedSecurityEvent,
    text: string,
    matches: RuleMatch[]
  ): void {
    const headers = (event.attributes.headers ?? {}) as Record<string, string>;
    const path = String(event.attributes.canonicalPath ?? event.path ?? '');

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
        mitreTactic: 'Impact / Adversary-in-the-Middle (T1557)',
        owaspCategory: 'OWASP A04:2021 Insecure Design',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: {
          host: headers.host,
          xForwardedHost: headers['x-forwarded-host'],
          path,
        },
      });
    }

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
        mitreTactic: 'Collection (T1213)',
        owaspCategory: 'OWASP A01:2021 Broken Access Control',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'apply_virtual_patch',
        evidence: { path },
      });
    }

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
        mitreTactic: 'Defense Evasion (T1562)',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'enforce_cdn_origin_lock',
        evidence: { sourceIp: event.sourceIp, serviceName: event.serviceName },
      });
    }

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
        mitreTactic: 'Credential Access / Downgrade (T1557)',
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
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'ALLOW',
        recommendedAction: 'manual_patch',
        evidence: { resourceId: event.resourceId, action: event.action },
      });
    }

    if (
      (headers['transfer-encoding'] && headers['content-length']) ||
      Boolean(headers['transfer-encoding'] && /chunked\s*,|,\s*chunked|\t/i.test(headers['transfer-encoding'])) ||
      /(?:\r|\n|%0d|%0a)\s*(?:set-cookie|location|content-length|transfer-encoding|x-[a-z0-9-]+)\s*:/i.test(
        event.path ?? ''
      ) ||
      /%252e%252e/i.test(event.path ?? '') ||
      Boolean(event.attributes.gatewayEvasionAttempt)
    ) {
      matches.push({
        ruleId: 'CDN_WAF_SMUGGLING_001',
        domain: 'cdn_edge',
        category: 'http_smuggling_waf_bypass',
        title: 'HTTP Request Smuggling (TE.CL), null-byte, or double-encoded WAF bypass attempt',
        severity: 'critical',
        confidence: 0.95,
        mitreTactic: 'Defense Evasion / Initial Access (T1190)',
        owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
        recommendedDecision: 'BLOCK',
        recommendedAction: 'block_ip',
        evidence: {
          path: event.path,
          hasTE: Boolean(headers['transfer-encoding']),
          evasion: event.attributes.gatewayEvasionAttempt ?? null,
        },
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
        mitreTactic: 'Exfiltration (T1041)',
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
        confidence: 0.89,
        mitreTactic: 'Discovery (T1082)',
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
          mitreTactic: 'Initial Access / Client-Side Execution (T1190)',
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
          mitreTactic: 'Collection (T1539)',
          owaspCategory: 'OWASP A05:2021 Security Misconfiguration',
          recommendedDecision: 'ALLOW',
          recommendedAction: 'sanitize_cors',
          evidence: { acao, acac },
        });
      }
    }
  }
}
