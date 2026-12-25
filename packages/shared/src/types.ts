export type Role = 'owner' | 'admin' | 'analyst' | 'viewer' | 'platform_owner';

export type SecurityDomain =
  | 'website'
  | 'api'
  | 'backend'
  | 'database'
  | 'ai_agent'
  | 'cloud'
  | 'cdn_edge';

export type EventSourceType =
  | 'gateway_request'
  | 'gateway_response'
  | 'website_log'
  | 'api_gateway_log'
  | 'backend_log'
  | 'auth_log'
  | 'database_audit'
  | 'cloud_audit'
  | 'cdn_edge_log'
  | 'dns_tls_audit'
  | 'vulnerability_scan'
  | 'ai_agent_log'
  | 'network_telemetry'
  | 'infra_config'
  | 'opentelemetry';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type PolicyDecision =
  | 'ALLOW'
  | 'BLOCK'
  | 'THROTTLE'
  | 'CHALLENGE'
  | 'REQUIRE_APPROVAL';

export type OperatingMode = 'OBSERVE' | 'ASSIST' | 'AUTONOMOUS';

export type FailMode = 'fail_open' | 'fail_closed';

export type ApiKeyScope =
  | 'gateway:proxy'
  | 'gateway:inspect'
  | 'telemetry:ingest'
  | 'incidents:read'
  | 'incidents:write'
  | 'policies:read'
  | 'policies:write'
  | 'reports:read'
  | 'reports:write'
  | 'admin:org';

export type RemediationActionType =
  | 'block_ip'
  | 'throttle_actor'
  | 'restrict_api_key'
  | 'suspend_session'
  | 'restrict_agent_tool'
  | 'quarantine_upload'
  | 'block_route_pattern'
  | 'enforce_security_headers'
  | 'block_exposed_path'
  | 'sanitize_cors'
  | 'enforce_cdn_origin_lock'
  | 'apply_virtual_patch'
  | 'manual_patch';

export type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'awaiting_approval'
  | 'mitigated'
  | 'resolved'
  | 'verified'
  | 'false_positive';

export type RemediationStatus =
  | 'proposed'
  | 'awaiting_approval'
  | 'executed'
  | 'rolled_back'
  | 'verified'
  | 'failed'
  | 'dismissed';

export type NotificationChannelType =
  | 'google_sheets'
  | 'email'
  | 'whatsapp'
  | 'sms'
  | 'slack'
  | 'teams'
  | 'webhook';

export type IntegrationStatus =
  | 'connected'
  | 'pending_credentials'
  | 'degraded'
  | 'disabled';

export type ReportType =
  | 'daily'
  | 'weekly'
  | 'monthly'
  | 'critical_threat'
  | 'vulnerability'
  | 'ai_agent'
  | 'infrastructure'
  | 'remediation';

export interface Organization {
  id: string;
  name: string;
  slug: string;
  planTier: string;
  operatingMode: OperatingMode;
  failMode: FailMode;
  emergencyShutdown: boolean;
  status: 'active' | 'suspended';
  createdAt: string;
}

export interface Project {
  id: string;
  orgId: string;
  name: string;
  slug: string;
  environment: 'production' | 'staging' | 'development';
  upstreamUrl: string | null;
  inspectResponses: boolean;
  operatingMode: OperatingMode | null; // inherits org if null
  failMode: FailMode | null;
  registeredRoutes: string[];
  trustedProxyCidrs: string[];
  createdAt: string;
}

export interface InfrastructureAsset {
  id: string;
  orgId: string;
  projectId: string;
  name: string;
  domain: SecurityDomain;
  assetType:
    | 'website'
    | 'api_service'
    | 'backend_server'
    | 'database'
    | 'ai_agent'
    | 'cloud_account'
    | 'kubernetes_cluster'
    | 'cdn_edge';
  identifier: string;
  endpointOrHost: string | null;
  metadata: Record<string, unknown>;
  status: 'healthy' | 'at_risk' | 'critical' | 'pending';
  lastSeenAt: string | null;
  createdAt: string;
}

export interface NormalizedSecurityEvent {
  id: string;
  orgId: string;
  projectId: string;
  assetId: string | null;
  sourceType: EventSourceType;
  domain: SecurityDomain;
  serviceName: string;
  actorId: string | null;
  actorType: 'user' | 'api_key' | 'ai_agent' | 'service' | 'anonymous' | 'admin';
  sessionId: string | null;
  sourceIp: string | null;
  resourceId: string | null;
  traceId: string | null;
  method: string | null;
  path: string | null;
  statusCode: number | null;
  action: string;
  outcome: 'success' | 'failure' | 'blocked' | 'challenged' | 'throttled' | 'unknown';
  rawSummary: string;
  attributes: Record<string, unknown>;
  promptInjectionSanitized: boolean;
  timestamp: string;
  ingestedAt: string;
}

export interface DetectionRuleDefinition {
  ruleId: string;
  version: string;
  domain: SecurityDomain;
  category: string;
  title: string;
  description: string;
  severity: Severity;
  defaultConfidence: number;
  mitreAttackId: string;
  mitreTactic: string;
  owaspTop10: string | null;
  owaspApiTop10: string | null;
  owaspLlmTop10: string | null;
  recommendedDecision: PolicyDecision;
  recommendedAction: RemediationActionType;
  falsePositiveNotes: string;
  enabled: boolean;
}

export interface DetectionFinding {
  id: string;
  orgId: string;
  projectId: string;
  eventId: string;
  domain: SecurityDomain;
  ruleId: string;
  ruleVersion?: string;
  category: string;
  title: string;
  severity: Severity;
  confidence: number;
  mitreAttackId?: string | null;
  mitreTactic: string | null;
  owaspCategory: string | null;
  evidence: Record<string, unknown>;
  recommendedDecision: PolicyDecision;
  recommendedAction: RemediationActionType;
  detectedAt: string;
}

export interface AnalystStepLog {
  step: number;
  name: string;
  status: 'completed' | 'skipped' | 'gap_noted';
  summary: string;
  timestamp: string;
}

export interface FixPatchSuggestion {
  language: string;
  title: string;
  code: string;
  verificationHint?: string;
}

export interface IncidentInvestigation {
  id: string;
  orgId: string;
  projectId: string;
  title: string;
  domain: SecurityDomain;
  severity: Severity;
  confidence: number;
  status: IncidentStatus;
  threatCategory: string;
  affectedAssets: string[];
  correlatedEventIds: string[];
  findingIds: string[];
  rootCause: string;
  potentialImpact: string;
  evidenceSummary: Record<string, unknown>[];
  recommendedFixes: string[];
  fixPatch: FixPatchSuggestion | null;
  unverifiedGaps: string[];
  analystSteps: AnalystStepLog[];
  analystEngine: string;
  promptInjectionNeutralized: boolean;
  verificationStatus: 'pending' | 'monitoring' | 'verified' | 'regressed';
  verificationNotes: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface RemediationTask {
  id: string;
  orgId: string;
  projectId: string;
  incidentId: string;
  title: string;
  description: string;
  domain: SecurityDomain;
  actionType: RemediationActionType;
  target: string;
  targetParams: Record<string, unknown>;
  fixPatch: FixPatchSuggestion | null;
  status: RemediationStatus;
  requiresApproval: boolean;
  approvedBy: string | null;
  executedAt: string | null;
  rolledBackAt: string | null;
  verifiedAt: string | null;
  createdAt: string;
}

export interface DomainScoreBreakdown {
  overallScore: number;
  websiteScore: number;
  apiScore: number;
  backendScore: number;
  databaseScore: number;
  aiScore: number;
  cloudScore: number;
  cdnScore: number;
  calculatedAt: string;
}

export interface AutomationSettings {
  orgId: string;
  monitor24x7Enabled: boolean;
  scanIntervalMinutes: number;
  autoFixVirtualPatches: boolean;
  autoVerifyLogs: boolean;
  autoReportEnabled: boolean;
  autoReportFrequency: 'hourly' | 'daily' | 'weekly';
  autoEscalateCritical: boolean;
  ownerAlertEmail: string | null;
  ownerAlertPhone: string | null;
  googleSpreadsheetId: string | null;
  lastSweepAt: string | null;
  lastReportAt: string | null;
}

export interface VulnerabilityScanRecord {
  id: string;
  orgId: string;
  projectId: string;
  targetUrl: string | null;
  scanMode: 'scheduled_24x7' | 'manual_full_sweep' | 'verification_rescan';
  checksExecuted: number;
  vulnerabilitiesFound: number;
  autoFixedCount: number;
  findingsSummary: Array<{
    ruleId: string;
    domain: SecurityDomain;
    severity: Severity;
    title: string;
    autoFixed: boolean;
  }>;
  status: 'completed' | 'partial' | 'failed';
  startedAt: string;
  completedAt: string;
}

export interface ScoreChangeRecord {
  id: string;
  orgId: string;
  projectId: string | null;
  domain: SecurityDomain | 'overall';
  previousScore: number;
  newScore: number;
  delta: number;
  reason: string;
  incidentId: string | null;
  remediationId: string | null;
  evidenceRef: string | null;
  createdAt: string;
}

export interface SecurityPolicyRule {
  id: string;
  orgId: string;
  projectId: string | null;
  name: string;
  description: string;
  enabled: boolean;
  domain: SecurityDomain | 'all';
  priority: number;
  conditionType:
    | 'threat_severity'
    | 'threat_category'
    | 'ip_reputation'
    | 'rate_limit'
    | 'route_authz'
    | 'ai_tool_restriction'
    | 'data_leakage';
  conditionConfig: Record<string, unknown>;
  decision: PolicyDecision;
  autoAction: RemediationActionType | null;
  createdAt: string;
}

export interface GatewayInspectionResult {
  requestId: string;
  decision: PolicyDecision;
  simulatedDecision: PolicyDecision;
  operatingMode: OperatingMode;
  riskScore: number;
  reasons: string[];
  findings: DetectionFinding[];
  sanitizedIp: string;
  spoofedHeadersStripped: string[];
  canonicalPath?: string;
  effectiveMethod?: string;
  rateLimitRemaining: number;
  rateLimitResetMs: number;
  signedContextHeader: string;
  latencyMs: number;
}

export type AiLlmProvider =
  | 'auto'
  | 'openai'
  | 'anthropic'
  | 'gemini'
  | 'groq'
  | 'openrouter'
  | 'deepseek'
  | 'xai'
  | 'mistral'
  | 'cohere'
  | 'ollama'
  | 'custom_openai_compatible';

export interface AiProviderKeyRecord {
  id: string;
  scope: 'platform' | 'organization';
  orgId: string | null;
  provider: Exclude<AiLlmProvider, 'auto'>;
  label: string;
  keyHint: string;
  model: string;
  baseUrl: string;
  priority: number;
  enabled: boolean;
  status: 'configured' | 'connected' | 'error' | 'disabled';
  lastError: string | null;
  lastTestedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  updatedAt: string;
}
