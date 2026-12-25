import { z } from 'zod';

export const SecurityDomainSchema = z.enum([
  'website',
  'api',
  'backend',
  'database',
  'ai_agent',
  'cloud',
  'cdn_edge',
]);

export const EventSourceTypeSchema = z.enum([
  'gateway_request',
  'gateway_response',
  'website_log',
  'api_gateway_log',
  'backend_log',
  'auth_log',
  'database_audit',
  'cloud_audit',
  'cdn_edge_log',
  'dns_tls_audit',
  'vulnerability_scan',
  'ai_agent_log',
  'network_telemetry',
  'infra_config',
  'opentelemetry',
]);

export const OperatingModeSchema = z.enum(['OBSERVE', 'ASSIST', 'AUTONOMOUS']);
export const FailModeSchema = z.enum(['fail_open', 'fail_closed']);
export const PolicyDecisionSchema = z.enum([
  'ALLOW',
  'BLOCK',
  'THROTTLE',
  'CHALLENGE',
  'REQUIRE_APPROVAL',
]);

export const RegisterOrgSchema = z.object({
  organizationName: z.string().min(2).max(100),
  ownerEmail: z.string().email().max(180),
  ownerName: z.string().min(2).max(100),
  password: z.string().min(10).max(128),
  projectName: z.string().min(2).max(100).optional(),
  upstreamUrl: z.string().url().optional().nullable(),
});

export const LoginSchema = z.object({
  email: z.string().email().max(180),
  password: z.string().min(1).max(128),
});

export const CreateProjectSchema = z.object({
  name: z.string().min(2).max(100),
  environment: z.enum(['production', 'staging', 'development']).default('production'),
  upstreamUrl: z.string().url().optional().nullable(),
  inspectResponses: z.boolean().default(true),
  operatingMode: OperatingModeSchema.optional().nullable(),
  failMode: FailModeSchema.optional().nullable(),
  registeredRoutes: z.array(z.string().max(200)).default([]),
  trustedProxyCidrs: z.array(z.string().max(64)).default([]),
});

export const UpdateProjectSchema = CreateProjectSchema.partial();

export const CreateAssetSchema = z.object({
  projectId: z.string().min(1),
  name: z.string().min(2).max(120),
  domain: SecurityDomainSchema,
  assetType: z.enum([
    'website',
    'api_service',
    'backend_server',
    'database',
    'ai_agent',
    'cloud_account',
    'kubernetes_cluster',
    'cdn_edge',
  ]),
  identifier: z.string().min(1).max(160),
  endpointOrHost: z.string().max(300).optional().nullable(),
  metadata: z.record(z.string(), z.unknown()).default({}),
});

export const CreateApiKeySchema = z.object({
  name: z.string().min(2).max(100),
  projectId: z.string().optional().nullable(),
  scopes: z
    .array(
      z.enum([
        'gateway:proxy',
        'gateway:inspect',
        'telemetry:ingest',
        'incidents:read',
        'incidents:write',
        'policies:read',
        'policies:write',
        'reports:read',
        'reports:write',
        'admin:org',
      ])
    )
    .min(1),
  expiresInDays: z.number().int().min(1).max(365).optional().nullable(),
});

export const GatewayInspectRequestSchema = z.object({
  projectId: z.string().optional(),
  method: z.string().min(1).max(16).default('GET'),
  path: z.string().min(1).max(2048).default('/'),
  query: z.record(z.string(), z.union([z.string(), z.array(z.string())])).optional().default({}),
  headers: z.record(z.string(), z.string()).optional().default({}),
  body: z.unknown().optional(),
  sourceIp: z.string().max(128).optional(),
  actorId: z.string().max(160).optional().nullable(),
  actorRole: z.string().max(64).optional().nullable(),
  sessionId: z.string().max(160).optional().nullable(),
  userAgent: z.string().max(512).optional().nullable(),
  traceId: z.string().max(128).optional().nullable(),
  responsePayload: z.unknown().optional(),
  responseStatusCode: z.number().int().optional(),
});

export const IngestEventItemSchema = z.object({
  projectId: z.string().optional(),
  assetId: z.string().optional().nullable(),
  sourceType: EventSourceTypeSchema,
  domain: SecurityDomainSchema.optional(),
  serviceName: z.string().min(1).max(120).default('unknown-service'),
  actorId: z.string().max(160).optional().nullable(),
  actorType: z
    .enum(['user', 'api_key', 'ai_agent', 'service', 'anonymous', 'admin'])
    .default('service'),
  sessionId: z.string().max(160).optional().nullable(),
  sourceIp: z.string().max(128).optional().nullable(),
  resourceId: z.string().max(256).optional().nullable(),
  traceId: z.string().max(128).optional().nullable(),
  method: z.string().max(16).optional().nullable(),
  path: z.string().max(2048).optional().nullable(),
  statusCode: z.number().int().optional().nullable(),
  action: z.string().min(1).max(200),
  outcome: z
    .enum(['success', 'failure', 'blocked', 'challenged', 'throttled', 'unknown'])
    .default('unknown'),
  rawSummary: z.string().max(8000).default(''),
  attributes: z.record(z.string(), z.unknown()).default({}),
  timestamp: z.string().optional(),
});

export const IngestTelemetryBatchSchema = z.union([
  IngestEventItemSchema,
  z.object({
    projectId: z.string().optional(),
    events: z.array(IngestEventItemSchema).min(1).max(500),
  }),
]);

export const UpdateOrgSecuritySettingsSchema = z.object({
  operatingMode: OperatingModeSchema.optional(),
  failMode: FailModeSchema.optional(),
  emergencyShutdown: z.boolean().optional(),
});

export const CreatePolicyRuleSchema = z.object({
  projectId: z.string().optional().nullable(),
  name: z.string().min(2).max(120),
  description: z.string().max(500).default(''),
  enabled: z.boolean().default(true),
  domain: z.union([SecurityDomainSchema, z.literal('all')]).default('all'),
  priority: z.number().int().min(1).max(1000).default(100),
  conditionType: z.enum([
    'threat_severity',
    'threat_category',
    'ip_reputation',
    'rate_limit',
    'route_authz',
    'ai_tool_restriction',
    'data_leakage',
  ]),
  conditionConfig: z.record(z.string(), z.unknown()).default({}),
  decision: PolicyDecisionSchema,
  autoAction: z
    .enum([
      'block_ip',
      'throttle_actor',
      'restrict_api_key',
      'suspend_session',
      'restrict_agent_tool',
      'quarantine_upload',
      'block_route_pattern',
      'enforce_security_headers',
      'block_exposed_path',
      'sanitize_cors',
      'enforce_cdn_origin_lock',
      'apply_virtual_patch',
      'manual_patch',
    ])
    .optional()
    .nullable(),
});

export const NotificationChannelConfigSchema = z.object({
  name: z.string().min(2).max(120),
  channelType: z.enum([
    'google_sheets',
    'email',
    'whatsapp',
    'sms',
    'slack',
    'teams',
    'webhook',
  ]),
  enabled: z.boolean().default(true),
  minSeverity: z.enum(['critical', 'high', 'medium', 'low', 'info']).default('high'),
  reportSchedule: z.enum(['realtime', 'daily', 'weekly', 'monthly', 'manual']).default('realtime'),
  config: z.record(z.string(), z.unknown()).default({}),
});

export const CreateTeamMemberSchema = z.object({
  email: z.string().email().max(180),
  name: z.string().min(2).max(100),
  role: z.enum(['admin', 'analyst', 'viewer']),
  password: z.string().min(10).max(128),
});

export const GenerateReportSchema = z.object({
  reportType: z.enum([
    'daily',
    'weekly',
    'monthly',
    'critical_threat',
    'vulnerability',
    'ai_agent',
    'infrastructure',
    'remediation',
  ]),
  projectId: z.string().optional().nullable(),
  deliverToChannels: z.boolean().default(false),
});

export const UpdateAutomationSettingsSchema = z.object({
  monitor24x7Enabled: z.boolean().optional(),
  scanIntervalMinutes: z.number().int().min(1).max(1440).optional(),
  autoFixVirtualPatches: z.boolean().optional(),
  autoVerifyLogs: z.boolean().optional(),
  autoReportEnabled: z.boolean().optional(),
  autoReportFrequency: z.enum(['hourly', 'daily', 'weekly']).optional(),
  autoEscalateCritical: z.boolean().optional(),
  ownerAlertEmail: z.string().email().max(180).optional().nullable().or(z.literal('')),
  ownerAlertPhone: z.string().min(6).max(32).optional().nullable().or(z.literal('')),
  googleSpreadsheetId: z.string().max(180).optional().nullable().or(z.literal('')),
});

export const TriggerVulnerabilityScanSchema = z.object({
  projectId: z.string().optional(),
  targetUrl: z.string().url().optional().nullable(),
  includeActiveHttpChecks: z.boolean().default(true),
  includeInfraAndLogAudit: z.boolean().default(true),
});

export const AiLlmProviderSchema = z.enum([
  'auto',
  'openai',
  'anthropic',
  'gemini',
  'groq',
  'openrouter',
  'deepseek',
  'xai',
  'mistral',
  'cohere',
  'ollama',
  'custom_openai_compatible',
]);

export const CreateAiProviderKeySchema = z.object({
  provider: AiLlmProviderSchema.default('auto'),
  label: z.string().min(2).max(120),
  apiKey: z.string().max(512).default(''),
  model: z.string().max(160).optional(),
  baseUrl: z.string().max(512).optional().nullable(),
  priority: z.number().int().min(1).max(1000).default(100),
  enabled: z.boolean().default(true),
});

export const UpdateAiProviderKeySchema = z.object({
  label: z.string().min(2).max(120).optional(),
  apiKey: z.string().max(512).optional(),
  model: z.string().min(1).max(160).optional(),
  baseUrl: z.string().max(512).optional().nullable(),
  priority: z.number().int().min(1).max(1000).optional(),
  enabled: z.boolean().optional(),
});

export const UpdatePolicyRuleSchema = z.object({
  enabled: z.boolean().optional(),
  decision: PolicyDecisionSchema.optional(),
  priority: z.number().int().min(1).max(1000).optional(),
  name: z.string().min(2).max(120).optional(),
});

export const UpdateIncidentStatusSchema = z.object({
  status: z.enum(['open', 'investigating', 'mitigated', 'resolved', 'false_positive']),
});

export const UpdatePlatformOrgSchema = z.object({
  status: z.enum(['active', 'suspended']).optional(),
  emergencyShutdown: z.boolean().optional(),
});
