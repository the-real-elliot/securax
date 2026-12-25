import type {
  AutomationSettings,
  DomainScoreBreakdown,
  IncidentInvestigation,
  RemediationTask,
  ScoreChangeRecord,
  SecurityPolicyRule,
  VulnerabilityScanRecord,
} from '@aegis/shared';

export interface DashboardBundle {
  user: { id: string; org_id: string; email: string; name: string; role: string } | null;
  organization: {
    id: string;
    name: string;
    slug: string;
    operating_mode: 'OBSERVE' | 'ASSIST' | 'AUTONOMOUS';
    fail_mode: 'fail_open' | 'fail_closed';
    emergency_shutdown: number;
    status: string;
  } | null;
  projects: Array<{
    id: string;
    name: string;
    slug: string;
    environment: string;
    upstream_url: string | null;
    inspectResponses: boolean;
    registeredRoutes: string[];
    trustedProxyCidrs: string[];
  }>;
  assets: Array<Record<string, unknown>>;
  keys: Array<Record<string, unknown>>;
  members: Array<Record<string, unknown>>;
  scores: {
    current: DomainScoreBreakdown;
    history: Array<Record<string, unknown>>;
    changes: ScoreChangeRecord[];
  };
  gatewayRequests: Array<Record<string, unknown>>;
  events: Array<Record<string, unknown>>;
  findings: Array<Record<string, unknown>>;
  incidents: IncidentInvestigation[];
  remediations: RemediationTask[];
  policies: SecurityPolicyRule[];
  restrictions: Array<Record<string, unknown>>;
  reports: Array<Record<string, unknown>>;
  channels: Array<Record<string, unknown>>;
  deliveries: Array<Record<string, unknown>>;
  providers: Record<string, { provider: string; status: string; note?: string }>;
  auditLogs: Array<Record<string, unknown>>;
  scans: VulnerabilityScanRecord[];
  automationSettings: AutomationSettings | null;
  automationRuns: Array<Record<string, unknown>>;
}
