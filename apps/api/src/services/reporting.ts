import { createSign } from 'node:crypto';
import type {
  IntegrationStatus,
  NotificationChannelType,
  ReportType,
  Severity,
} from '@aegis/shared';
import type { AegisConfig } from '../config.js';
import type { AegisDatabase } from '../db/database.js';
import {
  decryptSecret,
  encryptSecret,
  generateId,
  hmacSha256Hex,
} from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import { validateOutboundUrl, ssrfSafeFetch } from '../lib/ssrf.js';
import type { AiProviderService } from './ai-providers.js';
import type { RiskScoringService } from './scoring.js';
import { buildXlsxWorkbook } from './xlsx.js';

const SEVERITY_LEVEL: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export class ReportingAndNotificationService {
  constructor(
    private readonly db: AegisDatabase,
    private readonly config: AegisConfig,
    private readonly scoring: RiskScoringService,
    private readonly aiProviders?: AiProviderService
  ) {}

  async getIntegrationProvidersStatus(orgId?: string | null) {
    const aiSummary = this.aiProviders ? await this.aiProviders.getActiveSummary(orgId) : null;
    const hasAiKey = (aiSummary?.connectedCount ?? 0) > 0 || Boolean(this.config.geminiApiKey);
    return {
      aiAnalystEnrichment: {
        provider: 'Universal AI Engine (OpenAI / Claude / Gemini / Custom)',
        status: hasAiKey ? 'connected' : 'pending_credentials',
        localFallbackActive: true,
        note: hasAiKey
          ? `Active provider(s): ${aiSummary?.activeProviders.join(', ') || 'Configured via environment'}`
          : 'Built-in detection active; configure an AI provider key in Integrations & Keys to enable external analysis',
      },
      googleSheets: {
        provider: 'Google Sheets API v4',
        status:
          this.config.integrations.googleSheetsClientEmail &&
          this.config.integrations.googleSheetsPrivateKey
            ? 'connected'
            : 'pending_credentials',
      },
      email: {
        provider: this.config.integrations.resendApiKey ? 'Resend Email API' : 'SMTP Relay',
        status:
          this.config.integrations.resendApiKey || this.config.integrations.smtpHost
            ? 'connected'
            : 'pending_credentials',
      },
      whatsapp: {
        provider: 'WhatsApp Business Cloud API',
        status:
          this.config.integrations.whatsappAccessToken &&
          this.config.integrations.whatsappPhoneNumberId
            ? 'connected'
            : 'pending_credentials',
      },
      sms: {
        provider: 'Twilio SMS API',
        status:
          this.config.integrations.twilioAccountSid &&
          this.config.integrations.twilioAuthToken &&
          this.config.integrations.twilioFromNumber
            ? 'connected'
            : 'pending_credentials',
      },
    };
  }

  async configureChannel(params: {
    orgId: string;
    name: string;
    channelType: NotificationChannelType;
    enabled: boolean;
    minSeverity: Severity;
    reportSchedule: string;
    config: Record<string, unknown>;
  }) {
    const id = generateId('chn');
    const now = new Date().toISOString();
    const status = this.resolveChannelStatus(params.channelType, params.config, params.enabled);

    await this.db.run(
      `INSERT INTO notification_channels (
        id, org_id, name, channel_type, enabled, min_severity, report_schedule,
        config_enc, integration_status, last_error, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10, $11)`,
      [
        id,
        params.orgId,
        params.name,
        params.channelType,
        params.enabled ? 1 : 0,
        params.minSeverity,
        params.reportSchedule,
        encryptSecret(JSON.stringify(params.config), this.config.masterSecret),
        status,
        now,
        now,
      ]
    );

    return (await this.getChannel(params.orgId, id))!;
  }

  resolveChannelStatus(
    type: NotificationChannelType,
    channelConfig: Record<string, unknown>,
    enabled: boolean
  ): IntegrationStatus {
    if (!enabled) return 'disabled';
    switch (type) {
      case 'google_sheets': {
        const hasSpreadsheet = Boolean(channelConfig.spreadsheetId);
        const hasCreds =
          Boolean(channelConfig.accessToken) ||
          (Boolean(this.config.integrations.googleSheetsClientEmail) &&
            Boolean(this.config.integrations.googleSheetsPrivateKey));
        return hasSpreadsheet && hasCreds ? 'connected' : 'pending_credentials';
      }
      case 'email': {
        const hasRecipient = Boolean(channelConfig.to);
        const hasCreds =
          Boolean(this.config.integrations.resendApiKey) ||
          Boolean(this.config.integrations.smtpHost);
        return hasRecipient && hasCreds ? 'connected' : 'pending_credentials';
      }
      case 'whatsapp': {
        const hasRecipient = Boolean(channelConfig.toPhone);
        const hasCreds =
          Boolean(channelConfig.accessToken || this.config.integrations.whatsappAccessToken) &&
          Boolean(channelConfig.phoneNumberId || this.config.integrations.whatsappPhoneNumberId);
        return hasRecipient && hasCreds ? 'connected' : 'pending_credentials';
      }
      case 'sms': {
        const hasRecipient = Boolean(channelConfig.toPhone);
        const hasCreds =
          Boolean(this.config.integrations.twilioAccountSid) &&
          Boolean(this.config.integrations.twilioAuthToken) &&
          Boolean(this.config.integrations.twilioFromNumber);
        return hasRecipient && hasCreds ? 'connected' : 'pending_credentials';
      }
      case 'slack':
      case 'teams':
      case 'webhook':
        return typeof channelConfig.url === 'string' && channelConfig.url.startsWith('http')
          ? 'connected'
          : 'pending_credentials';
    }
  }

  async listChannels(orgId: string) {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM notification_channels WHERE org_id = $1 ORDER BY created_at DESC`,
      [orgId]
    );

    return rows.map((r) => this.sanitizeChannelRow(r));
  }

  async getChannel(orgId: string, id: string) {
    const r = await this.db.get<Record<string, unknown>>(
      `SELECT * FROM notification_channels WHERE id = $1 AND org_id = $2`,
      [id, orgId]
    );
    return r ? this.sanitizeChannelRow(r) : null;
  }

  private sanitizeChannelRow(r: Record<string, unknown>) {
    const rawCfg = JSON.parse(
      decryptSecret(String(r.config_enc), this.config.masterSecret)
    ) as Record<string, unknown>;
    const maskedCfg: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rawCfg)) {
      if (/secret|token|key|password|private/i.test(k) && typeof v === 'string') {
        maskedCfg[k] = v.length > 6 ? `${v.slice(0, 3)}***${v.slice(-3)}` : '***';
      } else {
        maskedCfg[k] = v;
      }
    }
    return {
      id: String(r.id),
      orgId: String(r.org_id),
      name: String(r.name),
      channelType: r.channel_type as NotificationChannelType,
      enabled: Number(r.enabled) === 1,
      minSeverity: r.min_severity as Severity,
      reportSchedule: String(r.report_schedule),
      config: maskedCfg,
      integrationStatus: r.integration_status as IntegrationStatus,
      lastError: r.last_error ? String(r.last_error) : null,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  async generateReport(params: {
    orgId: string;
    projectId?: string | null;
    reportType: ReportType;
    createdBy: string;
    deliverToChannels?: boolean;
  }) {
    const now = new Date();
    const lookbackHours =
      params.reportType === 'monthly'
        ? 24 * 30
        : params.reportType === 'weekly'
          ? 24 * 7
          : 24;
    const sinceIso = new Date(now.getTime() - lookbackHours * 3600_000).toISOString();

    const scores = await this.scoring.getLatestScores(params.orgId);

    const incidents = await this.db.all<Record<string, unknown>>(
      `SELECT id, title, domain, severity, confidence, status, threat_category, affected_assets_json, root_cause, created_at
       FROM incidents WHERE org_id = $1 AND created_at >= $2 ORDER BY created_at DESC`,
      [params.orgId, sinceIso]
    );

    const gwSummary = (await this.db.get<Record<string, number | null>>(
      `SELECT COUNT(*)::int as total,
              COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0)::int as allowed,
              COALESCE(SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END), 0)::int as blocked,
              COALESCE(SUM(CASE WHEN decision = 'THROTTLE' THEN 1 ELSE 0 END), 0)::int as throttled,
              COALESCE(SUM(CASE WHEN decision = 'CHALLENGE' THEN 1 ELSE 0 END), 0)::int as challenged,
              COALESCE(SUM(CASE WHEN decision = 'REQUIRE_APPROVAL' THEN 1 ELSE 0 END), 0)::int as "requireApproval"
       FROM gateway_requests WHERE org_id = $1 AND created_at >= $2`,
      [params.orgId, sinceIso]
    )) ?? { total: 0, allowed: 0, blocked: 0, throttled: 0, challenged: 0, requireApproval: 0 };

    const remediations = await this.db.all<Record<string, unknown>>(
      `SELECT id, title, domain, action_type, target, status, created_at
       FROM remediations WHERE org_id = $1 AND created_at >= $2 ORDER BY created_at DESC`,
      [params.orgId, sinceIso]
    );

    const filteredIncidents =
      params.reportType === 'ai_agent'
        ? incidents.filter((i) => i.domain === 'ai_agent')
        : params.reportType === 'infrastructure'
          ? incidents.filter((i) => ['backend', 'database', 'cloud'].includes(String(i.domain)))
          : params.reportType === 'critical_threat'
            ? incidents.filter((i) => i.severity === 'critical' || i.severity === 'high')
            : incidents;

    const reportId = generateId('rep');
    const title = `SECURAX ${params.reportType.replace(/_/g, ' ').toUpperCase()} SECURITY REPORT`;
    const summary = `Overall Score: ${scores.overallScore}/100 | Incidents (${params.reportType}): ${filteredIncidents.length} | Gateway Requests: ${gwSummary.total ?? 0} (Blocked: ${gwSummary.blocked ?? 0}) | Remediations: ${remediations.length}`;

    const contentJson = {
      reportId,
      reportType: params.reportType,
      generatedAt: now.toISOString(),
      windowStart: sinceIso,
      scores,
      gatewayTraffic: {
        total: gwSummary.total ?? 0,
        allowed: gwSummary.allowed ?? 0,
        blocked: gwSummary.blocked ?? 0,
        throttled: gwSummary.throttled ?? 0,
        challenged: gwSummary.challenged ?? 0,
        requireApproval: gwSummary.requireApproval ?? 0,
      },
      incidents: filteredIncidents.map((i) => ({
        ...i,
        affectedAssets: JSON.parse(String(i.affected_assets_json ?? '[]')),
      })),
      remediations,
    };

    const mdLines = [
      `# ${title}`,
      `- **Report ID:** \`${reportId}\``,
      `- **Generated:** ${now.toISOString()}`,
      `- **Window Start:** ${sinceIso}`,
      '',
      '## Security Posture Scores (0-100)',
      `| Domain | Score |`,
      `| --- | ---: |`,
      `| Overall | **${scores.overallScore}** |`,
      `| Website | ${scores.websiteScore} |`,
      `| API | ${scores.apiScore} |`,
      `| Backend | ${scores.backendScore} |`,
      `| Database | ${scores.databaseScore} |`,
      `| AI Agents | ${scores.aiScore} |`,
      `| Cloud | ${scores.cloudScore} |`,
      `| CDN & Edge | ${scores.cdnScore} |`,
      '',
      '## Inline Gateway Telemetry',
      `- Total Inspected: **${gwSummary.total ?? 0}** (Allowed: ${gwSummary.allowed ?? 0} | Blocked: ${gwSummary.blocked ?? 0} | Throttled: ${gwSummary.throttled ?? 0} | Challenged: ${gwSummary.challenged ?? 0} | Approval Required: ${gwSummary.requireApproval ?? 0})`,
      '',
      `## Incidents (${filteredIncidents.length})`,
      ...(filteredIncidents.length === 0
        ? ['_No incidents recorded in this reporting window._']
        : filteredIncidents.flatMap((i) => [
            `- **[${String(i.severity).toUpperCase()}]** \`${i.id}\` (${i.domain}) — ${i.title} — Status: \`${i.status}\``,
            `  - Root Cause: ${String(i.root_cause ?? '').replace(/\n+/g, ' ').slice(0, 320)}`,
          ])),
      '',
      `## Remediation Tasks (${remediations.length})`,
      ...(remediations.length === 0
        ? ['_No remediation tasks generated in this window._']
        : remediations.map(
            (r) => `- \`${r.id}\` [${r.status}] ${r.title} (${r.action_type} -> \`${r.target}\`)`
          )),
    ];

    const markdownContent = mdLines.join('\n');

    await this.db.run(
      `INSERT INTO reports (
        id, org_id, project_id, report_type, title, summary,
        content_json, markdown_content, created_by, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        reportId,
        params.orgId,
        params.projectId ?? null,
        params.reportType,
        title,
        summary,
        JSON.stringify(contentJson),
        markdownContent,
        params.createdBy,
        now.toISOString(),
      ]
    );

    let deliveries: Array<Record<string, unknown>> = [];
    if (params.deliverToChannels) {
      deliveries = await this.dispatchAlertOrReport({
        orgId: params.orgId,
        eventRef: reportId,
        severity: 'high',
        title,
        summary,
        payload: contentJson,
      });
    }

    return {
      id: reportId,
      reportType: params.reportType,
      title,
      summary,
      content: contentJson,
      markdownContent,
      deliveries,
      createdAt: now.toISOString(),
    };
  }

  async dispatchAlertOrReport(params: {
    orgId: string;
    eventRef: string;
    severity: Severity;
    title: string;
    summary: string;
    payload: Record<string, unknown>;
  }) {
    const channels = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM notification_channels WHERE org_id = $1 AND enabled = 1`,
      [params.orgId]
    );

    const results: Array<Record<string, unknown>> = [];
    for (const ch of channels) {
      const minSev = String(ch.min_severity) as Severity;
      if (SEVERITY_LEVEL[params.severity] < SEVERITY_LEVEL[minSev]) {
        continue;
      }

      const rawConfig = JSON.parse(
        decryptSecret(String(ch.config_enc), this.config.masterSecret)
      ) as Record<string, unknown>;
      const delivery = await this.deliverToChannel({
        orgId: params.orgId,
        channelId: String(ch.id),
        channelType: ch.channel_type as NotificationChannelType,
        channelConfig: rawConfig,
        eventRef: params.eventRef,
        severity: params.severity,
        title: params.title,
        summary: params.summary,
        payload: params.payload,
      });
      results.push(delivery);
    }

    return results;
  }

  async testChannel(orgId: string, channelId: string) {
    const ch = await this.db.get<Record<string, unknown>>(
      `SELECT * FROM notification_channels WHERE id = $1 AND org_id = $2`,
      [channelId, orgId]
    );
    if (!ch) {
      throw Object.assign(new Error('Notification channel not found'), { statusCode: 404 });
    }
    const rawConfig = JSON.parse(
      decryptSecret(String(ch.config_enc), this.config.masterSecret)
    ) as Record<string, unknown>;
    const scores = await this.scoring.getLatestScores(orgId);

    return this.deliverToChannel({
      orgId,
      channelId,
      channelType: ch.channel_type as NotificationChannelType,
      channelConfig: rawConfig,
      eventRef: `test_${Date.now()}`,
      severity: 'info',
      title: 'AEGIS Integration Verification Alert',
      summary: `Test notification from AEGIS Security API (Overall Score: ${scores.overallScore}/100)`,
      payload: {
        type: 'integration_test',
        timestamp: new Date().toISOString(),
        overallScore: scores.overallScore,
        severity: 'info',
        affectedResource: 'aegis-control-plane',
        finding: 'Channel connectivity verification',
        remediationStatus: 'verified',
      },
    });
  }

  private async deliverToChannel(params: {
    orgId: string;
    channelId: string;
    channelType: NotificationChannelType;
    channelConfig: Record<string, unknown>;
    eventRef: string;
    severity: Severity;
    title: string;
    summary: string;
    payload: Record<string, unknown>;
  }) {
    const deliveryId = generateId('dlv');
    const now = new Date().toISOString();
    let status: 'delivered' | 'failed' | 'pending_credentials' = 'pending_credentials';
    let httpStatus: number | null = null;
    let errorMessage: string | null = null;
    let previewObj: unknown = { title: params.title, summary: params.summary };

    try {
      if (params.channelType === 'webhook' || params.channelType === 'slack' || params.channelType === 'teams') {
        const targetUrl = String(params.channelConfig.url ?? '');
        if (!targetUrl) {
          status = 'pending_credentials';
          errorMessage = 'Webhook URL not configured';
        } else {
          const ssrf = await validateOutboundUrl(targetUrl, {
            allowLocalLoopback: this.config.allowLocalUpstreams,
          });
          if (!ssrf.safe) {
            status = 'failed';
            errorMessage = ssrf.reason ?? 'Blocked by SSRF validation';
          } else {
            const bodyObj =
              params.channelType === 'slack'
                ? { text: `*[AEGIS ${params.severity.toUpperCase()}]* ${params.title}\n${params.summary}` }
                : params.channelType === 'teams'
                  ? { title: `[AEGIS ${params.severity.toUpperCase()}] ${params.title}`, text: params.summary }
                  : {
                      eventRef: params.eventRef,
                      severity: params.severity,
                      title: params.title,
                      summary: params.summary,
                      timestamp: now,
                      data: params.payload,
                    };
            previewObj = bodyObj;
            const bodyStr = JSON.stringify(bodyObj);
            const headers: Record<string, string> = { 'content-type': 'application/json' };
            if (params.channelType === 'webhook') {
              const secret = String(params.channelConfig.signingSecret ?? this.config.masterSecret);
              headers['x-aegis-timestamp'] = now;
              headers['x-aegis-webhook-signature'] = hmacSha256Hex(secret, `${now}.${bodyStr}`);
            }
            const res = await ssrfSafeFetch(
              targetUrl,
              {
                method: 'POST',
                headers,
                body: bodyStr,
                signal: AbortSignal.timeout(5000),
              },
              { allowLocalLoopback: this.config.allowLocalUpstreams, allowRedirects: false }
            );
            httpStatus = res.status;
            if (res.ok) {
              status = 'delivered';
            } else {
              status = 'failed';
              errorMessage = `HTTP ${res.status} from ${params.channelType} endpoint`;
            }
          }
        }
      } else if (params.channelType === 'google_sheets') {
        const spreadsheetId = String(params.channelConfig.spreadsheetId ?? '');
        const sheetName = String(params.channelConfig.sheetName ?? 'Incidents');
        const rowValues = [
          now,
          params.eventRef,
          params.severity.toUpperCase(),
          String(params.payload.affectedResource ?? 'organization'),
          params.title,
          String(params.payload.remediationStatus ?? 'monitoring'),
          String(params.payload.overallScore ?? ''),
        ];
        previewObj = { spreadsheetId, range: `${sheetName}!A:G`, rowValues };

        const accessToken = await this.getGoogleSheetsAccessToken(params.channelConfig);
        if (!spreadsheetId || !accessToken) {
          status = 'pending_credentials';
          errorMessage = 'Google Sheets Service Account credentials or spreadsheetId not configured';
        } else {
          const url = `https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(
            spreadsheetId
          )}/values/${encodeURIComponent(`${sheetName}!A:G`)}:append?valueInputOption=USER_ENTERED`;
          const res = await fetch(url, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${accessToken}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ values: [rowValues] }),
            signal: AbortSignal.timeout(6000),
          });
          httpStatus = res.status;
          if (res.ok) {
            status = 'delivered';
          } else {
            status = 'failed';
            errorMessage = `Google Sheets API HTTP ${res.status}`;
          }
        }
      } else if (params.channelType === 'whatsapp') {
        const toPhone = String(params.channelConfig.toPhone ?? '');
        const token = String(
          params.channelConfig.accessToken ?? this.config.integrations.whatsappAccessToken ?? ''
        );
        const phoneNumberId = String(
          params.channelConfig.phoneNumberId ?? this.config.integrations.whatsappPhoneNumberId ?? ''
        );
        previewObj = { toPhone, message: `[AEGIS ${params.severity.toUpperCase()}] ${params.title}: ${params.summary}` };
        if (!toPhone || !token || !phoneNumberId) {
          status = 'pending_credentials';
          errorMessage = 'WhatsApp Business Cloud API credentials or recipient not configured';
        } else {
          const res = await fetch(
            `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneNumberId)}/messages`,
            {
              method: 'POST',
              headers: {
                authorization: `Bearer ${token}`,
                'content-type': 'application/json',
              },
              body: JSON.stringify({
                messaging_product: 'whatsapp',
                to: toPhone,
                type: 'text',
                text: { body: `[AEGIS ${params.severity.toUpperCase()}] ${params.title}\n${params.summary}` },
              }),
              signal: AbortSignal.timeout(6000),
            }
          );
          httpStatus = res.status;
          status = res.ok ? 'delivered' : 'failed';
          if (!res.ok) errorMessage = `WhatsApp Cloud API HTTP ${res.status}`;
        }
      } else if (params.channelType === 'sms') {
        const toPhone = String(params.channelConfig.toPhone ?? '');
        const sid = this.config.integrations.twilioAccountSid;
        const auth = this.config.integrations.twilioAuthToken;
        const fromPhone = this.config.integrations.twilioFromNumber;
        previewObj = { toPhone, body: `[AEGIS] ${params.severity.toUpperCase()}: ${params.title}` };
        if (!toPhone || !sid || !auth || !fromPhone) {
          status = 'pending_credentials';
          errorMessage = 'SMS provider credentials (TWILIO_*) or recipient not configured';
        } else {
          const form = new URLSearchParams({
            To: toPhone,
            From: fromPhone,
            Body: `[AEGIS ${params.severity.toUpperCase()}] ${params.title} - ${params.summary}`.slice(0, 320),
          });
          const res = await fetch(
            `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`,
            {
              method: 'POST',
              headers: {
                authorization: `Basic ${Buffer.from(`${sid}:${auth}`).toString('base64')}`,
                'content-type': 'application/x-www-form-urlencoded',
              },
              body: form.toString(),
              signal: AbortSignal.timeout(6000),
            }
          );
          httpStatus = res.status;
          status = res.ok ? 'delivered' : 'failed';
          if (!res.ok) errorMessage = `SMS API HTTP ${res.status}`;
        }
      } else if (params.channelType === 'email') {
        const toEmail = String(params.channelConfig.to ?? '');
        const resendKey = this.config.integrations.resendApiKey;
        previewObj = { to: toEmail, subject: `[AEGIS ${params.severity.toUpperCase()}] ${params.title}` };
        if (!toEmail || !resendKey) {
          status = 'pending_credentials';
          errorMessage = 'Email provider credentials (RESEND_API_KEY/SMTP) or recipient not configured';
        } else {
          const res = await fetch('https://api.resend.com/emails', {
            method: 'POST',
            headers: {
              authorization: `Bearer ${resendKey}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({
              from: this.config.integrations.smtpFrom ?? 'AEGIS Security <security@aegis.local>',
              to: [toEmail],
              subject: `[AEGIS ${params.severity.toUpperCase()}] ${params.title}`,
              text: `${params.title}\n\n${params.summary}\n\nRef: ${params.eventRef}\nGenerated: ${now}`,
            }),
            signal: AbortSignal.timeout(6000),
          });
          httpStatus = res.status;
          status = res.ok ? 'delivered' : 'failed';
          if (!res.ok) errorMessage = `Email API HTTP ${res.status}`;
        }
      }
    } catch (err) {
      status = 'failed';
      errorMessage = (err as Error).message;
    }

    await this.db.run(
      `INSERT INTO notification_deliveries (
        id, org_id, channel_id, channel_type, event_ref, status,
        http_status, error_message, payload_preview, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        deliveryId,
        params.orgId,
        params.channelId,
        params.channelType,
        params.eventRef,
        status,
        httpStatus,
        errorMessage,
        JSON.stringify(previewObj).slice(0, 1000),
        now,
      ]
    );

    await this.db.run(
      `UPDATE notification_channels SET integration_status = $1, last_error = $2, updated_at = $3
       WHERE id = $4`,
      [
        status === 'pending_credentials' ? 'pending_credentials' : status === 'failed' ? 'degraded' : 'connected',
        errorMessage,
        now,
        params.channelId,
      ]
    );

    const record = {
      id: deliveryId,
      channelId: params.channelId,
      channelType: params.channelType,
      eventRef: params.eventRef,
      status,
      httpStatus,
      errorMessage,
      payloadPreview: previewObj,
      createdAt: now,
    };

    securityEventBus.publish({
      type: 'notification_delivery',
      orgId: params.orgId,
      timestamp: now,
      data: record,
    });

    return record;
  }

  private async getGoogleSheetsAccessToken(
    channelConfig: Record<string, unknown>
  ): Promise<string | null> {
    if (typeof channelConfig.accessToken === 'string' && channelConfig.accessToken) {
      return channelConfig.accessToken;
    }
    const email = this.config.integrations.googleSheetsClientEmail;
    const rawKey = this.config.integrations.googleSheetsPrivateKey;
    if (!email || !rawKey) return null;

    try {
      const privateKey = rawKey.replace(/\\n/g, '\n');
      const now = Math.floor(Date.now() / 1000);
      const hdr = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
      const claim = Buffer.from(
        JSON.stringify({
          iss: email,
          scope: 'https://www.googleapis.com/auth/spreadsheets',
          aud: 'https://oauth2.googleapis.com/token',
          iat: now,
          exp: now + 3600,
        })
      ).toString('base64url');
      const signer = createSign('RSA-SHA256');
      signer.update(`${hdr}.${claim}`);
      const sig = signer.sign(privateKey, 'base64url');
      const jwt = `${hdr}.${claim}.${sig}`;

      const res = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: jwt,
        }).toString(),
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) return null;
      const body = (await res.json()) as { access_token?: string };
      return body.access_token ?? null;
    } catch {
      return null;
    }
  }

  async exportSecuritySummaryMarkdown(orgId: string): Promise<string> {
    const now = new Date().toISOString();
    const scores = await this.scoring.getLatestScores(orgId);
    const org = await this.db.get<{
      name: string;
      operating_mode: string;
      fail_mode: string;
      emergency_shutdown: number;
    }>(
      `SELECT name, operating_mode, fail_mode, emergency_shutdown FROM organizations WHERE id = $1`,
      [orgId]
    );

    const gwSummary = (await this.db.get<Record<string, number | null>>(
      `SELECT COUNT(*)::int as total,
              COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0)::int as allowed,
              COALESCE(SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END), 0)::int as blocked,
              COALESCE(SUM(CASE WHEN decision = 'THROTTLE' THEN 1 ELSE 0 END), 0)::int as throttled,
              COALESCE(SUM(CASE WHEN decision = 'CHALLENGE' THEN 1 ELSE 0 END), 0)::int as challenged,
              COALESCE(SUM(CASE WHEN decision = 'REQUIRE_APPROVAL' THEN 1 ELSE 0 END), 0)::int as "requireApproval"
       FROM gateway_requests WHERE org_id = $1`,
      [orgId]
    )) ?? { total: 0, allowed: 0, blocked: 0, throttled: 0, challenged: 0, requireApproval: 0 };

    const ruleBreakdown = await this.db.all<{
      rule_id: string;
      domain: string;
      severity: string;
      hits: number;
    }>(
      `SELECT rule_id, domain, severity, COUNT(*)::int as hits
       FROM detection_findings WHERE org_id = $1
       GROUP BY rule_id, domain, severity
       ORDER BY hits DESC, rule_id ASC LIMIT 120`,
      [orgId]
    );

    const incidents = await this.db.all<Record<string, unknown>>(
      `SELECT id, title, domain, severity, confidence, status, threat_category, affected_assets_json, root_cause, recommended_fixes_json, fix_patch_json, created_at
       FROM incidents WHERE org_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [orgId]
    );

    const remediations = await this.db.all<Record<string, unknown>>(
      `SELECT id, title, domain, action_type, target, status, created_at
       FROM remediations WHERE org_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [orgId]
    );

    const scans = await this.db.all<Record<string, unknown>>(
      `SELECT id, target_url, scan_mode, checks_executed, vulnerabilities_found, status, completed_at
       FROM vulnerability_scans WHERE org_id = $1 ORDER BY completed_at DESC LIMIT 50`,
      [orgId]
    );

    const changes = await this.db.all<Record<string, unknown>>(
      `SELECT domain, previous_score, new_score, delta, reason, created_at
       FROM score_changes WHERE org_id = $1 ORDER BY created_at DESC LIMIT 50`,
      [orgId]
    );

    const providers = await this.getIntegrationProvidersStatus(orgId);
    const esc = (v: unknown) => String(v ?? '').replace(/\|/g, '\\|').replace(/\r?\n+/g, ' ');

    const lines: string[] = [
      `# SECURAX™ — Complete Organization Security Report`,
      '',
      `- **Organization:** ${org?.name ?? orgId}`,
      `- **Generated At:** ${now}`,
      `- **Operating Mode:** \`${org?.operating_mode ?? 'ASSIST'}\` · **Fail Mode:** \`${org?.fail_mode ?? 'fail_closed'}\` · **Emergency Lockdown:** ${Number(org?.emergency_shutdown ?? 0) === 1 ? 'ACTIVE' : 'OFF'}`,
      '',
      '---',
      '',
      '## 1. Security Posture Scores (0-100)',
      '',
      '| Domain | Score | Focus Areas |',
      '| --- | ---: | --- |',
      `| **Overall Score** | **${scores.overallScore}** | Weighted posture across all 7 security planes |`,
      `| Website Security | ${scores.websiteScore} | SQLi, XSS, CMDi, XXE, SSTI, Traversal, SSRF, CSRF, Headers |`,
      `| API Security | ${scores.apiScore} | BOLA/IDOR, BFLA, Mass Assignment, JWT, GraphQL, CORS, Shadow APIs |`,
      `| Backend & Secrets | ${scores.backendScore} | Leaked Secrets, CVEs, Debug Paths, Log4Shell RCE, Response Redaction |`,
      `| Database Audit | ${scores.databaseScore} | Exfiltration, Baseline Spikes, Privileges, NoSQLi, TLS/Public Bind |`,
      `| AI Agent Security | ${scores.aiScore} | Prompt Injection, RAG Poisoning, Jailbreaks, Tool Guardrails |`,
      `| Cloud & Kubernetes | ${scores.cloudScore} | Wildcard IAM, Public Storage, Encryption, K8s Privileged Pods, IMDSv1 |`,
      `| CDN & Edge | ${scores.cdnScore} | Cache Poisoning, Web Cache Deception, Origin Bypass, Weak TLS, DNS, TE.CL |`,
      '',
      '## 2. Gateway Inspection Telemetry',
      '',
      `- **Total Requests Inspected:** ${gwSummary.total ?? 0}`,
      `- **Decisions:** Allowed \`${gwSummary.allowed ?? 0}\` · Blocked \`${gwSummary.blocked ?? 0}\` · Throttled \`${gwSummary.throttled ?? 0}\` · Challenged \`${gwSummary.challenged ?? 0}\` · Approval Required \`${gwSummary.requireApproval ?? 0}\``,
      '',
      `## 3. Triggered Detection Rules (${ruleBreakdown.length} Unique Rules Hit)`,
      '',
    ];

    if (ruleBreakdown.length === 0) {
      lines.push('_No threat detection findings recorded yet for this organization._', '');
    } else {
      lines.push('| Rule ID | Plane | Severity | Hits |', '| --- | --- | --- | ---: |');
      for (const r of ruleBreakdown) {
        lines.push(`| \`${esc(r.rule_id)}\` | ${esc(r.domain)} | ${esc(r.severity).toUpperCase()} | ${r.hits} |`);
      }
      lines.push('');
    }

    lines.push(`## 4. Incidents & Remediation Guidance (${incidents.length})`, '');
    if (incidents.length === 0) {
      lines.push('_No security incidents recorded yet._', '');
    } else {
      for (const i of incidents) {
        const assets = JSON.parse(String(i.affected_assets_json ?? '[]')) as string[];
        const fixes = JSON.parse(String(i.recommended_fixes_json ?? '[]')) as string[];
        const patch = i.fix_patch_json
          ? (JSON.parse(String(i.fix_patch_json)) as { language?: string; title?: string; code?: string })
          : null;
        lines.push(
          `### [${String(i.severity).toUpperCase()}] ${String(i.title)} (\`${String(i.id)}\`)`,
          `- **Domain:** ${String(i.domain)} · **Category:** \`${String(i.threat_category)}\` · **Status:** \`${String(i.status)}\` · **Confidence:** ${Math.round(Number(i.confidence ?? 0) * 100)}% · **Created:** ${String(i.created_at)}`,
          `- **Affected Assets:** ${assets.length ? assets.join(', ') : 'Observed gateway/telemetry stream'}`,
          `- **Root Cause:** ${String(i.root_cause ?? '').trim()}`
        );
        if (fixes.length > 0) {
          lines.push(`- **Recommended Fixes:** ${fixes.join(' | ')}`);
        }
        if (patch?.code) {
          lines.push(
            `- **Patch (${patch.title ?? 'Mitigation'}):**`,
            `\`\`\`${patch.language ?? 'text'}`,
            patch.code,
            '\`\`\`'
          );
        }
        lines.push('');
      }
    }

    lines.push(`## 5. Remediation Actions (${remediations.length})`, '');
    if (remediations.length === 0) {
      lines.push('_No remediation tasks recorded yet._', '');
    } else {
      lines.push('| Remediation ID | Domain | Action | Target | Status |', '| --- | --- | --- | --- | --- |');
      for (const r of remediations) {
        lines.push(`| \`${esc(r.id)}\` | ${esc(r.domain)} | \`${esc(r.action_type)}\` | \`${esc(r.target)}\` | \`${esc(r.status)}\` |`);
      }
      lines.push('');
    }

    lines.push(`## 6. Vulnerability Scans (${scans.length})`, '');
    if (scans.length === 0) {
      lines.push('_No active or infrastructure vulnerability scans executed yet._', '');
    } else {
      lines.push('| Scan ID | Mode | Target URL | Checks | Findings | Status | Completed |', '| --- | --- | --- | ---: | ---: | --- | --- |');
      for (const s of scans) {
        lines.push(`| \`${esc(s.id)}\` | ${esc(s.scan_mode)} | ${esc(s.target_url ?? 'Infra & Log Audit')} | ${Number(s.checks_executed ?? 0)} | ${Number(s.vulnerabilities_found ?? 0)} | ${esc(s.status)} | ${esc(s.completed_at)} |`);
      }
      lines.push('');
    }

    lines.push(`## 7. Score Attribution Ledger (${changes.length})`, '');
    if (changes.length === 0) {
      lines.push('_No score changes recorded yet._', '');
    } else {
      lines.push('| Timestamp | Domain | Delta | Score Transition | Reason |', '| --- | --- | ---: | --- | --- |');
      for (const c of changes) {
        lines.push(`| ${esc(c.created_at)} | ${esc(c.domain)} | ${Number(c.delta ?? 0)} | ${Number(c.previous_score ?? 0)} -> ${Number(c.new_score ?? 0)} | ${esc(c.reason)} |`);
      }
      lines.push('');
    }

    lines.push('## 8. Integration Adapter Readiness (Verified Status)', '');
    for (const [k, v] of Object.entries(providers)) {
      lines.push(`- **${k}** (${v.provider}): \`${v.status}\``);
    }
    lines.push('');

    return lines.join('\n');
  }

  async listReports(orgId: string, limit = 50) {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM reports WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [orgId, limit]
    );
    return rows.map((r) => ({
      ...r,
      content: JSON.parse(String(r.content_json ?? '{}')),
    }));
  }

  async getReport(orgId: string, reportId: string) {
    const r = await this.db.get<Record<string, unknown>>(
      `SELECT * FROM reports WHERE id = $1 AND org_id = $2`,
      [reportId, orgId]
    );
    if (!r) return null;
    return {
      ...r,
      content: JSON.parse(String(r.content_json ?? '{}')),
    };
  }

  async exportIncidentsCsv(orgId: string): Promise<string> {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT id, domain, severity, confidence, status, threat_category, affected_assets_json, root_cause, created_at
       FROM incidents WHERE org_id = $1 ORDER BY created_at DESC`,
      [orgId]
    );
    const scores = await this.scoring.getLatestScores(orgId);
    const header = [
      'Timestamp',
      'Incident ID',
      'Domain',
      'Severity',
      'Confidence',
      'Status',
      'Category',
      'Affected Resources',
      'Root Cause',
      'Overall Security Score',
    ].join(',');

    const escapeCsv = (val: unknown) => {
      const raw = String(val ?? '');
      // CWE-1236: Neutralize spreadsheet formula injection prefixes (=, +, -, @, tab, CR)
      const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
      return `"${safe.replace(/"/g, '""')}"`;
    };

    const lines = rows.map((r) =>
      [
        escapeCsv(r.created_at),
        escapeCsv(r.id),
        escapeCsv(r.domain),
        escapeCsv(r.severity),
        escapeCsv(r.confidence),
        escapeCsv(r.status),
        escapeCsv(r.threat_category),
        escapeCsv(r.affected_assets_json),
        escapeCsv(String(r.root_cause).slice(0, 300)),
        escapeCsv(scores.overallScore),
      ].join(',')
    );

    return [header, ...lines].join('\n');
  }

  async exportWorkbookXlsx(orgId: string): Promise<Buffer> {
    const scores = await this.scoring.getLatestScores(orgId);
    const org = await this.db.get<{ name: string; operating_mode: string; fail_mode: string }>(
      `SELECT name, operating_mode, fail_mode FROM organizations WHERE id = $1`,
      [orgId]
    );

    const incidents = await this.db.all<Record<string, unknown>>(
      `SELECT id, domain, severity, confidence, status, threat_category, affected_assets_json, root_cause, recommended_fixes_json, fix_patch_json, created_at
       FROM incidents WHERE org_id = $1 ORDER BY created_at DESC LIMIT 200`,
      [orgId]
    );

    const scans = await this.db.all<Record<string, unknown>>(
      `SELECT id, target_url, scan_mode, checks_executed, vulnerabilities_found, auto_fixed_count, status, completed_at
       FROM vulnerability_scans WHERE org_id = $1 ORDER BY completed_at DESC LIMIT 100`,
      [orgId]
    );

    const changes = await this.db.all<Record<string, unknown>>(
      `SELECT domain, previous_score, new_score, delta, reason, created_at
       FROM score_changes WHERE org_id = $1 ORDER BY created_at DESC LIMIT 200`,
      [orgId]
    );

    return buildXlsxWorkbook([
      {
        name: 'Executive Summary',
        rows: [
          ['SECURAX Security Posture Metric', 'Value', 'Notes'],
          ['Organization', org?.name ?? orgId, 'Tenant Isolated'],
          ['Operating Mode', org?.operating_mode ?? 'ASSIST', org?.fail_mode ?? 'fail_closed'],
          ['Overall Security Score (0-100)', scores.overallScore, scores.calculatedAt],
          ['Website Security Score', scores.websiteScore, 'HTTP, XSS, SQLi, SSRF, Headers'],
          ['API Security Score', scores.apiScore, 'BOLA, BFLA, GraphQL, CORS, Shadow APIs'],
          ['Backend & Secrets Score', scores.backendScore, 'Secrets, CVEs, Debug, Privesc'],
          ['Database Audit Score', scores.databaseScore, 'Queries, Bulk Reads, Grants, TLS'],
          ['AI Agent Security Score', scores.aiScore, 'Prompt Injection, RAG, Tool Guard'],
          ['Cloud & Kubernetes Score', scores.cloudScore, 'IAM, S3/GCS, Containers, IMDS'],
          ['CDN & Edge Score', scores.cdnScore, 'Cache Poisoning, Origin Lock, TLS, DNS'],
          ['Total Recorded Incidents', incidents.length, 'Full evidence retained'],
        ],
      },
      {
        name: 'Incidents & Fixes',
        rows: [
          [
            'Timestamp',
            'Incident ID',
            'Domain',
            'Severity',
            'Confidence',
            'Status',
            'Threat Category',
            'Affected Assets',
            'Root Cause',
            'Recommended Fix',
            'Code/Config Patch',
          ],
          ...incidents.map((i) => {
            const fixes = JSON.parse(String(i.recommended_fixes_json ?? '[]')) as string[];
            const patch = i.fix_patch_json
              ? (JSON.parse(String(i.fix_patch_json)) as { code?: string })
              : null;
            return [
              String(i.created_at ?? ''),
              String(i.id ?? ''),
              String(i.domain ?? ''),
              String(i.severity ?? ''),
              Number(i.confidence ?? 0),
              String(i.status ?? ''),
              String(i.threat_category ?? ''),
              String(i.affected_assets_json ?? '[]'),
              String(i.root_cause ?? '').slice(0, 400),
              fixes[0] ?? '',
              patch?.code ?? '',
            ];
          }),
        ],
      },
      {
        name: 'Vulnerability Scans',
        rows: [
          [
            'Completed At',
            'Scan ID',
            'Mode',
            'Target URL',
            'Checks Executed',
            'Vulnerabilities Found',
            'Auto-Fixed Count',
            'Status',
          ],
          ...scans.map((s) => [
            String(s.completed_at ?? ''),
            String(s.id ?? ''),
            String(s.scan_mode ?? ''),
            String(s.target_url ?? 'Infra & Log Audit'),
            Number(s.checks_executed ?? 0),
            Number(s.vulnerabilities_found ?? 0),
            Number(s.auto_fixed_count ?? 0),
            String(s.status ?? ''),
          ]),
        ],
      },
      {
        name: 'Score Attribution',
        rows: [
          ['Timestamp', 'Domain', 'Previous Score', 'New Score', 'Delta', 'Reason'],
          ...changes.map((c) => [
            String(c.created_at ?? ''),
            String(c.domain ?? ''),
            Number(c.previous_score ?? 0),
            Number(c.new_score ?? 0),
            Number(c.delta ?? 0),
            String(c.reason ?? ''),
          ]),
        ],
      },
    ]);
  }

  async listDeliveries(orgId: string, limit = 100) {
    return this.db.all<Record<string, unknown>>(
      `SELECT * FROM notification_deliveries WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [orgId, limit]
    );
  }
}
