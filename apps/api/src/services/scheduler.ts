import type { DatabaseSync } from 'node:sqlite';
import type { AutomationSettings, Severity } from '@aegis/shared';
import { generateId } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import type { CentralAiSecurityAnalyst } from './analyst.js';
import type { PolicyAndProtectionService } from './policy.js';
import type { ReportingAndNotificationService } from './reporting.js';
import type { VulnerabilityScannerService } from './scanner.js';

export class AutomationSchedulerService {
  private timer: ReturnType<typeof setInterval> | null = null;
  private isSweeping = false;

  constructor(
    private readonly db: DatabaseSync,
    private readonly scanner: VulnerabilityScannerService,
    private readonly analyst: CentralAiSecurityAnalyst,
    private readonly policy: PolicyAndProtectionService,
    private readonly reporting: ReportingAndNotificationService
  ) {}

  start(tickIntervalMs = 60_000): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tickAllOrganizations();
    }, tickIntervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  getSettings(orgId: string): AutomationSettings {
    let row = this.db
      .prepare(`SELECT * FROM automation_settings WHERE org_id = ?`)
      .get(orgId) as Record<string, unknown> | undefined;

    if (!row) {
      this.db
        .prepare(
          `INSERT INTO automation_settings (
            org_id, monitor_24x7_enabled, scan_interval_minutes, auto_fix_virtual_patches,
            auto_verify_logs, auto_report_enabled, auto_report_frequency, auto_escalate_critical
          ) VALUES (?, 1, 15, 1, 1, 1, 'daily', 1)`
        )
        .run(orgId);
      row = this.db
        .prepare(`SELECT * FROM automation_settings WHERE org_id = ?`)
        .get(orgId) as Record<string, unknown>;
    }

    return {
      orgId: String(row.org_id),
      monitor24x7Enabled: Number(row.monitor_24x7_enabled) === 1,
      scanIntervalMinutes: Number(row.scan_interval_minutes),
      autoFixVirtualPatches: Number(row.auto_fix_virtual_patches) === 1,
      autoVerifyLogs: Number(row.auto_verify_logs) === 1,
      autoReportEnabled: Number(row.auto_report_enabled) === 1,
      autoReportFrequency: row.auto_report_frequency as AutomationSettings['autoReportFrequency'],
      autoEscalateCritical: Number(row.auto_escalate_critical) === 1,
      ownerAlertEmail: row.owner_alert_email ? String(row.owner_alert_email) : null,
      ownerAlertPhone: row.owner_alert_phone ? String(row.owner_alert_phone) : null,
      googleSpreadsheetId: row.google_spreadsheet_id ? String(row.google_spreadsheet_id) : null,
      lastSweepAt: row.last_sweep_at ? String(row.last_sweep_at) : null,
      lastReportAt: row.last_report_at ? String(row.last_report_at) : null,
    };
  }

  updateSettings(
    orgId: string,
    patch: Partial<Omit<AutomationSettings, 'orgId' | 'lastSweepAt' | 'lastReportAt'>>
  ): AutomationSettings {
    const current = this.getSettings(orgId);
    const next = {
      monitor24x7Enabled: patch.monitor24x7Enabled ?? current.monitor24x7Enabled,
      scanIntervalMinutes: patch.scanIntervalMinutes ?? current.scanIntervalMinutes,
      autoFixVirtualPatches: patch.autoFixVirtualPatches ?? current.autoFixVirtualPatches,
      autoVerifyLogs: patch.autoVerifyLogs ?? current.autoVerifyLogs,
      autoReportEnabled: patch.autoReportEnabled ?? current.autoReportEnabled,
      autoReportFrequency: patch.autoReportFrequency ?? current.autoReportFrequency,
      autoEscalateCritical: patch.autoEscalateCritical ?? current.autoEscalateCritical,
      ownerAlertEmail:
        patch.ownerAlertEmail !== undefined
          ? patch.ownerAlertEmail || null
          : current.ownerAlertEmail,
      ownerAlertPhone:
        patch.ownerAlertPhone !== undefined
          ? patch.ownerAlertPhone || null
          : current.ownerAlertPhone,
      googleSpreadsheetId:
        patch.googleSpreadsheetId !== undefined
          ? patch.googleSpreadsheetId || null
          : current.googleSpreadsheetId,
    };

    this.db
      .prepare(
        `UPDATE automation_settings SET
           monitor_24x7_enabled = ?, scan_interval_minutes = ?, auto_fix_virtual_patches = ?,
           auto_verify_logs = ?, auto_report_enabled = ?, auto_report_frequency = ?,
           auto_escalate_critical = ?, owner_alert_email = ?, owner_alert_phone = ?,
           google_spreadsheet_id = ?
         WHERE org_id = ?`
      )
      .run(
        next.monitor24x7Enabled ? 1 : 0,
        next.scanIntervalMinutes,
        next.autoFixVirtualPatches ? 1 : 0,
        next.autoVerifyLogs ? 1 : 0,
        next.autoReportEnabled ? 1 : 0,
        next.autoReportFrequency,
        next.autoEscalateCritical ? 1 : 0,
        next.ownerAlertEmail,
        next.ownerAlertPhone,
        next.googleSpreadsheetId,
        orgId
      );

    // Ensure corresponding owner notification channels exist if contact info was provided
    this.syncOwnerChannels(orgId, next);
    return this.getSettings(orgId);
  }

  private syncOwnerChannels(
    orgId: string,
    settings: {
      ownerAlertEmail: string | null;
      ownerAlertPhone: string | null;
      googleSpreadsheetId: string | null;
    }
  ): void {
    const existing = this.reporting.listChannels(orgId);
    if (
      settings.ownerAlertEmail &&
      !existing.some((c) => c.channelType === 'email' && c.name === 'Owner Auto-Report Email')
    ) {
      this.reporting.configureChannel({
        orgId,
        name: 'Owner Auto-Report Email',
        channelType: 'email',
        enabled: true,
        minSeverity: 'high',
        reportSchedule: 'daily',
        config: { to: settings.ownerAlertEmail },
      });
    }
    if (
      settings.ownerAlertPhone &&
      !existing.some((c) => c.channelType === 'sms' && c.name === 'Owner Critical SMS')
    ) {
      this.reporting.configureChannel({
        orgId,
        name: 'Owner Critical SMS',
        channelType: 'sms',
        enabled: true,
        minSeverity: 'critical',
        reportSchedule: 'realtime',
        config: { toPhone: settings.ownerAlertPhone },
      });
    }
    if (
      settings.ownerAlertPhone &&
      !existing.some((c) => c.channelType === 'whatsapp' && c.name === 'Owner Critical WhatsApp')
    ) {
      this.reporting.configureChannel({
        orgId,
        name: 'Owner Critical WhatsApp',
        channelType: 'whatsapp',
        enabled: true,
        minSeverity: 'critical',
        reportSchedule: 'realtime',
        config: { toPhone: settings.ownerAlertPhone },
      });
    }
    if (
      settings.googleSpreadsheetId &&
      !existing.some(
        (c) => c.channelType === 'google_sheets' && c.name === 'Owner Incident Spreadsheet'
      )
    ) {
      this.reporting.configureChannel({
        orgId,
        name: 'Owner Incident Spreadsheet',
        channelType: 'google_sheets',
        enabled: true,
        minSeverity: 'medium',
        reportSchedule: 'realtime',
        config: { spreadsheetId: settings.googleSpreadsheetId, sheetName: 'Incidents' },
      });
    }
  }

  async tickAllOrganizations(): Promise<void> {
    if (this.isSweeping) return;
    this.isSweeping = true;
    try {
      const orgs = this.db
        .prepare(`SELECT id FROM organizations WHERE status = 'active'`)
        .all() as Array<{ id: string }>;

      for (const org of orgs) {
        const cfg = this.getSettings(org.id);
        if (!cfg.monitor24x7Enabled) continue;

        const lastMs = cfg.lastSweepAt ? Date.parse(cfg.lastSweepAt) : 0;
        if (Date.now() - lastMs >= cfg.scanIntervalMinutes * 60_000) {
          await this.runOrgSweepNow(org.id, 'scheduled_24x7');
        }
      }
    } finally {
      this.isSweeping = false;
    }
  }

  async runOrgSweepNow(
    orgId: string,
    triggerMode: 'scheduled_24x7' | 'manual_sweep' = 'manual_sweep'
  ) {
    const now = new Date().toISOString();
    const cfg = this.getSettings(orgId);
    const orgRow = this.db
      .prepare(`SELECT operating_mode FROM organizations WHERE id = ?`)
      .get(orgId) as { operating_mode: string } | undefined;

    const projects = this.db
      .prepare(`SELECT id, upstream_url FROM projects WHERE org_id = ?`)
      .all(orgId) as Array<{ id: string; upstream_url: string | null }>;

    let totalScans = 0;
    let totalVulns = 0;
    let totalAutoFixed = 0;
    let totalVerified = 0;

    // 1. Scan all projects & connected infrastructure assets
    for (const proj of projects) {
      const scan = await this.scanner.runScan({
        orgId,
        projectId: proj.id,
        targetUrl: proj.upstream_url,
        scanMode: triggerMode === 'scheduled_24x7' ? 'scheduled_24x7' : 'manual_full_sweep',
        includeActiveHttpChecks: Boolean(proj.upstream_url),
        includeInfraAndLogAudit: true,
      });
      totalScans += 1;
      totalVulns += scan.vulnerabilitiesFound;
    }

    // 2. Auto-apply safe reversible virtual patches when permitted
    if (cfg.autoFixVirtualPatches && orgRow?.operating_mode === 'AUTONOMOUS') {
      const pendingVirtual = this.db
        .prepare(
          `SELECT id FROM remediations
           WHERE org_id = ? AND status = 'awaiting_approval'
             AND action_type IN ('enforce_security_headers', 'block_exposed_path', 'sanitize_cors', 'enforce_cdn_origin_lock', 'apply_virtual_patch')`
        )
        .all(orgId) as Array<{ id: string }>;

      for (const rem of pendingVirtual) {
        this.policy.approveAndExecuteRemediation(orgId, rem.id, 'securax-24x7-autofix');
        totalAutoFixed += 1;
      }
    }

    // 3. Re-check logs and verify mitigated incidents
    if (cfg.autoVerifyLogs) {
      const mitigated = this.db
        .prepare(
          `SELECT id, domain, threat_category, updated_at FROM incidents
           WHERE org_id = ? AND status = 'mitigated' AND verification_status = 'monitoring'`
        )
        .all(orgId) as Array<{
        id: string;
        domain: string;
        threat_category: string;
        updated_at: string;
      }>;

      for (const inc of mitigated) {
        const cleanCount = (
          this.db
            .prepare(
              `SELECT COUNT(*) as cnt FROM security_events
               WHERE org_id = ? AND domain = ? AND outcome = 'success' AND timestamp > ?`
            )
            .get(orgId, inc.domain, inc.updated_at) as { cnt: number }
        ).cnt;

        const recurrences = (
          this.db
            .prepare(
              `SELECT COUNT(*) as cnt FROM detection_findings
               WHERE org_id = ? AND category = ? AND detected_at > ?`
            )
            .get(orgId, inc.threat_category, inc.updated_at) as { cnt: number }
        ).cnt;

        if (cleanCount >= 2 && recurrences === 0) {
          this.analyst.verifyIncidentResolution(orgId, inc.id, 'securax-24x7-log-verifier');
          totalVerified += 1;
        }
      }
    }

    // 4. Auto-generate report & dispatch owner alerts if scheduled or critical incidents exist
    let reportGeneratedId: string | null = null;
    let deliveriesCount = 0;

    const openCriticalCount = (
      this.db
        .prepare(
          `SELECT COUNT(*) as cnt FROM incidents
           WHERE org_id = ? AND severity = 'critical' AND status IN ('open', 'awaiting_approval')`
        )
        .get(orgId) as { cnt: number }
    ).cnt;

    const lastReportMs = cfg.lastReportAt ? Date.parse(cfg.lastReportAt) : 0;
    const freqMs =
      cfg.autoReportFrequency === 'hourly'
        ? 3600_000
        : cfg.autoReportFrequency === 'weekly'
          ? 7 * 86_400_000
          : 86_400_000;
    const reportDue = cfg.autoReportEnabled && Date.now() - lastReportMs >= freqMs;

    if (reportDue || (cfg.autoEscalateCritical && (openCriticalCount > 0 || totalVulns > 0))) {
      const reportType = reportDue ? 'daily' : 'critical_threat';
      const rep = await this.reporting.generateReport({
        orgId,
        reportType,
        createdBy: 'securax-24x7-automation',
        deliverToChannels: true,
      });
      reportGeneratedId = rep.id;
      deliveriesCount = rep.deliveries.length;

      if (reportDue) {
        this.db
          .prepare(`UPDATE automation_settings SET last_report_at = ? WHERE org_id = ?`)
          .run(now, orgId);
      }
    }

    this.db
      .prepare(`UPDATE automation_settings SET last_sweep_at = ? WHERE org_id = ?`)
      .run(now, orgId);

    const runId = generateId('run');
    const summary = `24/7 Sweep (${triggerMode}): ${totalScans} project(s) scanned, ${totalVulns} vulnerability signal(s), ${totalAutoFixed} auto-fixed, ${totalVerified} verified${reportGeneratedId ? `, report ${reportGeneratedId} dispatched (${deliveriesCount} deliveries)` : ''}.`;

    const details = {
      triggerMode,
      totalScans,
      totalVulns,
      totalAutoFixed,
      totalVerified,
      reportGeneratedId,
      deliveriesCount,
    };

    this.db
      .prepare(
        `INSERT INTO automation_runs (id, org_id, run_type, status, summary, details_json, created_at)
         VALUES (?, ?, ?, 'completed', ?, ?, ?)`
      )
      .run(runId, orgId, triggerMode, summary, JSON.stringify(details), now);

    const result = { id: runId, summary, ...details, createdAt: now };
    securityEventBus.publish({
      type: 'automation_sweep',
      orgId,
      timestamp: now,
      data: result,
    });

    return result;
  }

  listRuns(orgId: string, limit = 40) {
    const rows = this.db
      .prepare(`SELECT * FROM automation_runs WHERE org_id = ? ORDER BY created_at DESC LIMIT ?`)
      .all(orgId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      ...r,
      details: JSON.parse(String(r.details_json ?? '{}')),
    }));
  }

  async escalateIncidentToOwner(orgId: string, incidentId: string) {
    const inc = this.analyst.getIncident(orgId, incidentId);
    if (!inc) throw Object.assign(new Error('Incident not found'), { statusCode: 404 });
    return this.reporting.dispatchAlertOrReport({
      orgId,
      eventRef: inc.id,
      severity: inc.severity as Severity,
      title: `[SECURAX ${inc.severity.toUpperCase()}] ${inc.title}`,
      summary: `${inc.rootCause}\nFix: ${inc.recommendedFixes[0] ?? 'Inspect remediation panel'}`,
      payload: {
        incidentId: inc.id,
        domain: inc.domain,
        severity: inc.severity,
        affectedResource: inc.affectedAssets.join(', '),
        remediationStatus: inc.status,
      },
    });
  }
}
