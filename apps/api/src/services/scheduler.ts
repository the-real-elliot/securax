import type { AutomationSettings, Severity } from '@aegis/shared';
import type { AegisDatabase } from '../db/database.js';
import { generateId } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import type { CentralAiSecurityAnalyst } from './analyst.js';
import type { CyberPoliceGuard } from './cyberpolice.js';
import type { PolicyAndProtectionService } from './policy.js';
import type { ReportingAndNotificationService } from './reporting.js';
import type { VulnerabilityScannerService } from './scanner.js';

export class AutomationSchedulerService {
  private timer: ReturnType<typeof setInterval> | null = null;
  private watchdogTimer: ReturnType<typeof setInterval> | null = null;
  private isSweeping = false;

  constructor(
    private readonly db: AegisDatabase,
    private readonly scanner: VulnerabilityScannerService,
    private readonly analyst: CentralAiSecurityAnalyst,
    private readonly policy: PolicyAndProtectionService,
    private readonly reporting: ReportingAndNotificationService,
    private readonly cyberpolice?: CyberPoliceGuard
  ) {}

  start(tickIntervalMs = 60_000): void {
    if (!this.timer) {
      this.timer = setInterval(() => {
        void this.tickAllOrganizations();
      }, tickIntervalMs);
      this.timer.unref?.();
    }
    if (!this.watchdogTimer && this.cyberpolice) {
      this.watchdogTimer = setInterval(() => {
        void this.cyberpolice?.runWatchdogSweepAll();
      }, 30_000);
      this.watchdogTimer.unref?.();
    }
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.watchdogTimer) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = null;
    }
  }

  async getSettings(orgId: string): Promise<AutomationSettings> {
    let row = await this.db.get<Record<string, unknown>>(
      `SELECT * FROM automation_settings WHERE org_id = $1`,
      [orgId]
    );

    if (!row) {
      await this.db.run(
        `INSERT INTO automation_settings (
          org_id, monitor_24x7_enabled, scan_interval_minutes, auto_fix_virtual_patches,
          auto_verify_logs, auto_report_enabled, auto_report_frequency, auto_escalate_critical
        ) VALUES ($1, 1, 15, 1, 1, 1, 'daily', 1) ON CONFLICT (org_id) DO NOTHING`,
        [orgId]
      );
      row = (await this.db.get<Record<string, unknown>>(
        `SELECT * FROM automation_settings WHERE org_id = $1`,
        [orgId]
      ))!;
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

  async updateSettings(
    orgId: string,
    patch: Partial<Omit<AutomationSettings, 'orgId' | 'lastSweepAt' | 'lastReportAt'>>
  ): Promise<AutomationSettings> {
    const current = await this.getSettings(orgId);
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

    await this.db.run(
      `UPDATE automation_settings SET
         monitor_24x7_enabled = $1, scan_interval_minutes = $2, auto_fix_virtual_patches = $3,
         auto_verify_logs = $4, auto_report_enabled = $5, auto_report_frequency = $6,
         auto_escalate_critical = $7, owner_alert_email = $8, owner_alert_phone = $9,
         google_spreadsheet_id = $10
       WHERE org_id = $11`,
      [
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
        orgId,
      ]
    );

    await this.syncOwnerChannels(orgId, next);
    return this.getSettings(orgId);
  }

  private async syncOwnerChannels(
    orgId: string,
    settings: {
      ownerAlertEmail: string | null;
      ownerAlertPhone: string | null;
      googleSpreadsheetId: string | null;
    }
  ): Promise<void> {
    const existing = await this.reporting.listChannels(orgId);
    const upsertOwnerChannel = async (
      channelType: 'email' | 'sms' | 'whatsapp' | 'google_sheets',
      name: string,
      minSeverity: 'high' | 'critical' | 'medium',
      reportSchedule: 'daily' | 'realtime',
      config: Record<string, string>
    ) => {
      const found = existing.find((c) => c.channelType === channelType && c.name === name);
      if (!found) {
        await this.reporting.configureChannel({
          orgId,
          name,
          channelType,
          enabled: true,
          minSeverity,
          reportSchedule,
          config,
        });
      } else {
        await this.db.run(
          `UPDATE notification_channels SET config_json = $1, enabled = 1 WHERE id = $2 AND org_id = $3`,
          [JSON.stringify(config), found.id, orgId]
        );
      }
    };

    if (settings.ownerAlertEmail) {
      await upsertOwnerChannel('email', 'Owner Auto-Report Email', 'high', 'daily', {
        to: settings.ownerAlertEmail,
      });
    }
    if (settings.ownerAlertPhone) {
      await upsertOwnerChannel('sms', 'Owner Critical SMS', 'critical', 'realtime', {
        toPhone: settings.ownerAlertPhone,
      });
      await upsertOwnerChannel('whatsapp', 'Owner Critical WhatsApp', 'critical', 'realtime', {
        toPhone: settings.ownerAlertPhone,
      });
    }
    if (settings.googleSpreadsheetId) {
      await upsertOwnerChannel(
        'google_sheets',
        'Owner Incident Spreadsheet',
        'medium',
        'realtime',
        {
          spreadsheetId: settings.googleSpreadsheetId,
          sheetName: 'Incidents',
        }
      );
    }
  }

  async tickAllOrganizations(): Promise<void> {
    if (this.isSweeping) return;
    this.isSweeping = true;
    try {
      const orgs = await this.db.all<{ id: string }>(
        `SELECT id FROM organizations WHERE status = 'active'`
      );

      for (const org of orgs) {
        try {
          const cfg = await this.getSettings(org.id);
          if (!cfg.monitor24x7Enabled) continue;

          const lastMs = cfg.lastSweepAt ? Date.parse(cfg.lastSweepAt) : 0;
          if (Date.now() - lastMs >= cfg.scanIntervalMinutes * 60_000) {
            await this.runOrgSweepNow(org.id, 'scheduled_24x7');
          }
        } catch (err) {
          console.error(`[SECURAX Scheduler] Sweep failed for org ${org.id}:`, (err as Error).message);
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
    const cfg = await this.getSettings(orgId);
    const orgRow = await this.db.get<{ operating_mode: string }>(
      `SELECT operating_mode FROM organizations WHERE id = $1`,
      [orgId]
    );

    const projects = await this.db.all<{ id: string; upstream_url: string | null }>(
      `SELECT id, upstream_url FROM projects WHERE org_id = $1`,
      [orgId]
    );

    let totalScans = 0;
    let totalVulns = 0;
    let totalAutoFixed = 0;
    let totalVerified = 0;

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

    if (cfg.autoFixVirtualPatches && orgRow?.operating_mode === 'AUTONOMOUS') {
      const pendingVirtual = await this.db.all<{ id: string }>(
        `SELECT id FROM remediations
         WHERE org_id = $1 AND status = 'awaiting_approval'
           AND action_type IN ('enforce_security_headers', 'block_exposed_path', 'sanitize_cors', 'enforce_cdn_origin_lock', 'apply_virtual_patch')`,
        [orgId]
      );

      for (const rem of pendingVirtual) {
        await this.policy.approveAndExecuteRemediation(orgId, rem.id, 'securax-24x7-autofix');
        totalAutoFixed += 1;
      }
    }

    if (cfg.autoVerifyLogs) {
      const mitigated = await this.db.all<{
        id: string;
        domain: string;
        threat_category: string;
        updated_at: string;
      }>(
        `SELECT id, domain, threat_category, updated_at FROM incidents
         WHERE org_id = $1 AND status = 'mitigated' AND verification_status = 'monitoring'`,
        [orgId]
      );

      for (const inc of mitigated) {
        const cleanCount =
          (
            await this.db.get<{ cnt: number }>(
              `SELECT COUNT(*)::int as cnt FROM security_events
               WHERE org_id = $1 AND domain = $2 AND outcome = 'success' AND timestamp > $3`,
              [orgId, inc.domain, inc.updated_at]
            )
          )?.cnt ?? 0;

        const recurrences =
          (
            await this.db.get<{ cnt: number }>(
              `SELECT COUNT(*)::int as cnt FROM detection_findings
               WHERE org_id = $1 AND category = $2 AND detected_at > $3`,
              [orgId, inc.threat_category, inc.updated_at]
            )
          )?.cnt ?? 0;

        if (cleanCount >= 1 && recurrences === 0) {
          await this.analyst.verifyIncidentResolution(orgId, inc.id, 'securax-24x7-verifier');
          totalVerified += 1;
        }
      }
    }

    let reportGeneratedId: string | null = null;
    let deliveriesCount = 0;

    const openCriticalCount =
      (
        await this.db.get<{ cnt: number }>(
          `SELECT COUNT(*)::int as cnt FROM incidents
           WHERE org_id = $1 AND severity = 'critical' AND status IN ('open', 'awaiting_approval')`,
          [orgId]
        )
      )?.cnt ?? 0;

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
        await this.db.run(
          `UPDATE automation_settings SET last_report_at = $1 WHERE org_id = $2`,
          [now, orgId]
        );
      }
    }

    await this.db.run(
      `UPDATE automation_settings SET last_sweep_at = $1 WHERE org_id = $2`,
      [now, orgId]
    );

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

    await this.db.run(
      `INSERT INTO automation_runs (id, org_id, run_type, status, summary, details_json, created_at)
       VALUES ($1, $2, $3, 'completed', $4, $5, $6)`,
      [runId, orgId, triggerMode, summary, JSON.stringify(details), now]
    );

    const result = { id: runId, summary, ...details, createdAt: now };
    securityEventBus.publish({
      type: 'automation_sweep',
      orgId,
      timestamp: now,
      data: result,
    });

    return result;
  }

  async listRuns(orgId: string, limit = 40) {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM automation_runs WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [orgId, limit]
    );
    return rows.map((r) => ({
      ...r,
      details: JSON.parse(String(r.details_json ?? '{}')),
    }));
  }

  async escalateIncidentToOwner(orgId: string, incidentId: string) {
    const inc = await this.analyst.getIncident(orgId, incidentId);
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
