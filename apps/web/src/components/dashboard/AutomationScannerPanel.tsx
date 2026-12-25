'use client';

import React, { useState } from 'react';
import { Clock, Play, Radar, Save, ShieldCheck, Sparkles } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import type { DashboardBundle } from './types';

export function AutomationScannerPanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const cfg = data.automationSettings;
  const [projectId, setProjectId] = useState(data.projects[0]?.id ?? '');
  const [targetUrl, setTargetUrl] = useState(data.projects[0]?.upstream_url ?? '');
  const [scanBusy, setScanBusy] = useState(false);
  const [sweepBusy, setSweepBusy] = useState(false);
  const [saveBusy, setSaveBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [monitor24x7, setMonitor24x7] = useState(cfg?.monitor24x7Enabled ?? true);
  const [intervalMin, setIntervalMin] = useState(cfg?.scanIntervalMinutes ?? 15);
  const [autoFix, setAutoFix] = useState(cfg?.autoFixVirtualPatches ?? true);
  const [autoVerify, setAutoVerify] = useState(cfg?.autoVerifyLogs ?? true);
  const [autoReport, setAutoReport] = useState(cfg?.autoReportEnabled ?? true);
  const [reportFreq, setReportFreq] = useState<'hourly' | 'daily' | 'weekly'>(
    cfg?.autoReportFrequency ?? 'daily'
  );
  const [autoEscalate, setAutoEscalate] = useState(cfg?.autoEscalateCritical ?? true);
  const [ownerEmail, setOwnerEmail] = useState(cfg?.ownerAlertEmail ?? '');
  const [ownerPhone, setOwnerPhone] = useState(cfg?.ownerAlertPhone ?? '');
  const [sheetId, setSheetId] = useState(cfg?.googleSpreadsheetId ?? '');

  async function triggerScan(e: React.FormEvent) {
    e.preventDefault();
    setScanBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await apiFetch<{ scan: { checksExecuted: number; vulnerabilitiesFound: number } }>(
        '/api/v1/scanner/run',
        {
          method: 'POST',
          body: JSON.stringify({
            projectId: projectId || data.projects[0]?.id,
            targetUrl: targetUrl.trim() ? targetUrl.trim() : null,
            includeActiveHttpChecks: true,
            includeInfraAndLogAudit: true,
          }),
        }
      );
      setMessage(
        `Scan completed: ${res.scan.checksExecuted} checks executed, ${res.scan.vulnerabilitiesFound} vulnerability finding(s) recorded.`
      );
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setScanBusy(false);
    }
  }

  async function saveAutomation(e: React.FormEvent) {
    e.preventDefault();
    setSaveBusy(true);
    setError(null);
    setMessage(null);
    try {
      await apiFetch('/api/v1/automation/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          monitor24x7Enabled: monitor24x7,
          scanIntervalMinutes: Number(intervalMin),
          autoFixVirtualPatches: autoFix,
          autoVerifyLogs: autoVerify,
          autoReportEnabled: autoReport,
          autoReportFrequency: reportFreq,
          autoEscalateCritical: autoEscalate,
          ownerAlertEmail: ownerEmail.trim() || null,
          ownerAlertPhone: ownerPhone.trim() || null,
          googleSpreadsheetId: sheetId.trim() || null,
        }),
      });
      setMessage('24/7 Automation & Owner escalation channels saved and synced.');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaveBusy(false);
    }
  }

  async function runSweepNow() {
    setSweepBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await apiFetch<{ run: { summary: string } }>('/api/v1/automation/run-now', {
        method: 'POST',
        body: '{}',
      });
      setMessage(res.run.summary);
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSweepBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {message && (
        <div className="rounded-lg border border-[#30a46c]/50 bg-[#30a46c]/10 px-4 py-2.5 text-xs text-[#46c989]">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-4 py-2.5 text-xs text-[#ff878a]">
          {error}
        </div>
      )}

      {/* Top Row: Active Scanner + 24/7 Daemon Sweep */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <form
          onSubmit={triggerScan}
          className="space-y-3 rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-6"
        >
          <div className="flex items-center justify-between border-b border-[#181d25] pb-3">
            <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
              <Radar className="h-4 w-4 text-[#e5484d]" />
              Active Website, CDN, API & Infra Vulnerability Scanner
            </div>
          </div>
          <p className="text-xs text-[#98a2b3]">
            Probes HTTP security headers, permissive CORS, exposed paths (/.env, /.git, /actuator),
            CDN cache poisoning, and audits all registered Database, Cloud, K8s & AI assets.
          </p>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
                Target Project
              </label>
              <select
                value={projectId || data.projects[0]?.id || ''}
                onChange={(e) => {
                  setProjectId(e.target.value);
                  const found = data.projects.find((p) => p.id === e.target.value);
                  if (found?.upstream_url) setTargetUrl(found.upstream_url);
                }}
                className="w-full rounded border border-[#232a36] bg-[#07090d] px-2.5 py-2 text-xs text-[#eceff4]"
              >
                {data.projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.environment})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
                Live Target URL (Optional)
              </label>
              <input
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://app.company.com"
                className="w-full rounded border border-[#232a36] bg-[#07090d] px-3 py-2 font-mono-tech text-xs text-[#eceff4]"
              />
            </div>
          </div>

          <button
            disabled={scanBusy}
            type="submit"
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-[#e5484d]/55 bg-[#e5484d]/15 px-4 py-2 text-xs font-medium text-[#eceff4] hover:bg-[#e5484d]/25 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {scanBusy ? 'Scanning Website, CDN, DB & Cloud Assets...' : 'Run Full Vulnerability Scan Now'}
          </button>
        </form>

        {/* 24/7 Autonomous Daemon Trigger & Status */}
        <div className="flex flex-col justify-between rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-6">
          <div>
            <div className="flex items-center justify-between border-b border-[#181d25] pb-3">
              <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
                <Sparkles className="h-4 w-4 text-[#30a46c]" />
                24/7 Autonomous Security Loop
              </div>
              <span
                className={`rounded border px-2 py-0.5 font-mono-tech text-[10px] uppercase ${
                  monitor24x7
                    ? 'border-[#30a46c]/45 bg-[#30a46c]/12 text-[#46c989]'
                    : 'border-[#2b3341] bg-[#141820] text-[#667085]'
                }`}
              >
                {monitor24x7 ? '24/7 DAEMON ARMED' : 'PAUSED'}
              </span>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-[#98a2b3]">
              Continuously scans infrastructure every <strong className="text-[#eceff4]">{intervalMin} min</strong>,
              applies safe reversible virtual patches (when in <code className="font-mono-tech">AUTONOMOUS</code> mode),
              re-checks subsequent logs to verify fixes, generates multi-sheet Excel & Markdown reports, and
              escalates to the owner via Email, SMS, WhatsApp, Google Sheets, Slack & Webhooks.
            </p>
            <div className="mt-3 grid grid-cols-2 gap-3 font-mono-tech text-[11px] text-[#98a2b3]">
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-2.5">
                Last Sweep:{' '}
                <span className="text-[#eceff4]">
                  {cfg?.lastSweepAt ? new Date(cfg.lastSweepAt).toLocaleString() : 'Never'}
                </span>
              </div>
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-2.5">
                Last Auto-Report:{' '}
                <span className="text-[#eceff4]">
                  {cfg?.lastReportAt ? new Date(cfg.lastReportAt).toLocaleString() : 'Pending'}
                </span>
              </div>
            </div>
          </div>

          <button
            disabled={sweepBusy}
            onClick={runSweepNow}
            className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg border border-[#30a46c]/55 bg-[#30a46c]/15 px-4 py-2 text-xs font-medium text-[#46c989] hover:bg-[#30a46c]/25 disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            {sweepBusy
              ? 'Running 24/7 Sweep (Scan → Auto-Fix → Verify Logs → Notify)...'
              : 'Execute Full 24/7 Automation Cycle Now'}
          </button>
        </div>
      </div>

      {/* 24/7 Automation Policy & Owner Contacts */}
      <form
        onSubmit={saveAutomation}
        className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5"
      >
        <div className="mb-4 flex items-center justify-between border-b border-[#181d25] pb-3">
          <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Clock className="h-4 w-4 text-[#e5a93c]" />
            Automation Schedule, Auto-Fix & Owner Delivery Preferences
          </div>
          <button
            disabled={saveBusy}
            type="submit"
            className="flex items-center gap-1.5 rounded border border-[#2b3341] bg-[#151a23] px-3 py-1.5 text-xs font-medium text-[#eceff4] hover:border-[#30a46c]/50"
          >
            <Save className="h-3.5 w-3.5" />
            {saveBusy ? 'Saving...' : 'Save & Sync Channels'}
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
          <label className="flex items-start gap-2.5 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs">
            <input
              type="checkbox"
              checked={monitor24x7}
              onChange={(e) => setMonitor24x7(e.target.checked)}
              className="mt-0.5"
            />
            <div>
              <div className="font-medium text-[#eceff4]">24/7 Continuous Watch</div>
              <div className="text-[11px] text-[#667085]">Run background vulnerability & log sweeps</div>
            </div>
          </label>

          <label className="flex items-start gap-2.5 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs">
            <input
              type="checkbox"
              checked={autoFix}
              onChange={(e) => setAutoFix(e.target.checked)}
              className="mt-0.5"
            />
            <div>
              <div className="font-medium text-[#eceff4]">Auto-Apply Virtual Patches</div>
              <div className="text-[11px] text-[#667085]">Hardens headers, CORS & blocks /.env in AUTONOMOUS</div>
            </div>
          </label>

          <label className="flex items-start gap-2.5 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs">
            <input
              type="checkbox"
              checked={autoVerify}
              onChange={(e) => setAutoVerify(e.target.checked)}
              className="mt-0.5"
            />
            <div>
              <div className="font-medium text-[#eceff4]">Auto-Verify Fix From Logs</div>
              <div className="text-[11px] text-[#667085]">Checks subsequent logs to confirm clean state</div>
            </div>
          </label>

          <label className="flex items-start gap-2.5 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs">
            <input
              type="checkbox"
              checked={autoEscalate}
              onChange={(e) => setAutoEscalate(e.target.checked)}
              className="mt-0.5"
            />
            <div>
              <div className="font-medium text-[#eceff4]">Auto-Escalate Criticals</div>
              <div className="text-[11px] text-[#667085]">Send immediate alerts + spreadsheet sync to owner</div>
            </div>
          </label>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-5">
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Sweep Interval (Min)
            </label>
            <input
              type="number"
              min={1}
              max={1440}
              value={intervalMin}
              onChange={(e) => setIntervalMin(Number(e.target.value))}
              className="w-full rounded border border-[#232a36] bg-[#07090d] px-3 py-1.5 font-mono-tech text-xs text-[#eceff4]"
            />
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Report Cadence
            </label>
            <select
              value={reportFreq}
              onChange={(e) =>
                setReportFreq(e.target.value as 'hourly' | 'daily' | 'weekly')
              }
              className="w-full rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
            >
              <option value="hourly">Hourly</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Owner Email
            </label>
            <input
              type="email"
              value={ownerEmail}
              onChange={(e) => setOwnerEmail(e.target.value)}
              placeholder="owner@company.com"
              className="w-full rounded border border-[#232a36] bg-[#07090d] px-3 py-1.5 text-xs text-[#eceff4]"
            />
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Owner SMS / WhatsApp
            </label>
            <input
              value={ownerPhone}
              onChange={(e) => setOwnerPhone(e.target.value)}
              placeholder="+15551234567"
              className="w-full rounded border border-[#232a36] bg-[#07090d] px-3 py-1.5 font-mono-tech text-xs text-[#eceff4]"
            />
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Google Spreadsheet ID
            </label>
            <input
              value={sheetId}
              onChange={(e) => setSheetId(e.target.value)}
              placeholder="1BxiMVs0XRA..."
              className="w-full rounded border border-[#232a36] bg-[#07090d] px-3 py-1.5 font-mono-tech text-xs text-[#eceff4]"
            />
          </div>
        </div>
      </form>

      {/* Scan History & 24/7 Run Log */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Vulnerability Scan History ({data.scans.length})
          </div>
          <div className="max-h-64 space-y-2 overflow-y-auto pr-1 text-xs">
            {data.scans.length === 0 ? (
              <div className="text-[#667085]">No scans executed yet.</div>
            ) : (
              data.scans.map((s) => (
                <div
                  key={s.id}
                  className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-[11px] uppercase text-[#eceff4]">
                      {s.scanMode} · {s.checksExecuted} checks
                    </span>
                    <span
                      className={`font-mono-tech text-[11px] font-semibold ${
                        s.vulnerabilitiesFound > 0 ? 'text-[#e5484d]' : 'text-[#30a46c]'
                      }`}
                    >
                      {s.vulnerabilitiesFound} finding(s)
                    </span>
                  </div>
                  <div className="mt-1 font-mono-tech text-[10px] text-[#667085]">
                    {s.targetUrl || 'Connected Infra & Log Audit'} ·{' '}
                    {new Date(s.completedAt).toLocaleString()}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            24/7 Autonomous Loop Execution Log ({data.automationRuns.length})
          </div>
          <div className="max-h-64 space-y-2 overflow-y-auto pr-1 text-xs">
            {data.automationRuns.length === 0 ? (
              <div className="text-[#667085]">
                No automated sweeps logged yet. Click &ldquo;Execute Full 24/7 Automation Cycle Now&rdquo; above.
              </div>
            ) : (
              data.automationRuns.map((run) => (
                <div
                  key={String(run.id)}
                  className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3"
                >
                  <div className="text-[#eceff4]">{String(run.summary)}</div>
                  <div className="mt-1 font-mono-tech text-[10px] text-[#667085]">
                    {new Date(String(run.created_at)).toLocaleString()}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
