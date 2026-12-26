'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Clock, Play, Radar, Save, ShieldCheck } from 'lucide-react';
import { SeverityBadge } from '@/components/StatusBadge';
import { apiFetch } from '@/lib/api';
import type { DashboardBundle } from './types';

export function AutomationScannerPanel({
  data,
  onRefresh,
  initialDomain = 'all',
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
  initialDomain?: string;
}) {
  const cfg = data.automationSettings;
  const [projectId, setProjectId] = useState(data.projects[0]?.id ?? '');
  const [targetUrl, setTargetUrl] = useState(data.projects[0]?.upstream_url ?? '');
  const [scanBusy, setScanBusy] = useState(false);
  const [sweepBusy, setSweepBusy] = useState(false);
  const [saveBusy, setSaveBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [findingDomainFilter, setFindingDomainFilter] = useState<string>(initialDomain);
  const [findingQuery, setFindingQuery] = useState('');

  useEffect(() => {
    setFindingDomainFilter(initialDomain);
  }, [initialDomain]);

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

  useEffect(() => {
    if (!cfg) return;
    setMonitor24x7(cfg.monitor24x7Enabled);
    setIntervalMin(cfg.scanIntervalMinutes);
    setAutoFix(cfg.autoFixVirtualPatches);
    setAutoVerify(cfg.autoVerifyLogs);
    setAutoReport(cfg.autoReportEnabled);
    setReportFreq(cfg.autoReportFrequency);
    setAutoEscalate(cfg.autoEscalateCritical);
    setOwnerEmail(cfg.ownerAlertEmail ?? '');
    setOwnerPhone(cfg.ownerAlertPhone ?? '');
    setSheetId(cfg.googleSpreadsheetId ?? '');
  }, [cfg]);

  const filteredFindings = useMemo(() => {
    const q = findingQuery.trim().toLowerCase();
    return data.findings.filter((f) => {
      if (findingDomainFilter !== 'all' && String(f.domain) !== findingDomainFilter) {
        return false;
      }
      if (!q) return true;
      return (
        String(f.title).toLowerCase().includes(q) ||
        String(f.rule_id).toLowerCase().includes(q) ||
        String(f.category ?? '').toLowerCase().includes(q) ||
        String(f.owasp_category ?? '').toLowerCase().includes(q)
      );
    });
  }, [data.findings, findingDomainFilter, findingQuery]);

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
      setMessage('Automation schedule and escalation channels updated.');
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
        <div className="rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-4 py-2.5 text-xs text-[#8cbca3]">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded border border-[#b94a55]/50 bg-[#b94a55]/10 px-4 py-2.5 text-xs text-[#fca5a5]">
          {error}
        </div>
      )}

      {/* Active Scanner + 24/7 Sweep */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <form
          onSubmit={triggerScan}
          className="space-y-3.5 rounded-lg border border-[#222a34] bg-[#10141a] p-5 lg:col-span-6"
        >
          <div className="flex items-center gap-2 border-b border-[#222a34] pb-3 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Radar className="h-4 w-4 text-[#b94a55]" />
            Active SSRF-Guarded Vulnerability Scanner
          </div>
          <p className="text-xs leading-relaxed text-[#a9b0ba]">
            Probes HTTP security headers, permissive CORS, exposed paths (/.env, /.git/config,
            /actuator/env, /debug/pprof, /swagger.json), cache reflection, and audits DB/Cloud/AI
            assets.
          </p>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#737d8a]">
                Target Project
              </label>
              <select
                value={projectId || data.projects[0]?.id || ''}
                onChange={(e) => {
                  setProjectId(e.target.value);
                  const found = data.projects.find((p) => p.id === e.target.value);
                  if (found?.upstream_url) setTargetUrl(found.upstream_url);
                }}
                className="w-full rounded border border-[#323c49] bg-[#07090c] px-2.5 py-2 text-xs text-[#edf0f4]"
              >
                {data.projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.environment})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#737d8a]">
                Target URL (Optional)
              </label>
              <input
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://app.company.com"
                className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 font-mono-tech text-xs text-[#edf0f4]"
              />
            </div>
          </div>

          <button
            disabled={scanBusy}
            type="submit"
            className="flex w-full items-center justify-center gap-2 rounded border border-[#b94a55] bg-[#b94a55] px-4 py-2 text-xs font-medium text-white hover:bg-[#702f39] disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {scanBusy ? 'Scanning Target & Infrastructure...' : 'Run Vulnerability Scan'}
          </button>
        </form>

        <div className="flex flex-col justify-between rounded-lg border border-[#222a34] bg-[#10141a] p-5 lg:col-span-6">
          <div>
            <div className="flex items-center justify-between border-b border-[#222a34] pb-3">
              <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
                24/7 Continuous Sweep Control
              </div>
              <span
                className={`rounded border px-2 py-0.5 font-mono-tech text-[10px] uppercase ${
                  monitor24x7
                    ? 'border-[#72a58b]/40 bg-[#72a58b]/10 text-[#8cbca3]'
                    : 'border-[#323c49] bg-[#171c23] text-[#737d8a]'
                }`}
              >
                {monitor24x7 ? 'Armed' : 'Paused'}
              </span>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-[#a9b0ba]">
              Executes scheduled sweeps every{' '}
              <strong className="text-[#edf0f4] tabular-nums">{intervalMin} min</strong>, applies
              reversible virtual patches when in{' '}
              <code className="font-mono-tech text-[#edf0f4]">AUTONOMOUS</code> mode, verifies
              remediations from subsequent logs, and dispatches owner notifications.
            </p>
            <div className="mt-3 grid grid-cols-2 gap-3 font-mono-tech text-[11px] text-[#a9b0ba]">
              <div className="rounded border border-[#222a34] bg-[#07080b] p-2.5">
                Last Sweep:{' '}
                <span className="text-[#edf0f4]">
                  {cfg?.lastSweepAt ? new Date(cfg.lastSweepAt).toLocaleString() : 'Never'}
                </span>
              </div>
              <div className="rounded border border-[#222a34] bg-[#07080b] p-2.5">
                Last Report:{' '}
                <span className="text-[#edf0f4]">
                  {cfg?.lastReportAt ? new Date(cfg.lastReportAt).toLocaleString() : 'Pending'}
                </span>
              </div>
            </div>
          </div>

          <button
            disabled={sweepBusy}
            onClick={runSweepNow}
            className="mt-4 flex w-full items-center justify-center gap-2 rounded border border-[#323c49] bg-[#171c23] px-4 py-2 text-xs font-medium text-[#edf0f4] hover:border-[#b94a55]/50 disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4 text-[#8cbca3]" />
            {sweepBusy ? 'Executing 24/7 Sweep...' : 'Execute Full Automation Cycle Now'}
          </button>
        </div>
      </div>

      {/* Vulnerability Findings Table */}
      <div className="rounded-lg border border-[#222a34] bg-[#10141a]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#222a34] px-5 py-3.5">
          <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Vulnerability &amp; Detection Findings ({filteredFindings.length})
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={findingQuery}
              onChange={(e) => setFindingQuery(e.target.value)}
              placeholder="Filter rule, title, OWASP..."
              className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1 text-xs text-[#edf0f4]"
            />
            <select
              value={findingDomainFilter}
              onChange={(e) => setFindingDomainFilter(e.target.value)}
              className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1 text-xs text-[#edf0f4]"
            >
              {['all', 'website', 'api', 'cdn_edge', 'backend', 'database', 'ai_agent', 'cloud'].map(
                (d) => (
                  <option key={d} value={d}>
                    {d === 'all' ? 'All Domains' : d}
                  </option>
                )
              )}
            </select>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
              <tr>
                <th className="px-3 py-2.5">Severity</th>
                <th className="px-3 py-2.5">Domain</th>
                <th className="px-3 py-2.5">Rule ID</th>
                <th className="px-3 py-2.5">Finding</th>
                <th className="px-3 py-2.5">Standard / Tactic</th>
                <th className="px-3 py-2.5 text-right">Detected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2028]">
              {filteredFindings.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-[#737d8a]">
                    No vulnerability findings recorded under this filter.
                  </td>
                </tr>
              ) : (
                filteredFindings.slice(0, 50).map((f) => (
                  <tr key={String(f.id)} className="hover:bg-[#171c23]/60">
                    <td className="px-3 py-2.5">
                      <SeverityBadge severity={String(f.severity)} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                      {String(f.domain)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono-tech text-[11px] text-[#edf0f4]">
                      {String(f.rule_id)}
                    </td>
                    <td className="max-w-[240px] truncate px-3 py-2.5 font-medium text-[#edf0f4]">
                      {String(f.title)}
                    </td>
                    <td className="max-w-[200px] truncate px-3 py-2.5 font-mono-tech text-[10px] text-[#a9b0ba]">
                      {String(f.owasp_category ?? f.mitre_tactic ?? '—')}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono-tech text-[10px] text-[#737d8a] tabular-nums">
                      {f.detected_at ? new Date(String(f.detected_at)).toLocaleTimeString() : '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Automation Settings */}
      <form
        onSubmit={saveAutomation}
        className="rounded-lg border border-[#222a34] bg-[#10141a] p-5"
      >
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#222a34] pb-3">
          <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Clock className="h-4 w-4 text-[#b98a55]" />
            Schedule, Auto-Fix &amp; Owner Contacts
          </div>
          <button
            disabled={saveBusy}
            type="submit"
            className="inline-flex items-center gap-1.5 rounded border border-[#323c49] bg-[#171c23] px-3 py-1.5 text-xs font-medium text-[#edf0f4] hover:border-[#72a58b]/50"
          >
            <Save className="h-3.5 w-3.5" />
            {saveBusy ? 'Saving...' : 'Save Settings'}
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
          {[
            ['24/7 Continuous Watch', 'Background vulnerability and log sweeps', monitor24x7, setMonitor24x7],
            ['Auto-Apply Virtual Patches', 'Hardens headers & CORS in AUTONOMOUS mode', autoFix, setAutoFix],
            ['Auto-Verify Fix From Logs', 'Confirms remediation against clean traffic', autoVerify, setAutoVerify],
            ['Auto-Escalate Criticals', 'Dispatches alerts to configured contacts', autoEscalate, setAutoEscalate],
          ].map(([labelText, descText, checked, setter]) => (
            <label
              key={String(labelText)}
              className="flex items-start gap-2.5 rounded border border-[#222a34] bg-[#07080b] p-3 text-xs"
            >
              <input
                type="checkbox"
                checked={Boolean(checked)}
                onChange={(e) => (setter as React.Dispatch<React.SetStateAction<boolean>>)(e.target.checked)}
                className="mt-0.5 accent-[#b94a55]"
              />
              <div>
                <div className="font-medium text-[#edf0f4]">{String(labelText)}</div>
                <div className="text-[11px] text-[#737d8a]">{String(descText)}</div>
              </div>
            </label>
          ))}
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-5">
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#737d8a]">
              Interval (Minutes)
            </label>
            <input
              type="number"
              min={1}
              max={1440}
              value={intervalMin}
              onChange={(e) => setIntervalMin(Number(e.target.value))}
              className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-1.5 font-mono-tech text-xs text-[#edf0f4]"
            />
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#737d8a]">
              Report Cadence
            </label>
            <select
              value={reportFreq}
              onChange={(e) =>
                setReportFreq(e.target.value as 'hourly' | 'daily' | 'weekly')
              }
              className="w-full rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
            >
              <option value="hourly">Hourly</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#737d8a]">
              Owner Email
            </label>
            <input
              type="email"
              value={ownerEmail}
              onChange={(e) => setOwnerEmail(e.target.value)}
              placeholder="owner@company.com"
              className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-1.5 text-xs text-[#edf0f4]"
            />
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#737d8a]">
              Owner SMS / WhatsApp
            </label>
            <input
              value={ownerPhone}
              onChange={(e) => setOwnerPhone(e.target.value)}
              placeholder="+15551234567"
              className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-1.5 font-mono-tech text-xs text-[#edf0f4]"
            />
          </div>
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#737d8a]">
              Google Spreadsheet ID
            </label>
            <input
              value={sheetId}
              onChange={(e) => setSheetId(e.target.value)}
              placeholder="1BxiMVs0XRA..."
              className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-1.5 font-mono-tech text-xs text-[#edf0f4]"
            />
          </div>
        </div>
      </form>

      {/* Scan History & Sweep Log */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
          <div className="border-b border-[#222a34] px-5 py-3 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Scan Job History ({data.scans.length})
          </div>
          <div className="max-h-64 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="px-4 py-2">Mode</th>
                  <th className="px-4 py-2">Target</th>
                  <th className="px-4 py-2 text-right">Checks</th>
                  <th className="px-4 py-2 text-right">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.scans.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-5 text-center text-[#737d8a]">
                      No scans executed yet.
                    </td>
                  </tr>
                ) : (
                  data.scans.map((s) => (
                    <tr key={s.id}>
                      <td className="px-4 py-2 font-mono-tech text-[11px] uppercase text-[#edf0f4]">
                        {s.scanMode}
                      </td>
                      <td className="max-w-[180px] truncate px-4 py-2 font-mono-tech text-[11px] text-[#a9b0ba]">
                        {s.targetUrl || 'Infra & Log Audit'}
                      </td>
                      <td className="px-4 py-2 text-right font-mono-tech tabular-nums text-[#a9b0ba]">
                        {s.checksExecuted}
                      </td>
                      <td
                        className={`px-4 py-2 text-right font-mono-tech font-medium tabular-nums ${
                          s.vulnerabilitiesFound > 0 ? 'text-[#d9808a]' : 'text-[#8cbca3]'
                        }`}
                      >
                        {s.vulnerabilitiesFound}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
          <div className="border-b border-[#222a34] px-5 py-3 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Autonomous Sweep Log ({data.automationRuns.length})
          </div>
          <div className="max-h-64 divide-y divide-[#1a2028] overflow-y-auto">
            {data.automationRuns.length === 0 ? (
              <div className="px-4 py-5 text-center text-xs text-[#737d8a]">
                No automated sweeps logged yet.
              </div>
            ) : (
              data.automationRuns.map((run) => (
                <div key={String(run.id)} className="px-4 py-2.5 text-xs">
                  <div className="text-[#edf0f4]">{String(run.summary)}</div>
                  <div className="mt-0.5 font-mono-tech text-[10px] text-[#737d8a]">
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
