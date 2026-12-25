'use client';

import React, { useState } from 'react';
import { Bell, Download, FileText, Plus, Send } from 'lucide-react';
import { IntegrationBadge } from '@/components/StatusBadge';
import { apiFetch, getApiBase, getStoredToken } from '@/lib/api';
import type { DashboardBundle } from './types';

export function ReportingPanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [reportType, setReportType] = useState('daily');
  const [deliverToChannels, setDeliverToChannels] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Channel form
  const [chName, setChName] = useState('');
  const [chType, setChType] = useState('google_sheets');
  const [chTarget, setChTarget] = useState('');
  const [chMinSev, setChMinSev] = useState('high');

  async function generateReport(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/v1/reports', {
        method: 'POST',
        body: JSON.stringify({ reportType, deliverToChannels }),
      });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function addChannel(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const config =
        chType === 'google_sheets'
          ? { spreadsheetId: chTarget, sheetName: 'Incidents' }
          : chType === 'email'
            ? { to: chTarget }
            : chType === 'whatsapp' || chType === 'sms'
              ? { toPhone: chTarget }
              : { url: chTarget };
      await apiFetch('/api/v1/notifications/channels', {
        method: 'POST',
        body: JSON.stringify({
          name: chName || `${chType} channel`,
          channelType: chType,
          minSeverity: chMinSev,
          config,
        }),
      });
      setChName('');
      setChTarget('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function testChannel(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/v1/notifications/channels/${id}/test`, {
        method: 'POST',
        body: '{}',
      });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function downloadWithAuth(path: string, filename: string) {
    setError(null);
    try {
      const token = getStoredToken(false);
      const res = await fetch(`${getApiBase()}${path}`, {
        headers: token ? { authorization: `Bearer ${token}` } : {},
        credentials: 'include',
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Export failed (${res.status}): ${text}`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-4 py-2.5 text-xs text-[#ff878a]">
          {error}
        </div>
      )}
      {/* External Provider Connection Transparency */}
      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
        <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
          External Provider Adapter Readiness
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {Object.entries(data.providers).map(([k, p]) => (
            <div key={k} className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs">
              <div className="font-medium text-[#eceff4]">{p.provider}</div>
              <div className="mt-1.5">
                <IntegrationBadge status={p.status} />
              </div>
              {p.note && <p className="mt-1.5 text-[10px] text-[#667085]">{p.note}</p>}
            </div>
          ))}
        </div>
      </div>

      {/* Report Generator + Notification Channels */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-6">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
              <FileText className="h-4 w-4 text-[#30a46c]" />
              Automated Security Reports ({data.reports.length})
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() =>
                  downloadWithAuth('/api/v1/reports/workbook.xlsx', 'securax-security-report.xlsx')
                }
                className="flex items-center gap-1 rounded border border-[#30a46c]/45 bg-[#30a46c]/12 px-2.5 py-1 text-[11px] font-medium text-[#46c989] hover:bg-[#30a46c]/20"
              >
                <Download className="h-3 w-3" />
                Excel (.XLSX)
              </button>
              <button
                onClick={() =>
                  downloadWithAuth('/api/v1/reports/incidents.csv', 'securax-incidents.csv')
                }
                className="flex items-center gap-1 rounded border border-[#232a36] bg-[#10141b] px-2.5 py-1 text-[11px] text-[#d0d7e2] hover:border-[#374254]"
              >
                <Download className="h-3 w-3" />
                CSV
              </button>
            </div>
          </div>

          <form onSubmit={generateReport} className="mb-4 flex flex-wrap items-center gap-2 border-b border-[#181d25] pb-4">
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
              className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
            >
              {[
                'daily',
                'weekly',
                'monthly',
                'critical_threat',
                'vulnerability',
                'ai_agent',
                'infrastructure',
                'remediation',
              ].map((rt) => (
                <option key={rt}>{rt}</option>
              ))}
            </select>
            <label className="flex items-center gap-1.5 text-xs text-[#98a2b3]">
              <input
                type="checkbox"
                checked={deliverToChannels}
                onChange={(e) => setDeliverToChannels(e.target.checked)}
              />
              Dispatch to channels
            </label>
            <button
              disabled={busy}
              type="submit"
              className="ml-auto rounded border border-[#e5484d]/50 bg-[#e5484d]/15 px-3 py-1.5 text-xs font-medium text-[#eceff4]"
            >
              Generate Report
            </button>
          </form>

          <div className="max-h-72 space-y-2.5 overflow-y-auto pr-1">
            {data.reports.length === 0 ? (
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-4 text-xs text-[#667085]">
                No reports generated yet. Select a schedule/domain report above to generate a live snapshot.
              </div>
            ) : (
              data.reports.map((rep) => (
                <div
                  key={String(rep.id)}
                  className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-[#eceff4]">{String(rep.title)}</span>
                    <div className="flex gap-1.5">
                      <button
                        onClick={() =>
                          downloadWithAuth(
                            `/api/v1/reports/${rep.id}/download?format=md`,
                            `${rep.id}.md`
                          )
                        }
                        className="rounded border border-[#232a36] bg-[#141820] px-2 py-0.5 font-mono-tech text-[10px] text-[#d0d7e2]"
                      >
                        .MD
                      </button>
                      <button
                        onClick={() =>
                          downloadWithAuth(
                            `/api/v1/reports/${rep.id}/download?format=json`,
                            `${rep.id}.json`
                          )
                        }
                        className="rounded border border-[#232a36] bg-[#141820] px-2 py-0.5 font-mono-tech text-[10px] text-[#d0d7e2]"
                      >
                        .JSON
                      </button>
                    </div>
                  </div>
                  <p className="mt-1 text-[11px] text-[#98a2b3]">{String(rep.summary)}</p>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Notification Channels */}
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-6">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Bell className="h-4 w-4 text-[#e5a93c]" />
            Notification & Escalation Channels ({data.channels.length})
          </div>

          <form onSubmit={addChannel} className="mb-4 space-y-2 border-b border-[#181d25] pb-4">
            <div className="grid grid-cols-3 gap-2">
              <input
                required
                value={chName}
                onChange={(e) => setChName(e.target.value)}
                placeholder="Channel name"
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              />
              <select
                value={chType}
                onChange={(e) => setChType(e.target.value)}
                className="rounded border border-[#232a36] bg-[#07090d] px-2 py-1.5 text-xs text-[#eceff4]"
              >
                <option value="google_sheets">Google Sheets</option>
                <option value="email">Email</option>
                <option value="whatsapp">WhatsApp Cloud</option>
                <option value="sms">SMS</option>
                <option value="slack">Slack</option>
                <option value="teams">Microsoft Teams</option>
                <option value="webhook">Signed Webhook</option>
              </select>
              <select
                value={chMinSev}
                onChange={(e) => setChMinSev(e.target.value)}
                className="rounded border border-[#232a36] bg-[#07090d] px-2 py-1.5 text-xs text-[#eceff4]"
              >
                <option value="critical">Min: Critical</option>
                <option value="high">Min: High</option>
                <option value="medium">Min: Medium</option>
                <option value="info">Min: Info</option>
              </select>
            </div>
            <div className="flex gap-2">
              <input
                required
                value={chTarget}
                onChange={(e) => setChTarget(e.target.value)}
                placeholder={
                  chType === 'google_sheets'
                    ? 'Google Spreadsheet ID'
                    : chType === 'email'
                      ? 'soc@company.com'
                      : chType === 'whatsapp' || chType === 'sms'
                        ? '+15551234567'
                        : 'https://hooks.example.com/...'
                }
                className="flex-1 rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 font-mono-tech text-xs text-[#eceff4]"
              />
              <button
                disabled={busy}
                type="submit"
                className="flex items-center gap-1 rounded border border-[#2b3341] bg-[#151a23] px-3 py-1.5 text-xs text-[#eceff4]"
              >
                <Plus className="h-3.5 w-3.5" />
                Add
              </button>
            </div>
          </form>

          <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
            {data.channels.map((ch) => (
              <div
                key={String(ch.id)}
                className="flex items-center justify-between gap-2 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-[#eceff4]">{String(ch.name)}</span>
                    <IntegrationBadge status={String(ch.integrationStatus)} />
                  </div>
                  <div className="mt-1 font-mono-tech text-[10px] text-[#667085]">
                    {String(ch.channelType)} · Min {String(ch.minSeverity)}
                    {ch.lastError ? ` · ${String(ch.lastError)}` : ''}
                  </div>
                </div>
                <button
                  disabled={busy}
                  onClick={() => testChannel(String(ch.id))}
                  className="flex items-center gap-1 rounded border border-[#2b3341] bg-[#141820] px-2.5 py-1 text-[11px] text-[#d0d7e2] hover:border-[#3d495d]"
                >
                  <Send className="h-3 w-3" />
                  Test
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Delivery Log */}
      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
        <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
          Delivery & Integration Dispatch Log ({data.deliveries.length})
        </div>
        <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1 text-xs">
          {data.deliveries.length === 0 ? (
            <div className="text-[#667085]">No deliveries attempted yet.</div>
          ) : (
            data.deliveries.map((d) => (
              <div
                key={String(d.id)}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#161b23] bg-[#080a0e] px-3 py-2"
              >
                <div className="flex items-center gap-2">
                  <IntegrationBadge status={String(d.status)} />
                  <span className="font-mono-tech text-[11px] text-[#eceff4]">
                    {String(d.channel_type)} ({String(d.event_ref)})
                  </span>
                  {Boolean(d.error_message) && (
                    <span className="text-[11px] text-[#e5a93c]">— {String(d.error_message)}</span>
                  )}
                </div>
                <span className="font-mono-tech text-[10px] text-[#667085]">
                  {new Date(String(d.created_at)).toLocaleString()}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
