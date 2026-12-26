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
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [chName, setChName] = useState('');
  const [chType, setChType] = useState('google_sheets');
  const [chTarget, setChTarget] = useState('');
  const [chMinSev, setChMinSev] = useState('high');

  async function generateReport(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/v1/reports', {
        method: 'POST',
        body: JSON.stringify({ reportType, deliverToChannels }),
      });
      setNotice(`Generated ${reportType} report${deliverToChannels ? ' and queued channel dispatch' : ''}.`);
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
    setNotice(null);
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
      setNotice(`Notification channel "${chName || `${chType} channel`}" configured.`);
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
    setNotice(null);
    try {
      const res = await apiFetch<{ delivery?: { status?: string; errorMessage?: string | null } }>(
        `/api/v1/notifications/channels/${id}/test`,
        {
          method: 'POST',
          body: '{}',
        }
      );
      setNotice(
        `Channel test processed: status=${res.delivery?.status ?? 'queued'}${
          res.delivery?.errorMessage ? ` (${res.delivery.errorMessage})` : ''
        }.`
      );
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function downloadWithAuth(path: string, filename: string) {
    setError(null);
    setNotice(null);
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
      setNotice(`Downloaded ${filename}.`);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="space-y-6">
      {notice && (
        <div className="rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-4 py-2.5 text-xs text-[#8cbca3]">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded border border-[#b94a55]/50 bg-[#b94a55]/10 px-4 py-2.5 text-xs text-[#e09199]">
          {error}
        </div>
      )}

      {/* Provider Adapter Readiness Table */}
      <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
        <div className="border-b border-[#222a34] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
          External Adapter &amp; Delivery Readiness
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[600px] text-left text-xs">
            <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
              <tr>
                <th className="px-4 py-2.5">Adapter</th>
                <th className="px-4 py-2.5">Provider</th>
                <th className="px-4 py-2.5">Connection State</th>
                <th className="px-4 py-2.5">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2028]">
              {Object.entries(data.providers).map(([k, p]) => (
                <tr key={k}>
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#a9b0ba]">{k}</td>
                  <td className="px-4 py-2.5 font-medium text-[#edf0f4]">{p.provider}</td>
                  <td className="px-4 py-2.5">
                    <IntegrationBadge status={p.status} />
                  </td>
                  <td className="px-4 py-2.5 text-[11px] text-[#737d8a]">{p.note ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Report Generator + Notification Channels */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5 lg:col-span-6">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
              <FileText className="h-4 w-4 text-[#72a58b]" />
              Security Reports ({data.reports.length})
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() =>
                  downloadWithAuth('/api/v1/reports/workbook.xlsx', 'securax-security-report.xlsx')
                }
                className="inline-flex items-center gap-1 rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-2.5 py-1 text-[11px] font-medium text-[#8cbca3] hover:bg-[#72a58b]/20"
              >
                <Download className="h-3 w-3" />
                Excel (.XLSX)
              </button>
              <button
                onClick={() =>
                  downloadWithAuth('/api/v1/reports/summary.md', 'securax-security-report.md')
                }
                className="inline-flex items-center gap-1 rounded border border-[#b94a55]/45 bg-[#b94a55]/10 px-2.5 py-1 text-[11px] font-medium text-[#fca5a5] hover:bg-[#b94a55]/20"
              >
                <Download className="h-3 w-3" />
                Markdown (.MD)
              </button>
              <button
                onClick={() =>
                  downloadWithAuth('/api/v1/reports/incidents.csv', 'securax-incidents.csv')
                }
                className="inline-flex items-center gap-1 rounded border border-[#323c49] bg-[#171c23] px-2.5 py-1 text-[11px] text-[#d1d5db] hover:border-[#4b5563]"
              >
                <Download className="h-3 w-3" />
                CSV
              </button>
            </div>
          </div>

          <form
            onSubmit={generateReport}
            className="mb-4 flex flex-wrap items-center gap-2 border-b border-[#222a34] pb-4"
          >
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
              className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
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
            <label className="flex items-center gap-1.5 text-xs text-[#a9b0ba]">
              <input
                type="checkbox"
                checked={deliverToChannels}
                onChange={(e) => setDeliverToChannels(e.target.checked)}
                className="accent-[#b94a55]"
              />
              Dispatch to channels
            </label>
            <button
              disabled={busy}
              type="submit"
              className="ml-auto rounded border border-[#b94a55] bg-[#b94a55] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#702f39]"
            >
              Generate Report
            </button>
          </form>

          <div className="max-h-72 divide-y divide-[#1a2028] overflow-y-auto">
            {data.reports.length === 0 ? (
              <div className="py-5 text-center text-xs text-[#737d8a]">
                No reports generated yet.
              </div>
            ) : (
              data.reports.map((rep) => (
                <div key={String(rep.id)} className="py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-[#edf0f4]">{String(rep.title)}</span>
                    <div className="flex shrink-0 gap-1.5">
                      <button
                        onClick={() =>
                          downloadWithAuth(
                            `/api/v1/reports/${rep.id}/download?format=md`,
                            `${rep.id}.md`
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-[#323c49] bg-[#171c23] px-2 py-0.5 font-mono-tech text-[10px] text-[#d1d5db] hover:border-[#4b5563]"
                      >
                        <Download className="h-2.5 w-2.5" />
                        .MD
                      </button>
                      <button
                        onClick={() =>
                          downloadWithAuth(
                            `/api/v1/reports/${rep.id}/download?format=json`,
                            `${rep.id}.json`
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-[#323c49] bg-[#171c23] px-2 py-0.5 font-mono-tech text-[10px] text-[#d1d5db] hover:border-[#4b5563]"
                      >
                        <Download className="h-2.5 w-2.5" />
                        .JSON
                      </button>
                    </div>
                  </div>
                  <p className="mt-1 text-[11px] text-[#a9b0ba]">{String(rep.summary)}</p>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Notification Channels */}
        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5 lg:col-span-6">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Bell className="h-4 w-4 text-[#b98a55]" />
            Escalation Channels ({data.channels.length})
          </div>

          <form onSubmit={addChannel} className="mb-4 space-y-2 border-b border-[#222a34] pb-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input
                required
                value={chName}
                onChange={(e) => setChName(e.target.value)}
                placeholder="Channel name"
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
              />
              <select
                value={chType}
                onChange={(e) => setChType(e.target.value)}
                className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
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
                className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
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
                className="flex-1 rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 font-mono-tech text-xs text-[#edf0f4]"
              />
              <button
                disabled={busy}
                type="submit"
                className="inline-flex items-center gap-1 rounded border border-[#b94a55] bg-[#b94a55] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#702f39]"
              >
                <Plus className="h-3.5 w-3.5" />
                Add
              </button>
            </div>
          </form>

          <div className="max-h-72 divide-y divide-[#1a2028] overflow-y-auto">
            {data.channels.length === 0 ? (
              <div className="py-5 text-center text-xs text-[#737d8a]">
                No escalation channels configured yet.
              </div>
            ) : (
              data.channels.map((ch) => (
                <div
                  key={String(ch.id)}
                  className="flex items-center justify-between gap-2 py-2.5 text-xs"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-[#edf0f4]">{String(ch.name)}</span>
                      <IntegrationBadge status={String(ch.integrationStatus)} />
                    </div>
                    <div className="mt-0.5 font-mono-tech text-[10px] text-[#737d8a]">
                      {String(ch.channelType)} · Min {String(ch.minSeverity)}
                      {ch.lastError ? ` · ${String(ch.lastError)}` : ''}
                    </div>
                  </div>
                  <button
                    disabled={busy}
                    onClick={() => testChannel(String(ch.id))}
                    className="inline-flex items-center gap-1 rounded border border-[#323c49] bg-[#171c23] px-2.5 py-1 text-[11px] text-[#d1d5db] hover:border-[#4b5563]"
                  >
                    <Send className="h-3 w-3" />
                    Test
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Delivery Log Table */}
      <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
        <div className="border-b border-[#222a34] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
          Delivery Dispatch Log ({data.deliveries.length})
        </div>
        <div className="max-h-60 overflow-x-auto overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
              <tr>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Channel</th>
                <th className="px-4 py-2">Event Ref</th>
                <th className="px-4 py-2">Details</th>
                <th className="px-4 py-2 text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2028]">
              {data.deliveries.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-5 text-center text-[#737d8a]">
                    No deliveries attempted yet.
                  </td>
                </tr>
              ) : (
                data.deliveries.map((d) => (
                  <tr key={String(d.id)}>
                    <td className="px-4 py-2">
                      <IntegrationBadge status={String(d.status)} />
                    </td>
                    <td className="px-4 py-2 font-mono-tech text-[11px] text-[#edf0f4]">
                      {String(d.channel_type)}
                    </td>
                    <td className="px-4 py-2 font-mono-tech text-[11px] text-[#a9b0ba]">
                      {String(d.event_ref)}
                    </td>
                    <td className="max-w-sm truncate px-4 py-2 text-[11px] text-[#fbbf24]">
                      {d.error_message ? String(d.error_message) : 'Dispatched'}
                    </td>
                    <td className="px-4 py-2 text-right font-mono-tech text-[10px] text-[#737d8a] tabular-nums">
                      {new Date(String(d.created_at)).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
