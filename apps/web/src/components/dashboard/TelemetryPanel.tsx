'use client';

import React, { useMemo, useState } from 'react';
import { Database, Send } from 'lucide-react';
import { SeverityBadge } from '@/components/StatusBadge';
import { apiFetch } from '@/lib/api';
import type { DashboardBundle } from './types';

type DomainView =
  | 'all'
  | 'ai_agent'
  | 'backend_db'
  | 'cloud_cdn'
  | 'web_api';

export function TelemetryPanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [view, setView] = useState<DomainView>('all');
  const [sourceType, setSourceType] = useState('database_audit');
  const [serviceName, setServiceName] = useState('orders-datastore');
  const [action, setAction] = useState('SELECT_BULK');
  const [summary, setSummary] = useState('SELECT * FROM customer_records (35000 rows)');
  const [attrsJson, setAttrsJson] = useState(
    JSON.stringify({ query: 'SELECT * FROM customer_records', rowsRead: 35000 }, null, 2)
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const matchView = (domain: string): boolean => {
    if (view === 'all') return true;
    if (view === 'ai_agent') return domain === 'ai_agent';
    if (view === 'backend_db') return domain === 'backend' || domain === 'database';
    if (view === 'cloud_cdn') return domain === 'cloud' || domain === 'cdn_edge';
    return domain === 'website' || domain === 'api';
  };

  const filteredEvents = useMemo(
    () => data.events.filter((e) => matchView(String(e.domain))),
    [data.events, view]
  );

  const filteredDetections = useMemo(
    () => data.findings.filter((f) => matchView(String(f.domain))),
    [data.findings, view]
  );

  const planeCounts = useMemo(() => {
    const countEvents = (domains: string[]) =>
      data.events.filter((e) => domains.includes(String(e.domain))).length;
    const countFindings = (domains: string[]) =>
      data.findings.filter((f) => domains.includes(String(f.domain))).length;

    return [
      {
        key: 'ai_agent' as DomainView,
        label: 'AI Agent Security',
        events: countEvents(['ai_agent']),
        findings: countFindings(['ai_agent']),
      },
      {
        key: 'backend_db' as DomainView,
        label: 'Backend & Database Monitoring',
        events: countEvents(['backend', 'database']),
        findings: countFindings(['backend', 'database']),
      },
      {
        key: 'cloud_cdn' as DomainView,
        label: 'Cloud, K8s & CDN Findings',
        events: countEvents(['cloud', 'cdn_edge']),
        findings: countFindings(['cloud', 'cdn_edge']),
      },
      {
        key: 'web_api' as DomainView,
        label: 'Website & API Logs',
        events: countEvents(['website', 'api']),
        findings: countFindings(['website', 'api']),
      },
    ];
  }, [data.events, data.findings]);

  async function ingestCustomEvent(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const attrs = attrsJson.trim() ? JSON.parse(attrsJson) : {};
      await apiFetch('/api/v1/telemetry/ingest', {
        method: 'POST',
        body: JSON.stringify({
          sourceType,
          serviceName,
          action,
          outcome: 'success',
          rawSummary: summary,
          attributes: attrs,
        }),
      });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded border border-[#dc2626]/50 bg-[#dc2626]/10 px-4 py-2.5 text-xs text-[#fca5a5]">
          {error}
        </div>
      )}

      {/* Domain Slice Filters */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <button
          type="button"
          onClick={() => setView('all')}
          className={`rounded-lg border p-3.5 text-left transition-colors ${
            view === 'all'
              ? 'border-[#dc2626]/60 bg-[#140e10]'
              : 'border-[#1d2028] bg-[#0b0c10] hover:border-[#2c313d]'
          }`}
        >
          <div className="font-mono-tech text-[10px] uppercase text-[#6b7280]">All Planes</div>
          <div className="mt-1 font-mono-tech text-lg font-semibold text-[#f4f5f7] tabular-nums">
            {data.events.length} <span className="text-xs font-normal text-[#a1a7b3]">events</span>
          </div>
          <div className="font-mono-tech text-[10px] text-[#ef4444] tabular-nums">
            {data.findings.length} detections
          </div>
        </button>

        {planeCounts.map((p) => (
          <button
            key={p.key}
            type="button"
            onClick={() => setView(p.key)}
            className={`rounded-lg border p-3.5 text-left transition-colors ${
              view === p.key
                ? 'border-[#dc2626]/60 bg-[#140e10]'
                : 'border-[#1d2028] bg-[#0b0c10] hover:border-[#2c313d]'
            }`}
          >
            <div className="truncate font-mono-tech text-[10px] uppercase text-[#6b7280]">
              {p.label}
            </div>
            <div className="mt-1 font-mono-tech text-lg font-semibold text-[#f4f5f7] tabular-nums">
              {p.events} <span className="text-xs font-normal text-[#a1a7b3]">events</span>
            </div>
            <div className="font-mono-tech text-[10px] text-[#a1a7b3] tabular-nums">
              {p.findings} detections
            </div>
          </button>
        ))}
      </div>

      {/* Telemetry Ingest Form */}
      <form
        onSubmit={ingestCustomEvent}
        className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5"
      >
        <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
          <Database className="h-4 w-4 text-[#dc2626]" />
          Ingest Normalized Telemetry Signal (POST /api/v1/telemetry/ingest)
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <select
            value={sourceType}
            onChange={(e) => setSourceType(e.target.value)}
            className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-2 text-xs text-[#f4f5f7]"
          >
            {[
              'database_audit',
              'ai_agent_log',
              'cloud_audit',
              'cdn_edge_log',
              'dns_tls_audit',
              'vulnerability_scan',
              'backend_log',
              'auth_log',
              'api_gateway_log',
              'website_log',
              'network_telemetry',
              'infra_config',
            ].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <input
            value={serviceName}
            onChange={(e) => setServiceName(e.target.value)}
            placeholder="Service name"
            className="rounded border border-[#2c313d] bg-[#050507] px-3 py-2 text-xs text-[#f4f5f7]"
          />
          <input
            value={action}
            onChange={(e) => setAction(e.target.value)}
            placeholder="Action"
            className="rounded border border-[#2c313d] bg-[#050507] px-3 py-2 text-xs text-[#f4f5f7]"
          />
          <input
            value={summary}
            onChange={(e) => setSummary(e.target.value)}
            placeholder="Event summary"
            className="rounded border border-[#2c313d] bg-[#050507] px-3 py-2 text-xs text-[#f4f5f7]"
          />
        </div>
        <div className="mt-3 flex flex-col gap-3 md:flex-row">
          <textarea
            rows={3}
            value={attrsJson}
            onChange={(e) => setAttrsJson(e.target.value)}
            className="min-h-[84px] flex-1 rounded border border-[#2c313d] bg-[#050507] px-3 py-2 font-mono-tech text-xs text-[#f4f5f7]"
          />
          <button
            disabled={busy}
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 rounded border border-[#dc2626] bg-[#dc2626] px-4 py-2 text-xs font-medium text-white hover:bg-[#b91c1c] disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            {busy ? 'Ingesting...' : 'Ingest Event'}
          </button>
        </div>
      </form>

      {/* Detections + Events Tables */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10] lg:col-span-5">
          <div className="border-b border-[#1d2028] px-4 py-3 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Rule &amp; Behavioral Detections ({filteredDetections.length})
          </div>
          <div className="max-h-96 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-3.5 py-2">Severity</th>
                  <th className="px-3.5 py-2">Rule &amp; Title</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {filteredDetections.length === 0 ? (
                  <tr>
                    <td colSpan={2} className="px-4 py-6 text-center text-[#6b7280]">
                      No detections triggered in this filter.
                    </td>
                  </tr>
                ) : (
                  filteredDetections.slice(0, 40).map((f) => (
                    <tr key={String(f.id)} className="hover:bg-[#111319]/60">
                      <td className="px-3.5 py-2.5 align-top">
                        <SeverityBadge severity={String(f.severity)} />
                      </td>
                      <td className="px-3.5 py-2.5">
                        <div className="font-medium text-[#f4f5f7]">{String(f.title)}</div>
                        <div className="mt-0.5 font-mono-tech text-[10px] text-[#6b7280]">
                          {String(f.rule_id)} · {String(f.domain)} ·{' '}
                          {String(f.owasp_category ?? f.mitre_tactic ?? '')}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10] lg:col-span-7">
          <div className="border-b border-[#1d2028] px-4 py-3 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Normalized Event Stream ({filteredEvents.length})
          </div>
          <div className="max-h-96 overflow-x-auto overflow-y-auto">
            <table className="w-full min-w-[540px] text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-3.5 py-2">Time</th>
                  <th className="px-3.5 py-2">Plane</th>
                  <th className="px-3.5 py-2">Service :: Action</th>
                  <th className="px-3.5 py-2">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {filteredEvents.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-[#6b7280]">
                      No telemetry events recorded in this domain filter.
                    </td>
                  </tr>
                ) : (
                  filteredEvents.slice(0, 50).map((ev) => (
                    <tr key={String(ev.id)} className="hover:bg-[#111319]/60">
                      <td className="px-3.5 py-2 font-mono-tech text-[10px] text-[#6b7280] tabular-nums">
                        {new Date(String(ev.timestamp)).toLocaleTimeString()}
                      </td>
                      <td className="px-3.5 py-2 font-mono-tech text-[10px] uppercase text-[#a1a7b3]">
                        {String(ev.domain)}
                      </td>
                      <td className="max-w-[180px] truncate px-3.5 py-2 font-mono-tech text-[11px] text-[#f4f5f7]">
                        {String(ev.service_name)} :: {String(ev.action)}
                      </td>
                      <td className="max-w-xs truncate px-3.5 py-2 text-[11px] text-[#a1a7b3]">
                        {String(ev.raw_summary)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
