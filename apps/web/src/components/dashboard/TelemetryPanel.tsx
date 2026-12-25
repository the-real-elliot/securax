'use client';

import React, { useState } from 'react';
import { Database, Send } from 'lucide-react';
import { SeverityBadge } from '@/components/StatusBadge';
import { apiFetch } from '@/lib/api';
import type { DashboardBundle } from './types';

export function TelemetryPanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [domainFilter, setDomainFilter] = useState<string>('all');
  const [sourceType, setSourceType] = useState('database_audit');
  const [serviceName, setServiceName] = useState('orders-postgres');
  const [action, setAction] = useState('SELECT_BULK');
  const [summary, setSummary] = useState('SELECT * FROM customer_records (35000 rows)');
  const [attrsJson, setAttrsJson] = useState(
    JSON.stringify({ query: 'SELECT * FROM customer_records', rowsRead: 35000 }, null, 2)
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const filteredEvents =
    domainFilter === 'all'
      ? data.events
      : data.events.filter((e) => String(e.domain) === domainFilter);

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
        <div className="rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-4 py-2.5 text-xs text-[#ff878a]">
          {error}
        </div>
      )}
      {/* Telemetry Ingest Form */}
      <form
        onSubmit={ingestCustomEvent}
        className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5"
      >
        <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
          <Database className="h-4 w-4 text-[#e5484d]" />
          Ingest Normalized Telemetry Signal (POST /api/v1/telemetry/ingest)
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <select
            value={sourceType}
            onChange={(e) => setSourceType(e.target.value)}
            className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-2 text-xs text-[#eceff4]"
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
            className="rounded border border-[#232a36] bg-[#07090d] px-3 py-2 text-xs text-[#eceff4]"
          />
          <input
            value={action}
            onChange={(e) => setAction(e.target.value)}
            placeholder="Action"
            className="rounded border border-[#232a36] bg-[#07090d] px-3 py-2 text-xs text-[#eceff4]"
          />
          <input
            value={summary}
            onChange={(e) => setSummary(e.target.value)}
            placeholder="Raw event summary"
            className="rounded border border-[#232a36] bg-[#07090d] px-3 py-2 text-xs text-[#eceff4]"
          />
        </div>
        <div className="mt-3 flex flex-col gap-3 md:flex-row">
          <textarea
            rows={4}
            value={attrsJson}
            onChange={(e) => setAttrsJson(e.target.value)}
            className="min-h-[96px] flex-1 rounded border border-[#232a36] bg-[#07090d] px-3 py-2 font-mono-tech text-xs text-[#eceff4]"
          />
          <button
            disabled={busy}
            type="submit"
            className="flex items-center justify-center gap-1.5 rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/15 px-4 py-2 text-xs font-medium text-[#eceff4] hover:bg-[#e5484d]/25 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            {busy ? 'Ingesting...' : 'Ingest Event'}
          </button>
        </div>
      </form>

      {/* Detections + Events */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-5">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Rule & Behavioral Detections ({data.findings.length})
          </div>
          <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
            {data.findings.length === 0 ? (
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-4 text-xs text-[#667085]">
                No threat detections triggered yet.
              </div>
            ) : (
              data.findings.map((f) => (
                <div
                  key={String(f.id)}
                  className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={String(f.severity)} />
                    <span className="font-mono-tech text-[10px] text-[#98a2b3]">
                      {String(f.rule_id)} · {String(f.domain)}
                    </span>
                  </div>
                  <div className="mt-1.5 font-medium text-[#eceff4]">{String(f.title)}</div>
                  <div className="mt-1 font-mono-tech text-[10px] text-[#667085]">
                    {String(f.owasp_category ?? f.mitre_tactic ?? '')}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
              Normalized Event Stream ({filteredEvents.length})
            </div>
            <div className="flex flex-wrap gap-1">
              {['all', 'website', 'api', 'cdn_edge', 'backend', 'database', 'ai_agent', 'cloud'].map((d) => (
                <button
                  key={d}
                  onClick={() => setDomainFilter(d)}
                  className={`rounded border px-2 py-0.5 font-mono-tech text-[10px] uppercase ${
                    domainFilter === d
                      ? 'border-[#e5484d]/50 bg-[#e5484d]/15 text-[#eceff4]'
                      : 'border-[#232a36] bg-[#0e1218] text-[#98a2b3]'
                  }`}
                >
                  {d}
                </button>
              ))}
            </div>
          </div>

          <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
            {filteredEvents.length === 0 ? (
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-4 text-xs text-[#667085]">
                No telemetry events recorded in this domain filter.
              </div>
            ) : (
              filteredEvents.slice(0, 50).map((ev) => (
                <div
                  key={String(ev.id)}
                  className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2 font-mono-tech text-[10px]">
                    <span className="text-[#eceff4]">
                      [{String(ev.domain).toUpperCase()}] {String(ev.service_name)} ::{' '}
                      {String(ev.action)}
                    </span>
                    <span className="text-[#667085]">
                      {new Date(String(ev.timestamp)).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="mt-1 truncate text-[11px] text-[#98a2b3]">
                    {String(ev.raw_summary)}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
