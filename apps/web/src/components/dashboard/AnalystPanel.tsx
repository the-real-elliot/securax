'use client';

import React, { useMemo, useState } from 'react';
import { BellRing, Check, CheckCircle2, Code2, Copy, RotateCcw, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { SeverityBadge } from '@/components/StatusBadge';
import { apiFetch } from '@/lib/api';
import { copyText } from '@/lib/clipboard';
import type { DashboardBundle } from './types';

export function AnalystPanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(data.incidents[0]?.id ?? null);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [busy, setBusy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [escalateMsg, setEscalateMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return data.incidents.filter((i) => {
      if (statusFilter === 'open' && ['verified', 'resolved', 'false_positive'].includes(i.status)) {
        return false;
      }
      if (statusFilter === 'critical' && i.severity !== 'critical' && i.severity !== 'high') {
        return false;
      }
      if (statusFilter === 'verified' && i.status !== 'verified' && i.status !== 'resolved') {
        return false;
      }
      if (!q) return true;
      return (
        i.title.toLowerCase().includes(q) ||
        i.id.toLowerCase().includes(q) ||
        i.domain.toLowerCase().includes(q) ||
        i.threatCategory.toLowerCase().includes(q) ||
        i.affectedAssets.some((a) => a.toLowerCase().includes(q))
      );
    });
  }, [data.incidents, statusFilter, searchQuery]);

  const selected =
    filteredIncidents.find((i) => i.id === selectedId) ?? filteredIncidents[0] ?? null;

  async function verifyIncident(id: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ incident: { verificationStatus: string } }>(
        `/api/v1/incidents/${id}/verify`,
        { method: 'POST', body: '{}' }
      );
      setNotice(`Verification finished: ${res.incident.verificationStatus.toUpperCase()}.`);
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function escalateToOwner(id: string) {
    setBusy(true);
    setEscalateMsg(null);
    setError(null);
    try {
      const res = await apiFetch<{ deliveries: Array<{ channelType: string; status: string }> }>(
        `/api/v1/incidents/${id}/escalate`,
        { method: 'POST', body: '{}' }
      );
      setEscalateMsg(
        res.deliveries.length === 0
          ? 'No active owner notification channels matched; configure Email, SMS, WhatsApp, or Sheets in Scanner or Reports.'
          : `Escalation processed across ${res.deliveries.length} channel(s): ${res.deliveries.map((d) => `${d.channelType}=${d.status}`).join(', ')}`
      );
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function markStatus(id: string, status: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/v1/incidents/${id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      setNotice(`Incident ${id} updated to ${status.replace(/_/g, ' ').toUpperCase()}.`);
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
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

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Incident Queue */}
        <div className="flex flex-col rounded-lg border border-[#222a34] bg-[#10141a] lg:col-span-5">
          <div className="space-y-2.5 border-b border-[#222a34] px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
                Incidents ({filteredIncidents.length})
              </span>
              <div className="flex gap-1">
                {[
                  ['all', 'All'],
                  ['open', 'Open'],
                  ['critical', 'High/Crit'],
                  ['verified', 'Verified'],
                ].map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setStatusFilter(key)}
                    className={`rounded border px-2 py-0.5 font-mono-tech text-[10px] ${
                      statusFilter === key
                        ? 'border-[#b94a55]/50 bg-[#b94a55]/15 text-[#edf0f4]'
                        : 'border-[#222a34] bg-[#0b0e12] text-[#a9b0ba] hover:text-white'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="relative flex items-center">
              <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[#737d8a]" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search title, ID, domain, asset..."
                className="w-full rounded border border-[#323c49] bg-[#07090c] py-1.5 pl-8 pr-2.5 text-xs text-[#edf0f4]"
              />
            </div>
          </div>

          <div className="max-h-[680px] flex-1 divide-y divide-[#1a2028] overflow-y-auto">
            {filteredIncidents.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#737d8a]">
                No security incidents match this filter.
              </div>
            ) : (
              filteredIncidents.map((inc) => {
                const active = selected?.id === inc.id;
                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => setSelectedId(inc.id)}
                    className={`w-full px-4 py-3 text-left transition-colors ${
                      active ? 'bg-[#171215] border-l-2 border-l-[#b94a55]' : 'hover:bg-[#171c23]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <SeverityBadge severity={inc.severity} />
                      <span className="font-mono-tech text-[10px] uppercase text-[#a9b0ba]">
                        {inc.domain} · {inc.status}
                      </span>
                    </div>
                    <div className="mt-1.5 text-xs font-medium text-[#edf0f4]">{inc.title}</div>
                    <div className="mt-1 flex items-center justify-between font-mono-tech text-[10px] text-[#737d8a] tabular-nums">
                      <span>Confidence {Math.round(inc.confidence * 100)}%</span>
                      <span>{new Date(inc.updatedAt).toLocaleTimeString()}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Selected Investigation Detail */}
        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5 lg:col-span-7">
          {!selected ? (
            <div className="flex min-h-[360px] flex-col items-center justify-center text-center text-xs text-[#737d8a]">
              <ShieldCheck className="mb-2 h-6 w-6 text-[#72a58b]/60" />
              Select an incident to inspect correlated logs, root cause, telemetry visibility gaps,
              and remediation verification steps.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#222a34] pb-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={selected.severity} />
                    <span className="rounded border border-[#323c49] bg-[#171c23] px-1.5 py-0.5 font-mono-tech text-[10px] uppercase text-[#d1d5db]">
                      {selected.domain}
                    </span>
                    <span className="rounded border border-[#323c49] bg-[#171c23] px-1.5 py-0.5 font-mono-tech text-[10px] text-[#a9b0ba]">
                      {selected.analystEngine}
                    </span>
                    {selected.promptInjectionNeutralized && (
                      <span className="rounded border border-[#b98a55]/45 bg-[#b98a55]/12 px-1.5 py-0.5 font-mono-tech text-[10px] text-[#fbbf24]">
                        PROMPT INJECTION NEUTRALIZED
                      </span>
                    )}
                  </div>
                  <h3 className="mt-2 text-base font-semibold text-[#edf0f4]">{selected.title}</h3>
                  <div className="mt-1 font-mono-tech text-[11px] text-[#737d8a]">
                    ID: {selected.id} · Status: {selected.status.toUpperCase()} · Verification:{' '}
                    {selected.verificationStatus.toUpperCase()}
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => escalateToOwner(selected.id)}
                    className="inline-flex items-center gap-1.5 rounded border border-[#b98a55]/50 bg-[#b98a55]/12 px-2.5 py-1.5 text-xs font-medium text-[#d4a872] hover:bg-[#b98a55]/20 disabled:opacity-50"
                  >
                    <BellRing className="h-3.5 w-3.5" />
                    Escalate
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => verifyIncident(selected.id)}
                    className="inline-flex items-center gap-1.5 rounded border border-[#72a58b]/45 bg-[#72a58b]/12 px-2.5 py-1.5 text-xs font-medium text-[#8cbca3] hover:bg-[#72a58b]/20 disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Verify Fix
                  </button>
                  {selected.status !== 'resolved' && selected.status !== 'verified' ? (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => markStatus(selected.id, 'resolved')}
                      className="inline-flex items-center gap-1 rounded border border-[#7b9fb6]/45 bg-[#7b9fb6]/12 px-2.5 py-1.5 text-xs text-[#9ab9cd] hover:bg-[#7b9fb6]/20 disabled:opacity-50"
                    >
                      <Check className="h-3.5 w-3.5" />
                      Resolve
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => markStatus(selected.id, 'open')}
                      className="inline-flex items-center gap-1 rounded border border-[#323c49] bg-[#171c23] px-2.5 py-1.5 text-xs text-[#a9b0ba] hover:text-white disabled:opacity-50"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Reopen
                    </button>
                  )}
                  {selected.status !== 'false_positive' && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => markStatus(selected.id, 'false_positive')}
                      className="rounded border border-[#323c49] bg-[#171c23] px-2.5 py-1.5 text-xs text-[#a9b0ba] hover:text-white disabled:opacity-50"
                    >
                      False Positive
                    </button>
                  )}
                </div>
              </div>

              {escalateMsg && (
                <div className="rounded border border-[#b98a55]/40 bg-[#b98a55]/10 px-3 py-2 text-xs text-[#fbbf24]">
                  {escalateMsg}
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded border border-[#222a34] bg-[#07080b] p-3.5">
                  <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
                    Root Cause Analysis
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#d1d5db]">
                    {selected.rootCause}
                  </p>
                </div>
                <div className="rounded border border-[#222a34] bg-[#07080b] p-3.5">
                  <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
                    Observed &amp; Potential Impact
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#d1d5db]">
                    {selected.potentialImpact}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded border border-[#222a34] bg-[#07080b] p-3.5">
                  <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
                    Affected Assets &amp; Correlated Signals
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {selected.affectedAssets.map((a) => (
                      <span
                        key={a}
                        className="rounded border border-[#323c49] bg-[#171c23] px-2 py-0.5 font-mono-tech text-[11px] text-[#edf0f4]"
                      >
                        {a}
                      </span>
                    ))}
                  </div>
                  <div className="mt-2 font-mono-tech text-[10px] text-[#a9b0ba]">
                    Events ({selected.correlatedEventIds.length}):{' '}
                    {selected.correlatedEventIds.slice(0, 4).join(', ')}
                  </div>
                </div>

                <div className="rounded border border-[#222a34] bg-[#07080b] p-3.5">
                  <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
                    Recommended Fixes
                  </div>
                  <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-[#d1d5db]">
                    {selected.recommendedFixes.map((fix, idx) => (
                      <li key={idx}>{fix}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {selected.fixPatch && (
                <div className="rounded border border-[#72a58b]/35 bg-[#070f0a] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-mono-tech text-[10px] uppercase text-[#8cbca3]">
                      <Code2 className="h-3.5 w-3.5" />
                      Patch ({selected.fixPatch.language}) — {selected.fixPatch.title}
                    </div>
                    <button
                      type="button"
                      onClick={async () => {
                        const ok = await copyText(selected.fixPatch?.code ?? '');
                        if (ok) {
                          setCopiedId(selected.id);
                          setTimeout(() => setCopiedId(null), 2000);
                        }
                      }}
                      className="inline-flex items-center gap-1 rounded border border-[#72a58b]/30 bg-[#0b1710] px-2 py-0.5 font-mono-tech text-[10px] text-[#d1d5db]"
                    >
                      <Copy className="h-3 w-3" />
                      {copiedId === selected.id ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="mt-2 overflow-x-auto rounded border border-[#1a2e22] bg-[#050806] p-2.5 font-mono-tech text-[11px] text-[#d1d5db]">
                    {selected.fixPatch.code}
                  </pre>
                </div>
              )}

              {selected.unverifiedGaps.length > 0 && (
                <div className="rounded border border-[#b98a55]/35 bg-[#b98a55]/8 p-3 text-xs text-[#fbbf24]">
                  <div className="flex items-center gap-1.5 font-mono-tech text-[10px] uppercase">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Telemetry Visibility Gaps
                  </div>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {selected.unverifiedGaps.map((g, idx) => (
                      <li key={idx}>{g}</li>
                    ))}
                  </ul>
                </div>
              )}

              {selected.verificationNotes && (
                <div className="rounded border border-[#222a34] bg-[#07080b] p-3 text-xs text-[#a9b0ba]">
                  <strong className="font-mono-tech text-[10px] uppercase text-[#edf0f4]">
                    Verification Outcome:{' '}
                  </strong>
                  {selected.verificationNotes}
                </div>
              )}

              {/* 14-Step Analyst Audit Table */}
              <div className="overflow-hidden rounded border border-[#222a34]">
                <div className="border-b border-[#222a34] bg-[#171c23] px-3.5 py-2 font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
                  Analyst Pipeline Execution Log
                </div>
                <div className="max-h-56 overflow-y-auto">
                  <table className="w-full text-left text-[11px]">
                    <tbody className="divide-y divide-[#1a2028]">
                      {selected.analystSteps.map((st) => (
                        <tr key={`${st.step}-${st.timestamp}`} className="bg-[#07080b]">
                          <td className="w-10 px-3 py-2 font-mono-tech text-[#cf6670] tabular-nums">
                            #{st.step}
                          </td>
                          <td className="w-44 px-2 py-2 font-medium text-[#edf0f4]">{st.name}</td>
                          <td className="px-3 py-2 text-[#a9b0ba]">{st.summary}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
