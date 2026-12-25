'use client';

import React, { useState } from 'react';
import { BellRing, CheckCircle2, Code2, Copy, Cpu, ShieldAlert, ShieldCheck } from 'lucide-react';
import { SeverityBadge } from '@/components/StatusBadge';
import { apiFetch } from '@/lib/api';
import type { DashboardBundle } from './types';

export function AnalystPanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(data.incidents[0]?.id ?? null);
  const [busy, setBusy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [escalateMsg, setEscalateMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selected =
    data.incidents.find((i) => i.id === selectedId) ?? data.incidents[0] ?? null;

  async function verifyIncident(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/v1/incidents/${id}/verify`, { method: 'POST', body: '{}' });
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
          ? 'No active owner notification channels matched; configure Email/SMS/WhatsApp/Sheets in 24/7 Automation or Reports.'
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
    try {
      await apiFetch(`/api/v1/incidents/${id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      {error && (
        <div className="rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-4 py-2.5 text-xs text-[#ff878a]">
          {error}
        </div>
      )}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      {/* Incident Queue */}
      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-4 lg:col-span-5">
        <div className="mb-3 flex items-center justify-between border-b border-[#181d25] pb-3">
          <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Cpu className="h-4 w-4 text-[#e5484d]" />
            AI Analyst Investigations ({data.incidents.length})
          </div>
        </div>

        <div className="max-h-[640px] space-y-2.5 overflow-y-auto pr-1">
          {data.incidents.length === 0 ? (
            <div className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-6 text-center text-xs text-[#667085]">
              No security incidents recorded. All connected infrastructure is clean.
            </div>
          ) : (
            data.incidents.map((inc) => {
              const active = selected?.id === inc.id;
              return (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => setSelectedId(inc.id)}
                  className={`w-full rounded-lg border p-3.5 text-left transition ${
                    active
                      ? 'border-[#e5484d]/60 bg-[#131115]'
                      : 'border-[#1a2029] bg-[#0e1218] hover:border-[#2a3342]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={inc.severity} />
                    <span className="font-mono-tech text-[10px] uppercase text-[#98a2b3]">
                      {inc.domain} · {inc.status}
                    </span>
                  </div>
                  <div className="mt-2 text-xs font-medium text-[#eceff4]">{inc.title}</div>
                  <div className="mt-1.5 flex items-center justify-between font-mono-tech text-[10px] text-[#667085]">
                    <span>Confidence: {Math.round(inc.confidence * 100)}%</span>
                    <span>{new Date(inc.updatedAt).toLocaleTimeString()}</span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Selected 14-Step AI Investigation Detail */}
      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-7">
        {!selected ? (
          <div className="flex h-full min-h-[360px] flex-col items-center justify-center text-center text-xs text-[#667085]">
            <ShieldCheck className="mb-2 h-7 w-7 text-[#30a46c]/60" />
            Select an investigation to view correlated logs, root cause, affected assets,
            unverified gaps, and 14-step AI security analyst reasoning.
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#181d25] pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={selected.severity} />
                  <span className="rounded border border-[#232a36] bg-[#10141b] px-2 py-0.5 font-mono-tech text-[10px] uppercase text-[#d0d7e2]">
                    {selected.domain}
                  </span>
                  <span className="rounded border border-[#232a36] bg-[#10141b] px-2 py-0.5 font-mono-tech text-[10px] text-[#98a2b3]">
                    {selected.analystEngine}
                  </span>
                  {selected.promptInjectionNeutralized && (
                    <span className="rounded border border-[#e5a93c]/45 bg-[#e5a93c]/12 px-2 py-0.5 font-mono-tech text-[10px] text-[#f0ba52]">
                      PROMPT INJECTION NEUTRALIZED
                    </span>
                  )}
                </div>
                <h3 className="mt-2 text-base font-semibold text-[#eceff4]">{selected.title}</h3>
                <div className="mt-1 font-mono-tech text-[11px] text-[#667085]">
                  ID: {selected.id} · Status: {selected.status.toUpperCase()} · Verification:{' '}
                  {selected.verificationStatus.toUpperCase()}
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  disabled={busy}
                  onClick={() => escalateToOwner(selected.id)}
                  className="flex items-center gap-1.5 rounded border border-[#e5a93c]/50 bg-[#e5a93c]/12 px-3 py-1.5 text-xs font-medium text-[#f0ba52] hover:bg-[#e5a93c]/20 disabled:opacity-50"
                >
                  <BellRing className="h-3.5 w-3.5" />
                  Escalate to Owner
                </button>
                <button
                  disabled={busy}
                  onClick={() => verifyIncident(selected.id)}
                  className="flex items-center gap-1.5 rounded border border-[#30a46c]/50 bg-[#30a46c]/12 px-3 py-1.5 text-xs font-medium text-[#46c989] hover:bg-[#30a46c]/20 disabled:opacity-50"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Verify Fix With Evidence
                </button>
                {selected.status !== 'false_positive' && (
                  <button
                    disabled={busy}
                    onClick={() => markStatus(selected.id, 'false_positive')}
                    className="rounded border border-[#232a36] bg-[#10141b] px-2.5 py-1.5 text-xs text-[#98a2b3] hover:text-[#eceff4]"
                  >
                    Mark False Positive
                  </button>
                )}
              </div>
            </div>

            {escalateMsg && (
              <div className="rounded-lg border border-[#e5a93c]/40 bg-[#e5a93c]/10 px-3 py-2 text-xs text-[#f0ba52]">
                {escalateMsg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3.5">
                <div className="font-mono-tech text-[10px] uppercase text-[#667085]">
                  Root Cause Analysis
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-[#d0d7e2]">{selected.rootCause}</p>
              </div>
              <div className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3.5">
                <div className="font-mono-tech text-[10px] uppercase text-[#667085]">
                  Potential Business & Technical Impact
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-[#d0d7e2]">
                  {selected.potentialImpact}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3.5">
                <div className="font-mono-tech text-[10px] uppercase text-[#667085]">
                  Affected Infrastructure & Correlated Signals
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {selected.affectedAssets.map((a) => (
                    <span
                      key={a}
                      className="rounded border border-[#262e3b] bg-[#141922] px-2 py-0.5 font-mono-tech text-[11px] text-[#eceff4]"
                    >
                      {a}
                    </span>
                  ))}
                </div>
                <div className="mt-2 font-mono-tech text-[10px] text-[#98a2b3]">
                  Correlated Events ({selected.correlatedEventIds.length}):{' '}
                  {selected.correlatedEventIds.slice(0, 4).join(', ')}
                </div>
              </div>

              <div className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3.5">
                <div className="font-mono-tech text-[10px] uppercase text-[#667085]">
                  Recommended Fixes
                </div>
                <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-[#d0d7e2]">
                  {selected.recommendedFixes.map((fix, idx) => (
                    <li key={idx}>{fix}</li>
                  ))}
                </ul>
              </div>
            </div>

            {selected.fixPatch && (
              <div className="rounded-lg border border-[#30a46c]/35 bg-[#0a110e] p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-mono-tech text-[10px] uppercase text-[#46c989]">
                    <Code2 className="h-3.5 w-3.5" />
                    Actionable Fix Patch ({selected.fixPatch.language}) — {selected.fixPatch.title}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(selected.fixPatch?.code ?? '');
                      setCopiedId(selected.id);
                      setTimeout(() => setCopiedId(null), 2000);
                    }}
                    className="flex items-center gap-1 rounded border border-[#23322b] bg-[#101a16] px-2 py-0.5 font-mono-tech text-[10px] text-[#d0d7e2]"
                  >
                    <Copy className="h-3 w-3" />
                    {copiedId === selected.id ? 'Copied' : 'Copy Patch'}
                  </button>
                </div>
                <pre className="mt-2 overflow-x-auto rounded border border-[#19231f] bg-[#060807] p-2.5 font-mono-tech text-[11px] text-[#d0d7e2]">
                  {selected.fixPatch.code}
                </pre>
              </div>
            )}

            {selected.unverifiedGaps.length > 0 && (
              <div className="rounded-lg border border-[#e5a93c]/35 bg-[#e5a93c]/8 p-3 text-xs text-[#f0ba52]">
                <div className="flex items-center gap-1.5 font-mono-tech text-[10px] uppercase">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Telemetry Visibility Gaps (Not Fabricated)
                </div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4">
                  {selected.unverifiedGaps.map((g, idx) => (
                    <li key={idx}>{g}</li>
                  ))}
                </ul>
              </div>
            )}

            {selected.verificationNotes && (
              <div className="rounded-lg border border-[#232a36] bg-[#0e1218] p-3 text-xs text-[#98a2b3]">
                <strong className="font-mono-tech text-[10px] uppercase text-[#eceff4]">
                  Verification Outcome:{' '}
                </strong>
                {selected.verificationNotes}
              </div>
            )}

            {/* 14-Step Analyst Audit Timeline */}
            <div className="rounded-lg border border-[#1a2029] bg-[#080a0e] p-3.5">
              <div className="mb-2 font-mono-tech text-[10px] uppercase text-[#667085]">
                Autonomous Analyst Pipeline Execution Log
              </div>
              <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
                {selected.analystSteps.map((st) => (
                  <div
                    key={`${st.step}-${st.timestamp}`}
                    className="flex items-start gap-2.5 text-[11px]"
                  >
                    <span className="mt-0.5 w-6 shrink-0 font-mono-tech text-[#e5484d]">
                      #{st.step}
                    </span>
                    <div>
                      <span className="font-medium text-[#eceff4]">{st.name}: </span>
                      <span className="text-[#98a2b3]">{st.summary}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
      </div>
    </div>
  );
}
