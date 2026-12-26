'use client';

import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, History, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { copyText } from '@/lib/clipboard';
import type { DashboardBundle } from './types';

interface VerifyResult {
  valid: boolean;
  checkedCount: number;
  brokenEntryId: string | null;
  latestHash: string | null;
}

export function AuditPanel({ data }: { data: DashboardBundle }) {
  const [query, setQuery] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return data.auditLogs;
    return data.auditLogs.filter((log) => {
      return (
        String(log.action).toLowerCase().includes(q) ||
        String(log.target_type ?? '').toLowerCase().includes(q) ||
        String(log.target_id ?? '').toLowerCase().includes(q) ||
        String(log.actor_email ?? '').toLowerCase().includes(q)
      );
    });
  }, [data.auditLogs, query]);

  async function verifyChain() {
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await apiFetch<VerifyResult>('/api/v1/audit-logs/verify');
      setVerifyResult(res);
    } catch (err) {
      setVerifyError((err as Error).message);
    } finally {
      setVerifying(false);
    }
  }

  function exportJson() {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'securax-audit-logs.json';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-4">
      {verifyError && (
        <div className="rounded border border-[#b94a55]/50 bg-[#b94a55]/10 px-4 py-2.5 text-xs text-[#e09199]">
          {verifyError}
        </div>
      )}

      {verifyResult && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            verifyResult.valid
              ? 'border-[#72a58b]/45 bg-[#72a58b]/10 text-[#8cbca3]'
              : 'border-[#b94a55]/55 bg-[#b94a55]/14 text-[#e09199]'
          }`}
        >
          <div className="flex items-center gap-2">
            {verifyResult.valid ? (
              <ShieldCheck className="h-4 w-4 shrink-0" />
            ) : (
              <ShieldAlert className="h-4 w-4 shrink-0" />
            )}
            <span>
              {verifyResult.valid
                ? `Audit hash chain verified intact across ${verifyResult.checkedCount} sealed entries.`
                : `Integrity violation detected at entry ${verifyResult.brokenEntryId ?? 'unknown'} (${verifyResult.checkedCount} checked).`}
            </span>
          </div>
          {verifyResult.latestHash && (
            <button
              type="button"
              onClick={async () => {
                if (await copyText(verifyResult.latestHash!)) {
                  setCopiedHash(true);
                  setTimeout(() => setCopiedHash(false), 1800);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded border border-current/30 px-2 py-0.5 font-mono-tech text-[10px]"
            >
              {copiedHash ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
              Head: {verifyResult.latestHash.slice(0, 16)}…
            </button>
          )}
        </div>
      )}

      <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#222a34] px-5 py-3.5">
          <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <History className="h-4 w-4 text-[#b94a55]" />
            Immutable Organization Audit History ({filtered.length})
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search action, actor, or target..."
              className="rounded border border-[#323c49] bg-[#07090c] px-3 py-1.5 text-xs text-[#edf0f4]"
            />
            <button
              type="button"
              disabled={verifying}
              onClick={verifyChain}
              className="inline-flex items-center gap-1.5 rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-3 py-1.5 text-xs font-medium text-[#8cbca3] hover:bg-[#72a58b]/20 disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {verifying ? 'Verifying...' : 'Verify Integrity'}
            </button>
            <button
              type="button"
              onClick={exportJson}
              className="inline-flex items-center gap-1.5 rounded border border-[#323c49] bg-[#171c23] px-3 py-1.5 text-xs text-[#d1d5db] hover:border-[#7b9fb6]/50"
            >
              <Download className="h-3.5 w-3.5" />
              JSON
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-xs">
            <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Target</th>
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-4 py-2.5">Source IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2028]">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-[#737d8a]">
                    No audit records match this search.
                  </td>
                </tr>
              ) : (
                filtered.slice(0, 100).map((log) => (
                  <tr key={String(log.id)} className="hover:bg-[#171c23]/60">
                    <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#737d8a] tabular-nums">
                      {new Date(String(log.created_at)).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono-tech text-[11px] font-medium text-[#edf0f4]">
                      {String(log.action)}
                    </td>
                    <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#a9b0ba]">
                      {String(log.target_type ?? '—')}
                      {log.target_id ? ` · ${String(log.target_id)}` : ''}
                    </td>
                    <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#d1d5db]">
                      {String(log.actor_email ?? 'system')}
                    </td>
                    <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#737d8a] tabular-nums">
                      {String(log.source_ip ?? '—')}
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
