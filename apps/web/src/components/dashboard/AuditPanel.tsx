'use client';

import React, { useMemo, useState } from 'react';
import { History } from 'lucide-react';
import type { DashboardBundle } from './types';

export function AuditPanel({ data }: { data: DashboardBundle }) {
  const [query, setQuery] = useState('');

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

  return (
    <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1d2028] px-5 py-3.5">
        <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
          <History className="h-4 w-4 text-[#dc2626]" />
          Immutable Organization Audit History ({filtered.length})
        </div>
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search action, actor, or target..."
          className="rounded border border-[#2c313d] bg-[#050507] px-3 py-1.5 text-xs text-[#f4f5f7]"
        />
      </div>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-left text-xs">
          <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
            <tr>
              <th className="px-4 py-2.5">Timestamp</th>
              <th className="px-4 py-2.5">Action</th>
              <th className="px-4 py-2.5">Target</th>
              <th className="px-4 py-2.5">Actor</th>
              <th className="px-4 py-2.5">Source IP</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#161820]">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-[#6b7280]">
                  No audit records match this search.
                </td>
              </tr>
            ) : (
              filtered.slice(0, 100).map((log) => (
                <tr key={String(log.id)} className="hover:bg-[#111319]/60">
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#6b7280] tabular-nums">
                    {new Date(String(log.created_at)).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] font-medium text-[#f4f5f7]">
                    {String(log.action)}
                  </td>
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#a1a7b3]">
                    {String(log.target_type ?? '—')}
                    {log.target_id ? ` · ${String(log.target_id)}` : ''}
                  </td>
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#d1d5db]">
                    {String(log.actor_email ?? 'system')}
                  </td>
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#6b7280] tabular-nums">
                    {String(log.source_ip ?? '—')}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
