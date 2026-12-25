'use client';

import React from 'react';
import type { DomainScoreBreakdown, ScoreChangeRecord } from '@aegis/shared';

interface Props {
  scores: DomainScoreBreakdown;
  history: Array<Record<string, unknown>>;
  changes: ScoreChangeRecord[];
}

export function PostureMatrix({ scores, history, changes }: Props) {
  const domains = [
    { key: 'website', label: 'Website Security', val: scores.websiteScore },
    { key: 'api', label: 'API Security', val: scores.apiScore },
    { key: 'cdn_edge', label: 'CDN & Edge', val: scores.cdnScore ?? 100 },
    { key: 'backend', label: 'Backend & Secrets', val: scores.backendScore },
    { key: 'database', label: 'Database Audit', val: scores.databaseScore },
    { key: 'ai_agent', label: 'AI Agent Security', val: scores.aiScore },
    { key: 'cloud', label: 'Cloud & Kubernetes', val: scores.cloudScore },
  ];

  const colorFor = (v: number) =>
    v >= 85 ? '#22c55e' : v >= 60 ? '#d97706' : '#dc2626';

  const statusTextFor = (v: number) =>
    v >= 85 ? 'Healthy' : v >= 60 ? 'Degraded' : 'Critical';

  const series = (history.length > 0 ? history : [{ overall_score: scores.overallScore }]).map(
    (h) => Number(h.overall_score ?? scores.overallScore)
  );

  const coords = series.map((val, idx) => {
    const x = series.length === 1 ? 290 : 12 + (idx / (series.length - 1)) * 276;
    const y = 66 - (Math.max(0, Math.min(100, val)) / 100) * 52;
    return { x, y, val };
  });

  const polylinePoints = coords.map((c) => `${c.x},${c.y}`).join(' ');

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
      {/* Left: Posture Score & Domain Breakdown */}
      <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] lg:col-span-7">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1d2028] px-5 py-4">
          <div>
            <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#6b7280]">
              Security Posture Score
            </div>
            <div className="mt-1 flex items-baseline gap-2.5">
              <span
                className="font-mono-tech text-3xl font-semibold tabular-nums"
                style={{ color: colorFor(scores.overallScore) }}
              >
                {scores.overallScore}
              </span>
              <span className="font-mono-tech text-xs text-[#6b7280]">/ 100</span>
              <span
                className="rounded border px-1.5 py-0.5 font-mono-tech text-[10px] uppercase"
                style={{
                  color: colorFor(scores.overallScore),
                  borderColor: `${colorFor(scores.overallScore)}55`,
                  backgroundColor: `${colorFor(scores.overallScore)}14`,
                }}
              >
                {statusTextFor(scores.overallScore)}
              </span>
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#6b7280]">
              Updated {new Date(scores.calculatedAt).toLocaleTimeString()} · Mean across 7 planes
            </div>
          </div>

          <div className="rounded border border-[#1d2028] bg-[#07080b] px-3 py-2">
            <div className="mb-1 flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#6b7280]">
              <span>Trend ({series.length} pts)</span>
              <span className="tabular-nums text-[#a1a7b3]">0–100</span>
            </div>
            <svg width="220" height="58" viewBox="0 0 300 76" className="block">
              <line x1="12" y1="14" x2="288" y2="14" stroke="#1d2028" strokeDasharray="3 3" strokeWidth="1" />
              <line x1="12" y1="40" x2="288" y2="40" stroke="#1d2028" strokeDasharray="3 3" strokeWidth="1" />
              <line x1="12" y1="66" x2="288" y2="66" stroke="#2c313d" strokeWidth="1" />
              {coords.length > 1 ? (
                <polyline
                  fill="none"
                  stroke={colorFor(scores.overallScore)}
                  strokeWidth="2"
                  points={polylinePoints}
                />
              ) : (
                <line
                  x1="12"
                  y1={coords[0]?.y ?? 14}
                  x2="288"
                  y2={coords[0]?.y ?? 14}
                  stroke={colorFor(scores.overallScore)}
                  strokeWidth="2"
                />
              )}
              {coords.length > 0 && (
                <circle
                  cx={coords[coords.length - 1].x}
                  cy={coords[coords.length - 1].y}
                  r="3"
                  fill={colorFor(scores.overallScore)}
                />
              )}
            </svg>
          </div>
        </div>

        {/* Compact Domain Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
              <tr>
                <th className="px-5 py-2.5">Security Plane</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5 w-44">Coverage Bar</th>
                <th className="px-5 py-2.5 text-right">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#161820]">
              {domains.map((d) => {
                const c = colorFor(d.val);
                return (
                  <tr key={d.key} className="hover:bg-[#111319]/60">
                    <td className="px-5 py-2.5 font-medium text-[#f4f5f7]">{d.label}</td>
                    <td className="px-4 py-2.5 font-mono-tech text-[11px]" style={{ color: c }}>
                      {statusTextFor(d.val)}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="h-1.5 w-full overflow-hidden rounded-sm bg-[#1d2028]">
                        <div
                          className="h-full transition-all duration-300"
                          style={{ width: `${d.val}%`, backgroundColor: c }}
                        />
                      </div>
                    </td>
                    <td
                      className="px-5 py-2.5 text-right font-mono-tech font-medium tabular-nums"
                      style={{ color: c }}
                    >
                      {d.val}/100
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Right: Score Attribution Ledger */}
      <div className="flex flex-col rounded-lg border border-[#1d2028] bg-[#0b0c10] lg:col-span-5">
        <div className="border-b border-[#1d2028] px-5 py-4">
          <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#6b7280]">
            Score Attribution Ledger
          </div>
          <p className="mt-1 text-xs text-[#a1a7b3]">
            Every deduction and recovery is bound to an observed finding, incident, or verification.
          </p>
        </div>

        <div className="max-h-[360px] flex-1 divide-y divide-[#161820] overflow-y-auto">
          {changes.length === 0 ? (
            <div className="p-5 text-xs text-[#6b7280]">
              No score changes recorded yet. Baseline starts at 100/100 until traffic, scans, or
              telemetry produce verified findings.
            </div>
          ) : (
            changes.map((c) => {
              const record = c as unknown as Record<string, unknown>;
              const delta = Number(record.delta ?? 0);
              const domain = String(record.domain ?? 'overall');
              const reason = String(record.reason ?? '');
              const createdAt = String(record.created_at ?? '');
              const prev = Number(record.previous_score ?? 0);
              const next = Number(record.new_score ?? 0);
              return (
                <div key={String(record.id)} className="px-5 py-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tech text-[11px] uppercase text-[#f4f5f7]">
                      {domain}
                    </span>
                    <span
                      className={`font-mono-tech text-xs font-medium tabular-nums ${
                        delta < 0 ? 'text-[#f87171]' : 'text-[#4ade80]'
                      }`}
                    >
                      {delta > 0 ? `+${delta}` : delta} ({prev} → {next})
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[#a1a7b3]">{reason}</p>
                  {createdAt && (
                    <div className="mt-1 font-mono-tech text-[10px] text-[#6b7280]">
                      {new Date(createdAt).toLocaleString()}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
