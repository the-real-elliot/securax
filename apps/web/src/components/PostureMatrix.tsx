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
    { key: 'cdn_edge', label: 'CDN & Edge Security', val: scores.cdnScore ?? 100 },
    { key: 'backend', label: 'Backend & Secrets', val: scores.backendScore },
    { key: 'database', label: 'Database Audit', val: scores.databaseScore },
    { key: 'ai_agent', label: 'AI Agent Security', val: scores.aiScore },
    { key: 'cloud', label: 'Cloud & Kubernetes', val: scores.cloudScore },
  ];

  const colorFor = (v: number) =>
    v >= 85 ? '#30a46c' : v >= 60 ? '#e5a93c' : '#e5484d';

  const points = (history.length > 0 ? history : [{ overall_score: scores.overallScore }]).map(
    (h, idx, arr) => {
      const x = arr.length === 1 ? 150 : (idx / (arr.length - 1)) * 280 + 10;
      const val = Number(h.overall_score ?? scores.overallScore);
      const y = 70 - (val / 100) * 56;
      return `${x},${y}`;
    }
  );

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-7">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#181d25] pb-4">
          <div>
            <div className="font-mono-tech text-[11px] uppercase tracking-[0.14em] text-[#667085]">
              REAL-TIME SECURITY POSTURE (7 INFRASTRUCTURE PLANES)
            </div>
            <div className="mt-1 flex items-baseline gap-2.5">
              <span
                className="font-mono-tech text-4xl font-semibold tracking-tight"
                style={{ color: colorFor(scores.overallScore) }}
              >
                {scores.overallScore}
              </span>
              <span className="font-mono-tech text-sm text-[#667085]">/ 100</span>
            </div>
            <p className="mt-1 text-xs text-[#98a2b3]">
              Evidence-grounded posture across all 7 infrastructure planes. Last computed{' '}
              <span className="font-mono-tech text-[#d0d7e2]">
                {new Date(scores.calculatedAt).toLocaleTimeString()}
              </span>
            </p>
          </div>

          <div className="rounded-lg border border-[#1d232d] bg-[#080a0e] px-3 py-2">
            <div className="mb-1 font-mono-tech text-[10px] uppercase tracking-wider text-[#667085]">
              POSTURE TREND
            </div>
            <svg width="200" height="54" viewBox="0 0 300 80" className="overflow-visible">
              <line x1="0" y1="70" x2="300" y2="70" stroke="#1d232d" strokeWidth="1" />
              <line
                x1="0"
                y1="14"
                x2="300"
                y2="14"
                stroke="#1d232d"
                strokeDasharray="3 3"
                strokeWidth="1"
              />
              <polyline
                fill="none"
                stroke={colorFor(scores.overallScore)}
                strokeWidth="2.5"
                points={points.join(' ')}
              />
            </svg>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
          {domains.map((d) => (
            <div
              key={d.key}
              className="rounded-lg border border-[#1a2029] bg-[#0f1319] p-3"
            >
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-[#d0d7e2]">{d.label}</span>
                <span
                  className="font-mono-tech font-semibold"
                  style={{ color: colorFor(d.val) }}
                >
                  {d.val}/100
                </span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#1a2029]">
                <div
                  className="h-full rounded-full transition-all duration-300"
                  style={{
                    width: `${d.val}%`,
                    backgroundColor: colorFor(d.val),
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-5">
        <div className="border-b border-[#181d25] pb-3">
          <div className="font-mono-tech text-[11px] uppercase tracking-[0.14em] text-[#667085]">
            SCORE ATTRIBUTION LEDGER
          </div>
          <p className="mt-1 text-xs text-[#98a2b3]">
            Exact evidence explaining every score change (zero fabricated metrics).
          </p>
        </div>

        <div className="mt-3 max-h-[340px] space-y-2.5 overflow-y-auto pr-1">
          {changes.length === 0 ? (
            <div className="rounded-lg border border-[#1a2029] bg-[#0f1319] p-4 text-xs text-[#98a2b3]">
              No posture score changes recorded yet. Baseline initialized at 100/100 pending live
              traffic, active scans, or telemetry events.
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
                <div
                  key={String(record.id)}
                  className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tech text-[11px] uppercase text-[#d0d7e2]">
                      {domain}
                    </span>
                    <span
                      className={`font-mono-tech text-xs font-semibold ${
                        delta < 0 ? 'text-[#e5484d]' : 'text-[#30a46c]'
                      }`}
                    >
                      {delta > 0 ? `+${delta}` : delta} pts ({prev} → {next})
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[#98a2b3]">{reason}</p>
                  <div className="mt-1 font-mono-tech text-[10px] text-[#667085]">
                    {createdAt ? new Date(createdAt).toLocaleString() : ''}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
