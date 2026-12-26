'use client';

import React from 'react';
import { SecuraxEmblem } from '@/components/SecuraxLogo';

export interface ArchitectureTelemetryStats {
  gatewayTotal: number;
  gatewayEnforced: number;
  telemetryEvents: number;
  openIncidents: number;
  activeRestrictions: number;
  operatingMode: string;
  overallScore: number;
  scansCompleted?: number;
  monitor24x7?: boolean;
}

export function ArchitectureFlow({ stats }: { stats?: ArchitectureTelemetryStats }) {
  const ingressSources = [
    'Websites',
    'REST & GraphQL APIs',
    'CDN & Edge',
    'Backends & Auth',
    'Databases',
    'Cloud & K8s',
    'AI Agents',
  ];

  return (
    <div className="rounded-lg border border-[#222a34] bg-[#10141a]">
      {/* Header strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222a34] bg-[#171c23] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-sm bg-[#b94a55]" />
          <span className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#edf0f4]">
            Central Security API Topology
          </span>
        </div>
        {stats ? (
          <div className="flex flex-wrap items-center gap-4 font-mono-tech text-[11px] text-[#a9b0ba] tabular-nums">
            <span>
              24/7 Watch:{' '}
              <strong className={stats.monitor24x7 ? 'text-[#8cbca3]' : 'text-[#737d8a]'}>
                {stats.monitor24x7 ? 'Active' : 'Paused'}
              </strong>
            </span>
            <span>
              Mode:{' '}
              <strong className="text-[#edf0f4]">{stats.operatingMode}</strong>
            </span>
          </div>
        ) : (
          <span className="font-mono-tech text-[11px] text-[#737d8a]">
            /api/v1/* + /gateway/:projectSlug/*
          </span>
        )}
      </div>

      <div className="space-y-3 p-4 sm:p-5">
        {/* Layer 1: Protected Infrastructure */}
        <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
              01 · Monitored Infrastructure Planes
            </span>
            <span className="font-mono-tech text-[10px] text-[#a9b0ba]">7 Security Domains</span>
          </div>
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 lg:grid-cols-7">
            {ingressSources.map((src) => (
              <div
                key={src}
                className="rounded border border-[#222a34] bg-[#10141a] px-2 py-1.5 text-center font-mono-tech text-[11px] text-[#d1d5db]"
              >
                {src}
              </div>
            ))}
          </div>
        </div>

        {/* Connector */}
        <div className="grid grid-cols-2 gap-3 px-6">
          <div className="flex justify-center">
            <div className="h-3 w-px bg-[#323c49]" />
          </div>
          <div className="flex justify-center">
            <div className="h-3 w-px bg-[#323c49]" />
          </div>
        </div>

        {/* Layer 2: Dual Ingestion Planes */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[#edf0f4]">
                Active Inline Reverse Proxy
              </span>
              {stats ? (
                <span className="font-mono-tech text-[11px] text-[#a9b0ba] tabular-nums">
                  {stats.gatewayTotal} req · {stats.gatewayEnforced} enforced
                </span>
              ) : (
                <code className="font-mono-tech text-[10px] text-[#cf6670]">
                  /gateway/:slug/*
                </code>
              )}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#a9b0ba]">
              Canonicalizes paths, strips spoofed identity headers, signs X-Aegis-Context, redacts
              response secrets, and applies live virtual patches.
            </p>
          </div>

          <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[#edf0f4]">
                Telemetry, OTLP &amp; Active Scanner
              </span>
              {stats ? (
                <span className="font-mono-tech text-[11px] text-[#a9b0ba] tabular-nums">
                  {stats.telemetryEvents} events · {stats.scansCompleted ?? 0} scans
                </span>
              ) : (
                <code className="font-mono-tech text-[10px] text-[#a9b0ba]">
                  /api/v1/telemetry/*
                </code>
              )}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#a9b0ba]">
              Ingests normalized events and OpenTelemetry OTLP/JSON spans alongside SSRF-guarded
              HTTP header, CORS, cache, and asset audits.
            </p>
          </div>
        </div>

        {/* Connector */}
        <div className="flex justify-center">
          <div className="h-3 w-px bg-[#b94a55]/60" />
        </div>

        {/* Layer 3: Central Detection & AI Security Analyst */}
        <div className="rounded border border-[#b94a55]/40 bg-[#140e12] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <SecuraxEmblem size="sm" className="border border-[#323c49] bg-[#07090c] p-0.5" />
              <div>
                <div className="text-xs font-semibold text-[#edf0f4]">
                  Central AI Security Analyst &amp; Detection Engine
                </div>
                <div className="font-mono-tech text-[11px] text-[#a9b0ba]">
                  80 versioned rules · 6 behavioral models · 15-minute kill-chain correlation ·
                  zero-approval auto-block
                </div>
              </div>
            </div>

            {stats && (
              <div className="flex flex-wrap items-center gap-4 font-mono-tech text-[11px] tabular-nums">
                <span className="text-[#a9b0ba]">
                  Open Incidents:{' '}
                  <strong className={stats.openIncidents > 0 ? 'text-[#d9808a]' : 'text-[#8cbca3]'}>
                    {stats.openIncidents}
                  </strong>
                </span>
                <span className="text-[#a9b0ba]">
                  Active Blocks: <strong className="text-[#edf0f4]">{stats.activeRestrictions}</strong>
                </span>
                <span className="text-[#a9b0ba]">
                  Score:{' '}
                  <strong
                    className={
                      stats.overallScore >= 85
                        ? 'text-[#8cbca3]'
                        : stats.overallScore >= 60
                          ? 'text-[#d4a872]'
                          : 'text-[#d9808a]'
                    }
                  >
                    {stats.overallScore}/100
                  </strong>
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Connector */}
        <div className="flex justify-center">
          <div className="h-3 w-px bg-[#323c49]" />
        </div>

        {/* Layer 4: Enforcement & Reporting */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="rounded border border-[#222a34] bg-[#0b0e12] px-3.5 py-2.5">
            <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
              Deterministic Policy Actions
            </div>
            <div className="mt-1 font-mono-tech text-xs text-[#d1d5db]">
              ALLOW · BLOCK · THROTTLE · CHALLENGE · REQUIRE_APPROVAL
            </div>
          </div>
          <div className="rounded border border-[#222a34] bg-[#0b0e12] px-3.5 py-2.5">
            <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
              Verified Reports &amp; Escalations
            </div>
            <div className="mt-1 text-xs text-[#d1d5db]">
              XLSX, CSV, Markdown, JSON, Google Sheets, Email, WhatsApp, SMS, Slack, Teams, Webhooks
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
