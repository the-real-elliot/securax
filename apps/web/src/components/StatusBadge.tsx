'use client';

import React from 'react';

export function DecisionBadge({ decision }: { decision: string }) {
  const styles: Record<string, string> = {
    ALLOW: 'border-[#22c55e]/35 bg-[#22c55e]/10 text-[#4ade80]',
    BLOCK: 'border-[#dc2626]/45 bg-[#dc2626]/15 text-[#f87171]',
    THROTTLE: 'border-[#d97706]/45 bg-[#d97706]/12 text-[#fbbf24]',
    CHALLENGE: 'border-[#d97706]/45 bg-[#d97706]/12 text-[#fbbf24]',
    REQUIRE_APPROVAL: 'border-[#dc2626]/40 bg-[#dc2626]/10 text-[#fca5a5]',
  };
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono-tech text-[10px] font-medium uppercase tracking-wide ${
        styles[decision] ?? 'border-[#2c313d] bg-[#14171f] text-[#a1a7b3]'
      }`}
    >
      {decision}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const styles: Record<string, string> = {
    critical: 'border-[#dc2626]/50 bg-[#dc2626]/15 text-[#f87171]',
    high: 'border-[#dc2626]/35 bg-[#dc2626]/10 text-[#fca5a5]',
    medium: 'border-[#d97706]/45 bg-[#d97706]/12 text-[#fbbf24]',
    low: 'border-[#2c313d] bg-[#14171f] text-[#a1a7b3]',
    info: 'border-[#1d2028] bg-[#101217] text-[#6b7280]',
  };
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono-tech text-[10px] font-medium uppercase tracking-wide ${
        styles[s] ?? styles.info
      }`}
    >
      {severity}
    </span>
  );
}

export function IntegrationBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    connected: 'border-[#22c55e]/35 bg-[#22c55e]/10 text-[#4ade80]',
    delivered: 'border-[#22c55e]/35 bg-[#22c55e]/10 text-[#4ade80]',
    pending_credentials: 'border-[#d97706]/40 bg-[#d97706]/10 text-[#fbbf24]',
    configured: 'border-[#2c313d] bg-[#14171f] text-[#a1a7b3]',
    degraded: 'border-[#dc2626]/45 bg-[#dc2626]/12 text-[#f87171]',
    failed: 'border-[#dc2626]/45 bg-[#dc2626]/12 text-[#f87171]',
    disabled: 'border-[#1d2028] bg-[#101217] text-[#6b7280]',
  };
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono-tech text-[10px] uppercase tracking-wide ${
        styles[status] ?? 'border-[#2c313d] bg-[#14171f] text-[#a1a7b3]'
      }`}
    >
      {status.replace(/_/g, ' ')}
    </span>
  );
}
