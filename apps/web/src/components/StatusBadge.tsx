'use client';

import React from 'react';

export function DecisionBadge({ decision }: { decision: string }) {
  const styles: Record<string, string> = {
    ALLOW: 'border-[#72a58b]/40 bg-[#72a58b]/12 text-[#8cbca3]',
    BLOCK: 'border-[#b94a55]/45 bg-[#b94a55]/14 text-[#d9808a]',
    THROTTLE: 'border-[#b98a55]/45 bg-[#b98a55]/12 text-[#d4a872]',
    CHALLENGE: 'border-[#7b9fb6]/45 bg-[#7b9fb6]/12 text-[#9ab9cd]',
    REQUIRE_APPROVAL: 'border-[#b94a55]/40 bg-[#b94a55]/10 text-[#e09ca4]',
  };
  return (
    <span
      className={`inline-flex shrink-0 items-center whitespace-nowrap rounded-sm border px-1.5 py-0.5 font-mono-tech text-[10px] font-medium uppercase tracking-wide ${
        styles[decision] ?? 'border-[#323c49] bg-[#171c23] text-[#a9b0ba]'
      }`}
    >
      {decision}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const styles: Record<string, string> = {
    critical: 'border-[#b94a55]/55 bg-[#b94a55]/16 text-[#e09199]',
    high: 'border-[#b94a55]/40 bg-[#b94a55]/10 text-[#d9808a]',
    medium: 'border-[#b98a55]/45 bg-[#b98a55]/12 text-[#d4a872]',
    low: 'border-[#7b9fb6]/35 bg-[#7b9fb6]/10 text-[#9ab9cd]',
    info: 'border-[#222a34] bg-[#10141a] text-[#737d8a]',
  };
  return (
    <span
      className={`inline-flex shrink-0 items-center whitespace-nowrap rounded-sm border px-1.5 py-0.5 font-mono-tech text-[10px] font-medium uppercase tracking-wide ${
        styles[s] ?? styles.info
      }`}
    >
      {severity}
    </span>
  );
}

export function IntegrationBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    connected: 'border-[#72a58b]/40 bg-[#72a58b]/12 text-[#8cbca3]',
    delivered: 'border-[#72a58b]/40 bg-[#72a58b]/12 text-[#8cbca3]',
    completed: 'border-[#72a58b]/40 bg-[#72a58b]/12 text-[#8cbca3]',
    pending_credentials: 'border-[#b98a55]/40 bg-[#b98a55]/10 text-[#d4a872]',
    queued: 'border-[#7b9fb6]/40 bg-[#7b9fb6]/10 text-[#9ab9cd]',
    running: 'border-[#7b9fb6]/45 bg-[#7b9fb6]/14 text-[#9ab9cd]',
    configured: 'border-[#323c49] bg-[#171c23] text-[#a9b0ba]',
    degraded: 'border-[#b94a55]/45 bg-[#b94a55]/12 text-[#d9808a]',
    failed: 'border-[#b94a55]/45 bg-[#b94a55]/14 text-[#e09199]',
    disabled: 'border-[#222a34] bg-[#0b0e12] text-[#737d8a]',
  };
  return (
    <span
      className={`inline-flex shrink-0 items-center whitespace-nowrap rounded-sm border px-1.5 py-0.5 font-mono-tech text-[10px] uppercase tracking-wide ${
        styles[status] ?? 'border-[#323c49] bg-[#171c23] text-[#a9b0ba]'
      }`}
    >
      {status.replace(/_/g, ' ')}
    </span>
  );
}
