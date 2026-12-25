'use client';

import React from 'react';

export function DecisionBadge({ decision }: { decision: string }) {
  const styles: Record<string, string> = {
    ALLOW: 'border-[#30a46c]/40 bg-[#30a46c]/10 text-[#46c989]',
    BLOCK: 'border-[#e5484d]/50 bg-[#e5484d]/15 text-[#ff6b6f]',
    THROTTLE: 'border-[#e5a93c]/45 bg-[#e5a93c]/12 text-[#f0ba52]',
    CHALLENGE: 'border-[#e5a93c]/45 bg-[#e5a93c]/12 text-[#f0ba52]',
    REQUIRE_APPROVAL: 'border-[#e5484d]/40 bg-[#e5484d]/10 text-[#f38b8e]',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono-tech text-[10px] font-semibold uppercase tracking-wider ${
        styles[decision] ?? 'border-[#2b3341] bg-[#141820] text-[#98a2b3]'
      }`}
    >
      {decision}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const styles: Record<string, string> = {
    critical: 'border-[#e5484d]/55 bg-[#e5484d]/15 text-[#ff6b6f]',
    high: 'border-[#e5484d]/35 bg-[#e5484d]/10 text-[#f38b8e]',
    medium: 'border-[#e5a93c]/45 bg-[#e5a93c]/12 text-[#f0ba52]',
    low: 'border-[#2b3341] bg-[#161b23] text-[#98a2b3]',
    info: 'border-[#232a36] bg-[#11151c] text-[#667085]',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono-tech text-[10px] font-semibold uppercase tracking-wider ${
        styles[s] ?? styles.info
      }`}
    >
      {severity}
    </span>
  );
}

export function IntegrationBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    connected: 'border-[#30a46c]/40 bg-[#30a46c]/10 text-[#46c989]',
    delivered: 'border-[#30a46c]/40 bg-[#30a46c]/10 text-[#46c989]',
    pending_credentials: 'border-[#e5a93c]/40 bg-[#e5a93c]/10 text-[#f0ba52]',
    degraded: 'border-[#e5484d]/45 bg-[#e5484d]/12 text-[#ff6b6f]',
    failed: 'border-[#e5484d]/45 bg-[#e5484d]/12 text-[#ff6b6f]',
    disabled: 'border-[#2b3341] bg-[#141820] text-[#667085]',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono-tech text-[10px] uppercase tracking-wider ${
        styles[status] ?? 'border-[#2b3341] bg-[#141820] text-[#98a2b3]'
      }`}
    >
      {status.replace(/_/g, ' ')}
    </span>
  );
}
