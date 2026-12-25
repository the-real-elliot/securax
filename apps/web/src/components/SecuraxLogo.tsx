'use client';

import React from 'react';

export function SecuraxCompactBrand({ subtitle }: { subtitle?: string }) {
  return (
    <div className="flex items-center gap-3">
      <img
        src="/brand/securax-icon.png"
        alt="SECURAX"
        className="h-9 w-9 rounded-md border border-[#242b36] bg-[#060709] object-contain p-0.5"
      />
      <div>
        <div className="flex items-center gap-1.5">
          <span className="font-mono-tech text-sm font-bold tracking-[0.16em] text-[#eceff4]">
            SECURA<span className="text-[#e5484d]">X</span>
          </span>
          <span className="font-mono-tech text-[9px] text-[#667085]">™</span>
        </div>
        <div className="font-mono-tech text-[10px] tracking-wider text-[#667085]">
          {subtitle ?? 'AUTONOMOUS AI SECURITY ANALYST'}
        </div>
      </div>
    </div>
  );
}

export function SecuraxHeroBanner({ className = '' }: { className?: string }) {
  return (
    <div
      className={`overflow-hidden rounded-xl border border-[#1d232d] bg-[#060709] p-3 ${className}`}
    >
      <img
        src="/brand/securax-full.png"
        alt="SECURAX — Autonomous AI Security Analyst: Detect, Investigate, Protect, Remediate"
        className="mx-auto h-auto max-h-44 w-full max-w-2xl object-contain"
      />
    </div>
  );
}
