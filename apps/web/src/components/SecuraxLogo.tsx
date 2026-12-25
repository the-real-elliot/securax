'use client';

import React from 'react';

export function SecuraxLogo({
  size = 'nav',
  className = '',
}: {
  size?: 'nav' | 'footer' | 'hero';
  className?: string;
}) {
  const heightClass =
    size === 'hero'
      ? 'h-24 w-auto sm:h-32'
      : size === 'footer'
        ? 'h-12 w-auto sm:h-14'
        : 'h-9 w-auto sm:h-10';

  return (
    <img
      src="/brand/securax-full.png"
      alt="SECURAX — Autonomous AI Security Analyst"
      width={910}
      height={380}
      className={`block shrink-0 select-none object-contain ${heightClass} ${className}`}
    />
  );
}

export function SecuraxEmblem({
  size = 'md',
  className = '',
}: {
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}) {
  const dims =
    size === 'sm' ? 'h-6 w-6' : size === 'lg' ? 'h-10 w-10' : 'h-8 w-8';

  return (
    <img
      src="/brand/securax-icon.png"
      alt="SECURAX"
      width={308}
      height={308}
      className={`block shrink-0 select-none rounded object-contain ${dims} ${className}`}
    />
  );
}

export function SecuraxCompactBrand({
  subtitle,
  collapsed = false,
}: {
  subtitle?: string;
  collapsed?: boolean;
}) {
  return (
    <div className="flex min-w-0 items-center gap-3">
      <SecuraxEmblem size="md" className="border border-[#1d2028] bg-[#040406] p-0.5" />
      {!collapsed && (
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold tracking-tight text-[#f4f5f7]">
            SECURAX
          </div>
          <div className="truncate font-mono-tech text-[10px] tracking-[0.06em] text-[#a1a7b3]">
            {subtitle ?? 'AUTONOMOUS AI SECURITY ANALYST'}
          </div>
        </div>
      )}
    </div>
  );
}
