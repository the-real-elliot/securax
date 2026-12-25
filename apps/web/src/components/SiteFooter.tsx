'use client';

import React from 'react';
import Link from 'next/link';
import { SecuraxLogo } from '@/components/SecuraxLogo';

export function SiteFooter() {
  return (
    <footer className="border-t border-[#1d2028] bg-[#040406]">
      <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6">
        <div className="grid grid-cols-1 gap-8 md:grid-cols-12">
          <div className="space-y-3 md:col-span-5">
            <Link href="/" className="inline-block">
              <SecuraxLogo size="footer" />
            </Link>
            <div className="space-y-1 pt-1">
              <div className="font-mono-tech text-xs font-medium tracking-[0.08em] text-[#f4f5f7]">
                AUTONOMOUS AI SECURITY ANALYST
              </div>
              <div className="font-mono-tech text-[11px] tracking-[0.12em] text-[#a1a7b3]">
                DETECT. INVESTIGATE. PROTECT. REMEDIATE.
              </div>
            </div>
            <p className="max-w-sm text-xs leading-relaxed text-[#6b7280]">
              Unified inline security gateway, continuous telemetry ingestion, multi-domain threat
              detection, and verified remediation infrastructure.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-6 sm:grid-cols-3 md:col-span-7">
            <div>
              <div className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#6b7280]">
                Platform
              </div>
              <ul className="mt-3 space-y-2 text-xs text-[#a1a7b3]">
                <li>
                  <Link href="/#architecture" className="hover:text-white">
                    API Architecture
                  </Link>
                </li>
                <li>
                  <Link href="/#gateway" className="hover:text-white">
                    Inline Reverse Proxy
                  </Link>
                </li>
                <li>
                  <Link href="/#telemetry" className="hover:text-white">
                    Passive Log Monitoring
                  </Link>
                </li>
                <li>
                  <Link href="/#capabilities" className="hover:text-white">
                    Detection Matrix
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <div className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#6b7280]">
                Developers
              </div>
              <ul className="mt-3 space-y-2 text-xs text-[#a1a7b3]">
                <li>
                  <Link href="/docs" className="hover:text-white">
                    API &amp; SDK Reference
                  </Link>
                </li>
                <li>
                  <Link href="/docs#typescript-sdk" className="hover:text-white">
                    TypeScript SDK
                  </Link>
                </li>
                <li>
                  <Link href="/docs#nginx-proxy" className="hover:text-white">
                    NGINX Reverse Proxy
                  </Link>
                </li>
                <li>
                  <Link href="/docs#python-otlp" className="hover:text-white">
                    Python &amp; OTLP Adapter
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <div className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#6b7280]">
                Consoles
              </div>
              <ul className="mt-3 space-y-2 text-xs text-[#a1a7b3]">
                <li>
                  <Link href="/login?mode=login" className="hover:text-white">
                    Customer Sign In
                  </Link>
                </li>
                <li>
                  <Link href="/login?mode=register" className="hover:text-white">
                    Provision Organization
                  </Link>
                </li>
                <li>
                  <Link href="/dashboard" className="hover:text-white">
                    Security Operations Console
                  </Link>
                </li>
                <li>
                  <Link href="/platform" className="hover:text-white">
                    Platform Owner Console
                  </Link>
                </li>
              </ul>
            </div>
          </div>
        </div>

        <div className="mt-10 flex flex-wrap items-center justify-between gap-3 border-t border-[#1d2028] pt-6 font-mono-tech text-[11px] text-[#6b7280]">
          <span>SECURAX Security Infrastructure API v2</span>
          <span>API: /api/v1/* · Proxy: /gateway/:projectSlug/*</span>
        </div>
      </div>
    </footer>
  );
}
