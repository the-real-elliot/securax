'use client';

import React from 'react';
import Link from 'next/link';
import { SecuraxLogo } from '@/components/SecuraxLogo';

export function SiteFooter() {
  return (
    <footer className="border-t border-[#222a34] bg-[#07090c]">
      <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6">
        <div className="grid grid-cols-1 gap-8 md:grid-cols-12">
          <div className="space-y-3 md:col-span-5">
            <Link href="/" className="inline-block">
              <SecuraxLogo size="footer" />
            </Link>
            <div className="space-y-1 pt-1">
              <div className="font-mono-tech text-[11px] font-medium tracking-[0.14em] text-[#edf0f4]">
                DETECT. INVESTIGATE. PROTECT. RESPOND.
              </div>
            </div>
            <p className="max-w-sm text-xs leading-relaxed text-[#737d8a]">
              An intelligent security platform that helps organizations detect threats, investigate
              suspicious activity, protect digital infrastructure, and respond to security
              incidents.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-6 sm:grid-cols-3 md:col-span-7">
            <div>
              <div className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#737d8a]">
                Platform
              </div>
              <ul className="mt-3 space-y-2 text-xs text-[#a9b0ba]">
                <li>
                  <Link href="/#product" className="hover:text-white">
                    Product Overview
                  </Link>
                </li>
                <li>
                  <Link href="/#capabilities" className="hover:text-white">
                    Capabilities
                  </Link>
                </li>
                <li>
                  <Link href="/#solutions" className="hover:text-white">
                    Solutions
                  </Link>
                </li>
                <li>
                  <Link href="/#security" className="hover:text-white">
                    Security &amp; Governance
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <div className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#737d8a]">
                Resources
              </div>
              <ul className="mt-3 space-y-2 text-xs text-[#a9b0ba]">
                <li>
                  <Link href="/docs" className="hover:text-white">
                    Documentation
                  </Link>
                </li>
                <li>
                  <Link href="/docs#getting-started" className="hover:text-white">
                    Getting Started
                  </Link>
                </li>
                <li>
                  <Link href="/docs#onboarding" className="hover:text-white">
                    Customer Onboarding
                  </Link>
                </li>
                <li>
                  <Link href="/docs#security-privacy" className="hover:text-white">
                    Security &amp; Privacy
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <div className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#737d8a]">
                Workspace
              </div>
              <ul className="mt-3 space-y-2 text-xs text-[#a9b0ba]">
                <li>
                  <Link href="/login?mode=login" className="hover:text-white">
                    Sign In
                  </Link>
                </li>
                <li>
                  <Link href="/login?mode=register" className="hover:text-white">
                    Get Started
                  </Link>
                </li>
                <li>
                  <Link href="/dashboard" className="hover:text-white">
                    Security Console
                  </Link>
                </li>
              </ul>
            </div>
          </div>
        </div>

        <div className="mt-10 flex flex-wrap items-center justify-between gap-3 border-t border-[#222a34] pt-6 font-mono-tech text-[11px] text-[#737d8a]">
          <span>SECURAX · Enterprise Security Platform</span>
          <span>DETECT. INVESTIGATE. PROTECT. RESPOND.</span>
        </div>
      </div>
    </footer>
  );
}
