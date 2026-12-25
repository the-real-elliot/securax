'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { Menu, X } from 'lucide-react';
import { SecuraxLogo } from '@/components/SecuraxLogo';
import { getStoredToken } from '@/lib/api';

export function SiteHeader({ active }: { active?: 'home' | 'docs' | 'login' }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [hasSession, setHasSession] = useState(false);

  useEffect(() => {
    setHasSession(Boolean(getStoredToken(false)));
  }, []);

  const navLinks = [
    { href: '/#architecture', label: 'Architecture' },
    { href: '/#capabilities', label: 'Capabilities' },
    { href: '/#workflow', label: 'Workflow' },
    { href: '/#integrations', label: 'Integrations' },
    { href: '/docs', label: 'Documentation', isActive: active === 'docs' },
  ];

  return (
    <header className="sticky top-0 z-40 border-b border-[#1d2028] bg-[#040406]">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
        <Link
          href="/"
          aria-label="SECURAX Home"
          className="flex shrink-0 items-center rounded py-1 focus-visible:outline-none"
        >
          <SecuraxLogo size="nav" />
        </Link>

        {/* Desktop Navigation */}
        <nav className="hidden items-center gap-6 lg:flex" aria-label="Primary Navigation">
          {navLinks.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className={`whitespace-nowrap text-xs font-medium transition-colors ${
                item.isActive
                  ? 'text-[#f4f5f7]'
                  : 'text-[#a1a7b3] hover:text-[#f4f5f7]'
              }`}
            >
              {item.label}
            </Link>
          ))}
        </nav>

        {/* Desktop Auth Actions */}
        <div className="hidden shrink-0 items-center gap-2.5 lg:flex">
          <Link
            href="/platform"
            className="whitespace-nowrap rounded border border-[#1d2028] bg-[#0b0c10] px-3 py-1.5 text-xs font-medium text-[#a1a7b3] transition-colors hover:border-[#2c313d] hover:text-[#f4f5f7]"
          >
            Platform Admin
          </Link>
          {hasSession ? (
            <Link
              href="/dashboard"
              className="whitespace-nowrap rounded border border-[#dc2626] bg-[#dc2626] px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-[#b91c1c]"
            >
              Open Console
            </Link>
          ) : (
            <>
              <Link
                href="/login?mode=login"
                className={`whitespace-nowrap rounded border px-3 py-1.5 text-xs font-medium transition-colors ${
                  active === 'login'
                    ? 'border-[#2c313d] bg-[#171a22] text-[#f4f5f7]'
                    : 'border-[#2c313d] bg-[#0b0c10] text-[#f4f5f7] hover:bg-[#14171f]'
                }`}
              >
                Sign In
              </Link>
              <Link
                href="/login?mode=register"
                className="whitespace-nowrap rounded border border-[#dc2626] bg-[#dc2626] px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-[#b91c1c]"
              >
                Provision Tenant
              </Link>
            </>
          )}
        </div>

        {/* Mobile / Tablet Hamburger */}
        <button
          type="button"
          aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
          aria-expanded={mobileOpen}
          onClick={() => setMobileOpen((prev) => !prev)}
          className="inline-flex shrink-0 items-center justify-center rounded border border-[#2c313d] bg-[#0b0c10] p-2 text-[#f4f5f7] lg:hidden"
        >
          {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </button>
      </div>

      {/* Mobile / Tablet Drawer */}
      {mobileOpen && (
        <div className="border-t border-[#1d2028] bg-[#08090c] px-4 py-4 lg:hidden">
          <nav className="flex flex-col space-y-2.5" aria-label="Mobile Navigation">
            {navLinks.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className="rounded px-2 py-1.5 text-sm font-medium text-[#d1d5db] hover:bg-[#111319] hover:text-white"
              >
                {item.label}
              </Link>
            ))}
            <div className="my-2 border-t border-[#1d2028]" />
            <Link
              href="/platform"
              onClick={() => setMobileOpen(false)}
              className="rounded border border-[#1d2028] bg-[#0b0c10] px-3 py-2 text-center text-xs font-medium text-[#a1a7b3]"
            >
              Platform Admin Console
            </Link>
            {hasSession ? (
              <Link
                href="/dashboard"
                onClick={() => setMobileOpen(false)}
                className="rounded border border-[#dc2626] bg-[#dc2626] px-3 py-2 text-center text-xs font-medium text-white"
              >
                Open Security Console
              </Link>
            ) : (
              <div className="grid grid-cols-2 gap-2">
                <Link
                  href="/login?mode=login"
                  onClick={() => setMobileOpen(false)}
                  className="rounded border border-[#2c313d] bg-[#0b0c10] px-3 py-2 text-center text-xs font-medium text-[#f4f5f7]"
                >
                  Sign In
                </Link>
                <Link
                  href="/login?mode=register"
                  onClick={() => setMobileOpen(false)}
                  className="rounded border border-[#dc2626] bg-[#dc2626] px-3 py-2 text-center text-xs font-medium text-white"
                >
                  Provision Tenant
                </Link>
              </div>
            )}
          </nav>
        </div>
      )}
    </header>
  );
}
