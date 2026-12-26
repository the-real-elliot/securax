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
    <header className="sticky top-0 z-40 border-b border-[#222a34] bg-[#07090c]/90">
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
                  ? 'text-[#edf0f4]'
                  : 'text-[#a9b0ba] hover:text-[#edf0f4]'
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
            className="whitespace-nowrap rounded border border-[#222a34] bg-[#10141a] px-3 py-1.5 text-xs font-medium text-[#a9b0ba] transition-colors hover:border-[#323c49] hover:text-[#edf0f4]"
          >
            Platform Admin
          </Link>
          {hasSession ? (
            <Link
              href="/dashboard"
              className="whitespace-nowrap rounded border border-[#b94a55] bg-[#b94a55] px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-[#702f39]"
            >
              Open Console
            </Link>
          ) : (
            <>
              <Link
                href="/login?mode=login"
                className={`whitespace-nowrap rounded border px-3 py-1.5 text-xs font-medium transition-colors ${
                  active === 'login'
                    ? 'border-[#323c49] bg-[#1e242d] text-[#edf0f4]'
                    : 'border-[#323c49] bg-[#10141a] text-[#edf0f4] hover:bg-[#14171f]'
                }`}
              >
                Sign In
              </Link>
              <Link
                href="/login?mode=register"
                className="whitespace-nowrap rounded border border-[#b94a55] bg-[#b94a55] px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-[#702f39]"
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
          className="inline-flex shrink-0 items-center justify-center rounded border border-[#323c49] bg-[#10141a] p-2 text-[#edf0f4] lg:hidden"
        >
          {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </button>
      </div>

      {/* Mobile / Tablet Drawer */}
      {mobileOpen && (
        <div className="border-t border-[#222a34] bg-[#0b0e12] px-4 py-4 lg:hidden">
          <nav className="flex flex-col space-y-2.5" aria-label="Mobile Navigation">
            {navLinks.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className="rounded px-2 py-1.5 text-sm font-medium text-[#d1d5db] hover:bg-[#171c23] hover:text-white"
              >
                {item.label}
              </Link>
            ))}
            <div className="my-2 border-t border-[#222a34]" />
            <Link
              href="/platform"
              onClick={() => setMobileOpen(false)}
              className="rounded border border-[#222a34] bg-[#10141a] px-3 py-2 text-center text-xs font-medium text-[#a9b0ba]"
            >
              Platform Admin Console
            </Link>
            {hasSession ? (
              <Link
                href="/dashboard"
                onClick={() => setMobileOpen(false)}
                className="rounded border border-[#b94a55] bg-[#b94a55] px-3 py-2 text-center text-xs font-medium text-white"
              >
                Open Security Console
              </Link>
            ) : (
              <div className="grid grid-cols-2 gap-2">
                <Link
                  href="/login?mode=login"
                  onClick={() => setMobileOpen(false)}
                  className="rounded border border-[#323c49] bg-[#10141a] px-3 py-2 text-center text-xs font-medium text-[#edf0f4]"
                >
                  Sign In
                </Link>
                <Link
                  href="/login?mode=register"
                  onClick={() => setMobileOpen(false)}
                  className="rounded border border-[#b94a55] bg-[#b94a55] px-3 py-2 text-center text-xs font-medium text-white"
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
