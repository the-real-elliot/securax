'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  ArrowRight,
  BookOpen,
  Lock,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import { ArchitectureFlow } from '@/components/ArchitectureFlow';
import { SecuraxCompactBrand, SecuraxHeroBanner } from '@/components/SecuraxLogo';
import { apiFetch, getStoredToken, setStoredToken } from '@/lib/api';

export default function HomePage() {
  const router = useRouter();
  const [mode, setMode] = useState<'register' | 'login'>('register');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Register fields
  const [organizationName, setOrganizationName] = useState('');
  const [ownerName, setOwnerName] = useState('');
  const [ownerEmail, setOwnerEmail] = useState('');
  const [password, setPassword] = useState('');
  const [projectName, setProjectName] = useState('Production Edge');
  const [upstreamUrl, setUpstreamUrl] = useState('');

  // Login fields
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');

  useEffect(() => {
    if (getStoredToken(false)) {
      apiFetch('/api/v1/auth/me')
        .then(() => router.replace('/dashboard'))
        .catch(() => setStoredToken(null, false));
    }
  }, [router]);

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{
        token: string;
        initialApiKey?: { apiKey: string; signingSecret: string; keyPrefix: string };
      }>('/api/v1/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          organizationName,
          ownerName,
          ownerEmail,
          password,
          projectName: projectName || undefined,
          upstreamUrl: upstreamUrl.trim() ? upstreamUrl.trim() : null,
        }),
      });
      setStoredToken(res.token, false);
      if (res.initialApiKey) {
        window.sessionStorage.setItem('aegis_new_key', JSON.stringify(res.initialApiKey));
      }
      router.push('/dashboard');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{
        token: string;
        user: { role: string };
      }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email: loginEmail, password: loginPassword }),
      });
      if (res.user.role === 'platform_owner') {
        setStoredToken(res.token, true);
        router.push('/platform');
      } else {
        setStoredToken(res.token, false);
        router.push('/dashboard');
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#060709] text-[#eceff4] aegis-grid-bg">
      {/* Top Bar */}
      <header className="border-b border-[#191f28] bg-[#060709]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <SecuraxCompactBrand subtitle="CENTRAL SECURITY INFRASTRUCTURE API v2" />

          <nav className="flex flex-wrap items-center gap-2.5 text-xs sm:gap-4">
            <Link
              href="/docs"
              className="flex items-center gap-1.5 rounded border border-[#232a36] bg-[#0d1016] px-3 py-1.5 text-[#d0d7e2] transition hover:border-[#353f50]"
            >
              <BookOpen className="h-3.5 w-3.5" />
              API & SDK Docs
            </Link>
            <Link
              href="/platform"
              className="flex items-center gap-1.5 rounded border border-[#232a36] bg-[#0d1016] px-3 py-1.5 text-[#98a2b3] transition hover:border-[#e5484d]/40 hover:text-[#eceff4]"
            >
              <Lock className="h-3.5 w-3.5 text-[#e5484d]" />
              Platform Console
            </Link>
          </nav>
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl grid-cols-1 gap-8 px-6 py-10 lg:grid-cols-12">
        {/* Left: Brand Banner, Product Architecture & Capabilities */}
        <div className="space-y-6 lg:col-span-7">
          <SecuraxHeroBanner />
          <div>
            <div className="inline-flex items-center gap-2 rounded border border-[#232a36] bg-[#0c0f15] px-2.5 py-1 font-mono-tech text-[11px] text-[#98a2b3]">
              <Terminal className="h-3 w-3 text-[#e5484d]" />
              24/7 INLINE GATEWAY · ACTIVE SCANNER · AUTONOMOUS AI ANALYST
            </div>
            <h1 className="mt-4 text-3xl font-semibold tracking-tight text-[#eceff4] md:text-4xl">
              Autonomous AI security across your entire cloud, CDN, API, DB & AI stack.
            </h1>
            <p className="mt-3 max-w-2xl text-sm leading-relaxed text-[#98a2b3]">
              Intercept traffic inline, run 24/7 vulnerability scans & log audits, apply live virtual
              patches & code fixes, verify remediation from subsequent logs, export multi-sheet
              spreadsheets, and alert owners via SMS, WhatsApp, Email, Google Sheets, and Webhooks.
            </p>
          </div>

          <ArchitectureFlow />

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-lg border border-[#1d232d] bg-[#0b0d12] p-3.5">
              <div className="font-mono-tech text-[11px] text-[#e5484d]">01 / AUTO-SCAN & PATCH</div>
              <div className="mt-1 text-xs font-medium text-[#eceff4]">
                ALLOW · BLOCK · THROTTLE · CHALLENGE · REQUIRE_APPROVAL
              </div>
              <p className="mt-1 text-[11px] text-[#667085]">
                Auto-hardens HTTP headers, sanitizes CORS, blocks /.env, redacts leaked secrets.
              </p>
            </div>
            <div className="rounded-lg border border-[#1d232d] bg-[#0b0d12] p-3.5">
              <div className="font-mono-tech text-[11px] text-[#30a46c]">02 / 7 DOMAINS</div>
              <div className="mt-1 text-xs font-medium text-[#eceff4]">
                Website · API · CDN/Edge · Backend · DB · AI · Cloud
              </div>
              <p className="mt-1 text-[11px] text-[#667085]">
                Cache poisoning, origin bypass, BOLA, XXE/SSTI, prompt injection, K8s & IAM rules.
              </p>
            </div>
            <div className="rounded-lg border border-[#1d232d] bg-[#0b0d12] p-3.5">
              <div className="font-mono-tech text-[11px] text-[#e5a93c]">03 / 24/7 AUTOMATION</div>
              <div className="mt-1 text-xs font-medium text-[#eceff4]">
                XLSX · Sheets · SMS · WhatsApp · Email
              </div>
              <p className="mt-1 text-[11px] text-[#667085]">
                Continuous log verification, multi-tab Excel workbooks, instant owner escalation.
              </p>
            </div>
          </div>
        </div>

        {/* Right: Organization Registration / Sign-In Panel */}
        <div className="lg:col-span-5">
          <div className="rounded-xl border border-[#222934] bg-[#0b0d12] p-6">
            <div className="mb-5 flex rounded-lg border border-[#1d232d] bg-[#07090d] p-1">
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setError(null);
                }}
                className={`flex-1 rounded-md py-2 text-xs font-medium transition ${
                  mode === 'register'
                    ? 'bg-[#151a23] text-[#eceff4]'
                    : 'text-[#667085] hover:text-[#98a2b3]'
                }`}
              >
                Provision Organization
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                }}
                className={`flex-1 rounded-md py-2 text-xs font-medium transition ${
                  mode === 'login'
                    ? 'bg-[#151a23] text-[#eceff4]'
                    : 'text-[#667085] hover:text-[#98a2b3]'
                }`}
              >
                Sign In
              </button>
            </div>

            {error && (
              <div className="mb-4 rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-3.5 py-2.5 text-xs text-[#ff878a]">
                {error}
              </div>
            )}

            {mode === 'register' ? (
              <form onSubmit={handleRegister} className="space-y-3.5">
                <div>
                  <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                    Organization Name
                  </label>
                  <input
                    required
                    value={organizationName}
                    onChange={(e) => setOrganizationName(e.target.value)}
                    placeholder="Acme Infrastructure Inc."
                    className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                  />
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                      Administrator Name
                    </label>
                    <input
                      required
                      value={ownerName}
                      onChange={(e) => setOwnerName(e.target.value)}
                      placeholder="Alex Mercer"
                      className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                      Work Email
                    </label>
                    <input
                      required
                      type="email"
                      value={ownerEmail}
                      onChange={(e) => setOwnerEmail(e.target.value)}
                      placeholder="sec@acme.io"
                      className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                    Password (min 10 chars)
                  </label>
                  <input
                    required
                    minLength={10}
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                  />
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                      Initial Project
                    </label>
                    <input
                      value={projectName}
                      onChange={(e) => setProjectName(e.target.value)}
                      placeholder="Production Edge"
                      className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                      Upstream Backend URL (Optional)
                    </label>
                    <input
                      value={upstreamUrl}
                      onChange={(e) => setUpstreamUrl(e.target.value)}
                      placeholder="https://api.acme.io"
                      className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                    />
                  </div>
                </div>

                <button
                  disabled={loading}
                  type="submit"
                  className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg border border-[#e5484d]/60 bg-[#e5484d]/15 px-4 py-2.5 text-sm font-medium text-[#eceff4] transition hover:bg-[#e5484d]/25 disabled:opacity-50"
                >
                  {loading ? 'Provisioning Security Tenant...' : 'Create Organization & Issue API Key'}
                  <ArrowRight className="h-4 w-4" />
                </button>
                <p className="text-[11px] text-[#667085]">
                  Provisions an isolated tenant, default security policies, baseline 100/100 posture
                  record, and one central scoped API credential.
                </p>
              </form>
            ) : (
              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                    Email Address
                  </label>
                  <input
                    required
                    type="email"
                    value={loginEmail}
                    onChange={(e) => setLoginEmail(e.target.value)}
                    placeholder="operator@organization.io"
                    className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                    Password
                  </label>
                  <input
                    required
                    type="password"
                    value={loginPassword}
                    onChange={(e) => setLoginPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4] placeholder-[#475467] focus:border-[#e5484d]/60 focus:outline-none"
                  />
                </div>
                <button
                  disabled={loading}
                  type="submit"
                  className="flex w-full items-center justify-center gap-2 rounded-lg border border-[#2b3341] bg-[#151a23] px-4 py-2.5 text-sm font-medium text-[#eceff4] transition hover:border-[#e5484d]/50 disabled:opacity-50"
                >
                  {loading ? 'Authenticating...' : 'Sign In to Security Console'}
                  <ArrowRight className="h-4 w-4" />
                </button>
              </form>
            )}

            <div className="mt-6 border-t border-[#181d25] pt-4 text-xs text-[#667085]">
              <div className="flex items-center gap-2 text-[#98a2b3]">
                <Server className="h-3.5 w-3.5" />
                <span>Unified API Namespace:</span>
                <code className="font-mono-tech text-[#eceff4]">/api/v1/*</code>
              </div>
              <div className="mt-1.5 flex items-center gap-2 text-[#98a2b3]">
                <Shield className="h-3.5 w-3.5" />
                <span>Inline Reverse Proxy:</span>
                <code className="font-mono-tech text-[#eceff4]">/gateway/:projectSlug/*</code>
              </div>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
