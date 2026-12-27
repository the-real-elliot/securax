'use client';

import React, { Suspense, useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { ArrowRight, Eye, EyeOff, Lock, ShieldCheck } from 'lucide-react';
import { SecuraxLogo } from '@/components/SecuraxLogo';
import { SiteFooter } from '@/components/SiteFooter';
import { SiteHeader } from '@/components/SiteHeader';
import { apiFetch, getStoredToken, setStoredToken } from '@/lib/api';

function LoginView() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const initialMode = searchParams.get('mode') === 'register' ? 'register' : 'login';

  const [mode, setMode] = useState<'register' | 'login'>(initialMode);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Register fields
  const [organizationName, setOrganizationName] = useState('');
  const [ownerName, setOwnerName] = useState('');
  const [ownerEmail, setOwnerEmail] = useState('');
  const [password, setPassword] = useState('');
  const [projectName, setProjectName] = useState('Production Environment');
  const [upstreamUrl, setUpstreamUrl] = useState('');

  // Login fields
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [showPass, setShowPass] = useState(false);

  useEffect(() => {
    const paramMode = searchParams.get('mode');
    if (paramMode === 'register' || paramMode === 'login') {
      setMode(paramMode);
    }
  }, [searchParams]);

  useEffect(() => {
    if (getStoredToken(false)) {
      apiFetch<{ user?: { role: string } }>('/api/v1/auth/me')
        .then((res) => {
          if (res.user?.role === 'platform_owner') {
            router.replace('/platform');
          } else {
            router.replace('/dashboard');
          }
        })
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
    <div className="flex min-h-screen flex-col bg-[#07090c] text-[#edf0f4]">
      <SiteHeader active="login" />

      <main className="mx-auto flex w-full max-w-6xl flex-1 items-center px-4 py-12 sm:px-6">
        <div className="grid w-full grid-cols-1 gap-8 lg:grid-cols-12">
          {/* Brand & Workspace Context */}
          <div className="flex flex-col justify-between rounded-lg border border-[#222a34] bg-[#0b0e12] p-6 sm:p-8 lg:col-span-5">
            <div className="space-y-6">
              <SecuraxLogo size="footer" />

              <div>
                <div className="font-mono-tech text-[11px] uppercase tracking-[0.12em] text-[#cf6670]">
                  SECURAX SECURITY WORKSPACE
                </div>
                <h1 className="mt-2 text-2xl font-semibold tracking-tight text-[#edf0f4]">
                  {mode === 'register'
                    ? 'Create your organization workspace'
                    : 'Sign in to your security console'}
                </h1>
                <p className="mt-2 text-xs leading-relaxed text-[#a9b0ba]">
                  Manage protected environments, review threat investigations, track security
                  posture, and coordinate incident response from a dedicated, isolated workspace.
                </p>
              </div>

              <div className="space-y-3 border-t border-[#222a34] pt-5 text-xs text-[#d1d5db]">
                <div className="flex items-start gap-2.5">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#72a58b]" />
                  <span>
                    Strict organization isolation with role-based access controls and full audit
                    accountability.
                  </span>
                </div>
                <div className="flex items-start gap-2.5">
                  <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#b94a55]" />
                  <span>
                    Configurable response policies let your security team balance protection and
                    operator oversight.
                  </span>
                </div>
              </div>
            </div>

            <div className="mt-8 border-t border-[#222a34] pt-4 font-mono-tech text-[11px] tracking-[0.12em] text-[#737d8a]">
              DETECT. INVESTIGATE. PROTECT. RESPOND.
            </div>
          </div>

          {/* Auth Form Panel */}
          <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-6 sm:p-8 lg:col-span-7">
            <div className="mb-6 flex rounded border border-[#222a34] bg-[#07090c] p-1">
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                }}
                className={`flex-1 rounded py-2 text-xs font-medium transition-colors ${
                  mode === 'login'
                    ? 'bg-[#1e242d] text-[#edf0f4]'
                    : 'text-[#737d8a] hover:text-[#a9b0ba]'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setError(null);
                }}
                className={`flex-1 rounded py-2 text-xs font-medium transition-colors ${
                  mode === 'register'
                    ? 'bg-[#1e242d] text-[#edf0f4]'
                    : 'text-[#737d8a] hover:text-[#a9b0ba]'
                }`}
              >
                Get Started
              </button>
            </div>

            {error && (
              <div className="mb-5 rounded border border-[#b94a55]/50 bg-[#b94a55]/10 px-3.5 py-2.5 text-xs text-[#fca5a5]">
                {error}
              </div>
            )}

            {mode === 'register' ? (
              <form onSubmit={handleRegister} className="space-y-4">
                <div>
                  <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                    Organization Name
                  </label>
                  <input
                    required
                    value={organizationName}
                    onChange={(e) => setOrganizationName(e.target.value)}
                    placeholder="Acme Corporation"
                    className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                  />
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                      Full Name
                    </label>
                    <input
                      required
                      value={ownerName}
                      onChange={(e) => setOwnerName(e.target.value)}
                      placeholder="Alex Mercer"
                      className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                      Work Email
                    </label>
                    <input
                      required
                      type="email"
                      value={ownerEmail}
                      onChange={(e) => setOwnerEmail(e.target.value)}
                      placeholder="security@company.com"
                      className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                    Password (minimum 10 characters)
                  </label>
                  <div className="relative flex items-center">
                    <input
                      required
                      minLength={10}
                      type={showPass ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Create a strong password"
                      className="w-full rounded border border-[#323c49] bg-[#07090c] py-2 pl-3 pr-10 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPass((v) => !v)}
                      aria-label={showPass ? 'Hide password' : 'Show password'}
                      className="absolute right-2.5 text-[#737d8a] hover:text-[#edf0f4]"
                    >
                      {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                      Initial Environment
                    </label>
                    <input
                      value={projectName}
                      onChange={(e) => setProjectName(e.target.value)}
                      placeholder="Production Environment"
                      className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                      Primary Application URL (Optional)
                    </label>
                    <input
                      value={upstreamUrl}
                      onChange={(e) => setUpstreamUrl(e.target.value)}
                      placeholder="https://app.company.com"
                      className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                    />
                  </div>
                </div>

                <button
                  disabled={loading}
                  type="submit"
                  className="flex w-full items-center justify-center gap-2 rounded border border-[#b94a55] bg-[#b94a55] px-4 py-2.5 text-xs font-medium text-white transition-colors hover:bg-[#8a3640] disabled:opacity-50"
                >
                  {loading ? 'Creating Workspace...' : 'Create Organization Workspace'}
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </form>
            ) : (
              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                    Email Address
                  </label>
                  <input
                    required
                    type="email"
                    value={loginEmail}
                    onChange={(e) => setLoginEmail(e.target.value)}
                    placeholder="name@company.com"
                    className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                    Password
                  </label>
                  <div className="relative flex items-center">
                    <input
                      required
                      type={showPass ? 'text' : 'password'}
                      value={loginPassword}
                      onChange={(e) => setLoginPassword(e.target.value)}
                      placeholder="Enter password"
                      className="w-full rounded border border-[#323c49] bg-[#07090c] py-2 pl-3 pr-10 text-sm text-[#edf0f4] placeholder-[#737d8a] focus:border-[#b94a55] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPass((v) => !v)}
                      aria-label={showPass ? 'Hide password' : 'Show password'}
                      className="absolute right-2.5 text-[#737d8a] hover:text-[#edf0f4]"
                    >
                      {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
                <button
                  disabled={loading}
                  type="submit"
                  className="flex w-full items-center justify-center gap-2 rounded border border-[#b94a55] bg-[#b94a55] px-4 py-2.5 text-xs font-medium text-white transition-colors hover:bg-[#8a3640] disabled:opacity-50"
                >
                  {loading ? 'Signing In...' : 'Sign In'}
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </form>
            )}
          </div>
        </div>
      </main>

      <SiteFooter />
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-[#07090c] font-mono-tech text-xs text-[#a9b0ba]">
          Loading workspace...
        </div>
      }
    >
      <LoginView />
    </Suspense>
  );
}
