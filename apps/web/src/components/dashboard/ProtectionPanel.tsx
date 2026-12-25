'use client';

import React, { useState } from 'react';
import { AlertOctagon, Check, Plus, RotateCcw, ShieldOff, Sliders } from 'lucide-react';
import { DecisionBadge } from '@/components/StatusBadge';
import { apiFetch } from '@/lib/api';
import type { DashboardBundle } from './types';

export function ProtectionPanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [policyName, setPolicyName] = useState('');
  const [policyDomain, setPolicyDomain] = useState('all');
  const [policyDecision, setPolicyDecision] = useState('BLOCK');
  const [policySeverity, setPolicySeverity] = useState('high');

  const org = data.organization;
  const mode = org?.operating_mode ?? 'ASSIST';
  const failMode = org?.fail_mode ?? 'fail_closed';
  const emergencyShutdown = org?.emergency_shutdown === 1;

  async function updateOrgSettings(patch: Record<string, unknown>) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/v1/org/security-settings', {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function approveRemediation(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/v1/remediations/${id}/approve`, { method: 'POST', body: '{}' });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function rollbackRemediation(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/v1/remediations/${id}/rollback`, { method: 'POST', body: '{}' });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function releaseRestriction(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/v1/restrictions/${id}`, { method: 'DELETE' });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function togglePolicy(id: string, enabled: boolean) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/v1/policies/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      });
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function createPolicy(e: React.FormEvent) {
    e.preventDefault();
    if (!policyName.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/v1/policies', {
        method: 'POST',
        body: JSON.stringify({
          name: policyName,
          domain: policyDomain,
          conditionType: 'threat_severity',
          conditionConfig: { minSeverity: policySeverity },
          decision: policyDecision,
          priority: 50,
        }),
      });
      setPolicyName('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-4 py-2.5 text-xs text-[#ff878a]">
          {error}
        </div>
      )}
      {/* Operating Mode & Emergency Shutdown Kill Switch */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-8">
          <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Sliders className="h-4 w-4 text-[#e5484d]" />
            Autonomous Protection Operating Mode
          </div>
          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
            {[
              {
                id: 'OBSERVE',
                title: 'OBSERVE',
                desc: 'Detection, investigation, and scoring only. Logs simulated decisions without blocking.',
              },
              {
                id: 'ASSIST',
                title: 'ASSIST',
                desc: 'AI investigates, enforces critical blocks, and queues reversible actions for approval.',
              },
              {
                id: 'AUTONOMOUS',
                title: 'AUTONOMOUS',
                desc: 'Immediately executes authorized, reversible containment actions with full rollback.',
              },
            ].map((item) => {
              const selected = mode === item.id;
              return (
                <button
                  key={item.id}
                  disabled={busy}
                  onClick={() => updateOrgSettings({ operatingMode: item.id })}
                  className={`rounded-lg border p-3.5 text-left transition ${
                    selected
                      ? 'border-[#e5484d]/60 bg-[#141013]'
                      : 'border-[#1d232d] bg-[#0e1218] hover:border-[#2e3847]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-xs font-semibold text-[#eceff4]">
                      {item.title}
                    </span>
                    {selected && (
                      <span className="h-2 w-2 rounded-full bg-[#e5484d]" />
                    )}
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-[#98a2b3]">{item.desc}</p>
                </button>
              );
            })}
          </div>

          <div className="mt-4 flex flex-wrap items-center gap-4 border-t border-[#181d25] pt-4 text-xs">
            <span className="font-mono-tech text-[11px] uppercase text-[#667085]">
              Gateway Failure Posture:
            </span>
            {(['fail_closed', 'fail_open'] as const).map((fm) => (
              <button
                key={fm}
                disabled={busy}
                onClick={() => updateOrgSettings({ failMode: fm })}
                className={`rounded border px-3 py-1 font-mono-tech text-xs ${
                  failMode === fm
                    ? 'border-[#30a46c]/50 bg-[#30a46c]/12 text-[#46c989]'
                    : 'border-[#232a36] bg-[#0e1218] text-[#98a2b3]'
                }`}
              >
                {fm}
              </button>
            ))}
          </div>
        </div>

        {/* Emergency Kill Switch */}
        <div
          className={`rounded-xl border p-5 lg:col-span-4 ${
            emergencyShutdown
              ? 'border-[#e5484d] bg-[#1a0b0d]'
              : 'border-[#1d232d] bg-[#0b0d12]'
          }`}
        >
          <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#ff6b6f]">
            <AlertOctagon className="h-4 w-4" />
            Emergency Shutdown Control
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#98a2b3]">
            Immediately locks down gateway traffic with BLOCK and halts autonomous mutation
            actions across the organization.
          </p>
          <button
            disabled={busy}
            onClick={() => updateOrgSettings({ emergencyShutdown: !emergencyShutdown })}
            className={`mt-4 flex w-full items-center justify-center gap-2 rounded-lg border px-4 py-2.5 text-xs font-semibold transition ${
              emergencyShutdown
                ? 'border-[#30a46c]/60 bg-[#30a46c]/15 text-[#46c989] hover:bg-[#30a46c]/25'
                : 'border-[#e5484d]/60 bg-[#e5484d]/15 text-[#ff878a] hover:bg-[#e5484d]/25'
            }`}
          >
            <ShieldOff className="h-4 w-4" />
            {emergencyShutdown ? 'Release Emergency Lockdown' : 'Engage Emergency Shutdown'}
          </button>
        </div>
      </div>

      {/* Remediation Queue & Approval / Rollback */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-7">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Remediation Tasks & Approval Controls ({data.remediations.length})
          </div>
          <div className="max-h-80 space-y-2.5 overflow-y-auto pr-1">
            {data.remediations.length === 0 ? (
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-4 text-xs text-[#667085]">
                No remediation tasks queued.
              </div>
            ) : (
              data.remediations.map((rem) => (
                <div
                  key={rem.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono-tech text-[10px] uppercase text-[#e5a93c]">
                        {rem.status}
                      </span>
                      <span className="font-mono-tech text-[10px] text-[#667085]">
                        {rem.actionType} → {rem.target}
                      </span>
                    </div>
                    <div className="mt-1 text-xs font-medium text-[#eceff4]">{rem.title}</div>
                  </div>

                  <div className="flex items-center gap-2">
                    {(rem.status === 'awaiting_approval' || rem.status === 'proposed') && (
                      <button
                        disabled={busy}
                        onClick={() => approveRemediation(rem.id)}
                        className="flex items-center gap-1 rounded border border-[#30a46c]/50 bg-[#30a46c]/12 px-2.5 py-1 text-[11px] text-[#46c989] hover:bg-[#30a46c]/20"
                      >
                        <Check className="h-3 w-3" />
                        Approve & Execute
                      </button>
                    )}
                    {rem.status === 'executed' && (
                      <button
                        disabled={busy}
                        onClick={() => rollbackRemediation(rem.id)}
                        className="flex items-center gap-1 rounded border border-[#e5484d]/45 bg-[#e5484d]/10 px-2.5 py-1 text-[11px] text-[#ff878a] hover:bg-[#e5484d]/20"
                      >
                        <RotateCcw className="h-3 w-3" />
                        Rollback
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Active Restrictions */}
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 lg:col-span-5">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Active Enforced Restrictions ({data.restrictions.length})
          </div>
          <div className="max-h-80 space-y-2.5 overflow-y-auto pr-1">
            {data.restrictions.length === 0 ? (
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-4 text-xs text-[#667085]">
                No active IP, session, API key, or AI tool blocks enforced.
              </div>
            ) : (
              data.restrictions.map((r) => (
                <div
                  key={String(r.id)}
                  className="flex items-center justify-between gap-2 rounded-lg border border-[#e5484d]/35 bg-[#140e10] p-3 text-xs"
                >
                  <div>
                    <div className="font-mono-tech text-[11px] text-[#ff878a]">
                      {String(r.restriction_type)} :: {String(r.target)}
                    </div>
                    <div className="mt-0.5 text-[11px] text-[#98a2b3]">{String(r.reason)}</div>
                  </div>
                  <button
                    disabled={busy}
                    onClick={() => releaseRestriction(String(r.id))}
                    className="rounded border border-[#2b3341] bg-[#0e1218] px-2.5 py-1 text-[11px] text-[#d0d7e2] hover:border-[#3c4659]"
                  >
                    Release
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Security Policies */}
      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-4 border-b border-[#181d25] pb-3">
          <div className="font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Policy Engine Rules ({data.policies.length})
          </div>
          <form onSubmit={createPolicy} className="flex flex-wrap items-center gap-2">
            <input
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              placeholder="New policy rule name..."
              className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
            />
            <select
              value={policyDomain}
              onChange={(e) => setPolicyDomain(e.target.value)}
              className="rounded border border-[#232a36] bg-[#07090d] px-2 py-1.5 text-xs text-[#eceff4]"
            >
              {['all', 'website', 'api', 'backend', 'database', 'ai_agent', 'cloud'].map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
            <select
              value={policySeverity}
              onChange={(e) => setPolicySeverity(e.target.value)}
              className="rounded border border-[#232a36] bg-[#07090d] px-2 py-1.5 text-xs text-[#eceff4]"
            >
              {['critical', 'high', 'medium'].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select
              value={policyDecision}
              onChange={(e) => setPolicyDecision(e.target.value)}
              className="rounded border border-[#232a36] bg-[#07090d] px-2 py-1.5 text-xs text-[#eceff4]"
            >
              {['BLOCK', 'THROTTLE', 'CHALLENGE', 'REQUIRE_APPROVAL', 'ALLOW'].map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
            <button
              type="submit"
              disabled={busy}
              className="flex items-center gap-1 rounded border border-[#2b3341] bg-[#151a23] px-3 py-1.5 text-xs text-[#eceff4] hover:border-[#e5484d]/50"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Rule
            </button>
          </form>
        </div>

        <div className="space-y-2">
          {data.policies.map((pol) => (
            <div
              key={pol.id}
              className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs"
            >
              <div>
                <div className="flex items-center gap-2">
                  <DecisionBadge decision={pol.decision} />
                  <span className="font-medium text-[#eceff4]">{pol.name}</span>
                  <span className="font-mono-tech text-[10px] uppercase text-[#667085]">
                    [{pol.domain} · {pol.conditionType}]
                  </span>
                </div>
                {pol.description && (
                  <p className="mt-1 text-[11px] text-[#98a2b3]">{pol.description}</p>
                )}
              </div>
              <button
                disabled={busy}
                onClick={() => togglePolicy(pol.id, !pol.enabled)}
                className={`rounded border px-3 py-1 font-mono-tech text-[11px] ${
                  pol.enabled
                    ? 'border-[#30a46c]/40 bg-[#30a46c]/10 text-[#46c989]'
                    : 'border-[#2b3341] bg-[#141820] text-[#667085]'
                }`}
              >
                {pol.enabled ? 'ENABLED' : 'DISABLED'}
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
