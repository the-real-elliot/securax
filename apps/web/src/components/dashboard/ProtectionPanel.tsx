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
        <div className="rounded border border-[#dc2626]/50 bg-[#dc2626]/10 px-4 py-2.5 text-xs text-[#fca5a5]">
          {error}
        </div>
      )}

      {/* Operating Mode & Emergency Lockdown */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5 lg:col-span-8">
          <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            <Sliders className="h-4 w-4 text-[#dc2626]" />
            Protection Operating Mode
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
                desc: 'Enforces critical blocks inline and queues reversible containment actions for approval.',
              },
              {
                id: 'AUTONOMOUS',
                title: 'AUTONOMOUS',
                desc: 'Executes authorized reversible containment actions immediately with full rollback.',
              },
            ].map((item) => {
              const selected = mode === item.id;
              return (
                <button
                  key={item.id}
                  disabled={busy}
                  onClick={() => updateOrgSettings({ operatingMode: item.id })}
                  className={`rounded border p-3.5 text-left transition-colors ${
                    selected
                      ? 'border-[#dc2626] bg-[#160f11]'
                      : 'border-[#1d2028] bg-[#07080b] hover:border-[#2c313d]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-xs font-semibold text-[#f4f5f7]">
                      {item.title}
                    </span>
                    {selected && <span className="h-2 w-2 rounded-sm bg-[#dc2626]" />}
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-[#a1a7b3]">{item.desc}</p>
                </button>
              );
            })}
          </div>

          <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-[#1d2028] pt-4 text-xs">
            <span className="font-mono-tech text-[11px] uppercase text-[#6b7280]">
              Gateway Failure Posture:
            </span>
            {(['fail_closed', 'fail_open'] as const).map((fm) => (
              <button
                key={fm}
                disabled={busy}
                onClick={() => updateOrgSettings({ failMode: fm })}
                className={`rounded border px-3 py-1 font-mono-tech text-xs ${
                  failMode === fm
                    ? 'border-[#22c55e]/45 bg-[#22c55e]/10 text-[#4ade80]'
                    : 'border-[#2c313d] bg-[#07080b] text-[#a1a7b3]'
                }`}
              >
                {fm}
              </button>
            ))}
          </div>
        </div>

        <div
          className={`flex flex-col justify-between rounded-lg border p-5 lg:col-span-4 ${
            emergencyShutdown
              ? 'border-[#dc2626] bg-[#190b0d]'
              : 'border-[#1d2028] bg-[#0b0c10]'
          }`}
        >
          <div>
            <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f87171]">
              <AlertOctagon className="h-4 w-4" />
              Emergency Lockdown
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[#a1a7b3]">
              Immediately overrides gateway decisions with BLOCK and halts autonomous mutation
              actions across the tenant.
            </p>
          </div>
          <button
            disabled={busy}
            onClick={() => updateOrgSettings({ emergencyShutdown: !emergencyShutdown })}
            className={`mt-4 flex w-full items-center justify-center gap-2 rounded border px-4 py-2.5 text-xs font-semibold transition-colors ${
              emergencyShutdown
                ? 'border-[#22c55e]/60 bg-[#22c55e]/15 text-[#4ade80] hover:bg-[#22c55e]/25'
                : 'border-[#dc2626] bg-[#dc2626] text-white hover:bg-[#b91c1c]'
            }`}
          >
            <ShieldOff className="h-4 w-4" />
            {emergencyShutdown ? 'Release Emergency Lockdown' : 'Engage Emergency Shutdown'}
          </button>
        </div>
      </div>

      {/* Remediation Tasks + Active Restrictions */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10] lg:col-span-7">
          <div className="border-b border-[#1d2028] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Remediation Tasks ({data.remediations.length})
          </div>
          <div className="max-h-80 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Action &amp; Target</th>
                  <th className="px-4 py-2">Task</th>
                  <th className="px-4 py-2 text-right">Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {data.remediations.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-[#6b7280]">
                      No remediation tasks queued.
                    </td>
                  </tr>
                ) : (
                  data.remediations.map((rem) => (
                    <tr key={rem.id} className="hover:bg-[#111319]/60">
                      <td className="px-4 py-2.5 font-mono-tech text-[10px] uppercase text-[#fbbf24]">
                        {rem.status.replace(/_/g, ' ')}
                      </td>
                      <td className="max-w-[160px] truncate px-4 py-2.5 font-mono-tech text-[10px] text-[#a1a7b3]">
                        {rem.actionType} → {rem.target}
                      </td>
                      <td className="max-w-xs truncate px-4 py-2.5 font-medium text-[#f4f5f7]">
                        {rem.title}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        {(rem.status === 'awaiting_approval' || rem.status === 'proposed') && (
                          <button
                            disabled={busy}
                            onClick={() => approveRemediation(rem.id)}
                            className="inline-flex items-center gap-1 rounded border border-[#22c55e]/45 bg-[#22c55e]/10 px-2 py-1 text-[11px] text-[#4ade80] hover:bg-[#22c55e]/20"
                          >
                            <Check className="h-3 w-3" />
                            Approve
                          </button>
                        )}
                        {rem.status === 'executed' && (
                          <button
                            disabled={busy}
                            onClick={() => rollbackRemediation(rem.id)}
                            className="inline-flex items-center gap-1 rounded border border-[#dc2626]/45 bg-[#dc2626]/10 px-2 py-1 text-[11px] text-[#f87171] hover:bg-[#dc2626]/20"
                          >
                            <RotateCcw className="h-3 w-3" />
                            Rollback
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10] lg:col-span-5">
          <div className="border-b border-[#1d2028] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Active Enforced Restrictions ({data.restrictions.length})
          </div>
          <div className="max-h-80 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-4 py-2">Type &amp; Target</th>
                  <th className="px-4 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {data.restrictions.length === 0 ? (
                  <tr>
                    <td colSpan={2} className="px-4 py-6 text-center text-[#6b7280]">
                      No active IP, session, key, or tool blocks enforced.
                    </td>
                  </tr>
                ) : (
                  data.restrictions.map((r) => (
                    <tr key={String(r.id)} className="hover:bg-[#111319]/60">
                      <td className="px-4 py-2.5">
                        <div className="font-mono-tech text-[11px] text-[#f87171]">
                          {String(r.restriction_type)} :: {String(r.target)}
                        </div>
                        <div className="mt-0.5 text-[11px] text-[#a1a7b3]">{String(r.reason)}</div>
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          disabled={busy}
                          onClick={() => releaseRestriction(String(r.id))}
                          className="rounded border border-[#2c313d] bg-[#111319] px-2.5 py-1 text-[11px] text-[#d1d5db] hover:border-[#4b5563]"
                        >
                          Release
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Policy Engine Rules */}
      <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1d2028] px-5 py-3.5">
          <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Policy Engine Rules ({data.policies.length})
          </div>
          <form onSubmit={createPolicy} className="flex flex-wrap items-center gap-2">
            <input
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              placeholder="Policy rule name..."
              className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
            />
            <select
              value={policyDomain}
              onChange={(e) => setPolicyDomain(e.target.value)}
              className="rounded border border-[#2c313d] bg-[#050507] px-2 py-1.5 text-xs text-[#f4f5f7]"
            >
              {['all', 'website', 'api', 'cdn_edge', 'backend', 'database', 'ai_agent', 'cloud'].map(
                (d) => (
                  <option key={d}>{d}</option>
                )
              )}
            </select>
            <select
              value={policySeverity}
              onChange={(e) => setPolicySeverity(e.target.value)}
              className="rounded border border-[#2c313d] bg-[#050507] px-2 py-1.5 text-xs text-[#f4f5f7]"
            >
              {['critical', 'high', 'medium'].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select
              value={policyDecision}
              onChange={(e) => setPolicyDecision(e.target.value)}
              className="rounded border border-[#2c313d] bg-[#050507] px-2 py-1.5 text-xs text-[#f4f5f7]"
            >
              {['BLOCK', 'THROTTLE', 'CHALLENGE', 'REQUIRE_APPROVAL', 'ALLOW'].map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1 rounded border border-[#dc2626] bg-[#dc2626] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#b91c1c]"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Rule
            </button>
          </form>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-xs">
            <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
              <tr>
                <th className="px-4 py-2.5">Decision</th>
                <th className="px-4 py-2.5">Rule Name</th>
                <th className="px-4 py-2.5">Scope &amp; Condition</th>
                <th className="px-4 py-2.5 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#161820]">
              {data.policies.map((pol) => (
                <tr key={pol.id} className="hover:bg-[#111319]/60">
                  <td className="px-4 py-2.5">
                    <DecisionBadge decision={pol.decision} />
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-[#f4f5f7]">{pol.name}</div>
                    {pol.description && (
                      <div className="mt-0.5 text-[11px] text-[#a1a7b3]">{pol.description}</div>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#a1a7b3]">
                    {pol.domain} · {pol.conditionType}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      disabled={busy}
                      onClick={() => togglePolicy(pol.id, !pol.enabled)}
                      className={`rounded border px-2.5 py-1 font-mono-tech text-[10px] ${
                        pol.enabled
                          ? 'border-[#22c55e]/40 bg-[#22c55e]/10 text-[#4ade80]'
                          : 'border-[#2c313d] bg-[#111319] text-[#6b7280]'
                      }`}
                    >
                      {pol.enabled ? 'ENABLED' : 'DISABLED'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
