'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { AlertOctagon, Check, Plus, RotateCcw, Shield, ShieldOff, Sliders } from 'lucide-react';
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
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [policyName, setPolicyName] = useState('');
  const [policyDomain, setPolicyDomain] = useState('all');
  const [policyDecision, setPolicyDecision] = useState('BLOCK');
  const [policySeverity, setPolicySeverity] = useState('high');
  const [cpStatus, setCpStatus] = useState<{
    watchdogActive: boolean;
    autoBanStrikeThreshold: number;
    totalRuntimeExceptionsCaught: number;
    totalBlockedRequests: number;
    totalAutoBans: number;
    totalStrikesRecorded: number;
    lastWatchdogSweepAt: string | null;
    activeBannedIps: Array<{ ip: string; reason: string; expiresAt: string }>;
    recentExceptions: Array<{
      id: string;
      timestamp: string;
      type: string;
      severity: string;
      sourceIp: string;
      method: string;
      path: string;
      actionTaken: string;
      detail: string;
    }>;
  } | null>(null);

  const loadCyberPolice = useCallback(async () => {
    try {
      const res = await apiFetch<NonNullable<typeof cpStatus>>('/api/v1/cyberpolice/status');
      setCpStatus(res);
    } catch {
      // Non-fatal if user lacks access
    }
  }, []);

  useEffect(() => {
    loadCyberPolice();
  }, [loadCyberPolice]);

  async function runCyberPoliceSweep() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        sweep: { autoBannedIps: string[]; expiredCleared: number };
        status: NonNullable<typeof cpStatus>;
      }>('/api/v1/cyberpolice/sweep', { method: 'POST', body: '{}' });
      setCpStatus(res.status);
      setNotice(
        `CyberPolice watchdog sweep complete: ${res.sweep.autoBannedIps.length} repeat attacker(s) auto-banned, ${res.sweep.expiredCleared} expired block(s) cleared.`
      );
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const org = data.organization;
  const mode = org?.operating_mode ?? 'ASSIST';
  const failMode = org?.fail_mode ?? 'fail_closed';
  const emergencyShutdown = org?.emergency_shutdown === 1;

  async function updateOrgSettings(patch: Record<string, unknown>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/v1/org/security-settings', {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setNotice('Organization security settings updated.');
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
    setNotice(null);
    try {
      await apiFetch(`/api/v1/remediations/${id}/approve`, { method: 'POST', body: '{}' });
      setNotice(`Remediation ${id} approved and executed.`);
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
    setNotice(null);
    try {
      await apiFetch(`/api/v1/remediations/${id}/rollback`, { method: 'POST', body: '{}' });
      setNotice(`Remediation ${id} rolled back.`);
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
    setNotice(null);
    try {
      await apiFetch(`/api/v1/restrictions/${id}`, { method: 'DELETE' });
      setNotice(`Active restriction ${id} released.`);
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
    setNotice(null);
    try {
      await apiFetch(`/api/v1/policies/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      });
      setNotice(`Policy rule ${enabled ? 'enabled' : 'disabled'}.`);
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
    setNotice(null);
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
      setNotice(`Policy rule "${policyName}" added.`);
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
      {notice && (
        <div className="rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-4 py-2.5 text-xs text-[#8cbca3]">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded border border-[#b94a55]/50 bg-[#b94a55]/10 px-4 py-2.5 text-xs text-[#e09199]">
          {error}
        </div>
      )}

      {/* Operating Mode & Emergency Lockdown */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5 lg:col-span-8">
          <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Sliders className="h-4 w-4 text-[#b94a55]" />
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
                      ? 'border-[#b94a55] bg-[#160f11]'
                      : 'border-[#222a34] bg-[#07080b] hover:border-[#323c49]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-xs font-semibold text-[#edf0f4]">
                      {item.title}
                    </span>
                    {selected && <span className="h-2 w-2 rounded-sm bg-[#b94a55]" />}
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-[#a9b0ba]">{item.desc}</p>
                </button>
              );
            })}
          </div>

          <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-[#222a34] pt-4 text-xs">
            <span className="font-mono-tech text-[11px] uppercase text-[#737d8a]">
              Gateway Failure Posture:
            </span>
            {(['fail_closed', 'fail_open'] as const).map((fm) => (
              <button
                key={fm}
                disabled={busy}
                onClick={() => updateOrgSettings({ failMode: fm })}
                className={`rounded border px-3 py-1 font-mono-tech text-xs ${
                  failMode === fm
                    ? 'border-[#72a58b]/45 bg-[#72a58b]/10 text-[#8cbca3]'
                    : 'border-[#323c49] bg-[#07080b] text-[#a9b0ba]'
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
              ? 'border-[#b94a55] bg-[#190b0d]'
              : 'border-[#222a34] bg-[#10141a]'
          }`}
        >
          <div>
            <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#d9808a]">
              <AlertOctagon className="h-4 w-4" />
              Emergency Lockdown
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[#a9b0ba]">
              Immediately overrides gateway decisions with BLOCK and halts autonomous mutation
              actions across the tenant.
            </p>
          </div>
          <button
            disabled={busy}
            onClick={() => updateOrgSettings({ emergencyShutdown: !emergencyShutdown })}
            className={`mt-4 flex w-full items-center justify-center gap-2 rounded border px-4 py-2.5 text-xs font-semibold transition-colors ${
              emergencyShutdown
                ? 'border-[#72a58b]/60 bg-[#72a58b]/15 text-[#8cbca3] hover:bg-[#72a58b]/25'
                : 'border-[#b94a55] bg-[#b94a55] text-white hover:bg-[#702f39]'
            }`}
          >
            <ShieldOff className="h-4 w-4" />
            {emergencyShutdown ? 'Release Emergency Lockdown' : 'Engage Emergency Shutdown'}
          </button>
        </div>
      </div>

      {/* CyberPolice 24/7 Runtime Exception & Auto-Ban Watchdog */}
      <div className="rounded-lg border border-[#b94a55]/35 bg-[#10141a] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#222a34] pb-3.5">
          <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Shield className="h-4 w-4 text-[#b94a55]" />
            CyberPolice 24/7 Runtime Guard (Zero-Approval Auto-Ban)
            <span className="rounded-sm border border-[#72a58b]/40 bg-[#72a58b]/12 px-1.5 py-0.5 text-[10px] text-[#8cbca3]">
              {cpStatus?.watchdogActive ? 'ARMED' : 'SYNCING'}
            </span>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={runCyberPoliceSweep}
            className="inline-flex items-center gap-1.5 rounded border border-[#b94a55] bg-[#b94a55] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#8a3640] disabled:opacity-50"
          >
            <Shield className="h-3.5 w-3.5" />
            Run Watchdog Sweep
          </button>
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
            <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Exceptions Caught</div>
            <div className="mt-1 font-mono-tech text-xl font-semibold text-[#edf0f4] tabular-nums">
              {cpStatus?.totalRuntimeExceptionsCaught ?? 0}
            </div>
          </div>
          <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
            <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Auto-Bans Issued</div>
            <div className="mt-1 font-mono-tech text-xl font-semibold text-[#d9808a] tabular-nums">
              {cpStatus?.totalAutoBans ?? 0}
            </div>
          </div>
          <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
            <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Active Edge Bans</div>
            <div className="mt-1 font-mono-tech text-xl font-semibold text-[#d4a872] tabular-nums">
              {cpStatus?.activeBannedIps.length ?? 0}
            </div>
          </div>
          <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
            <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Strike Threshold</div>
            <div className="mt-1 font-mono-tech text-xl font-semibold text-[#8cbca3] tabular-nums">
              {cpStatus?.autoBanStrikeThreshold ?? 3} / 5m
            </div>
          </div>
        </div>

        {cpStatus && cpStatus.recentExceptions.length > 0 && (
          <div className="mt-4 overflow-x-auto rounded border border-[#222a34]">
            <table className="w-full table-fixed text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="w-28 px-3 py-2">Exception</th>
                  <th className="w-28 px-2 py-2">Source IP</th>
                  <th className="w-24 px-2 py-2">Action</th>
                  <th className="px-3 py-2">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {cpStatus.recentExceptions.slice(0, 8).map((ex) => (
                  <tr key={ex.id}>
                    <td className="truncate px-3 py-2 font-mono-tech text-[10px] text-[#e09199]">
                      {ex.type}
                    </td>
                    <td className="truncate px-2 py-2 font-mono-tech text-[10px] text-[#a9b0ba]">
                      {ex.sourceIp}
                    </td>
                    <td className="px-2 py-2 font-mono-tech text-[10px] uppercase text-[#d4a872]">
                      {ex.actionTaken}
                    </td>
                    <td className="truncate px-3 py-2 text-[11px] text-[#d1d5db]">{ex.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Remediation Tasks + Active Restrictions */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a] lg:col-span-7">
          <div className="border-b border-[#222a34] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Remediation Tasks ({data.remediations.length})
          </div>
          <div className="max-h-80 overflow-x-auto overflow-y-auto">
            <table className="w-full table-fixed text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="w-28 px-3 py-2">Status</th>
                  <th className="w-[26%] px-3 py-2">Action &amp; Target</th>
                  <th className="px-3 py-2">Task</th>
                  <th className="w-28 px-3 py-2 text-right">Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.remediations.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-[#737d8a]">
                      No remediation tasks queued.
                    </td>
                  </tr>
                ) : (
                  data.remediations.map((rem) => (
                    <tr key={rem.id} className="hover:bg-[#171c23]/60">
                      <td className="px-3 py-2.5 font-mono-tech text-[10px] uppercase text-[#d4a872]">
                        {rem.status.replace(/_/g, ' ')}
                      </td>
                      <td className="truncate px-3 py-2.5 font-mono-tech text-[10px] text-[#a9b0ba]">
                        {rem.actionType} → {rem.target}
                      </td>
                      <td className="truncate px-3 py-2.5 font-medium text-[#edf0f4]">
                        {rem.title}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-right">
                        {(rem.status === 'awaiting_approval' || rem.status === 'proposed') && (
                          <button
                            disabled={busy}
                            onClick={() => approveRemediation(rem.id)}
                            className="inline-flex items-center gap-1 rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-2 py-1 text-[11px] text-[#8cbca3] hover:bg-[#72a58b]/20"
                          >
                            <Check className="h-3 w-3" />
                            Approve
                          </button>
                        )}
                        {rem.status === 'executed' && (
                          <button
                            disabled={busy}
                            onClick={() => rollbackRemediation(rem.id)}
                            className="inline-flex items-center gap-1 rounded border border-[#b94a55]/45 bg-[#b94a55]/10 px-2 py-1 text-[11px] text-[#d9808a] hover:bg-[#b94a55]/20"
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

        <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a] lg:col-span-5">
          <div className="border-b border-[#222a34] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Active Enforced Restrictions ({data.restrictions.length})
          </div>
          <div className="max-h-80 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="px-4 py-2">Type &amp; Target</th>
                  <th className="px-4 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.restrictions.length === 0 ? (
                  <tr>
                    <td colSpan={2} className="px-4 py-6 text-center text-[#737d8a]">
                      No active IP, session, key, or tool blocks enforced.
                    </td>
                  </tr>
                ) : (
                  data.restrictions.map((r) => (
                    <tr key={String(r.id)} className="hover:bg-[#171c23]/60">
                      <td className="px-4 py-2.5">
                        <div className="font-mono-tech text-[11px] text-[#d9808a]">
                          {String(r.restriction_type)} :: {String(r.target)}
                        </div>
                        <div className="mt-0.5 text-[11px] text-[#a9b0ba]">{String(r.reason)}</div>
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          disabled={busy}
                          onClick={() => releaseRestriction(String(r.id))}
                          className="rounded border border-[#323c49] bg-[#171c23] px-2.5 py-1 text-[11px] text-[#d1d5db] hover:border-[#4b5563]"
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
      <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#222a34] px-5 py-3.5">
          <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Policy Engine Rules ({data.policies.length})
          </div>
          <form onSubmit={createPolicy} className="flex flex-wrap items-center gap-2">
            <input
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              placeholder="Policy rule name..."
              className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
            />
            <select
              value={policyDomain}
              onChange={(e) => setPolicyDomain(e.target.value)}
              className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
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
              className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
            >
              {['critical', 'high', 'medium'].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select
              value={policyDecision}
              onChange={(e) => setPolicyDecision(e.target.value)}
              className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
            >
              {['BLOCK', 'THROTTLE', 'CHALLENGE', 'REQUIRE_APPROVAL', 'ALLOW'].map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1 rounded border border-[#b94a55] bg-[#b94a55] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#702f39]"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Rule
            </button>
          </form>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-xs">
            <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
              <tr>
                <th className="px-4 py-2.5">Decision</th>
                <th className="px-4 py-2.5">Rule Name</th>
                <th className="px-4 py-2.5">Scope &amp; Condition</th>
                <th className="px-4 py-2.5 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2028]">
              {data.policies.map((pol) => (
                <tr key={pol.id} className="hover:bg-[#171c23]/60">
                  <td className="px-4 py-2.5">
                    <DecisionBadge decision={pol.decision} />
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-[#edf0f4]">{pol.name}</div>
                    {pol.description && (
                      <div className="mt-0.5 text-[11px] text-[#a9b0ba]">{pol.description}</div>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#a9b0ba]">
                    {pol.domain} · {pol.conditionType}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      disabled={busy}
                      onClick={() => togglePolicy(pol.id, !pol.enabled)}
                      className={`rounded border px-2.5 py-1 font-mono-tech text-[10px] ${
                        pol.enabled
                          ? 'border-[#72a58b]/40 bg-[#72a58b]/10 text-[#8cbca3]'
                          : 'border-[#323c49] bg-[#171c23] text-[#737d8a]'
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
