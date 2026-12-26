'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUpRight, Radar, Shield } from 'lucide-react';
import type { DomainScoreBreakdown } from '@aegis/shared';

interface PlaneMeta {
  key: string;
  label: string;
  short: string;
  score: number;
  desc: string;
  telemetryFilter: 'web_api' | 'cloud_cdn' | 'backend_db' | 'ai_agent';
}

export function PlaneCore({
  scores,
  live,
  findings = [],
  onFindings,
  onInspectPlane,
}: {
  scores: DomainScoreBreakdown;
  live: boolean;
  findings?: Array<Record<string, unknown>>;
  onFindings: (domain?: string) => void;
  onInspectPlane?: (view: 'web_api' | 'cloud_cdn' | 'backend_db' | 'ai_agent') => void;
}) {
  const planes: PlaneMeta[] = useMemo(
    () => [
      {
        key: 'website',
        label: 'Website',
        short: 'WEB',
        score: scores.websiteScore,
        desc: 'SQLi, XSS, SSRF, path traversal, command injection, CSRF, and response headers.',
        telemetryFilter: 'web_api',
      },
      {
        key: 'api',
        label: 'API Security',
        short: 'API',
        score: scores.apiScore,
        desc: 'BOLA/IDOR, BFLA, JWT forgery, GraphQL abuse, shadow APIs, and CORS controls.',
        telemetryFilter: 'web_api',
      },
      {
        key: 'cdn_edge',
        label: 'CDN & Edge',
        short: 'CDN',
        score: scores.cdnScore ?? 100,
        desc: 'Cache poisoning, web cache deception, origin bypass, TLS posture, and smuggling.',
        telemetryFilter: 'cloud_cdn',
      },
      {
        key: 'backend',
        label: 'Backend & Secrets',
        short: 'APP',
        score: scores.backendScore,
        desc: 'Exposed debug/env paths, response secret redaction, CVEs, and privilege escalation.',
        telemetryFilter: 'backend_db',
      },
      {
        key: 'database',
        label: 'Database Audit',
        short: 'DB',
        score: scores.databaseScore,
        desc: 'Bulk extraction spikes, NoSQL/SQL operators, excessive grants, and TLS posture.',
        telemetryFilter: 'backend_db',
      },
      {
        key: 'ai_agent',
        label: 'AI Agents',
        short: 'LLM',
        score: scores.aiScore,
        desc: 'Prompt injection, RAG poisoning, jailbreaks, tool locks, and cross-tenant isolation.',
        telemetryFilter: 'ai_agent',
      },
      {
        key: 'cloud',
        label: 'Cloud & Kubernetes',
        short: 'CLD',
        score: scores.cloudScore,
        desc: 'Wildcard IAM, public buckets, IMDSv1, privileged containers, and audit tampering.',
        telemetryFilter: 'cloud_cdn',
      },
    ],
    [scores]
  );

  const findingCounts = useMemo(() => {
    const map: Record<string, number> = {};
    for (const f of findings) {
      const d = String(f.domain ?? '');
      map[d] = (map[d] ?? 0) + 1;
    }
    return map;
  }, [findings]);

  const [sel, setSel] = useState(0);
  const [hovered, setHovered] = useState<number | null>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const stateRef = useRef({ sel, hovered, planes, live });
  const plateCentersRef = useRef<Array<{ y: number; r: number }>>([]);
  const pointerTiltRef = useRef({ x: 0, y: 0 });

  stateRef.current = { sel, hovered, planes, live };

  const colorFor = (v: number) =>
    v >= 85 ? '#72a58b' : v >= 60 ? '#b98a55' : '#b94a55';

  const statusTextFor = (v: number) =>
    v >= 85 ? 'Healthy' : v >= 60 ? 'Degraded' : 'Critical';

  useEffect(() => {
    const c = canvasRef.current;
    const g = c?.getContext('2d');
    if (!c || !g) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    let raf = 0;

    const draw = (t: number) => {
      const w = c.clientWidth || 380;
      const h = c.clientHeight || 340;
      const d = Math.min(window.devicePixelRatio || 1, 2);
      if (c.width !== Math.round(w * d) || c.height !== Math.round(h * d)) {
        c.width = Math.round(w * d);
        c.height = Math.round(h * d);
      }
      g.setTransform(d, 0, 0, d, 0, 0);
      g.clearRect(0, 0, w, h);

      const { sel: activeIdx, hovered: hoverIdx, planes: list, live: isLive } = stateRef.current;
      const tiltX = pointerTiltRef.current.x;
      const tiltY = pointerTiltRef.current.y;
      const spin = (reducedMotion ? 0.38 : t / 9500) + tiltX * 0.25;
      const R = Math.min(w * 0.35, h * 0.44);
      const spacing = Math.min(h * 0.112, 42);
      const cx = w / 2;
      const cy = h / 2 + tiltY * 10;

      // Subtle vertical axis beam
      const axisGrad = g.createLinearGradient(cx, cy - spacing * 3.8, cx, cy + spacing * 3.8);
      axisGrad.addColorStop(0, 'rgba(123, 159, 182, 0)');
      axisGrad.addColorStop(0.5, isLive ? 'rgba(114, 165, 139, 0.28)' : 'rgba(123, 159, 182, 0.18)');
      axisGrad.addColorStop(1, 'rgba(123, 159, 182, 0)');
      g.strokeStyle = axisGrad;
      g.lineWidth = 1;
      g.beginPath();
      g.moveTo(cx, cy - spacing * 3.8);
      g.lineTo(cx, cy + spacing * 3.8);
      g.stroke();

      const ringPts = (i: number, radius: number) =>
        Array.from({ length: 6 }, (_, k) => {
          const a = spin + (k * Math.PI) / 3 + i * 0.1;
          const z = Math.sin(a) * radius;
          const p = 920 / (920 + z);
          return [cx + Math.cos(a) * radius * p, cy + ((i - 3) * spacing + z * 0.28) * p] as const;
        });

      const centers: Array<{ y: number; r: number }> = [];

      // Draw bottom to top
      for (let i = 6; i >= 0; i--) {
        const isSel = i === activeIdx;
        const isHov = i === hoverIdx;
        const score = list[i].score;
        const accent = colorFor(score);
        const radius = isSel ? R * 1.14 : isHov ? R * 1.07 : R;
        const pts = ringPts(i, radius);
        centers[i] = { y: cy + (i - 3) * spacing, r: radius };

        g.beginPath();
        pts.forEach(([x, y], k) => (k ? g.lineTo(x, y) : g.moveTo(x, y)));
        g.closePath();

        const metal = g.createLinearGradient(cx - radius, 0, cx + radius, 0);
        metal.addColorStop(0, '#2a333f');
        metal.addColorStop(0.5, isSel ? accent : isHov ? '#c9d1dc' : '#8590a0');
        metal.addColorStop(1, '#1d242e');

        g.fillStyle = isSel
          ? score >= 85
            ? 'rgba(114, 165, 139, 0.16)'
            : score >= 60
              ? 'rgba(185, 138, 85, 0.15)'
              : 'rgba(185, 74, 85, 0.2)'
          : isHov
            ? 'rgba(123, 159, 182, 0.12)'
            : 'rgba(16, 20, 26, 0.72)';
        g.fill();
        g.strokeStyle = metal;
        g.lineWidth = isSel ? 2.1 : isHov ? 1.45 : 0.95;
        g.stroke();

        // Corner telemetry nodes & vertical struts
        pts.forEach(([x, y], k) => {
          if (k % 2 === 0) {
            g.fillStyle = isSel ? accent : score < 85 ? accent : '#7b9fb6';
            g.fillRect(x - (isSel ? 2.5 : 1.7), y - (isSel ? 2.5 : 1.7), isSel ? 5 : 3.4, isSel ? 5 : 3.4);
          }
          if (i < 6 && k % 2 === 0) {
            const q = ringPts(i + 1, i + 1 === activeIdx ? R * 1.14 : R)[k];
            g.strokeStyle = 'rgba(123, 159, 182, 0.18)';
            g.lineWidth = 0.85;
            g.beginPath();
            g.moveTo(x, y);
            g.lineTo(q[0], q[1]);
            g.stroke();
          }
        });

        // Crisp side tag for active plane
        if (isSel) {
          const tagY = cy + (i - 3) * spacing;
          g.font = '600 10px ui-monospace, SFMono-Regular, Menlo, monospace';
          g.fillStyle = accent;
          g.textAlign = 'left';
          g.fillText(`${list[i].short}  ${score}`, cx + radius + 12, tagY + 3);
          g.strokeStyle = `${accent}88`;
          g.lineWidth = 1;
          g.beginPath();
          g.moveTo(cx + radius - 2, tagY);
          g.lineTo(cx + radius + 8, tagY);
          g.stroke();
        }
      }

      // Live vertical scan pulse dot when SSE connected
      if (isLive && !reducedMotion) {
        const phase = ((t % 3600) / 3600) * 2;
        const norm = phase <= 1 ? phase : 2 - phase;
        const pulseY = cy - spacing * 3.1 + norm * spacing * 6.2;
        g.fillStyle = '#8cbca3';
        g.beginPath();
        g.arc(cx, pulseY, 2.5, 0, Math.PI * 2);
        g.fill();
      }

      plateCentersRef.current = centers;
      if (!reducedMotion) {
        raf = requestAnimationFrame(draw);
      }
    };

    const ro = new ResizeObserver(() => {
      if (reducedMotion) draw(0);
    });
    ro.observe(c);
    raf = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, [sel, hovered, planes, live]);

  function hitTestPlane(clientY: number): number | null {
    const c = canvasRef.current;
    if (!c) return null;
    const rect = c.getBoundingClientRect();
    const y = clientY - rect.top;
    let bestIdx: number | null = null;
    let bestDist = Infinity;
    plateCentersRef.current.forEach((p, idx) => {
      const dist = Math.abs(p.y - y);
      if (dist < 26 && dist < bestDist) {
        bestDist = dist;
        bestIdx = idx;
      }
    });
    return bestIdx;
  }

  const activePlane = planes[sel];
  const activeColor = colorFor(activePlane.score);
  const activeFindings = findingCounts[activePlane.key] ?? 0;

  return (
    <section className="sx-core">
      {/* Left: Posture Score + Active Plane Readout */}
      <div className="sx-core-head">
        <div className="inline-flex items-center gap-2 rounded-sm border border-[#222a34] bg-[#0b0e12] px-2.5 py-1 font-mono-tech text-[10px] uppercase tracking-[0.12em] text-[#a9b0ba]">
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              live ? 'bg-[#72a58b] sx-pulse' : 'bg-[#737d8a]'
            }`}
          />
          {live ? 'Live Stream Active' : 'Sync Every 8s'}
        </div>

        <h2>Seven-plane posture core.</h2>
        <div className="sx-score" style={{ color: colorFor(scores.overallScore) }}>
          {scores.overallScore}
          <small>/ 100 OVERALL</small>
        </div>

        <div className="mt-5 rounded-sm border border-[#222a34] bg-[#0b0e12]/90 p-3.5">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 font-mono-tech text-[11px] font-medium uppercase text-[#edf0f4]">
              <Shield className="h-3.5 w-3.5" style={{ color: activeColor }} />
              {activePlane.label}
            </span>
            <span
              className="shrink-0 whitespace-nowrap rounded-sm border px-1.5 py-0.5 font-mono-tech text-[10px] uppercase tabular-nums"
              style={{
                color: activeColor,
                borderColor: `${activeColor}55`,
                backgroundColor: `${activeColor}18`,
              }}
            >
              {statusTextFor(activePlane.score)} · {activePlane.score}
            </span>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#a9b0ba]">{activePlane.desc}</p>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#1d242e] pt-2.5 font-mono-tech text-[10px] text-[#737d8a]">
            <span className="tabular-nums">
              {activeFindings} finding{activeFindings === 1 ? '' : 's'} logged
            </span>
            <div className="flex items-center gap-2">
              {onInspectPlane && (
                <button
                  type="button"
                  onClick={() => onInspectPlane(activePlane.telemetryFilter)}
                  className="inline-flex items-center gap-1 text-[#7b9fb6] hover:text-[#edf0f4]"
                >
                  Logs
                  <ArrowUpRight className="h-3 w-3" />
                </button>
              )}
              <button
                type="button"
                onClick={() => onFindings(activePlane.key)}
                className="inline-flex items-center gap-1 text-[#d9808a] hover:text-[#edf0f4]"
              >
                Findings
                <ArrowUpRight className="h-3 w-3" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Center: Interactive Isometric Canvas */}
      <div className="relative">
        <canvas
          ref={canvasRef}
          aria-label="Interactive seven-plane security posture stack"
          onPointerMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            pointerTiltRef.current = {
              x: ((e.clientX - rect.left) / rect.width - 0.5) * 1.4,
              y: ((e.clientY - rect.top) / rect.height - 0.5) * 1.4,
            };
            setHovered(hitTestPlane(e.clientY));
          }}
          onPointerLeave={() => {
            pointerTiltRef.current = { x: 0, y: 0 };
            setHovered(null);
          }}
          onClick={(e) => {
            const hit = hitTestPlane(e.clientY);
            if (hit !== null) setSel(hit);
          }}
        />
        <div className="mt-1 text-center font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
          Click any plate to inspect plane
        </div>
      </div>

      {/* Right: Selectable Plane Stack */}
      <div className="sx-planes">
        <div className="mb-1 flex items-center justify-between px-2 font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
          <span>Security Plane</span>
          <span>Score</span>
        </div>
        {planes.map((plane, i) => {
          const c = colorFor(plane.score);
          const count = findingCounts[plane.key] ?? 0;
          return (
            <button
              key={plane.key}
              type="button"
              className="sx-plane-btn"
              aria-pressed={i === sel}
              onMouseEnter={() => setHovered(i)}
              onMouseLeave={() => setHovered(null)}
              onClick={() => setSel(i)}
            >
              <span className="flex min-w-0 items-center gap-2">
                <span className="truncate">{plane.label}</span>
                {count > 0 && (
                  <span className="rounded-sm bg-[#b94a55]/18 px-1 font-mono-tech text-[9px] text-[#e09199] tabular-nums">
                    {count}
                  </span>
                )}
              </span>
              <b className="font-mono-tech text-[11px] font-medium tabular-nums" style={{ color: c }}>
                {plane.score}
              </b>
              <i style={{ width: `${plane.score}%`, backgroundColor: c }} />
            </button>
          );
        })}

        <button
          type="button"
          onClick={() => onFindings('all')}
          className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-sm border border-[#323c49] bg-[#171c23] px-3 py-2 font-mono-tech text-[11px] font-medium text-[#edf0f4] hover:border-[#b94a55]/55 hover:bg-[#1e242d]"
        >
          <Radar className="h-3.5 w-3.5 text-[#7b9fb6]" />
          Open Scanner &amp; Findings
        </button>
      </div>
    </section>
  );
}
