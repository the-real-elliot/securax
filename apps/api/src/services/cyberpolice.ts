import type { AegisDatabase } from '../db/database.js';
import { generateId } from '../lib/crypto.js';
import { securityEventBus } from '../lib/events-bus.js';
import type { AuditService } from './audit.js';
import type { PolicyAndProtectionService } from './policy.js';

export type RuntimeExceptionType =
  | 'json_prototype_pollution'
  | 'json_depth_bomb'
  | 'header_bomb'
  | 'hpp_flood'
  | 'request_smuggling'
  | 'forbidden_http_method'
  | 'middleware_bypass_header'
  | 'malformed_url_evasion'
  | 'malformed_json_payload'
  | 'auth_abuse_exception'
  | 'unhandled_server_exception'
  | 'repeat_offender_auto_ban'
  | 'watchdog_burst_ban';

export interface RuntimeExceptionRecord {
  id: string;
  timestamp: string;
  orgId: string | null;
  type: RuntimeExceptionType;
  severity: 'medium' | 'high' | 'critical';
  sourceIp: string;
  method: string;
  path: string;
  actionTaken: 'rejected' | 'logged' | 'auto_banned';
  detail: string;
}

interface StrikeBucket {
  count: number;
  windowStartMs: number;
  lastType: RuntimeExceptionType;
}

interface BanEntry {
  ip: string;
  orgId: string | null; // null = global platform ban
  reason: string;
  expiresAtMs: number;
  createdAt: string;
}

const MAX_RECENT_EXCEPTIONS = 200;
const MAX_STRIKE_BUCKETS = 10_000;
const STRIKE_WINDOW_MS = 5 * 60_000; // 5-minute rolling window
const AUTO_BAN_STRIKE_THRESHOLD = 3;
const AUTO_BAN_TTL_MS = 24 * 60 * 60_000; // 24-hour autonomous ban

export function inspectJsonSafety(
  rawJson: string,
  maxDepth = 24
): { safe: boolean; reason?: 'json_prototype_pollution' | 'json_depth_bomb'; detail?: string } {
  // Fast text check for prototype pollution keys before recursive walk
  if (/"(?:__proto__|__defineGetter__|__defineSetter__)"\s*:/.test(rawJson)) {
    return {
      safe: false,
      reason: 'json_prototype_pollution',
      detail: 'Blocked dangerous prototype-pollution property key in JSON payload',
    };
  }
  if (/"constructor"\s*:\s*\{\s*"prototype"\s*:/.test(rawJson)) {
    return {
      safe: false,
      reason: 'json_prototype_pollution',
      detail: 'Blocked constructor.prototype pollution chain in JSON payload',
    };
  }

  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < rawJson.length; i++) {
    const ch = rawJson[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === '{' || ch === '[') {
      depth += 1;
      if (depth > maxDepth) {
        return {
          safe: false,
          reason: 'json_depth_bomb',
          detail: `JSON nesting depth exceeded maximum allowed limit (${maxDepth})`,
        };
      }
    } else if (ch === '}' || ch === ']') {
      depth = Math.max(0, depth - 1);
    }
  }

  return { safe: true };
}

export class CyberPoliceGuard {
  private readonly recentExceptions: RuntimeExceptionRecord[] = [];
  private readonly strikes = new Map<string, StrikeBucket>();
  private readonly bans = new Map<string, BanEntry>();
  private totalExceptions = 0;
  private totalBlocked = 0;
  private totalAutoBans = 0;
  private totalStrikes = 0;
  private lastWatchdogSweepAt: string | null = null;
  private watchdogSweepsRun = 0;

  constructor(
    private readonly db: AegisDatabase,
    private readonly audit: AuditService,
    private readonly policy: PolicyAndProtectionService
  ) {}

  private normalizeIp(ip: string | undefined | null): string {
    return String(ip ?? 'unknown').replace(/^::ffff:/i, '').trim() || 'unknown';
  }

  private banKey(orgId: string | null, ip: string): string {
    return `${orgId ?? '*'}:${this.normalizeIp(ip)}`;
  }

  private pruneMaps(nowMs: number): void {
    for (const [k, ban] of this.bans.entries()) {
      if (ban.expiresAtMs <= nowMs) this.bans.delete(k);
    }
    if (this.strikes.size > MAX_STRIKE_BUCKETS) {
      for (const [k, b] of this.strikes.entries()) {
        if (nowMs - b.windowStartMs > STRIKE_WINDOW_MS) {
          this.strikes.delete(k);
        }
      }
      while (this.strikes.size > MAX_STRIKE_BUCKETS) {
        const oldest = this.strikes.keys().next().value;
        if (!oldest) break;
        this.strikes.delete(oldest);
      }
    }
  }

  isIpBanned(ip: string | undefined | null, orgId: string | null = null): BanEntry | null {
    const clean = this.normalizeIp(ip);
    const nowMs = Date.now();
    const globalBan = this.bans.get(this.banKey(null, clean));
    if (globalBan) {
      if (globalBan.expiresAtMs > nowMs) return globalBan;
      this.bans.delete(this.banKey(null, clean));
    }
    if (orgId) {
      const orgBan = this.bans.get(this.banKey(orgId, clean));
      if (orgBan) {
        if (orgBan.expiresAtMs > nowMs) return orgBan;
        this.bans.delete(this.banKey(orgId, clean));
      }
    }
    return null;
  }

  incrementBlocked(): void {
    this.totalBlocked += 1;
  }

  unbanTarget(orgId: string | null, target: string): void {
    const clean = this.normalizeIp(target);
    this.bans.delete(this.banKey(orgId, clean));
    this.bans.delete(this.banKey(null, clean));
    this.strikes.delete(this.banKey(orgId, clean));
    this.strikes.delete(this.banKey(null, clean));
  }

  async banIp(params: {
    orgId: string | null;
    ip: string;
    reason: string;
    ttlMs?: number;
    persistRestriction?: boolean;
  }): Promise<void> {
    const clean = this.normalizeIp(params.ip);
    if (!clean || clean === 'unknown') return;
    const nowMs = Date.now();
    const expiresAtMs = nowMs + (params.ttlMs ?? AUTO_BAN_TTL_MS);
    const nowIso = new Date(nowMs).toISOString();
    const key = this.banKey(params.orgId, clean);
    const alreadyBanned = this.bans.has(key) && (this.bans.get(key)?.expiresAtMs ?? 0) > nowMs;

    this.bans.set(key, {
      ip: clean,
      orgId: params.orgId,
      reason: params.reason,
      expiresAtMs,
      createdAt: nowIso,
    });

    if (!alreadyBanned) {
      this.totalAutoBans += 1;
      await this.audit
        .record({
          orgId: params.orgId,
          actorEmail: 'securax-cyberpolice',
          actorRole: 'system',
          scope: params.orgId ? 'org' : 'platform',
          action: 'cyberpolice.auto_ban_ip',
          targetType: 'ip',
          targetId: clean,
          metadata: { reason: params.reason, expiresAt: new Date(expiresAtMs).toISOString() },
          sourceIp: clean,
        })
        .catch(() => undefined);

      if (params.persistRestriction && params.orgId) {
        const proj = await this.db
          .get<{ id: string }>(`SELECT id FROM projects WHERE org_id = $1 LIMIT 1`, [params.orgId])
          .catch(() => undefined);
        if (proj) {
          const exists = await this.db
            .get<{ id: string }>(
              `SELECT id FROM active_restrictions WHERE org_id = $1 AND restriction_type = 'block_ip' AND target = $2 AND active = 1`,
              [params.orgId, clean]
            )
            .catch(() => undefined);
          if (!exists) {
            await this.policy
              .activateRestriction({
                orgId: params.orgId,
                projectId: proj.id,
                remediationId: null,
                restrictionType: 'block_ip',
                target: clean,
                reason: `[CyberPolice] ${params.reason}`,
                ttlMinutes: Math.round((params.ttlMs ?? AUTO_BAN_TTL_MS) / 60_000),
              })
              .catch(() => undefined);
          }
        }
      }

      securityEventBus.publish({
        type: 'remediation_updated',
        orgId: params.orgId ?? 'platform',
        timestamp: nowIso,
        data: { source: 'cyberpolice', action: 'auto_ban_ip', ip: clean, reason: params.reason },
      });
    }
  }

  async recordException(params: {
    orgId?: string | null;
    type: RuntimeExceptionType;
    severity: 'medium' | 'high' | 'critical';
    sourceIp?: string | null;
    method: string;
    path: string;
    detail: string;
    countStrike?: boolean;
    rejected?: boolean;
  }): Promise<RuntimeExceptionRecord> {
    const nowMs = Date.now();
    this.pruneMaps(nowMs);
    const cleanIp = this.normalizeIp(params.sourceIp);
    const orgId = params.orgId ?? null;
    const nowIso = new Date(nowMs).toISOString();

    this.totalExceptions += 1;
    if (params.rejected !== false) {
      this.totalBlocked += 1;
    }

    let actionTaken: RuntimeExceptionRecord['actionTaken'] =
      params.rejected === false ? 'logged' : 'rejected';

    if (params.countStrike !== false && cleanIp !== 'unknown') {
      const sKey = this.banKey(orgId, cleanIp);
      let bucket = this.strikes.get(sKey);
      if (!bucket || nowMs - bucket.windowStartMs > STRIKE_WINDOW_MS) {
        bucket = { count: 0, windowStartMs: nowMs, lastType: params.type };
      }
      bucket.count += params.severity === 'critical' ? 2 : 1;
      bucket.lastType = params.type;
      this.strikes.set(sKey, bucket);
      this.totalStrikes += 1;

      if (bucket.count >= AUTO_BAN_STRIKE_THRESHOLD) {
        actionTaken = 'auto_banned';
        await this.banIp({
          orgId,
          ip: cleanIp,
          reason: `Repeated runtime security exceptions (${bucket.count} strikes, last=${params.type})`,
          persistRestriction: Boolean(orgId),
        });
      }
    }

    const record: RuntimeExceptionRecord = {
      id: generateId('cpx'),
      timestamp: nowIso,
      orgId,
      type: params.type,
      severity: params.severity,
      sourceIp: cleanIp,
      method: params.method.toUpperCase(),
      path: params.path.slice(0, 180),
      actionTaken,
      detail: params.detail.slice(0, 240),
    };

    this.recentExceptions.unshift(record);
    if (this.recentExceptions.length > MAX_RECENT_EXCEPTIONS) {
      this.recentExceptions.length = MAX_RECENT_EXCEPTIONS;
    }

    // Persist high/critical runtime exceptions into immutable hash-chained audit trail
    if (params.severity === 'high' || params.severity === 'critical') {
      void this.audit
        .record({
          orgId,
          actorEmail: 'securax-cyberpolice',
          actorRole: 'system',
          scope: orgId ? 'org' : 'platform',
          action: `cyberpolice.exception:${params.type}`,
          targetType: 'runtime_exception',
          targetId: record.id,
          metadata: { method: record.method, path: record.path, detail: record.detail, actionTaken },
          sourceIp: cleanIp,
        })
        .catch(() => undefined);
    }

    return record;
  }

  /**
   * 24/7 Autonomous CyberPolice Watchdog Sweep:
   * - Scans recent 5-minute gateway requests & security events for repeat attackers
   * - Immediately auto-bans burst attackers (>= 3 blocked/high-risk signals) with ZERO approval
   * - Cleans expired DB restrictions & expired in-memory bans
   */
  async runWatchdogSweep(orgId: string): Promise<{
    orgId: string;
    autoBannedIps: string[];
    expiredCleared: number;
    checkedAt: string;
  }> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const cutoffIso = new Date(nowMs - STRIKE_WINDOW_MS).toISOString();
    this.pruneMaps(nowMs);

    const org = await this.db.get<{ operating_mode: string }>(
      `SELECT operating_mode FROM organizations WHERE id = $1`,
      [orgId]
    );
    const autoBannedIps: string[] = [];

    if (org?.operating_mode === 'AUTONOMOUS') {
      const repeatOffenders = await this.db.all<{ source_ip: string; cnt: number }>(
        `SELECT source_ip, COUNT(*)::int as cnt
         FROM gateway_requests
         WHERE org_id = $1 AND decision IN ('BLOCK', 'THROTTLE', 'CHALLENGE', 'REQUIRE_APPROVAL')
           AND source_ip IS NOT NULL AND source_ip != ''
           AND created_at >= $2
         GROUP BY source_ip
         HAVING COUNT(*) >= 3
         ORDER BY cnt DESC
         LIMIT 25`,
        [orgId, cutoffIso]
      );

      for (const row of repeatOffenders) {
        if (!this.isIpBanned(row.source_ip, orgId)) {
          await this.banIp({
            orgId,
            ip: row.source_ip,
            reason: `24/7 Watchdog detected ${row.cnt} malicious/blocked gateway requests in 5 minutes`,
            persistRestriction: true,
          });
          autoBannedIps.push(this.normalizeIp(row.source_ip));
        }
      }
    }

    const cleared = await this.db.run(
      `UPDATE active_restrictions SET active = 0
       WHERE org_id = $1 AND active = 1 AND expires_at IS NOT NULL AND expires_at <= $2`,
      [orgId, nowIso]
    );

    this.lastWatchdogSweepAt = nowIso;
    this.watchdogSweepsRun += 1;

    return {
      orgId,
      autoBannedIps,
      expiredCleared: cleared.changes ?? 0,
      checkedAt: nowIso,
    };
  }

  async runWatchdogSweepAll(): Promise<void> {
    const orgs = await this.db.all<{ id: string }>(
      `SELECT id FROM organizations WHERE status = 'active'`
    );
    for (const org of orgs) {
      await this.runWatchdogSweep(org.id).catch(() => undefined);
    }
  }

  getStatus(orgId: string | null = null) {
    const nowMs = Date.now();
    this.pruneMaps(nowMs);
    const activeBans = Array.from(this.bans.values())
      .filter((b) => orgId === null || b.orgId === null || b.orgId === orgId)
      .map((b) => ({
        ip: b.ip,
        orgId: b.orgId,
        reason: b.reason,
        createdAt: b.createdAt,
        expiresAt: new Date(b.expiresAtMs).toISOString(),
      }));

    const exceptions = this.recentExceptions
      .filter((e) => orgId === null || e.orgId === null || e.orgId === orgId)
      .slice(0, 30);

    return {
      watchdogActive: true,
      mode: 'zero_approval_cyberpolice',
      autoBanStrikeThreshold: AUTO_BAN_STRIKE_THRESHOLD,
      strikeWindowMinutes: STRIKE_WINDOW_MS / 60_000,
      totalRuntimeExceptionsCaught: this.totalExceptions,
      totalBlockedRequests: this.totalBlocked,
      totalAutoBans: this.totalAutoBans,
      totalStrikesRecorded: this.totalStrikes,
      watchdogSweepsRun: this.watchdogSweepsRun,
      lastWatchdogSweepAt: this.lastWatchdogSweepAt,
      activeBannedIps: activeBans,
      recentExceptions: exceptions,
    };
  }
}
