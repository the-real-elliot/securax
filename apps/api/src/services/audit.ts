import type { AegisDatabase } from '../db/database.js';
import { generateId, sha256Hex } from '../lib/crypto.js';

export interface AuditEntryInput {
  orgId: string | null;
  actorUserId?: string | null;
  actorEmail?: string | null;
  actorRole?: string | null;
  scope: 'org' | 'platform';
  action: string;
  targetType: string;
  targetId?: string | null;
  metadata?: Record<string, unknown>;
  sourceIp?: string | null;
}

const GENESIS_HASH = '0'.repeat(64);

function computeAuditEntryHash(params: {
  prevHash: string;
  id: string;
  orgId: string | null;
  scope: string;
  action: string;
  targetType: string;
  targetId: string | null;
  metadataJson: string;
  createdAt: string;
}): string {
  const canonical = [
    params.prevHash,
    params.id,
    params.orgId ?? 'platform',
    params.scope,
    params.action,
    params.targetType,
    params.targetId ?? '',
    params.metadataJson,
    params.createdAt,
  ].join('|');
  return sha256Hex(canonical);
}

export class AuditService {
  private writeChain: Promise<void> = Promise.resolve();

  constructor(private readonly db: AegisDatabase) {}

  async record(entry: AuditEntryInput): Promise<void> {
    // Serialize hash-chain appends to maintain strict prev_hash ordering per PostgreSQL ledger
    const work = async () => {
      const id = generateId('aud');
      const createdAt = new Date().toISOString();
      const metadataJson = JSON.stringify(entry.metadata ?? {});

      const lastRow = entry.orgId
        ? await this.db.get<{ entry_hash: string | null }>(
            `SELECT entry_hash FROM audit_logs WHERE org_id = $1 AND entry_hash IS NOT NULL ORDER BY created_at DESC LIMIT 1`,
            [entry.orgId]
          )
        : await this.db.get<{ entry_hash: string | null }>(
            `SELECT entry_hash FROM audit_logs WHERE org_id IS NULL AND entry_hash IS NOT NULL ORDER BY created_at DESC LIMIT 1`
          );

      const prevHash = lastRow?.entry_hash ?? GENESIS_HASH;
      const entryHash = computeAuditEntryHash({
        prevHash,
        id,
        orgId: entry.orgId,
        scope: entry.scope,
        action: entry.action,
        targetType: entry.targetType,
        targetId: entry.targetId ?? null,
        metadataJson,
        createdAt,
      });

      await this.db.run(
        `INSERT INTO audit_logs (
          id, org_id, actor_user_id, actor_email, actor_role, scope,
          action, target_type, target_id, metadata_json, source_ip, prev_hash, entry_hash, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
        [
          id,
          entry.orgId,
          entry.actorUserId ?? null,
          entry.actorEmail ?? null,
          entry.actorRole ?? null,
          entry.scope,
          entry.action,
          entry.targetType,
          entry.targetId ?? null,
          metadataJson,
          entry.sourceIp ?? null,
          prevHash,
          entryHash,
          createdAt,
        ]
      );
    };

    const next = this.writeChain.then(work, work);
    this.writeChain = next.catch(() => undefined);
    await next;
  }

  async verifyChain(orgId: string | null): Promise<{
    valid: boolean;
    checkedCount: number;
    brokenEntryId: string | null;
    latestHash: string | null;
  }> {
    await this.writeChain;
    const rows = orgId
      ? await this.db.all<Record<string, unknown>>(
          `SELECT id, org_id, scope, action, target_type, target_id, metadata_json, prev_hash, entry_hash, created_at
           FROM audit_logs WHERE org_id = $1 AND entry_hash IS NOT NULL ORDER BY created_at ASC`,
          [orgId]
        )
      : await this.db.all<Record<string, unknown>>(
          `SELECT id, org_id, scope, action, target_type, target_id, metadata_json, prev_hash, entry_hash, created_at
           FROM audit_logs WHERE org_id IS NULL AND entry_hash IS NOT NULL ORDER BY created_at ASC`
        );

    let expectedPrev = GENESIS_HASH;
    let latestHash: string | null = null;
    for (const r of rows) {
      const id = String(r.id);
      const prevHash = String(r.prev_hash ?? '');
      const storedHash = String(r.entry_hash ?? '');
      if (prevHash !== expectedPrev) {
        return { valid: false, checkedCount: rows.length, brokenEntryId: id, latestHash };
      }
      const recomputed = computeAuditEntryHash({
        prevHash,
        id,
        orgId: r.org_id ? String(r.org_id) : null,
        scope: String(r.scope),
        action: String(r.action),
        targetType: String(r.target_type),
        targetId: r.target_id ? String(r.target_id) : null,
        metadataJson: String(r.metadata_json ?? '{}'),
        createdAt: String(r.created_at),
      });
      if (recomputed !== storedHash) {
        return { valid: false, checkedCount: rows.length, brokenEntryId: id, latestHash };
      }
      expectedPrev = storedHash;
      latestHash = storedHash;
    }

    return {
      valid: true,
      checkedCount: rows.length,
      brokenEntryId: null,
      latestHash,
    };
  }

  async listForOrg(orgId: string, limit = 100): Promise<Record<string, unknown>[]> {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM audit_logs WHERE org_id = $1 AND scope = 'org' ORDER BY created_at DESC LIMIT $2`,
      [orgId, limit]
    );
    return rows.map((r) => ({
      ...r,
      metadata: JSON.parse(String(r.metadata_json ?? '{}')),
    }));
  }

  async listPlatform(limit = 150): Promise<Record<string, unknown>[]> {
    const rows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1`,
      [limit]
    );
    return rows.map((r) => ({
      ...r,
      metadata: JSON.parse(String(r.metadata_json ?? '{}')),
    }));
  }
}
