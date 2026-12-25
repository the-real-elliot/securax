import type { AegisDatabase } from '../db/database.js';
import { generateId } from '../lib/crypto.js';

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

export class AuditService {
  constructor(private readonly db: AegisDatabase) {}

  async record(entry: AuditEntryInput): Promise<void> {
    await this.db.run(
      `INSERT INTO audit_logs (
        id, org_id, actor_user_id, actor_email, actor_role, scope,
        action, target_type, target_id, metadata_json, source_ip, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        generateId('aud'),
        entry.orgId,
        entry.actorUserId ?? null,
        entry.actorEmail ?? null,
        entry.actorRole ?? null,
        entry.scope,
        entry.action,
        entry.targetType,
        entry.targetId ?? null,
        JSON.stringify(entry.metadata ?? {}),
        entry.sourceIp ?? null,
        new Date().toISOString(),
      ]
    );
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
