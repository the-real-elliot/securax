import type { DatabaseSync } from 'node:sqlite';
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
  constructor(private readonly db: DatabaseSync) {}

  record(entry: AuditEntryInput): void {
    const stmt = this.db.prepare(`
      INSERT INTO audit_logs (
        id, org_id, actor_user_id, actor_email, actor_role, scope,
        action, target_type, target_id, metadata_json, source_ip, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    stmt.run(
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
      new Date().toISOString()
    );
  }

  listForOrg(orgId: string, limit = 100): Record<string, unknown>[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM audit_logs WHERE org_id = ? AND scope = 'org' ORDER BY created_at DESC LIMIT ?`
      )
      .all(orgId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      ...r,
      metadata: JSON.parse(String(r.metadata_json ?? '{}')),
    }));
  }

  listPlatform(limit = 150): Record<string, unknown>[] {
    const rows = this.db
      .prepare(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?`)
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      ...r,
      metadata: JSON.parse(String(r.metadata_json ?? '{}')),
    }));
  }
}
