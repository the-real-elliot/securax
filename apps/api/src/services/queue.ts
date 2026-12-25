import type { DatabaseSync } from 'node:sqlite';
import { generateId } from '../lib/crypto.js';

export type JobHandler = (payload: Record<string, unknown>) => Promise<void> | void;

export class BackgroundJobQueue {
  private readonly handlers = new Map<string, JobHandler>();
  private pendingChain: Promise<void> = Promise.resolve();

  constructor(private readonly db: DatabaseSync) {}

  register(jobType: string, handler: JobHandler): void {
    this.handlers.set(jobType, handler);
  }

  enqueue(orgId: string | null, jobType: string, payload: Record<string, unknown>): string {
    const id = generateId('job');
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO background_jobs (
          id, org_id, job_type, payload_json, status, attempts, error_message, created_at, completed_at
        ) VALUES (?, ?, ?, ?, 'queued', 0, NULL, ?, NULL)`
      )
      .run(id, orgId, jobType, JSON.stringify(payload), now);

    // Execute asynchronously on microtask/worker chain so request path stays fast
    // while tests can await `drain()` deterministically.
    this.pendingChain = this.pendingChain.then(() => this.runJob(id, jobType, payload));
    return id;
  }

  async runSync(orgId: string | null, jobType: string, payload: Record<string, unknown>): Promise<string> {
    const id = generateId('job');
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO background_jobs (
          id, org_id, job_type, payload_json, status, attempts, error_message, created_at, completed_at
        ) VALUES (?, ?, ?, ?, 'queued', 0, NULL, ?, NULL)`
      )
      .run(id, orgId, jobType, JSON.stringify(payload), now);

    await this.runJob(id, jobType, payload);
    return id;
  }

  async drain(): Promise<void> {
    await this.pendingChain;
  }

  private async runJob(
    id: string,
    jobType: string,
    payload: Record<string, unknown>
  ): Promise<void> {
    const handler = this.handlers.get(jobType);
    if (!handler) {
      this.db
        .prepare(
          `UPDATE background_jobs SET status = 'failed', attempts = attempts + 1, error_message = ?, completed_at = ? WHERE id = ?`
        )
        .run(`No handler registered for ${jobType}`, new Date().toISOString(), id);
      return;
    }

    this.db
      .prepare(`UPDATE background_jobs SET status = 'running', attempts = attempts + 1 WHERE id = ?`)
      .run(id);

    try {
      await handler(payload);
      this.db
        .prepare(`UPDATE background_jobs SET status = 'completed', completed_at = ? WHERE id = ?`)
        .run(new Date().toISOString(), id);
    } catch (err) {
      this.db
        .prepare(
          `UPDATE background_jobs SET status = 'failed', error_message = ?, completed_at = ? WHERE id = ?`
        )
        .run((err as Error).message, new Date().toISOString(), id);
    }
  }

  getMetrics() {
    const counts = this.db
      .prepare(`SELECT status, COUNT(*) as cnt FROM background_jobs GROUP BY status`)
      .all() as Array<{ status: string; cnt: number }>;
    const recent = this.db
      .prepare(`SELECT * FROM background_jobs ORDER BY created_at DESC LIMIT 50`)
      .all();
    return { counts, recent };
  }
}
