import type { AegisDatabase } from '../db/database.js';
import { generateId } from '../lib/crypto.js';

export type JobHandler = (payload: Record<string, unknown>) => Promise<void> | void;

export class BackgroundJobQueue {
  private readonly handlers = new Map<string, JobHandler>();
  private pendingChain: Promise<void> = Promise.resolve();

  constructor(private readonly db: AegisDatabase) {}

  register(jobType: string, handler: JobHandler): void {
    this.handlers.set(jobType, handler);
  }

  async enqueue(
    orgId: string | null,
    jobType: string,
    payload: Record<string, unknown>
  ): Promise<string> {
    const id = generateId('job');
    const now = new Date().toISOString();
    await this.db.run(
      `INSERT INTO background_jobs (
        id, org_id, job_type, payload_json, status, attempts, error_message, created_at, completed_at
      ) VALUES ($1, $2, $3, $4, 'queued', 0, NULL, $5, NULL)`,
      [id, orgId, jobType, JSON.stringify(payload), now]
    );

    // Execute asynchronously on microtask/worker chain so request path stays fast
    // while tests can await `drain()` deterministically.
    this.pendingChain = this.pendingChain.then(() => this.runJob(id, jobType, payload));
    return id;
  }

  async runSync(
    orgId: string | null,
    jobType: string,
    payload: Record<string, unknown>
  ): Promise<string> {
    const id = generateId('job');
    const now = new Date().toISOString();
    await this.db.run(
      `INSERT INTO background_jobs (
        id, org_id, job_type, payload_json, status, attempts, error_message, created_at, completed_at
      ) VALUES ($1, $2, $3, $4, 'queued', 0, NULL, $5, NULL)`,
      [id, orgId, jobType, JSON.stringify(payload), now]
    );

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
      await this.db.run(
        `UPDATE background_jobs SET status = 'failed', attempts = attempts + 1, error_message = $1, completed_at = $2 WHERE id = $3`,
        [`No handler registered for ${jobType}`, new Date().toISOString(), id]
      );
      return;
    }

    await this.db.run(
      `UPDATE background_jobs SET status = 'running', attempts = attempts + 1 WHERE id = $1`,
      [id]
    );

    try {
      await handler(payload);
      await this.db.run(
        `UPDATE background_jobs SET status = 'completed', completed_at = $1 WHERE id = $2`,
        [new Date().toISOString(), id]
      );
    } catch (err) {
      await this.db.run(
        `UPDATE background_jobs SET status = 'failed', error_message = $1, completed_at = $2 WHERE id = $3`,
        [(err as Error).message, new Date().toISOString(), id]
      );
    }
  }

  async getMetrics() {
    const counts = await this.db.all<{ status: string; cnt: number }>(
      `SELECT status, COUNT(*)::int as cnt FROM background_jobs GROUP BY status`
    );
    const recent = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM background_jobs ORDER BY created_at DESC LIMIT 50`
    );
    return { counts, recent };
  }
}
