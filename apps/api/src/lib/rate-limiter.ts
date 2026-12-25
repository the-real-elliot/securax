import { connect as netConnect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';

export interface RateLimitCheckResult {
  exceeded: boolean;
  remaining: number;
  resetMs: number;
  backend: 'redis' | 'memory';
}

class MemorySlidingWindowLimiter {
  private readonly buckets = new Map<string, number[]>();

  check(key: string, limit: number, windowMs: number): RateLimitCheckResult {
    const now = Date.now();
    if (this.buckets.size > 5000) {
      for (const [k, ts] of this.buckets.entries()) {
        if (ts.every((t) => now - t >= windowMs)) {
          this.buckets.delete(k);
        }
      }
      if (this.buckets.size > 8000) {
        this.buckets.clear();
      }
    }

    const hits = (this.buckets.get(key) ?? []).filter((t) => now - t < windowMs);
    hits.push(now);
    this.buckets.set(key, hits);

    if (hits.length > limit) {
      const oldest = hits[0] ?? now;
      return {
        exceeded: true,
        remaining: 0,
        resetMs: Math.max(1000, windowMs - (now - oldest)),
        backend: 'memory',
      };
    }

    return {
      exceeded: false,
      remaining: Math.max(0, limit - hits.length),
      resetMs: windowMs,
      backend: 'memory',
    };
  }
}

function encodeRespCommand(args: string[]): string {
  let out = `*${args.length}\r\n`;
  for (const a of args) {
    const bufLen = Buffer.byteLength(a, 'utf8');
    out += `$${bufLen}\r\n${a}\r\n`;
  }
  return out;
}

async function execRedisPipeline(
  redisUrl: string,
  commands: string[][]
): Promise<Array<string | number | null>> {
  const parsed = new URL(redisUrl);
  const useTls = parsed.protocol === 'rediss:';
  const host = parsed.hostname || '127.0.0.1';
  const port = parsed.port ? Number(parsed.port) : 6379;
  const dbNum = parsed.pathname && parsed.pathname.length > 1 ? Number(parsed.pathname.slice(1)) : 0;
  const password = parsed.password ? decodeURIComponent(parsed.password) : null;
  const username = parsed.username ? decodeURIComponent(parsed.username) : null;

  const prefixCmds: string[][] = [];
  if (password) {
    prefixCmds.push(username ? ['AUTH', username, password] : ['AUTH', password]);
  }
  if (Number.isInteger(dbNum) && dbNum > 0) {
    prefixCmds.push(['SELECT', String(dbNum)]);
  }
  const allCmds = [...prefixCmds, ...commands];

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err?: Error, values?: Array<string | number | null>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve((values ?? []).slice(prefixCmds.length));
    };

    const socket = useTls
      ? tlsConnect({ host, port, servername: host })
      : netConnect({ host, port });

    const timer = setTimeout(() => {
      finish(new Error('Redis rate-limit timeout'));
    }, 600);

    let buffer = '';
    const results: Array<string | number | null> = [];

    const parseReplies = () => {
      while (buffer.length > 0 && results.length < allCmds.length) {
        const lineEnd = buffer.indexOf('\r\n');
        if (lineEnd === -1) break;
        const prefix = buffer[0];
        const line = buffer.slice(1, lineEnd);

        if (prefix === '+' || prefix === '-' || prefix === ':') {
          buffer = buffer.slice(lineEnd + 2);
          if (prefix === '-') {
            finish(new Error(`Redis error: ${line}`));
            return;
          }
          results.push(prefix === ':' ? Number(line) : line);
        } else if (prefix === '$') {
          const len = Number(line);
          if (len === -1) {
            buffer = buffer.slice(lineEnd + 2);
            results.push(null);
          } else {
            const totalNeed = lineEnd + 2 + len + 2;
            if (buffer.length < totalNeed) break;
            const bulk = buffer.slice(lineEnd + 2, lineEnd + 2 + len);
            buffer = buffer.slice(totalNeed);
            results.push(bulk);
          }
        } else if (prefix === '*') {
          // Consume array header cleanly for EXEC/pipeline responses
          buffer = buffer.slice(lineEnd + 2);
        } else {
          finish(new Error('Unsupported Redis RESP frame'));
          return;
        }
      }

      if (results.length >= allCmds.length) {
        finish(undefined, results);
      }
    };

    socket.once('error', (err) => finish(err));
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      parseReplies();
    });
    socket.once('connect', () => {
      const payload = allCmds.map(encodeRespCommand).join('');
      socket.write(payload);
    });
  });
}

export class DistributedRateLimiter {
  private readonly fallback = new MemorySlidingWindowLimiter();

  constructor(private readonly redisUrl: string | null) {}

  get mode(): 'redis' | 'memory' {
    return this.redisUrl ? 'redis' : 'memory';
  }

  async consume(
    key: string,
    limit: number,
    windowMs = 60_000
  ): Promise<RateLimitCheckResult> {
    if (!this.redisUrl) {
      return this.fallback.check(key, limit, windowMs);
    }

    const now = Date.now();
    const minScore = now - windowMs;
    const member = `${now}-${Math.random().toString(36).slice(2, 10)}`;
    const redisKey = `securax:rl:${key}`;
    const ttlSec = Math.max(1, Math.ceil(windowMs / 1000) + 5);

    try {
      const replies = await execRedisPipeline(this.redisUrl, [
        ['ZREMRANGEBYSCORE', redisKey, '0', String(minScore)],
        ['ZADD', redisKey, String(now), member],
        ['ZCARD', redisKey],
        ['EXPIRE', redisKey, String(ttlSec)],
      ]);

      const count = Number(replies[2] ?? 1);
      if (count > limit) {
        return {
          exceeded: true,
          remaining: 0,
          resetMs: Math.min(windowMs, 15_000),
          backend: 'redis',
        };
      }
      return {
        exceeded: false,
        remaining: Math.max(0, limit - count),
        resetMs: windowMs,
        backend: 'redis',
      };
    } catch {
      // Fail-safe fallback to bounded in-memory sliding window if Redis is temporarily unavailable
      return this.fallback.check(key, limit, windowMs);
    }
  }
}
