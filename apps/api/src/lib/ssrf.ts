import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10 & Alibaba metadata
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function expandIpv6Groups(raw: string): number[] | null {
  const clean = raw.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!clean.includes(':')) return null;

  let ipv6Str = clean;
  const lastColon = clean.lastIndexOf(':');
  const tail = clean.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    ipv6Str = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const sides = ipv6Str.split('::');
  if (sides.length > 2) return null;

  const left = sides[0] ? sides[0].split(':').filter(Boolean) : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (sides.length === 1 && left.length !== 8)) return null;

  const full = [...left, ...Array<string>(sides.length === 2 ? missing : 0).fill('0'), ...right];
  if (full.length !== 8) return null;

  const nums = full.map((g) => Number.parseInt(g, 16));
  if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return nums;
}

function extractMappedIpv4FromHextets(groups: number[]): string | null {
  const isV4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    (groups[5] === 0xffff || groups[5] === 0);
  if (!isV4Mapped) return null;
  const a = (groups[6] >> 8) & 0xff;
  const b = groups[6] & 0xff;
  const c = (groups[7] >> 8) & 0xff;
  const d = groups[7] & 0xff;
  return `${a}.${b}.${c}.${d}`;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (isIP(normalized) === 4) {
    return isPrivateOrReservedIpv4(normalized);
  }
  if (isIP(normalized) === 6) {
    const groups = expandIpv6Groups(normalized);
    if (!groups) return true;

    const allZero = groups.every((g) => g === 0);
    if (allZero) return true;
    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) return true;

    const mappedV4 = extractMappedIpv4FromHextets(groups);
    if (mappedV4) {
      return isPrivateOrReservedIpv4(mappedV4);
    }

    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    if ((groups[0] & 0xff00) === 0xff00) return true;
    if (groups[0] === 0x0064 && groups[1] === 0xff9b) return true;
    if (groups[0] === 0x2002) return true;
    if (groups[0] === 0x2001 && groups[1] === 0x0000) return true;
    return false;
  }
  return true;
}

export interface SsrfValidationResult {
  safe: boolean;
  reason?: string;
  resolvedUrl?: URL;
  resolvedAddress?: string;
  addressFamily?: 4 | 6;
}

const METADATA_IPS = new Set(['169.254.169.254', '169.254.170.2', '100.100.100.200']);

const SSRF_BYPASS_DOMAIN_RE =
  /(?:^|\.)(?:nip\.io|sslip\.io|xip\.io|localtest\.me|lvh\.me|vcap\.me|lacnic\.net\.local)$/i;

function isExplicitMetadataTarget(hostname: string): boolean {
  const cleanHost = hostname.replace(/\.+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
  if (
    METADATA_IPS.has(cleanHost) ||
    cleanHost === 'metadata.google.internal' ||
    cleanHost === 'metadata.tencentyun.com' ||
    cleanHost === 'metadata' ||
    cleanHost.endsWith('.internal') ||
    cleanHost.endsWith('.local') ||
    SSRF_BYPASS_DOMAIN_RE.test(cleanHost)
  ) {
    return true;
  }
  if (isIP(cleanHost) === 6) {
    const groups = expandIpv6Groups(cleanHost);
    const mapped = groups ? extractMappedIpv4FromHextets(groups) : null;
    if (mapped && METADATA_IPS.has(mapped)) return true;
  }
  return false;
}

export async function validateOutboundUrl(
  rawUrl: string,
  options: { allowLocalLoopback?: boolean; forbiddenLocalPorts?: number[] } = {}
): Promise<SsrfValidationResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { safe: false, reason: 'Invalid URL syntax' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { safe: false, reason: `Unsupported protocol: ${parsed.protocol}` };
  }

  if (parsed.username || parsed.password) {
    return { safe: false, reason: 'URL credentials are forbidden' };
  }

  const rawHostname = parsed.hostname.toLowerCase();
  const hostname = rawHostname.replace(/\.+$/, '').replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { safe: false, reason: 'Empty hostname rejected' };
  }

  if (isExplicitMetadataTarget(hostname)) {
    return { safe: false, reason: 'Blocked cloud metadata endpoint (SSRF protection)' };
  }

  const effectivePort = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
  if (
    options.forbiddenLocalPorts?.includes(effectivePort) &&
    (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1')
  ) {
    return {
      safe: false,
      reason: `Blocked self-referential local port ${effectivePort} (SSRF loop protection)`,
    };
  }

  const isExplicitLocalhost =
    hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';

  if (isExplicitLocalhost) {
    if (options.allowLocalLoopback) {
      const addr = hostname === '::1' ? '::1' : '127.0.0.1';
      return {
        safe: true,
        resolvedUrl: parsed,
        resolvedAddress: addr,
        addressFamily: hostname === '::1' ? 6 : 4,
      };
    }
    return { safe: false, reason: 'Blocked loopback target (SSRF protection)' };
  }

  const ipVer = isIP(hostname);
  if (ipVer === 4 || ipVer === 6) {
    if (isPrivateOrReservedIp(hostname)) {
      return { safe: false, reason: `Blocked private/reserved IP ${hostname} (SSRF protection)` };
    }
    return {
      safe: true,
      resolvedUrl: parsed,
      resolvedAddress: hostname,
      addressFamily: ipVer,
    };
  }

  try {
    const records = await lookup(hostname, { all: true });
    if (!records.length) {
      return { safe: false, reason: 'DNS resolution returned no records' };
    }
    for (const rec of records) {
      if (isExplicitMetadataTarget(rec.address)) {
        return {
          safe: false,
          reason: `DNS resolved to metadata IP ${rec.address} (SSRF protection)`,
        };
      }
      const isLoopback = rec.address === '127.0.0.1' || rec.address === '::1';
      if (isLoopback && options.allowLocalLoopback) continue;
      if (isPrivateOrReservedIp(rec.address)) {
        return {
          safe: false,
          reason: `DNS resolved to private/reserved IP ${rec.address} (SSRF protection)`,
        };
      }
    }
    return {
      safe: true,
      resolvedUrl: parsed,
      resolvedAddress: records[0].address,
      addressFamily: records[0].family === 6 ? 6 : 4,
    };
  } catch (err) {
    return { safe: false, reason: `DNS resolution failed: ${(err as Error).message}` };
  }
}

export interface SsrfFetchResponse {
  ok: boolean;
  status: number;
  headers: Headers;
  text: () => Promise<string>;
  json: <T = unknown>() => Promise<T>;
}

/**
 * Executes HTTP/HTTPS requests pinned directly to the SSRF-validated socket IP address,
 * eliminating DNS rebinding TOCTOU windows between validation and socket connection.
 */
async function pinnedIpRequest(
  targetUrl: URL,
  resolvedIp: string,
  addressFamily: 4 | 6,
  init: RequestInit,
  timeoutMs: number,
  maxResponseBytes: number
): Promise<SsrfFetchResponse> {
  const isHttps = targetUrl.protocol === 'https:';
  const mod = isHttps ? https : http;
  const headerObj: Record<string, string> = {};

  if (init.headers) {
    const h = new Headers(init.headers);
    h.forEach((v, k) => {
      headerObj[k] = v;
    });
  }

  let bodyBuf: Buffer | undefined;
  if (init.body !== undefined && init.body !== null) {
    bodyBuf =
      typeof init.body === 'string'
        ? Buffer.from(init.body, 'utf8')
        : Buffer.isBuffer(init.body)
          ? init.body
          : Buffer.from(String(init.body), 'utf8');
    if (!headerObj['content-length'] && !headerObj['Content-Length']) {
      headerObj['content-length'] = String(bodyBuf.byteLength);
    }
  }

  const reqOptions: https.RequestOptions = {
    protocol: targetUrl.protocol,
    hostname: targetUrl.hostname.replace(/^\[|\]$/g, ''),
    port: targetUrl.port ? Number(targetUrl.port) : isHttps ? 443 : 80,
    path: `${targetUrl.pathname}${targetUrl.search}`,
    method: (init.method ?? 'GET').toUpperCase(),
    headers: headerObj,
    servername: isHttps ? targetUrl.hostname.replace(/^\[|\]$/g, '') : undefined,
    timeout: timeoutMs,
    lookup: ((_hostname, optsOrCb, maybeCb) => {
      const cb = typeof optsOrCb === 'function' ? optsOrCb : maybeCb!;
      const opts = typeof optsOrCb === 'function' ? {} : optsOrCb;
      if (opts && (opts as { all?: boolean }).all) {
        cb(null, [{ address: resolvedIp, family: addressFamily }] as unknown as string, addressFamily);
      } else {
        cb(null, resolvedIp, addressFamily);
      }
    }) as http.RequestOptions['lookup'],
  };

  return new Promise((resolve, reject) => {
    let settled = false;
    let hardTimer: ReturnType<typeof setTimeout> | undefined;

    const cleanup = () => {
      if (hardTimer) clearTimeout(hardTimer);
      if (init.signal) init.signal.removeEventListener('abort', onAbort);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      req.destroy();
      reject(err);
    };

    const succeed = (val: SsrfFetchResponse) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(val);
    };

    const req = mod.request(reqOptions, (res) => {
      const chunks: Buffer[] = [];
      let total = 0;

      res.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total <= maxResponseBytes) {
          chunks.push(chunk);
        }
      });

      res.on('error', (err) => fail(err));

      res.on('close', () => {
        if (!settled && !res.complete) {
          fail(new Error('Upstream response stream closed prematurely'));
        }
      });

      res.on('end', () => {
        const respHeaders = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === 'string') respHeaders.set(k, v);
          else if (Array.isArray(v)) respHeaders.set(k, v.join(', '));
        }
        const status = res.statusCode ?? 500;
        const bodyText = Buffer.concat(chunks).toString('utf8');
        succeed({
          ok: status >= 200 && status < 300,
          status,
          headers: respHeaders,
          text: async () => bodyText,
          json: async <T = unknown>() => JSON.parse(bodyText) as T,
        });
      });
    });

    const onAbort = () => {
      fail(new Error('Request aborted or timed out'));
    };

    hardTimer = setTimeout(() => {
      fail(new Error(`Outbound HTTP timeout after ${timeoutMs}ms`));
    }, timeoutMs + 500);

    if (init.signal) {
      if (init.signal.aborted) {
        onAbort();
        return;
      }
      init.signal.addEventListener('abort', onAbort, { once: true });
    }

    req.on('timeout', () => {
      fail(new Error(`Outbound HTTP timeout after ${timeoutMs}ms`));
    });

    req.on('error', (err) => fail(err));

    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

export async function ssrfSafeFetch(
  rawUrl: string,
  init: RequestInit = {},
  options: {
    allowLocalLoopback?: boolean;
    forbiddenLocalPorts?: number[];
    allowRedirects?: boolean;
    passThroughRedirects?: boolean;
    maxRedirects?: number;
    timeoutMs?: number;
    maxResponseBytes?: number;
  } = {}
): Promise<SsrfFetchResponse> {
  let currentUrl = rawUrl;
  const maxHops = options.allowRedirects ? (options.maxRedirects ?? 2) : 0;
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxResponseBytes = options.maxResponseBytes ?? 2 * 1024 * 1024;

  for (let hop = 0; hop <= maxHops; hop++) {
    const check = await validateOutboundUrl(currentUrl, {
      allowLocalLoopback: options.allowLocalLoopback,
      forbiddenLocalPorts: options.forbiddenLocalPorts,
    });
    if (!check.safe || !check.resolvedUrl || !check.resolvedAddress) {
      throw new Error(check.reason ?? 'Outbound URL rejected by SSRF Guard');
    }

    const res = await pinnedIpRequest(
      check.resolvedUrl,
      check.resolvedAddress,
      check.addressFamily ?? 4,
      init,
      timeoutMs,
      maxResponseBytes
    );

    if (res.status >= 300 && res.status < 400) {
      if (options.passThroughRedirects) {
        return res;
      }
      const location = res.headers.get('location');
      if (!location || hop >= maxHops) {
        throw new Error(
          options.allowRedirects
            ? 'Exceeded maximum SSRF-validated redirects'
            : 'HTTP redirects disallowed on SSRF-protected outbound request'
        );
      }
      currentUrl = new URL(location, currentUrl).toString();
      continue;
    }

    return res;
  }

  throw new Error('SSRF-safe fetch exhausted redirect hops');
}
