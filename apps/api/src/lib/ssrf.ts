import { lookup } from 'node:dns/promises';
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

  // Handle dotted-quad tail like ::ffff:127.0.0.1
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
    if (allZero) return true; // ::/128
    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) return true; // ::1/128

    // Check IPv4-mapped (::ffff:w.x.y.z / ::ffff:a9fe:a9fe) and IPv4-compatible (::w.x.y.z)
    const mappedV4 = extractMappedIpv4FromHextets(groups);
    if (mappedV4) {
      return isPrivateOrReservedIpv4(mappedV4);
    }

    // ULA fc00::/7, Link-local fe80::/10, Multicast ff00::/8
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    if ((groups[0] & 0xff00) === 0xff00) return true;
    // NAT64 64:ff9b::/96 & 6to4 2002::/16 & Teredo 2001:0000::/32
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
}

const METADATA_IPS = new Set(['169.254.169.254', '169.254.170.2', '100.100.100.200']);

function isExplicitMetadataTarget(hostname: string): boolean {
  const cleanHost = hostname.replace(/\.+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
  if (
    METADATA_IPS.has(cleanHost) ||
    cleanHost === 'metadata.google.internal' ||
    cleanHost === 'metadata' ||
    cleanHost.endsWith('.internal')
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

  // Always block cloud metadata hostnames and IPs regardless of allowLocalLoopback
  if (isExplicitMetadataTarget(hostname)) {
    return { safe: false, reason: 'Blocked cloud metadata endpoint (SSRF protection)' };
  }

  const effectivePort = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
  if (options.forbiddenLocalPorts?.includes(effectivePort) && (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1')) {
    return { safe: false, reason: `Blocked self-referential local port ${effectivePort} (SSRF loop protection)` };
  }

  const isExplicitLocalhost =
    hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';

  if (isExplicitLocalhost) {
    if (options.allowLocalLoopback) {
      return { safe: true, resolvedUrl: parsed, resolvedAddress: hostname };
    }
    return { safe: false, reason: 'Blocked loopback target (SSRF protection)' };
  }

  if (isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      return { safe: false, reason: `Blocked private/reserved IP ${hostname} (SSRF protection)` };
    }
    return { safe: true, resolvedUrl: parsed, resolvedAddress: hostname };
  }

  try {
    const records = await lookup(hostname, { all: true });
    if (!records.length) {
      return { safe: false, reason: 'DNS resolution returned no records' };
    }
    for (const rec of records) {
      if (isExplicitMetadataTarget(rec.address)) {
        return { safe: false, reason: `DNS resolved to metadata IP ${rec.address} (SSRF protection)` };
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
    return { safe: true, resolvedUrl: parsed, resolvedAddress: records[0].address };
  } catch (err) {
    return { safe: false, reason: `DNS resolution failed: ${(err as Error).message}` };
  }
}

export async function ssrfSafeFetch(
  rawUrl: string,
  init: RequestInit = {},
  options: { allowLocalLoopback?: boolean; allowRedirects?: boolean; maxRedirects?: number } = {}
): Promise<Response> {
  let currentUrl = rawUrl;
  const maxHops = options.allowRedirects ? (options.maxRedirects ?? 2) : 0;

  for (let hop = 0; hop <= maxHops; hop++) {
    const check = await validateOutboundUrl(currentUrl, {
      allowLocalLoopback: options.allowLocalLoopback,
    });
    if (!check.safe) {
      throw new Error(check.reason ?? 'Outbound URL rejected by SSRF Guard');
    }

    const res = await fetch(currentUrl, {
      ...init,
      redirect: 'manual',
    });

    if (res.status >= 300 && res.status < 400) {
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
