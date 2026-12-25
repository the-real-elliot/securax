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
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.replace(/^\[|\]$/g, '').toLowerCase();
  if (normalized === '::1' || normalized === '::') return true;
  if (normalized.startsWith('::ffff:')) {
    return isPrivateOrReservedIpv4(normalized.slice(7));
  }
  if (isIP(normalized) === 4) {
    return isPrivateOrReservedIpv4(normalized);
  }
  if (isIP(normalized) === 6) {
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA
    if (normalized.startsWith('fe80:')) return true; // Link-local
    return false;
  }
  return true;
}

export interface SsrfValidationResult {
  safe: boolean;
  reason?: string;
  resolvedUrl?: URL;
}

export async function validateOutboundUrl(
  rawUrl: string,
  options: { allowLocalLoopback?: boolean } = {}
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

  const hostname = parsed.hostname.toLowerCase();

  // Always block cloud metadata hostnames and IPs regardless of allowLocalLoopback
  if (
    hostname === '169.254.169.254' ||
    hostname === 'metadata.google.internal' ||
    hostname === 'metadata' ||
    hostname.endsWith('.internal')
  ) {
    return { safe: false, reason: 'Blocked cloud metadata endpoint (SSRF protection)' };
  }

  const isExplicitLocalhost =
    hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';

  if (isExplicitLocalhost) {
    if (options.allowLocalLoopback) {
      return { safe: true, resolvedUrl: parsed };
    }
    return { safe: false, reason: 'Blocked loopback target (SSRF protection)' };
  }

  if (isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      return { safe: false, reason: `Blocked private/reserved IP ${hostname} (SSRF protection)` };
    }
    return { safe: true, resolvedUrl: parsed };
  }

  try {
    const records = await lookup(hostname, { all: true });
    if (!records.length) {
      return { safe: false, reason: 'DNS resolution returned no records' };
    }
    for (const rec of records) {
      const isLoopback = rec.address === '127.0.0.1' || rec.address === '::1';
      if (isLoopback && options.allowLocalLoopback) continue;
      if (isPrivateOrReservedIp(rec.address)) {
        return {
          safe: false,
          reason: `DNS resolved to private/reserved IP ${rec.address} (SSRF protection)`,
        };
      }
    }
    return { safe: true, resolvedUrl: parsed };
  } catch (err) {
    return { safe: false, reason: `DNS resolution failed: ${(err as Error).message}` };
  }
}
