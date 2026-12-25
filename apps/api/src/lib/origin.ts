import type { AegisConfig } from '../config.js';

const LAN_ORIGIN_RE =
  /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?::\d+)?$/i;

export function isAllowedFrontendOrigin(
  origin: string | undefined,
  config: AegisConfig
): boolean {
  if (!origin) return true;
  if (origin === config.frontendUrl || config.allowedOrigins.has(origin)) return true;
  if (config.allowLanOrigins && LAN_ORIGIN_RE.test(origin)) return true;
  return false;
}
