import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

function loadDotEnvIfPresent() {
  const candidates = [
    resolve(process.cwd(), '.env'),
    resolve(process.cwd(), '../../.env'),
  ];
  for (const p of candidates) {
    if (existsSync(p)) {
      const content = readFileSync(p, 'utf8');
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const eqIdx = line.indexOf('=');
        if (eqIdx === -1) continue;
        const key = line.slice(0, eqIdx).trim();
        const val = line.slice(eqIdx + 1).trim();
        if (!(key in process.env)) {
          process.env[key] = val;
        }
      }
      break;
    }
  }
}

loadDotEnvIfPresent();

function requireOrEphemeralSecret(envKey: string): string {
  const val = process.env[envKey]?.trim();
  if (val && val.length >= 24) return val;
  if (process.env.NODE_ENV === 'production') {
    throw new Error(`Missing required production secret: ${envKey} (min 24 chars)`);
  }
  return randomBytes(32).toString('hex');
}

export interface AegisConfig {
  port: number;
  host: string;
  nodeEnv: string;
  databaseUrl: string | null;
  pgDataDir: string;
  redisUrl: string | null;
  masterSecret: string;
  jwtSecret: string;
  gatewaySigningSecret: string;
  cookieSecure: boolean;
  frontendUrl: string;
  allowedOrigins: Set<string>;
  allowLanOrigins: boolean;
  trustedProxyIps: Set<string>;
  allowLocalUpstreams: boolean;
  platformOwnerEmail: string;
  platformOwnerPassword: string;
  geminiApiKey: string | null;
  aiEnvKeys: {
    openai: string | null;
    anthropic: string | null;
    gemini: string | null;
    groq: string | null;
    openrouter: string | null;
    deepseek: string | null;
    xai: string | null;
    mistral: string | null;
  };
  integrations: {
    googleSheetsClientEmail: string | null;
    googleSheetsPrivateKey: string | null;
    smtpHost: string | null;
    smtpPort: number;
    smtpUser: string | null;
    smtpPass: string | null;
    smtpFrom: string | null;
    resendApiKey: string | null;
    whatsappAccessToken: string | null;
    whatsappPhoneNumberId: string | null;
    twilioAccountSid: string | null;
    twilioAuthToken: string | null;
    twilioFromNumber: string | null;
  };
}

export function loadConfig(overrides: Partial<AegisConfig> = {}): AegisConfig {
  const trustedRaw = process.env.AEGIS_TRUSTED_PROXY_IPS ?? '127.0.0.1,::1';
  const trustedProxyIps = new Set(
    trustedRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

  const frontendUrl = process.env.AEGIS_FRONTEND_URL ?? 'http://localhost:3000';
  const allowedOriginsRaw = process.env.AEGIS_ALLOWED_ORIGINS ?? '';
  const allowedOrigins = new Set(
    [frontendUrl, ...allowedOriginsRaw.split(',')]
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const effectiveNodeEnv = overrides.nodeEnv ?? process.env.NODE_ENV ?? 'development';
  const nodeEnv = effectiveNodeEnv;
  const isTestEnv = effectiveNodeEnv === 'test';

  const platformOwnerPassword = process.env.AEGIS_PLATFORM_OWNER_PASSWORD ?? 'admin123';
  if (
    effectiveNodeEnv === 'production' &&
    overrides.platformOwnerPassword === undefined &&
    (platformOwnerPassword === 'admin123' || platformOwnerPassword.length < 12)
  ) {
    throw new Error(
      'Insecure AEGIS_PLATFORM_OWNER_PASSWORD rejected in production (must set >=12 chars in env)'
    );
  }

  const base: AegisConfig = {
    port: Number(process.env.PORT ?? 4000),
    host: process.env.HOST ?? '0.0.0.0',
    nodeEnv: effectiveNodeEnv,
    databaseUrl: process.env.DATABASE_URL?.trim() || null,
    pgDataDir: process.env.AEGIS_PG_DATA_DIR?.trim() || resolve(process.cwd(), 'data/pgdata'),
    redisUrl: process.env.REDIS_URL?.trim() || null,
    masterSecret: requireOrEphemeralSecret('AEGIS_MASTER_SECRET'),
    jwtSecret: requireOrEphemeralSecret('AEGIS_JWT_SECRET'),
    gatewaySigningSecret: requireOrEphemeralSecret('AEGIS_GATEWAY_SIGNING_SECRET'),
    cookieSecure: process.env.AEGIS_COOKIE_SECURE === 'true' || nodeEnv === 'production',
    frontendUrl,
    allowedOrigins,
    allowLanOrigins: process.env.AEGIS_ALLOW_LAN_ORIGINS === 'true' || nodeEnv !== 'production',
    trustedProxyIps,
    allowLocalUpstreams:
      process.env.AEGIS_ALLOW_LOCAL_UPSTREAMS === 'true' ||
      nodeEnv !== 'production',
    platformOwnerEmail: process.env.AEGIS_PLATFORM_OWNER_EMAIL ?? 'admin@securax.io',
    platformOwnerPassword,
    geminiApiKey: isTestEnv ? null : process.env.GEMINI_API_KEY?.trim() || null,
    aiEnvKeys: isTestEnv
      ? {
          openai: null,
          anthropic: null,
          gemini: null,
          groq: null,
          openrouter: null,
          deepseek: null,
          xai: null,
          mistral: null,
        }
      : {
          openai: process.env.OPENAI_API_KEY?.trim() || null,
          anthropic: process.env.ANTHROPIC_API_KEY?.trim() || null,
          gemini: process.env.GEMINI_API_KEY?.trim() || null,
          groq: process.env.GROQ_API_KEY?.trim() || null,
          openrouter: process.env.OPENROUTER_API_KEY?.trim() || null,
          deepseek: process.env.DEEPSEEK_API_KEY?.trim() || null,
          xai: process.env.XAI_API_KEY?.trim() || null,
          mistral: process.env.MISTRAL_API_KEY?.trim() || null,
        },
    integrations: {
      googleSheetsClientEmail: process.env.GOOGLE_SHEETS_CLIENT_EMAIL?.trim() || null,
      googleSheetsPrivateKey: process.env.GOOGLE_SHEETS_PRIVATE_KEY?.trim() || null,
      smtpHost: process.env.SMTP_HOST?.trim() || null,
      smtpPort: Number(process.env.SMTP_PORT ?? 587),
      smtpUser: process.env.SMTP_USER?.trim() || null,
      smtpPass: process.env.SMTP_PASS?.trim() || null,
      smtpFrom: process.env.SMTP_FROM?.trim() || null,
      resendApiKey: process.env.RESEND_API_KEY?.trim() || null,
      whatsappAccessToken: process.env.WHATSAPP_ACCESS_TOKEN?.trim() || null,
      whatsappPhoneNumberId: process.env.WHATSAPP_PHONE_NUMBER_ID?.trim() || null,
      twilioAccountSid: process.env.TWILIO_ACCOUNT_SID?.trim() || null,
      twilioAuthToken: process.env.TWILIO_AUTH_TOKEN?.trim() || null,
      twilioFromNumber: process.env.TWILIO_FROM_NUMBER?.trim() || null,
    },
  };

  return { ...base, ...overrides };
}
