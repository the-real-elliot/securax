export function getApiBase(): string {
  const configured = process.env.NEXT_PUBLIC_AEGIS_API_URL?.trim();
  if (configured) return configured.replace(/\/+$/, '');
  if (typeof window !== 'undefined') {
    const host = window.location.hostname;
    const isLocalOrLan =
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      /^192\.168\./.test(host) ||
      /^10\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host);
    if (isLocalOrLan) {
      return `${window.location.protocol}//${host}:4000`;
    }
    return '';
  }
  return 'http://localhost:4000';
}

const TOKEN_STORAGE_KEY = 'aegis_session_token';
const PLATFORM_TOKEN_STORAGE_KEY = 'aegis_platform_token';

export function getStoredToken(platform = false): string | null {
  if (typeof window === 'undefined') return null;
  return window.localStorage.getItem(platform ? PLATFORM_TOKEN_STORAGE_KEY : TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null, platform = false): void {
  if (typeof window === 'undefined') return;
  const key = platform ? PLATFORM_TOKEN_STORAGE_KEY : TOKEN_STORAGE_KEY;
  if (token) window.localStorage.setItem(key, token);
  else window.localStorage.removeItem(key);
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit & { platform?: boolean } = {}
): Promise<T> {
  const { platform = false, ...init } = options;
  const token = getStoredToken(platform);
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('content-type')) {
    headers.set('content-type', 'application/json');
  }
  if (token && !headers.has('authorization')) {
    headers.set('authorization', `Bearer ${token}`);
  }
  headers.set('x-aegis-csrf', '1');

  const res = await fetch(`${getApiBase()}${path}`, {
    ...init,
    headers,
    credentials: 'include',
  });

  const text = await res.text();
  let parsed: unknown = {};
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }

  if (!res.ok) {
    const errObj = parsed as { error?: string };
    throw new Error(errObj.error || `Request failed (${res.status})`);
  }

  return parsed as T;
}
