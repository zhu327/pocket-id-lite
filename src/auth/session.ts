import { randomToken } from '../lib/base64url';
import { sha256Hex } from '../lib/hash';

export const SESSION_COOKIE_SECURE = '__Host-auth';
export const SESSION_COOKIE_INSECURE = 'auth';

export function sessionCookieName(requestUrl: string): string {
  // `__Host-` prefixed cookies require the Secure attribute. During local
  // development (http://localhost) Chrome/Firefox do not reliably accept
  // Secure cookies, so fall back to a plain name without the prefix.
  return new URL(requestUrl).protocol === 'https:' ? SESSION_COOKIE_SECURE : SESSION_COOKIE_INSECURE;
}

export function newSessionId(): string {
  return randomToken(32);
}

/** Sessions are stored as SHA-256(session id), never as the raw token. */
export async function hashSessionId(sessionId: string): Promise<string> {
  return sha256Hex(sessionId);
}

export function sessionCookieAttributes(requestUrl: string, maxAgeSeconds?: number): string {
  const attributes = [
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds ?? 60 * 60 * 24 * 30}`,
  ];
  if (new URL(requestUrl).protocol === 'https:') {
    attributes.push('Secure');
  }
  return attributes.join('; ');
}

export function parseSessionCookie(request: Request): string | null {
  const name = sessionCookieName(request.url);
  const header = request.headers.get('Cookie');
  if (!header) return null;
  for (const part of header.split(';')) {
    const [rawKey, ...valueParts] = part.trim().split('=');
    if (!rawKey || valueParts.length === 0) continue;
    if (rawKey === name) {
      return valueParts.join('=');
    }
  }
  return null;
}

export function clearSessionCookie(requestUrl: string): string {
  const name = sessionCookieName(requestUrl);
  const attributes = ['Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (new URL(requestUrl).protocol === 'https:') {
    attributes.push('Secure');
  }
  return `${name}=; ${attributes.join('; ')}`;
}
