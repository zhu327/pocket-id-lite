import type { Context } from 'hono';
import { parseSessionCookie, sessionCookieAttributes, sessionCookieName } from '../auth/session';
import { ApiError, type UserRecord } from '../types';
import { randomToken } from '../lib/base64url';
import type { AuthVariables } from './index';

/** Maximum accepted JSON request body (WebAuthn assertions comfortably fit in ~100 KB). */
export const MAX_JSON_BODY_BYTES = 128 * 1024;

export async function parseJsonBody<T>(c: Context<AuthVariables>): Promise<T> {
  const contentType = c.req.header('Content-Type') ?? '';
  if (contentType && !contentType.includes('application/json')) {
    throw new ApiError(415, 'unsupported_media_type', 'Content-Type must be application/json');
  }
  const declaredLength = Number(c.req.header('Content-Length') ?? '0');
  if (Number.isFinite(declaredLength) && declaredLength > MAX_JSON_BODY_BYTES) {
    throw new ApiError(413, 'payload_too_large', 'Request body is too large');
  }
  const text = await c.req.text();
  if (text.length > MAX_JSON_BODY_BYTES) {
    throw new ApiError(413, 'payload_too_large', 'Request body is too large');
  }
  if (!text.trim()) return {} as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError(400, 'invalid_json');
  }
}

/**
 * Same-origin guard for cookie-authenticated state-changing endpoints.
 *
 * Two layers:
 * 1. `Sec-Fetch-Site` (Fetch Metadata): any cross-site request from a modern
 *    browser is rejected, regardless of Origin header presence.
 * 2. `Origin` header: must match the canonical origin when present.
 *
 * Requests without either header (non-browser clients: CLI, tests, RPs'
 * server-to-server token calls) pass; they carry no ambient cookie authority
 * worth forging.
 */
export function assertSameOrigin(c: Context<AuthVariables>): void {
  const fetchSite = c.req.header('Sec-Fetch-Site');
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    throw new ApiError(403, 'invalid_origin');
  }
  const origin = c.req.header('Origin');
  if (!origin) return;
  if (origin !== c.get('do').expectedOrigin(c.req.raw)) {
    throw new ApiError(403, 'invalid_origin');
  }
}

export async function currentUser(c: Context<AuthVariables>): Promise<UserRecord | null> {
  const sessionId = parseSessionCookie(c.req.raw);
  return c.get('do').getUserBySessionId(sessionId);
}

export async function requireUser(c: Context<AuthVariables>): Promise<UserRecord> {
  const user = await currentUser(c);
  if (!user) throw new ApiError(401, 'unauthorized');
  // Defensive: sessions of disabled accounts must never authorize anything.
  if (user.disabled) throw new ApiError(401, 'unauthorized');
  return user;
}

export async function requireAdmin(c: Context<AuthVariables>): Promise<UserRecord> {
  const user = await requireUser(c);
  if (!user.isAdmin) throw new ApiError(403, 'forbidden', 'Administrator privileges required');
  return user;
}

export function setSessionCookie(c: Context<AuthVariables>, sessionId: string, maxAgeSeconds?: number): void {
  const name = sessionCookieName(c.req.url);
  c.header('Set-Cookie', `${name}=${sessionId}; ${sessionCookieAttributes(c.req.url, maxAgeSeconds)}`);
}

// ─────────────────────────────────────────────────────────────────────
// Security response headers
// ─────────────────────────────────────────────────────────────────────

/** Fresh per-response CSP nonce. */
export function newCspNonce(): string {
  return randomToken(16);
}

/**
 * Headers for HTML pages: strict CSP (script nonce), no framing, no caching,
 * no referrer leakage. Inline styles are allowed (the UI is a single inline
 * stylesheet; style injection is not a meaningful XSS vector here).
 */
export function pageHeaders(nonce: string): Record<string, string> {
  return {
    'Content-Security-Policy':
      `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; ` +
      `img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; ` +
      `form-action 'self'; frame-ancestors 'none'`,
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
  };
}

/** Baseline headers applied to every response by the global middleware. */
export const BASELINE_SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  // HSTS is ignored over http (local dev) and only takes effect on the https
  // production origin. `includeSubDomains` is safe for a dedicated auth host.
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

/** Best-effort client IP from Cloudflare's edge (not forgeable by clients). */
export function clientIp(c: Context<AuthVariables>): string | null {
  return c.req.header('CF-Connecting-IP') || null;
}
